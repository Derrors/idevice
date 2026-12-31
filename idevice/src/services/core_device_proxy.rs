//! CoreDeviceProxy service for iOS's CoreDeviceProxy daemon.
//!
//! This service starts an L3 (TUN) tunnel for "trusted" services introduced
//! in iOS 17. Over USB it connects to `com.apple.internal.devicecompute.CoreDeviceProxy`;
//! over the network the same CDTunnel protocol runs over TLS-PSK.
//!
//! The CDTunnel framing and handshake are implemented in [`crate::remote_pairing::tunnel`].
//!
//! # Features
//! - `tunnel_tcp_stack`: Enables software TCP/IP tunnel creation using jktcp.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::tunnel::{CdTunnel, TunnelInfo};
use crate::{Idevice, IdeviceError, IdeviceService, ReadWrite, obf};

/// Maximum number of plaintext bytes passed to the underlying CoreDeviceProxy
/// transport in a single `AsyncWrite::poll_write` call.
///
/// iOS's `CoreDeviceProxy` daemon reads from its lockdown TLS socket using an
/// 8192-byte buffer per socket-readability event without draining any remaining
/// decrypted plaintext buffered inside the TLS layer once the underlying socket
/// empties:
/// - A TLS record of plaintext length `<= 8192` is drained completely by one
///   read, leaving `0` bytes buffered.
/// - A TLS record of plaintext length `>= 8193` (even 8193 bytes, leaving 1
///   byte behind) strands the trailing plaintext inside iOS's TLS buffer when
///   the socket empties, stalling the tunnel in both directions until a later,
///   smaller record clears the remainder.
/// - Because [`CoreDeviceProxy::create_software_tunnel`] caps segment MSS so a
///   full IPv6 packet is 8192 bytes (`8132 + 60`), any TCP retransmission of a
///   full segment preserves the stranded remainder `(rem + 8192) - 8192 = rem`
///   as an exact fixed point until `jktcp` closes the connection after 15 s.
///
/// Wrapping the CoreDeviceProxy socket before [`CdTunnel::handshake_with_mtu`]
/// caps every `poll_write` (covering handshake, `send`, `into_tunnel`, and
/// `create_software_tunnel`, across both `rustls` and `openssl`) to `<= 8192`
/// bytes so every outbound TLS record stays `<= 8192` bytes of plaintext while
/// fitting a full 8192-byte tunnel packet in a single record, without changing
/// TLS record sizing for unrelated lockdown services.
const MAX_WRITE_CHUNK: usize = 8192;

/// Caps every `AsyncWrite` call on a CoreDeviceProxy socket to
/// [`MAX_WRITE_CHUNK`] bytes while passing reads, flushes, and shutdowns
/// through unchanged.
#[derive(Debug)]
struct MaxWriteChunk<S> {
    inner: S,
}

impl<S> MaxWriteChunk<S> {
    fn new(inner: S) -> Self {
        Self { inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MaxWriteChunk<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MaxWriteChunk<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let capped = &buf[..buf.len().min(MAX_WRITE_CHUNK)];
        Pin::new(&mut self.inner).poll_write(cx, capped)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let first = bufs
            .iter()
            .find(|b| !b.is_empty())
            .map(|b| &**b)
            .unwrap_or(&[]);
        self.poll_write(cx, first)
    }

    fn is_write_vectored(&self) -> bool {
        false
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A high-level client for the `com.apple.internal.devicecompute.CoreDeviceProxy` service.
///
/// Wraps a [`CdTunnel`] established over the USB CoreDeviceProxy service connection.
pub struct CoreDeviceProxy {
    /// The underlying CDTunnel carrying raw IPv6 packets.
    tunnel: CdTunnel<Box<dyn ReadWrite>>,
}

impl std::fmt::Debug for CoreDeviceProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreDeviceProxy")
            .field("info", &self.tunnel.info)
            .finish()
    }
}

impl IdeviceService for CoreDeviceProxy {
    fn service_name() -> std::borrow::Cow<'static, str> {
        obf!("com.apple.internal.devicecompute.CoreDeviceProxy")
    }

    async fn from_stream(idevice: Idevice) -> Result<Self, IdeviceError> {
        Self::new(idevice).await
    }

    fn get_socket(&mut self) -> Option<&mut Box<dyn ReadWrite>> {
        Some(&mut self.tunnel.inner)
    }
}

impl CoreDeviceProxy {
    /// Constructs a new `CoreDeviceProxy` by performing a CDTunnel handshake.
    pub async fn new(idevice: Idevice) -> Result<Self, IdeviceError> {
        let mtu = if idevice.network_session.is_some() {
            1280
        } else {
            crate::tunnel::DEFAULT_MTU
        };
        Self::with_mtu(idevice, mtu).await
    }

    /// Connects to `CoreDeviceProxy` and performs the CDTunnel handshake with
    /// an explicit MTU (for example `1280` over Wi-Fi or the default `16000`).
    pub async fn connect_with_mtu(
        provider: &dyn crate::provider::IdeviceProvider,
        mtu: u16,
    ) -> Result<Self, IdeviceError> {
        Self::with_mtu(
            crate::connect_service_socket(provider, Self::service_name()).await?,
            mtu,
        )
        .await
    }

    #[cfg(feature = "tunnel_mtu_probe")]
    pub async fn connect_with_device_mtu(
        provider: &dyn crate::provider::IdeviceProvider,
    ) -> Result<Self, IdeviceError> {
        Self::connect_with_mtu(provider, crate::tunnel::DEFAULT_MTU).await
    }

    /// Performs the CDTunnel handshake on an already-connected `CoreDeviceProxy`
    /// socket using an explicit `mtu`.
    pub async fn with_mtu(mut idevice: Idevice, mtu: u16) -> Result<Self, IdeviceError> {
        let socket: Box<dyn ReadWrite> = Box::new(MaxWriteChunk::new(idevice.take_socket()?));
        let tunnel = CdTunnel::handshake_with_mtu(socket, mtu).await?;
        Ok(Self { tunnel })
    }

    /// Returns the tunnel info (addresses, MTU, RSD port) from the handshake.
    pub fn tunnel_info(&self) -> &TunnelInfo {
        &self.tunnel.info
    }

    /// Sends a raw data packet through the tunnel.
    pub async fn send(&mut self, data: &[u8]) -> Result<(), IdeviceError> {
        self.tunnel.send_packet(data).await
    }

    /// Receives a raw IPv6 packet from the tunnel.
    pub async fn recv(&mut self) -> Result<Vec<u8>, IdeviceError> {
        self.tunnel.recv_packet().await
    }

    /// Consumes the proxy and returns the inner `CdTunnel`.
    pub fn into_tunnel(self) -> CdTunnel<Box<dyn ReadWrite>> {
        self.tunnel
    }

    /// Creates a software-based TCP tunnel adapter using jktcp.
    #[cfg(feature = "tunnel_tcp_stack")]
    pub fn create_software_tunnel(self) -> Result<crate::tcp::adapter::Adapter, IdeviceError> {
        let our_ip = self
            .tunnel
            .info
            .client_address
            .parse::<std::net::IpAddr>()?;
        let their_ip = self
            .tunnel
            .info
            .server_address
            .parse::<std::net::IpAddr>()?;
        if our_ip.is_ipv4() != their_ip.is_ipv4() {
            return Err(IdeviceError::UnexpectedResponse(format!(
                "CDTunnel client_address ({our_ip}) and server_address ({their_ip}) must use the same IP address family"
            )));
        }
        // The inner stream is Box<dyn crate::ReadWrite> but jktcp wants Box<dyn jktcp::ReadWrite>.
        // Both traits have the same bounds, and IdeviceSocket implements both.
        // Re-box through the jktcp trait.
        let mtu = self.tunnel.info.mtu as usize;
        let stream: Box<dyn crate::ReadWrite> = self.tunnel.into_inner();
        let mut adapter = crate::tcp::adapter::Adapter::new(Box::new(stream), our_ip, their_ip);
        adapter.set_mss(mtu.min(8192).saturating_sub(60));
        Ok(adapter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Debug)]
    struct ScriptedIo {
        read_data: Vec<u8>,
        read_pos: usize,
        written: Vec<u8>,
        write_calls: Vec<usize>,
        vectored_called: bool,
        max_accept: usize,
        pending_every_other: bool,
        poll_count: usize,
        flushes: usize,
        shutdown_called: bool,
    }

    impl ScriptedIo {
        fn new(read_data: Vec<u8>, max_accept: usize, pending_every_other: bool) -> Self {
            Self {
                read_data,
                read_pos: 0,
                written: Vec::new(),
                write_calls: Vec::new(),
                vectored_called: false,
                max_accept,
                pending_every_other,
                poll_count: 0,
                flushes: 0,
                shutdown_called: false,
            }
        }
    }

    impl AsyncRead for ScriptedIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let rem = &self.read_data[self.read_pos..];
            let take = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..take]);
            self.read_pos += take;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ScriptedIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll_count += 1;
            if self.pending_every_other && self.poll_count.is_multiple_of(2) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.write_calls.push(buf.len());
            let take = buf.len().min(self.max_accept);
            self.written.extend_from_slice(&buf[..take]);
            Poll::Ready(Ok(take))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.vectored_called = true;
            panic!("MaxWriteChunk must route poll_write_vectored through capped poll_write");
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdown_called = true;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn max_write_chunk_caps_vectored_partial_and_pending_writes_and_passes_through_io() {
        // 1) Vectored write with leading empty slice + oversized slices: capped to MAX_WRITE_CHUNK
        //    and routed through poll_write with is_write_vectored() == false.
        {
            let mut io = MaxWriteChunk::new(ScriptedIo::new(
                b"hello-from-peer".to_vec(),
                usize::MAX,
                false,
            ));
            assert!(!io.is_write_vectored());

            let a: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
            let b: Vec<u8> = (0..10_000).map(|i| ((i * 7) % 251) as u8).collect();
            let first_n = io
                .write_vectored(&[
                    io::IoSlice::new(&[]),
                    io::IoSlice::new(&a),
                    io::IoSlice::new(&b),
                ])
                .await
                .unwrap();
            assert_eq!(first_n, MAX_WRITE_CHUNK);

            // Empty vectored write returns 0 without panicking.
            let empty_n = io.write_vectored(&[io::IoSlice::new(&[])]).await.unwrap();
            assert_eq!(empty_n, 0);

            // Finish writing the rest of `a` and all of `b`.
            io.write_all(&a[first_n..]).await.unwrap();
            io.write_all(&b).await.unwrap();
            io.flush().await.unwrap();
            io.shutdown().await.unwrap();

            let mut read_back = Vec::new();
            io.read_to_end(&mut read_back).await.unwrap();
            assert_eq!(read_back, b"hello-from-peer");

            let inner = io.inner;
            assert!(!inner.vectored_called);
            assert!(inner.write_calls.iter().all(|&n| n <= MAX_WRITE_CHUNK));
            assert_eq!(inner.flushes, 1);
            assert!(inner.shutdown_called);
            let mut expected = a;
            expected.extend_from_slice(&b);
            assert_eq!(inner.written, expected);
        }

        // 2) Partial writes + Poll::Pending: every offered slice stays <= MAX_WRITE_CHUNK and
        //    no bytes are lost across partial progress or pending polls.
        {
            let payload: Vec<u8> = (0..25_476).map(|i| (i % 253) as u8).collect();
            let mut io = MaxWriteChunk::new(ScriptedIo::new(Vec::new(), 1_500, true));
            io.write_all(&payload).await.unwrap();
            io.flush().await.unwrap();

            let inner = io.inner;
            assert_eq!(inner.written, payload);
            assert!(
                inner.write_calls.iter().all(|&n| n <= MAX_WRITE_CHUNK),
                "every poll_write slice must be <= {MAX_WRITE_CHUNK}, saw {:?}",
                inner.write_calls
            );
            assert!(
                inner.write_calls.contains(&MAX_WRITE_CHUNK),
                "expected at least one full {MAX_WRITE_CHUNK}-byte offered slice"
            );
            assert!(
                inner.poll_count > inner.write_calls.len(),
                "expected Poll::Pending polls"
            );
        }
    }

    async fn serve_cd_tunnel_handshake<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
        let mut magic = [0u8; 8];
        stream.read_exact(&mut magic).await.unwrap();
        assert_eq!(&magic, b"CDTunnel");
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.unwrap();
        let req_len = u16::from_be_bytes(len_buf) as usize;
        let mut req_body = vec![0u8; req_len];
        stream.read_exact(&mut req_body).await.unwrap();

        let resp = serde_json::json!({
            "type": "clientHandshakeResponse",
            "clientParameters": {
                "address": "fd00::2",
                "netmask": "ffff:ffff:ffff:ffff::",
                "mtu": 16000
            },
            "serverAddress": "fd00::1",
            "serverRSDPort": 58783
        });
        let resp_body = serde_json::to_vec(&resp).unwrap();
        stream.write_all(b"CDTunnel").await.unwrap();
        stream
            .write_all(&(resp_body.len() as u16).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&resp_body).await.unwrap();
        stream.flush().await.unwrap();
    }

    #[derive(Debug)]
    struct RecordingStream<S> {
        inner: S,
        write_sizes: Arc<Mutex<Vec<usize>>>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for RecordingStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for RecordingStream<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.write_sizes.lock().unwrap().push(buf.len());
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn with_mtu_caps_writes_for_send_and_into_tunnel() {
        let (client_io, mut server_io) = tokio::io::duplex(256 * 1024);
        let write_sizes = Arc::new(Mutex::new(Vec::new()));
        let recorded = RecordingStream {
            inner: client_io,
            write_sizes: Arc::clone(&write_sizes),
        };
        let payload: Vec<u8> = (0..25_476).map(|i| (i % 251) as u8).collect();
        let expected_a = payload.clone();
        let expected_b = payload.clone();

        let server = tokio::spawn(async move {
            serve_cd_tunnel_handshake(&mut server_io).await;
            let mut got_a = vec![0u8; expected_a.len()];
            server_io.read_exact(&mut got_a).await.unwrap();
            assert_eq!(got_a, expected_a);
            let mut got_b = vec![0u8; expected_b.len()];
            server_io.read_exact(&mut got_b).await.unwrap();
            assert_eq!(got_b, expected_b);
        });

        let idevice = Idevice::new(Box::new(recorded), "with-mtu-test");
        let mut proxy = CoreDeviceProxy::with_mtu(idevice, 16000).await.unwrap();
        write_sizes.lock().unwrap().clear();

        // 1) Via `CoreDeviceProxy::send`
        proxy.send(&payload).await.unwrap();
        // 2) Via `into_tunnel().into_inner()` (same stream handed to `jktcp::Adapter`)
        let mut raw = proxy.into_tunnel().into_inner();
        raw.write_all(&payload).await.unwrap();
        raw.flush().await.unwrap();
        drop(raw);

        server.await.unwrap();
        let sizes = write_sizes.lock().unwrap().clone();
        assert_eq!(sizes, vec![8192, 8192, 8192, 900, 8192, 8192, 8192, 900]);
    }

    #[cfg(all(
        feature = "rustls",
        any(feature = "ring", feature = "aws-lc", feature = "rustcrypto")
    ))]
    mod rustls_loopback_tests {
        use super::*;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};

        #[derive(Debug)]
        struct WireTap<S> {
            inner: S,
            client_to_server: Arc<Mutex<Vec<u8>>>,
        }

        impl<S: AsyncRead + Unpin> AsyncRead for WireTap<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for WireTap<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                match Pin::new(&mut self.inner).poll_write(cx, buf) {
                    Poll::Ready(Ok(n)) => {
                        self.client_to_server
                            .lock()
                            .unwrap()
                            .extend_from_slice(&buf[..n]);
                        Poll::Ready(Ok(n))
                    }
                    other => other,
                }
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        fn parse_app_data_record_lengths(wire: &[u8]) -> Vec<usize> {
            let mut pos = 0;
            let mut out = Vec::new();
            while pos < wire.len() {
                assert!(pos + 5 <= wire.len(), "truncated TLS record header");
                let content_type = wire[pos];
                let rec_len = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
                assert!(pos + 5 + rec_len <= wire.len(), "truncated TLS record body");
                if content_type == 0x17 {
                    out.push(rec_len);
                }
                pos += 5 + rec_len;
            }
            out
        }

        fn infer_plaintext_lengths(rec_lens: &[usize], total_plaintext: usize) -> Vec<usize> {
            assert!(
                !rec_lens.is_empty(),
                "expected at least one TLS app-data record"
            );
            let total_cipher: usize = rec_lens.iter().sum();
            let total_overhead = total_cipher
                .checked_sub(total_plaintext)
                .expect("ciphertext must exceed plaintext");
            assert_eq!(
                total_overhead % rec_lens.len(),
                0,
                "AEAD per-record overhead must be constant across records: rec_lens={rec_lens:?}, total_plaintext={total_plaintext}"
            );
            let per_rec = total_overhead / rec_lens.len();
            assert!(
                matches!(per_rec, 16 | 17 | 24),
                "unexpected AEAD record overhead {per_rec}"
            );
            rec_lens.iter().map(|&n| n - per_rec).collect()
        }

        async fn run_rustls_loopback_case(version: &'static rustls::SupportedProtocolVersion) {
            crate::ensure_default_crypto_provider();

            let dev = rcgen::generate_simple_self_signed(vec!["Device".to_string()]).unwrap();
            let host = rcgen::generate_simple_self_signed(vec!["Host".to_string()]).unwrap();
            let pairing = crate::pairing_file::PairingFile {
                device_certificate: dev.cert.der().clone(),
                host_private_key: host.signing_key.serialize_pem().into_bytes(),
                host_certificate: host.cert.der().clone(),
                root_private_key: Vec::new(),
                root_certificate: host.cert.der().clone(),
                system_buid: "SYS".into(),
                host_id: "HOST".into(),
                escrow_bag: None,
                wifi_mac_address: Some("00:00:00:00:00:00".into()),
                udid: None,
            };

            // Build server config pinned to `version`.
            let server_cert: CertificateDer<'static> = dev.cert.der().clone();
            let server_key =
                PrivateKeyDer::from_pem_slice(dev.signing_key.serialize_pem().as_bytes()).unwrap();
            let server_cfg = rustls::ServerConfig::builder_with_protocol_versions(&[version])
                .with_no_client_auth()
                .with_single_cert(vec![server_cert], server_key)
                .unwrap();

            // Client config uses `sni::create_client_config` (default max_fragment_size = None / 16 KiB)
            // so this test proves `CoreDeviceProxy::with_mtu`'s MaxWriteChunk alone enforces <= 8192.
            let client_cfg = crate::sni::create_client_config(&pairing).unwrap();
            assert_eq!(
                client_cfg.max_fragment_size, None,
                "sni::create_client_config should keep default rustls fragmentation"
            );

            let (client_raw, server_raw) = tokio::io::duplex(256 * 1024);
            let wire = Arc::new(Mutex::new(Vec::new()));
            let tapped = WireTap {
                inner: client_raw,
                client_to_server: Arc::clone(&wire),
            };

            let payload_big: Vec<u8> = (0..25_476).map(|i| (i % 251) as u8).collect();
            let payload_exact: Vec<u8> = (0..8_192).map(|i| ((i * 3) % 251) as u8).collect();
            let expected_big = payload_big.clone();
            let expected_exact = payload_exact.clone();

            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
            let server = tokio::spawn(async move {
                let mut tls = acceptor.accept(server_raw).await.unwrap();
                serve_cd_tunnel_handshake(&mut tls).await;
                let mut got_big = vec![0u8; expected_big.len()];
                tls.read_exact(&mut got_big).await.unwrap();
                assert_eq!(got_big, expected_big);
                let mut got_exact = vec![0u8; expected_exact.len()];
                tls.read_exact(&mut got_exact).await.unwrap();
                assert_eq!(got_exact, expected_exact);
            });

            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
            let client_tls = connector
                .connect(ServerName::try_from("Device").unwrap(), tapped)
                .await
                .unwrap();
            let idevice = Idevice::new(Box::new(client_tls), "rustls-loopback");
            let proxy = CoreDeviceProxy::with_mtu(idevice, 16000).await.unwrap();
            let mut tunnel_io = proxy.into_tunnel().into_inner();

            // Case 1: single 25,476-byte write -> 4 TLS records [8192, 8192, 8192, 900].
            wire.lock().unwrap().clear();
            tunnel_io.write_all(&payload_big).await.unwrap();
            tunnel_io.flush().await.unwrap();
            let big_recs = parse_app_data_record_lengths(&wire.lock().unwrap());
            let big_plain = infer_plaintext_lengths(&big_recs, payload_big.len());
            assert_eq!(
                big_plain,
                vec![8192, 8192, 8192, 900],
                "every TLS record must be <= 8192 bytes plaintext ({version:?})"
            );

            // Case 2: exact 8,192-byte write -> 1 single TLS record [8192].
            wire.lock().unwrap().clear();
            tunnel_io.write_all(&payload_exact).await.unwrap();
            tunnel_io.flush().await.unwrap();
            let exact_recs = parse_app_data_record_lengths(&wire.lock().unwrap());
            let exact_plain = infer_plaintext_lengths(&exact_recs, payload_exact.len());
            assert_eq!(
                exact_plain,
                vec![8192],
                "exact 8192-byte write must fit in 1 TLS record ({version:?})"
            );

            drop(tunnel_io);
            server.await.unwrap();
        }

        #[tokio::test]
        async fn with_mtu_rustls_loopback_caps_every_application_record_to_8192_bytes() {
            run_rustls_loopback_case(&rustls::version::TLS12).await;
            run_rustls_loopback_case(&rustls::version::TLS13).await;
        }
    }

    #[cfg(feature = "tunnel_tcp_stack")]
    #[tokio::test]
    async fn create_software_tunnel_rejects_mismatched_ip_families_and_accepts_matching() {
        async fn make_proxy(client_addr: &str, server_addr: &str) -> CoreDeviceProxy {
            let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
            let c_addr = client_addr.to_string();
            let s_addr = server_addr.to_string();
            let server = tokio::spawn(async move {
                let mut magic = [0u8; 8];
                server_io.read_exact(&mut magic).await.unwrap();
                let mut len_buf = [0u8; 2];
                server_io.read_exact(&mut len_buf).await.unwrap();
                let mut req = vec![0u8; u16::from_be_bytes(len_buf) as usize];
                server_io.read_exact(&mut req).await.unwrap();

                let resp = serde_json::json!({
                    "type": "clientHandshakeResponse",
                    "clientParameters": {
                        "address": c_addr,
                        "netmask": "ffff:ffff:ffff:ffff::",
                        "mtu": 16000
                    },
                    "serverAddress": s_addr,
                    "serverRSDPort": 58783
                });
                let body = serde_json::to_vec(&resp).unwrap();
                server_io.write_all(b"CDTunnel").await.unwrap();
                server_io
                    .write_all(&(body.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                server_io.write_all(&body).await.unwrap();
                server_io.flush().await.unwrap();
            });
            let proxy = CoreDeviceProxy::with_mtu(Idevice::new(Box::new(client_io), "t"), 16000)
                .await
                .unwrap();
            server.await.unwrap();
            proxy
        }

        // Mixed IPv6/IPv4 and IPv4/IPv6 must fail cleanly with UnexpectedResponse before jktcp.
        for (client_addr, server_addr) in [("fd00::2", "10.0.0.1"), ("10.0.0.2", "fd00::1")] {
            let proxy = make_proxy(client_addr, server_addr).await;
            let err = proxy
                .create_software_tunnel()
                .expect_err("mismatched IP families must be rejected");
            assert!(
                matches!(err, IdeviceError::UnexpectedResponse(_)),
                "expected UnexpectedResponse for ({client_addr}, {server_addr}), got {err:?}"
            );
        }

        // Matching IPv6/IPv6 and IPv4/IPv4 succeed.
        for (client_addr, server_addr) in [("fd00::2", "fd00::1"), ("10.0.0.2", "10.0.0.1")] {
            let proxy = make_proxy(client_addr, server_addr).await;
            let adapter = proxy
                .create_software_tunnel()
                .expect("matching IP families must succeed");
            assert_eq!(adapter.host_ip().to_string(), client_addr);
            assert_eq!(adapter.peer_ip().to_string(), server_addr);
        }
    }
}
