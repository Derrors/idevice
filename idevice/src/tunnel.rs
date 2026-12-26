// Jackson Coxson
//! CDTunnel protocol for establishing IPv6 tunnels to iOS devices.
//!
//! This module is transport-agnostic: the CDTunnel handshake and packet I/O
//! work over any [`ReadWrite`] stream, whether that's a direct USB socket
//! (via CoreDeviceProxy), a TLS-PSK encrypted TCP connection (via remoted),
//! or anything else.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::debug;

use crate::{IdeviceError, ReadWrite};

const CDTUNNEL_MAGIC: &[u8] = b"CDTunnel";
const IPV6_HEADER_SIZE: usize = 40;
pub(crate) const DEFAULT_MTU: u16 = 16000;

/// Result of the CDTunnel handshake containing network configuration.
#[derive(Debug, Clone)]
pub struct TunnelInfo {
    /// IPv6 address assigned to the host side of the tunnel
    pub client_address: String,
    /// Subnet mask for the tunnel (may be empty if not provided)
    pub netmask: String,
    /// IPv6 address of the device side of the tunnel
    pub server_address: String,
    /// Negotiated MTU for the tunnel
    pub mtu: u16,
    /// RSD port on the device (accessible through the tunnel)
    pub server_rsd_port: u16,
}

/// A CDTunnel connection that carries raw IPv6 packets.
///
/// After handshake, call `send_packet` / `recv_packet` to exchange
/// raw IPv6 packets with the device. These can be fed into jktcp or
/// a TUN device.
#[derive(Debug)]
pub struct CdTunnel<R: ReadWrite> {
    pub(crate) inner: R,
    pub info: TunnelInfo,
}

impl<R: ReadWrite> CdTunnel<R> {
    /// Perform the CDTunnel handshake on an already-connected (and optionally
    /// TLS-wrapped) stream. Returns a tunnel ready for packet I/O.
    pub async fn handshake(stream: R) -> Result<Self, IdeviceError> {
        Self::handshake_with_mtu(stream, DEFAULT_MTU).await
    }

    pub(crate) async fn handshake_with_mtu(
        mut stream: R,
        requested_mtu: u16,
    ) -> Result<Self, IdeviceError> {
        let request = serde_json::json!({
            "type": "clientHandshakeRequest",
            "mtu": requested_mtu
        });
        let body = serde_json::to_vec(&request)?;
        let body_len = u16::try_from(body.len()).map_err(|_| {
            IdeviceError::UnexpectedResponse("CDTunnel handshake request exceeds u16 length".into())
        })?;
        let mut frame = Vec::with_capacity(CDTUNNEL_MAGIC.len() + 2 + body.len());
        frame.extend_from_slice(CDTUNNEL_MAGIC);
        frame.extend_from_slice(&body_len.to_be_bytes());
        frame.extend_from_slice(&body);

        stream.write_all(&frame).await?;
        stream.flush().await?;

        debug!("Sent CDTunnel handshake request");

        let mut magic_buf = vec![0u8; CDTUNNEL_MAGIC.len()];
        stream.read_exact(&mut magic_buf).await?;
        if magic_buf != CDTUNNEL_MAGIC {
            return Err(IdeviceError::UnexpectedResponse(
                "invalid CDTunnel magic in handshake response".into(),
            ));
        }

        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await?;
        let response_len = u16::from_be_bytes(len_buf) as usize;

        let mut response_buf = vec![0u8; response_len];
        stream.read_exact(&mut response_buf).await?;

        let response: serde_json::Value = serde_json::from_slice(&response_buf)?;

        debug!("CDTunnel handshake response: {response:#?}");

        let client_params =
            response
                .get("clientParameters")
                .ok_or(IdeviceError::UnexpectedResponse(
                    "missing clientParameters in CDTunnel handshake response".into(),
                ))?;

        let client_address = client_params
            .get("address")
            .and_then(|a| a.as_str())
            .ok_or(IdeviceError::UnexpectedResponse(
                "missing client address in CDTunnel handshake response".into(),
            ))?
            .to_string();

        let mtu = client_params
            .get("mtu")
            .and_then(|m| m.as_u64())
            .unwrap_or(1500)
            .min(u64::from(requested_mtu)) as u16;
        if mtu < 1280 {
            return Err(IdeviceError::UnexpectedResponse(
                "invalid IPv6 tunnel MTU".into(),
            ));
        }

        let server_address = response
            .get("serverAddress")
            .and_then(|a| a.as_str())
            .ok_or(IdeviceError::UnexpectedResponse(
                "missing serverAddress in CDTunnel handshake response".into(),
            ))?
            .to_string();

        let server_rsd_port = response
            .get("serverRSDPort")
            .and_then(|p| p.as_u64())
            .unwrap_or(0) as u16;

        let info = TunnelInfo {
            client_address,
            netmask: client_params
                .get("netmask")
                .and_then(|n| n.as_str())
                .unwrap_or("")
                .to_string(),
            server_address,
            mtu,
            server_rsd_port,
        };

        debug!("CDTunnel established: {info:?}");

        Ok(Self {
            inner: stream,
            info,
        })
    }

    /// Send a raw IPv6 packet to the device through the tunnel.
    pub async fn send_packet(&mut self, packet: &[u8]) -> Result<(), IdeviceError> {
        self.inner.write_all(packet).await?;
        self.inner.flush().await?;
        Ok(())
    }

    /// Receive a raw IPv6 packet from the device through the tunnel.
    /// Returns the complete IPv6 packet (header + payload).
    pub async fn recv_packet(&mut self) -> Result<Vec<u8>, IdeviceError> {
        let mut header = [0u8; IPV6_HEADER_SIZE];
        self.inner.read_exact(&mut header).await?;

        let payload_len = u16::from_be_bytes([header[4], header[5]]) as usize;

        let mut payload = vec![0u8; payload_len];
        self.inner.read_exact(&mut payload).await?;

        let mut packet = Vec::with_capacity(IPV6_HEADER_SIZE + payload_len);
        packet.extend_from_slice(&header);
        packet.extend_from_slice(&payload);

        Ok(packet)
    }

    /// Consume the tunnel and return the underlying stream.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::pin::Pin;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    #[derive(Debug)]
    struct CountingTransport {
        inner: tokio::io::DuplexStream,
        written_chunks: Arc<Mutex<Vec<Vec<u8>>>>,
        flushes: Arc<AtomicUsize>,
    }

    impl AsyncRead for CountingTransport {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for CountingTransport {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let res = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = res {
                self.written_chunks.lock().unwrap().push(buf[..n].to_vec());
            }
            res
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes.fetch_add(1, Ordering::AcqRel);
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn handshake_with_mtu_coalesces_magic_length_and_body_into_single_write_and_flush() {
        let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
        let written_chunks = Arc::new(Mutex::new(Vec::new()));
        let flushes = Arc::new(AtomicUsize::new(0));
        let transport = CountingTransport {
            inner: client_io,
            written_chunks: Arc::clone(&written_chunks),
            flushes: Arc::clone(&flushes),
        };

        let server = tokio::spawn(async move {
            let mut magic = [0u8; 8];
            server_io.read_exact(&mut magic).await.unwrap();
            assert_eq!(&magic, b"CDTunnel");
            let mut len_buf = [0u8; 2];
            server_io.read_exact(&mut len_buf).await.unwrap();
            let req_len = u16::from_be_bytes(len_buf) as usize;
            let mut req_body = vec![0u8; req_len];
            server_io.read_exact(&mut req_body).await.unwrap();
            let req: serde_json::Value = serde_json::from_slice(&req_body).unwrap();
            assert_eq!(req["type"], "clientHandshakeRequest");
            assert_eq!(req["mtu"], 16000);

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
            server_io.write_all(b"CDTunnel").await.unwrap();
            server_io
                .write_all(&(resp_body.len() as u16).to_be_bytes())
                .await
                .unwrap();
            server_io.write_all(&resp_body).await.unwrap();
            server_io.flush().await.unwrap();
        });

        let tunnel = CdTunnel::handshake_with_mtu(transport, 16000)
            .await
            .expect("CDTunnel handshake must succeed");
        server.await.unwrap();

        let chunks = written_chunks.lock().unwrap();
        assert_eq!(
            chunks.len(),
            1,
            "CDTunnel handshake must coalesce magic + length + JSON body into 1 write"
        );
        assert_eq!(flushes.load(Ordering::Acquire), 1);
        assert!(chunks[0].starts_with(b"CDTunnel"));
        let encoded_len = u16::from_be_bytes([chunks[0][8], chunks[0][9]]) as usize;
        assert_eq!(chunks[0].len(), 10 + encoded_len);
        let parsed: serde_json::Value = serde_json::from_slice(&chunks[0][10..]).unwrap();
        assert_eq!(parsed["type"], "clientHandshakeRequest");
        assert_eq!(parsed["mtu"], 16000);

        assert_eq!(tunnel.info.client_address, "fd00::2");
        assert_eq!(tunnel.info.server_address, "fd00::1");
        assert_eq!(tunnel.info.mtu, 16000);
        assert_eq!(tunnel.info.server_rsd_port, 58783);
    }
}
