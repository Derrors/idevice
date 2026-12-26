#![cfg_attr(docsrs, doc = include_str!("../README.md"))]
#![warn(missing_debug_implementations)]
#![warn(missing_copy_implementations)]
// Jackson Coxson

#[cfg(feature = "pair")]
mod ca;
pub mod cursor;
pub mod darwin_errno;
#[cfg(feature = "_http")]
pub mod http;
#[cfg(feature = "mdns")]
pub mod mdns;
pub mod network_session;
mod obfuscation;
pub mod pairing_file;
pub mod provider;
#[cfg(feature = "remote_pairing")]
pub mod remote_pairing;
#[cfg(feature = "rustls")]
mod sni;
#[cfg(feature = "tunnel_tcp_stack")]
pub mod tcp;
#[cfg(feature = "tss")]
pub mod tss;
#[cfg(feature = "tunneld")]
pub mod tunneld;
#[cfg(feature = "usbmuxd")]
pub mod usbmuxd;
pub mod utils;
#[cfg(feature = "xpc")]
pub mod xpc;

pub mod services;
pub use services::*;

/// Time primitives that work across native and wasm32-unknown-unknown.
///
/// On native targets this is `tokio::time`. On wasm32 we route to `wasmtimer`
/// because `tokio::time` panics at runtime there (no timer backend).
#[allow(unused_imports)]
pub(crate) mod time {
    #[cfg(not(target_arch = "wasm32"))]
    pub use tokio::time::*;
    #[cfg(target_arch = "wasm32")]
    pub use wasmtimer::std::Instant;
    #[cfg(target_arch = "wasm32")]
    pub use wasmtimer::tokio::*;
}

#[cfg(any(feature = "core_device_proxy", feature = "remote_pairing"))]
pub mod tunnel;

#[cfg(feature = "xpc")]
pub use xpc::RemoteXpcClient;

use plist_macro::plist;
use provider::{IdeviceProvider, RsdProvider};
#[cfg(feature = "rustls")]
use rustls::{crypto::CryptoProvider, pki_types::ServerName};
use std::io;
#[cfg(all(feature = "openssl", not(feature = "rustls")))]
use std::sync::Arc;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, trace};

use crate::services::lockdown::LockdownClient;

/// Returns `true` for plist dictionary keys whose values carry private keys,
/// pairing credentials, escrow bags, passwords, or shared secrets and must be
/// redacted before debug logging.
pub(crate) fn is_sensitive_plist_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("privatekey")
        || lower.contains("private_key")
        || lower.contains("escrowbag")
        || lower.contains("escrow_bag")
        || lower.contains("pairrecorddata")
        || lower.contains("password")
        || lower.contains("passcode")
        || lower.contains("sharedsecret")
        || lower.contains("shared_secret")
}

fn redact_sensitive_value(value: &plist::Value) -> plist::Value {
    match value {
        plist::Value::Data(bytes) => {
            plist::Value::String(format!("<redacted {} bytes>", bytes.len()))
        }
        _ => plist::Value::String("<redacted>".to_string()),
    }
}

fn redact_plist_dictionary(dict: &plist::Dictionary) -> plist::Dictionary {
    let mut out = plist::Dictionary::new();
    for (k, v) in dict {
        let sanitized = if is_sensitive_plist_key(k) {
            redact_sensitive_value(v)
        } else {
            redact_plist_value(v)
        };
        out.insert(k.clone(), sanitized);
    }
    out
}

fn redact_plist_value(value: &plist::Value) -> plist::Value {
    match value {
        plist::Value::Dictionary(d) => plist::Value::Dictionary(redact_plist_dictionary(d)),
        plist::Value::Array(arr) => {
            plist::Value::Array(arr.iter().map(redact_plist_value).collect())
        }
        other => other.clone(),
    }
}

/// Pretty-prints a plist value for debug logging with sensitive keys redacted
/// recursively so private keys, pairing record blobs, and escrow bags are never
/// written to logs.
pub(crate) fn pretty_print_plist(value: &plist::Value) -> String {
    let redacted = redact_plist_value(value);
    plist_macro::pretty_print_plist(&redacted)
}

/// Pretty-prints a plist dictionary for debug logging with sensitive keys
/// redacted recursively.
pub(crate) fn pretty_print_dictionary(dict: &plist::Dictionary) -> String {
    let redacted = redact_plist_dictionary(dict);
    plist_macro::pretty_print_dictionary(&redacted)
}

/// Reads exactly `len` bytes from `reader`, appending into `out`, without
/// upfront-allocating `len` bytes when a peer claims a large frame and closes
/// early.
pub(crate) async fn read_exact_growing<R: AsyncRead + Unpin>(
    reader: &mut R,
    len: usize,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    // Cap initial reservation at 64 KiB so normal frames avoid reallocations
    // while a peer claiming up to 64 MiB and truncating early never causes a
    // 64 MiB allocation spike.
    out.reserve(len.min(64 * 1024));
    let start = out.len();
    let read = AsyncReadExt::take(reader, len as u64)
        .read_to_end(out)
        .await?;
    if read < len {
        out.truncate(start);
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("unexpected EOF: expected {len} bytes, got {read}"),
        ));
    }
    debug_assert_eq!(out.len(), start + len);
    Ok(())
}

/// A trait combining all required characteristics for a device communication socket
///
/// This serves as a convenience trait for any type that can be used as an asynchronous
/// read/write socket for device communication. Combines common async I/O traits with
/// thread safety and debugging requirements.
///
/// Tokio's TcpStream and UnixStream implement this trait.
pub trait ReadWrite: AsyncRead + AsyncWrite + Unpin + Send + Sync + std::fmt::Debug {}

// Blanket implementation for any compatible type
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync + std::fmt::Debug> ReadWrite for T {}

/// Interface for services that can be connected to on an iOS device
///
/// Implement this trait to define new services that can be accessed through the
/// device connection protocol.
pub trait IdeviceService: Sized {
    /// Returns the service name as advertised by the device
    fn service_name() -> std::borrow::Cow<'static, str>;

    /// Establishes a connection to this service
    ///
    /// # Arguments
    /// * `provider` - The device provider that can supply connections
    ///
    // From the docs
    // │ │ ├╴  use of `async fn` in public traits is discouraged as auto trait bounds cannot be specified
    // │ │ │    you can suppress this lint if you plan to use the trait only in your own code, or do not care about auto traits like `Send` on the `Future`
    // │ │ │    `#[warn(async_fn_in_trait)]` on by default rustc (async_fn_in_trait) [66, 5]
    #[allow(async_fn_in_trait)]
    async fn connect(provider: &dyn IdeviceProvider) -> Result<Self, IdeviceError> {
        Self::from_stream(connect_service_socket(provider, Self::service_name()).await?).await
    }

    #[allow(async_fn_in_trait)]
    async fn from_stream(idevice: Idevice) -> Result<Self, IdeviceError>;

    fn get_socket(&mut self) -> Option<&mut Box<dyn ReadWrite>>;

    #[allow(async_fn_in_trait)]
    async fn flush(&mut self) -> Result<(), IdeviceError> {
        if let Some(socket) = self.get_socket() {
            socket.flush().await?;
        }

        Ok(())
    }

    #[allow(async_fn_in_trait)]
    async fn shutdown(&mut self) -> Result<(), IdeviceError> {
        if let Some(socket) = self.get_socket() {
            socket.shutdown().await?;
        }

        Ok(())
    }
}

/// Opens the negotiated lockdown service socket before the service-specific handshake.
pub(crate) async fn connect_service_socket(
    provider: &dyn IdeviceProvider,
    service_name: std::borrow::Cow<'static, str>,
) -> Result<Idevice, IdeviceError> {
    let mut lockdown = LockdownClient::connect(provider).await?;
    let pairing_file = provider.get_pairing_file().await?;
    let legacy = lockdown.start_session(&pairing_file).await?;

    // Only mobilebackup2 uses `Idevice::udid` for Target/Source defaults; skip
    // the extra lockdown GetValue round-trip on every other service connect.
    let udid_value = if service_name.as_ref() == obf!("com.apple.mobilebackup2").as_ref() {
        match lockdown.get_value(Some("UniqueDeviceID"), None).await {
            Ok(v) => v.as_string().map(|s| s.to_string()),
            Err(_) => None,
        }
    } else {
        None
    };

    let mut idevice = lockdown
        .start_service_stream(provider, &pairing_file, legacy, service_name.into_owned())
        .await?;

    if let Some(udid) = udid_value {
        idevice.set_udid(udid);
    }

    lockdown.shutdown().await?;

    Ok(idevice)
}

#[cfg(feature = "rsd")]
pub trait RsdService: Sized {
    fn rsd_service_name() -> std::borrow::Cow<'static, str>;
    fn from_stream(
        stream: Box<dyn ReadWrite>,
    ) -> impl std::future::Future<Output = Result<Self, IdeviceError>> + Send;
    fn connect_rsd(
        provider: &mut impl RsdProvider,
        handshake: &mut rsd::RsdHandshake,
    ) -> impl std::future::Future<Output = Result<Self, IdeviceError>>
    where
        Self: crate::RsdService,
    {
        handshake.connect(provider)
    }
}

/// Type alias for boxed device connection sockets
///
/// Used to enable dynamic dispatch of different connection types while maintaining
/// the required ReadWrite characteristics.
pub type IdeviceSocket = Box<dyn ReadWrite>;

/// Installs a process-default rustls [`CryptoProvider`] matching the selected
/// crypto backend (`ring` / `aws-lc` / `rustcrypto`), unless one is already
/// installed.
///
/// When more than one backend feature is enabled, the priority is
/// `ring` > `aws-lc` > `rustcrypto`. `rustcrypto` is pure Rust and works on
/// every target (including wasm32), while `ring`/`aws-lc` require a C toolchain.
pub(crate) fn ensure_default_crypto_provider() {
    #[cfg(all(
        feature = "rustls",
        any(feature = "ring", feature = "aws-lc", feature = "rustcrypto")
    ))]
    {
        if CryptoProvider::get_default().is_none() {
            // rust-analyzer will choke on this block, don't worry about it
            let crypto_provider: CryptoProvider = {
                #[cfg(feature = "ring")]
                {
                    #[cfg(any(feature = "aws-lc", feature = "rustcrypto"))]
                    tracing::warn!(
                        "Multiple crypto backends selected; using ring (priority ring > aws-lc > rustcrypto)"
                    );
                    debug!("Using ring crypto backend");
                    rustls::crypto::ring::default_provider()
                }

                #[cfg(all(feature = "aws-lc", not(feature = "ring")))]
                {
                    #[cfg(feature = "rustcrypto")]
                    tracing::warn!(
                        "Multiple crypto backends selected; using aws-lc (priority ring > aws-lc > rustcrypto)"
                    );
                    debug!("Using aws-lc crypto backend");
                    rustls::crypto::aws_lc_rs::default_provider()
                }

                #[cfg(all(feature = "rustcrypto", not(any(feature = "ring", feature = "aws-lc"))))]
                {
                    debug!("Using rustls-rustcrypto (pure Rust) crypto backend");
                    rustls_rustcrypto::provider()
                }
            };

            if let Err(e) = CryptoProvider::install_default(crypto_provider) {
                // For whatever reason, getting the default provider will return None on iOS at
                // random. Installing the default provider a second time will return an error, so
                // we will log it but not propogate it. An issue should be opened with rustls.
                tracing::error!("Failed to set crypto provider: {e:?}");
            }
        }
    }

    // `rustls` is enabled (directly, or by a rustls-based feature) but no rustls
    // provider backend was selected. openssl supplies no rustls provider, so this
    // only ever fires without it.
    #[cfg(all(
        feature = "rustls",
        not(any(feature = "ring", feature = "aws-lc", feature = "rustcrypto"))
    ))]
    compile_error!(
        "The `rustls` TLS backend is enabled but no crypto provider was selected. Enable one of `aws-lc`, `ring`, or `rustcrypto` (`rustcrypto` is pure Rust and the only option on wasm32)."
    );
}

/// Main handle for communicating with an iOS device
///
/// Manages the connection socket and provides methods for common device operations
/// and message exchange.
#[derive(Debug)]
pub struct Idevice {
    /// The underlying connection socket, boxed for dynamic dispatch
    socket: Option<Box<dyn ReadWrite>>,
    /// Unique label identifying this connection
    label: String,
    /// Cached device UDID for convenience in higher-level protocols
    udid: Option<String>,
    /// Present for off-tunnel network connections. Once identity verification fails,
    /// sibling connections from this provider must stop too.
    network_session: Option<network_session::NetworkSession>,
    tls_active: bool,
}

impl Idevice {
    /// Creates a new device connection handle
    ///
    /// # Arguments
    /// * `socket` - The established connection socket
    /// * `label` - Unique identifier for this connection
    pub fn new(socket: Box<dyn ReadWrite>, label: impl Into<String>) -> Self {
        Self {
            socket: Some(socket),
            label: label.into(),
            udid: None,
            network_session: None,
            tls_active: false,
        }
    }

    /// Apply the network lockdown policy shared by all connections on this attachment.
    pub fn require_network_tls(&mut self, session: network_session::NetworkSession) {
        self.network_session = Some(session);
    }

    fn awaiting_network_tls(&self) -> bool {
        self.network_session.is_some() && !self.tls_active
    }

    fn record_identity_failure(&self) {
        if let Some(session) = &self.network_session {
            session.reject_identity();
        }
    }

    pub fn get_socket(self) -> Option<Box<dyn ReadWrite>> {
        if self.awaiting_network_tls() {
            return None;
        }
        self.socket
    }

    pub(crate) fn socket_mut(&mut self) -> Option<&mut Box<dyn ReadWrite>> {
        if self.awaiting_network_tls() {
            return None;
        }
        self.socket.as_mut()
    }

    #[allow(dead_code)]
    pub(crate) fn require_socket_mut(&mut self) -> Result<&mut Box<dyn ReadWrite>, IdeviceError> {
        if self.awaiting_network_tls() {
            return Err(IdeviceError::UnencryptedNetworkService);
        }
        self.socket
            .as_mut()
            .ok_or(IdeviceError::NoEstablishedConnection)
    }

    #[allow(dead_code)]
    pub(crate) fn take_socket(&mut self) -> Result<Box<dyn ReadWrite>, IdeviceError> {
        if self.awaiting_network_tls() {
            return Err(IdeviceError::UnencryptedNetworkService);
        }
        self.socket
            .take()
            .ok_or(IdeviceError::NoEstablishedConnection)
    }

    /// Sets cached UDID
    pub fn set_udid(&mut self, udid: impl Into<String>) {
        self.udid = Some(udid.into());
    }

    /// Returns cached UDID if available
    pub fn udid(&self) -> Option<&str> {
        self.udid.as_deref()
    }

    /// Queries the device type
    ///
    /// Sends a QueryType request and parses the response
    ///
    /// # Returns
    /// The device type string on success
    ///
    /// # Errors
    /// Returns `IdeviceError` if communication fails or response is invalid
    pub async fn get_type(&mut self) -> Result<String, IdeviceError> {
        let req = plist!({
            "Label": self.label.clone(),
            "Request": "QueryType",
        });
        self.send_plist(req).await?;

        let message: plist::Dictionary = self.read_plist().await?;
        match message.get("Type") {
            Some(m) => Ok(plist::from_value(m)?),
            None => Err(IdeviceError::UnexpectedResponse(
                "missing Type in QueryType response".to_string(),
            )),
        }
    }

    /// Performs RSD (Remote Service Discovery) check-in procedure
    ///
    /// Establishes the basic service connection protocol
    ///
    /// # Errors
    /// Returns `IdeviceError` if the protocol sequence isn't followed correctly
    pub async fn rsd_checkin(&mut self) -> Result<(), IdeviceError> {
        let req = plist!({
            "Label": self.label.clone(),
            "ProtocolVersion": "2",
            "Request": "RSDCheckin",
        });

        self.send_plist(req).await?;
        let res = self.read_plist().await?;
        match res.get("Request").and_then(|x| x.as_string()) {
            Some(r) => {
                if r != "RSDCheckin" {
                    return Err(IdeviceError::UnexpectedResponse(
                        "RSDCheckin request field mismatch".to_string(),
                    ));
                }
            }
            None => {
                return Err(IdeviceError::UnexpectedResponse(
                    "missing Request field in RSDCheckin response".to_string(),
                ));
            }
        }

        let res = self.read_plist().await?;
        match res.get("Request").and_then(|x| x.as_string()) {
            Some(r) => {
                if r != "StartService" {
                    return Err(IdeviceError::UnexpectedResponse(
                        "StartService request field mismatch".to_string(),
                    ));
                }
            }
            None => {
                return Err(IdeviceError::UnexpectedResponse(
                    "missing Request field in StartService response".to_string(),
                ));
            }
        }

        Ok(())
    }

    /// Sends a plist-formatted message to the device
    ///
    /// # Arguments
    /// * `message` - The plist value to send
    ///
    /// # Errors
    /// Returns `IdeviceError` if serialization or transmission fails
    async fn send_plist(&mut self, message: plist::Value) -> Result<(), IdeviceError> {
        if self.awaiting_network_tls()
            && message
                .as_dictionary()
                .and_then(|d| d.get("Request"))
                .and_then(plist::Value::as_string)
                != Some("StartSession")
        {
            return Err(IdeviceError::UnencryptedNetworkService);
        }
        if let Some(socket) = &mut self.socket {
            debug!("Sending plist: {}", pretty_print_plist(&message));

            let mut frame = vec![0u8; 4];
            message.to_writer_xml(&mut frame)?;
            let len = u32::try_from(frame.len() - 4)
                .map_err(|_| IdeviceError::UnexpectedResponse("plist exceeds u32 length".into()))?;
            frame[..4].copy_from_slice(&len.to_be_bytes());
            socket.write_all(&frame).await?;
            socket.flush().await?;
            Ok(())
        } else {
            Err(IdeviceError::NoEstablishedConnection)
        }
    }

    /// Sends a binary plist-formatted message to the device
    ///
    /// # Arguments
    /// * `message` - The plist value to send
    ///
    /// # Errors
    /// Returns `IdeviceError` if serialization or transmission fails
    #[allow(dead_code)]
    async fn send_bplist(&mut self, message: plist::Value) -> Result<(), IdeviceError> {
        if self.awaiting_network_tls() {
            return Err(IdeviceError::UnencryptedNetworkService);
        }
        if let Some(socket) = &mut self.socket {
            debug!("Sending plist: {}", pretty_print_plist(&message));

            let mut frame = vec![0u8; 4];
            message.to_writer_binary(&mut frame)?;
            let len = u32::try_from(frame.len() - 4).map_err(|_| {
                IdeviceError::UnexpectedResponse("bplist exceeds u32 length".into())
            })?;
            frame[..4].copy_from_slice(&len.to_be_bytes());
            socket.write_all(&frame).await?;
            socket.flush().await?;
            Ok(())
        } else {
            Err(IdeviceError::NoEstablishedConnection)
        }
    }

    /// Sends raw binary data to the device
    ///
    /// # Arguments
    /// * `message` - The bytes to send
    ///
    /// # Errors
    /// Returns `IdeviceError` if transmission fails
    pub async fn send_raw(&mut self, message: &[u8]) -> Result<(), IdeviceError> {
        self.send_raw_with_progress(message, |_| async {}, ()).await
    }

    /// Sends raw binary data via vectored I/O
    ///
    /// # Arguments
    /// * `bufs` - The buffers to send
    ///
    /// # Errors
    /// Returns `IdeviceError` if transmission fails
    pub async fn send_raw_vectored(
        &mut self,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Result<(), IdeviceError> {
        if self.awaiting_network_tls() {
            return Err(IdeviceError::UnencryptedNetworkService);
        }
        if let Some(socket) = &mut self.socket {
            let mut curr_idx = 0;
            let mut curr_offset = 0;

            while curr_idx < bufs.len() {
                let mut iovec = Vec::new();
                let mut accumulated_len = 0;
                let max_chunk = 1024 * 64;

                // Add partial first slice
                let first_avail = bufs[curr_idx].len() - curr_offset;
                let to_take_first = std::cmp::min(first_avail, max_chunk);
                iovec.push(std::io::IoSlice::new(
                    &bufs[curr_idx][curr_offset..curr_offset + to_take_first],
                ));
                accumulated_len += to_take_first;

                // Add others up to max_chunk
                let mut temp_idx = curr_idx + 1;
                while temp_idx < bufs.len() && accumulated_len < max_chunk {
                    let needed = max_chunk - accumulated_len;
                    let avail = bufs[temp_idx].len();
                    let take = std::cmp::min(avail, needed);
                    iovec.push(std::io::IoSlice::new(&bufs[temp_idx][..take]));
                    accumulated_len += take;
                    temp_idx += 1;
                }

                let n = socket.write_vectored(&iovec).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write whole buffer",
                    )
                    .into());
                }

                // Advance cursor by n
                let mut advanced = n;
                while advanced > 0 && curr_idx < bufs.len() {
                    let available = bufs[curr_idx].len() - curr_offset;
                    if advanced < available {
                        curr_offset += advanced;
                        advanced = 0;
                    } else {
                        advanced -= available;
                        curr_idx += 1;
                        curr_offset = 0;
                    }
                }
            }
            socket.flush().await?;
            Ok(())
        } else {
            Err(IdeviceError::NoEstablishedConnection)
        }
    }

    /// Sends raw binary data with progress callbacks
    ///
    /// # Arguments
    /// * `message` - The bytes to send
    /// * `callback` - Progress callback invoked after each chunk
    /// * `state` - Arbitrary state passed to callback
    ///
    /// # Type Parameters
    /// * `Fut` - Future type returned by callback
    /// * `S` - Type of state passed to callback
    ///
    /// # Errors
    /// Returns `IdeviceError` if transmission fails
    pub async fn send_raw_with_progress<Fut, S>(
        &mut self,
        message: &[u8],
        callback: impl Fn(((usize, usize), S)) -> Fut,
        state: S,
    ) -> Result<(), IdeviceError>
    where
        Fut: std::future::Future<Output = ()>,
        S: Clone,
    {
        if self.awaiting_network_tls() {
            return Err(IdeviceError::UnencryptedNetworkService);
        }
        if let Some(socket) = &mut self.socket {
            if message.is_empty() {
                return Ok(());
            }
            let message_parts = message.chunks(1024 * 64);
            let part_len = message_parts.len() - 1;

            for (i, part) in message_parts.enumerate() {
                trace!("Writing {i}/{part_len}");
                socket.write_all(part).await?;
                callback(((i, part_len), state.clone())).await;
            }
            socket.flush().await?;
            Ok(())
        } else {
            Err(IdeviceError::NoEstablishedConnection)
        }
    }

    /// Reads exactly `len` bytes from the device
    ///
    /// # Arguments
    /// * `len` - Exact number of bytes to read
    ///
    /// # Returns
    /// The received bytes
    ///
    /// # Errors
    /// Returns `IdeviceError` if reading fails or connection is closed prematurely
    pub async fn read_raw(&mut self, len: usize) -> Result<Vec<u8>, IdeviceError> {
        if self.awaiting_network_tls() {
            return Err(IdeviceError::UnencryptedNetworkService);
        }
        if let Some(socket) = &mut self.socket {
            let mut buf = Vec::new();
            read_exact_growing(socket, len, &mut buf).await?;
            Ok(buf)
        } else {
            Err(IdeviceError::NoEstablishedConnection)
        }
    }

    /// Reads up to `max_size` bytes from the device
    ///
    /// # Arguments
    /// * `max_size` - Maximum number of bytes to read
    ///
    /// # Returns
    /// The received bytes (may be shorter than max_size)
    ///
    /// # Errors
    /// Returns `IdeviceError` if reading fails
    pub async fn read_any(&mut self, max_size: u32) -> Result<Vec<u8>, IdeviceError> {
        if self.awaiting_network_tls() {
            return Err(IdeviceError::UnencryptedNetworkService);
        }
        if let Some(socket) = &mut self.socket {
            let mut buf = vec![0; max_size as usize];
            let len = socket.read(&mut buf).await?;
            Ok(buf[..len].to_vec())
        } else {
            Err(IdeviceError::NoEstablishedConnection)
        }
    }

    /// Reads a plist-formatted message from the device
    ///
    /// # Returns
    /// The parsed plist dictionary
    ///
    /// # Errors
    /// Returns `IdeviceError` if reading, parsing fails, or device reports an error
    async fn read_plist(&mut self) -> Result<plist::Dictionary, IdeviceError> {
        let res = self.read_plist_value().await?;
        let res: plist::Dictionary = plist::from_value(&res)?;
        debug!("Received plist: {}", pretty_print_dictionary(&res));

        if let Some(e) = res.get("Error") {
            let e = match e {
                plist::Value::String(e) => e.to_string(),
                plist::Value::Integer(e) => {
                    if let Some(error_string) = res.get("ErrorString").and_then(|x| x.as_string()) {
                        error_string.to_string()
                    } else {
                        e.to_string()
                    }
                }
                _ => {
                    tracing::error!("Error is not a string or integer from read_plist: {e:?}");
                    return Err(IdeviceError::UnexpectedResponse(
                        "error value is not a string or integer".to_string(),
                    ));
                }
            };
            if let Some(e) = IdeviceError::from_device_error_type(e.as_str(), &res) {
                return Err(e);
            } else {
                let msg =
                    if let Some(desc) = res.get("ErrorDescription").and_then(|x| x.as_string()) {
                        format!("{} ({})", e, desc)
                    } else {
                        e
                    };
                return Err(IdeviceError::UnknownErrorType(msg));
            }
        }
        Ok(res)
    }

    async fn read_plist_value(&mut self) -> Result<plist::Value, IdeviceError> {
        let pending_tls = self.awaiting_network_tls();
        if let Some(socket) = &mut self.socket {
            debug!("Reading response size");
            let mut buf = [0u8; 4];
            socket.read_exact(&mut buf).await?;
            let len = u32::from_be_bytes(buf);
            // The sole pre-authentication response is the small StartSession plist.
            if pending_tls && len > 64 * 1024 {
                return Err(IdeviceError::UnexpectedResponse(
                    "oversized StartSession response".into(),
                ));
            }
            const MAX_PLIST_LEN: u32 = 64 * 1024 * 1024;
            if len > MAX_PLIST_LEN {
                return Err(IdeviceError::UnexpectedResponse(format!(
                    "oversized plist response ({len} bytes)"
                )));
            }
            let mut buf = Vec::new();
            read_exact_growing(socket, len as usize, &mut buf).await?;
            let res: plist::Value = plist::from_bytes(&buf)?;
            Ok(res)
        } else {
            Err(IdeviceError::NoEstablishedConnection)
        }
    }

    /// Reads from the socket until `delimiter` is found, returning the data before it.
    ///
    /// `buffer` is owned by the caller and persists across calls. Any data read past the
    /// first delimiter is retained in `buffer`. The caller must reuse the same buffer for a given stream.
    #[cfg(feature = "syslog_relay")]
    async fn read_until_delim(
        &mut self,
        buffer: &mut bytes::BytesMut,
        delimiter: &[u8],
    ) -> Result<Option<bytes::BytesMut>, IdeviceError> {
        if self.awaiting_network_tls() {
            return Err(IdeviceError::UnencryptedNetworkService);
        }
        if let Some(socket) = &mut self.socket {
            let mut temp = [0u8; 1024];

            loop {
                // Check for the delimiter in data already buffered (including any
                // remainder carried over from a previous call) before reading more.
                if let Some(pos) = buffer.windows(delimiter.len()).position(|w| w == delimiter) {
                    let mut line = buffer.split_to(pos + delimiter.len());
                    line.truncate(line.len() - delimiter.len()); // remove delimiter
                    return Ok(Some(line));
                }

                let n = socket.read(&mut temp).await?;
                if n == 0 {
                    if buffer.is_empty() {
                        return Ok(None); // EOF and no data
                    } else {
                        // EOF but return partial data, draining the buffer so a
                        // subsequent call reports EOF.
                        return Ok(Some(buffer.split()));
                    }
                }

                buffer.extend_from_slice(&temp[..n]);
            }
        } else {
            Err(IdeviceError::NoEstablishedConnection)
        }
    }

    /// Upgrades the connection to TLS using device pairing credentials
    ///
    /// # Arguments
    /// * `pairing_file` - Contains the device's identity and certificates
    ///
    /// # Errors
    /// Returns `IdeviceError` if TLS handshake fails or credentials are invalid
    pub async fn start_session(
        &mut self,
        pairing_file: &pairing_file::PairingFile,
        legacy: bool,
    ) -> Result<(), IdeviceError> {
        let socket = self
            .socket
            .take()
            .ok_or(IdeviceError::NoEstablishedConnection)?;

        #[cfg(feature = "rustls")]
        {
            if legacy {
                tracing::warn!(
                    "Compiled with rustls, but connecting to legacy device! rustls does not support old SSL, this will fail."
                );
            }

            ensure_default_crypto_provider();
            let config = sni::cached_client_config(pairing_file).map_err(|err| {
                if matches!(err, IdeviceError::DeviceIdentityVerification) {
                    self.record_identity_failure();
                }
                err
            })?;
            let connector = tokio_rustls::TlsConnector::from(config);

            let socket = connector
                .connect(ServerName::try_from("Device").unwrap(), socket)
                .await
                .map_err(|err| {
                    if err
                        .get_ref()
                        .and_then(|e| e.downcast_ref::<rustls::Error>())
                        .is_some_and(is_rustls_identity_error)
                    {
                        self.record_identity_failure();
                        IdeviceError::DeviceIdentityVerification
                    } else {
                        if let Some(session) = &self.network_session {
                            session.defer_retry();
                        }
                        IdeviceError::Socket(err)
                    }
                })?;

            self.socket = Some(Box::new(socket));
            self.tls_active = true;
            if let Some(session) = &self.network_session {
                session.mark_authenticated();
            }

            Ok(())
        }
        #[cfg(all(feature = "openssl", not(feature = "rustls")))]
        {
            let mut connector =
                openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls())?;
            if legacy {
                connector.set_min_proto_version(Some(openssl::ssl::SslVersion::SSL3))?;
                connector.set_max_proto_version(Some(openssl::ssl::SslVersion::TLS1))?;
                connector.set_cipher_list("ALL:!aNULL:!eNULL:@SECLEVEL=0")?;
                connector.set_options(openssl::ssl::SslOptions::ALLOW_UNSAFE_LEGACY_RENEGOTIATION);
            } else {
                // Require ephemeral key exchange on TLS 1.2 so proof-of-possession
                // is always verified by a handshake signature rather than static RSA.
                connector.set_cipher_list("ECDHE:DHE:!aNULL:!eNULL:!PSK:!SRP:!MD5:!RC4")?;
            }

            let mut connector = connector.build().configure()?.into_ssl("Device")?;

            connector.set_certificate(&pairing_file.host_certificate)?;
            connector.set_private_key(&pairing_file.host_private_key)?;
            let pinned_key = pairing_file
                .device_certificate
                .public_key()
                .and_then(|key| key.public_key_to_der())
                .map_err(|_| {
                    self.record_identity_failure();
                    IdeviceError::DeviceIdentityVerification
                })?;
            let leaf_verified = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let key_mismatch = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let verified = leaf_verified.clone();
            let failed = key_mismatch.clone();
            connector.set_verify_callback(openssl::ssl::SslVerifyMode::PEER, move |_, ctx| {
                if ctx.error_depth() != 0 {
                    return true;
                }
                let matches = ctx
                    .current_cert()
                    .and_then(|cert| cert.public_key().ok())
                    .and_then(|key| key.public_key_to_der().ok())
                    .is_some_and(|key| key == pinned_key);
                verified.store(matches, std::sync::atomic::Ordering::Relaxed);
                failed.store(!matches, std::sync::atomic::Ordering::Relaxed);
                matches
            });
            let mut ssl_stream = tokio_openssl::SslStream::new(connector, socket)?;
            if let Err(err) = std::pin::Pin::new(&mut ssl_stream).connect().await {
                if key_mismatch.load(std::sync::atomic::Ordering::Relaxed)
                    || is_openssl_identity_error(&err)
                {
                    self.record_identity_failure();
                    return Err(IdeviceError::DeviceIdentityVerification);
                }
                if let Some(session) = &self.network_session {
                    session.defer_retry();
                }
                return Err(err.into());
            }
            if !leaf_verified.load(std::sync::atomic::Ordering::Relaxed) {
                self.record_identity_failure();
                return Err(IdeviceError::DeviceIdentityVerification);
            }
            self.socket = Some(Box::new(ssl_stream));
            self.tls_active = true;
            if let Some(session) = &self.network_session {
                session.mark_authenticated();
            }

            Ok(())
        }
    }
}

#[cfg(feature = "rustls")]
fn is_rustls_identity_error(err: &rustls::Error) -> bool {
    matches!(
        err,
        rustls::Error::InvalidCertificate(_)
            | rustls::Error::NoCertificatesPresented
            | rustls::Error::UnsupportedNameType
            | rustls::Error::InvalidCertRevocationList(_)
            | rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme
                    | rustls::PeerMisbehaved::SignedKxWithWrongAlgorithm
                    | rustls::PeerMisbehaved::BadCertChainExtensions
                    | rustls::PeerMisbehaved::InvalidCertCompression
            )
    )
}

#[cfg(all(feature = "openssl", not(feature = "rustls")))]
fn is_openssl_identity_error(err: &openssl::ssl::Error) -> bool {
    const ERR_LIB_RSA: i32 = 4;
    const ERR_LIB_EVP: i32 = 6;
    const ERR_LIB_DSA: i32 = 10;
    const ERR_LIB_X509: i32 = 11;
    const ERR_LIB_ASN1: i32 = 13;
    const ERR_LIB_EC: i32 = 16;
    const ERR_LIB_SSL: i32 = 20;
    const ERR_LIB_ECDSA: i32 = 42;

    const SSL_R_NO_SUITABLE_SIGNATURE_ALGORITHM: i32 = 118;
    const SSL_R_BAD_SIGNATURE: i32 = 123;
    const SSL_R_CERTIFICATE_VERIFY_FAILED: i32 = 134;
    const SSL_R_CERT_LENGTH_MISMATCH: i32 = 135;
    const SSL_R_DECRYPTION_FAILED: i32 = 147;
    const SSL_R_NO_CERTIFICATES_RETURNED: i32 = 176;
    const SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE: i32 = 199;
    const SSL_R_SIGNATURE_FOR_NON_SIGNING_CERTIFICATE: i32 = 220;
    const SSL_R_INVALID_CERTIFICATE_OR_ALG: i32 = 238;
    const SSL_R_UNKNOWN_CERTIFICATE_TYPE: i32 = 247;
    const SSL_R_WRONG_SIGNATURE_LENGTH: i32 = 264;
    const SSL_R_WRONG_SIGNATURE_SIZE: i32 = 265;
    const SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC: i32 = 281;
    const SSL_R_BAD_ECC_CERT: i32 = 304;
    const SSL_R_ECC_CERT_NOT_FOR_SIGNING: i32 = 318;
    const SSL_R_LEGACY_SIGALG_DISALLOWED_OR_UNSUPPORTED: i32 = 333;
    const SSL_R_SIGNATURE_ALGORITHMS_ERROR: i32 = 360;
    const SSL_R_WRONG_SIGNATURE_TYPE: i32 = 370;
    const SSL_R_NO_SHARED_SIGNATURE_ALGORITHMS: i32 = 376;
    const SSL_R_WRONG_CERTIFICATE_TYPE: i32 = 383;

    err.ssl_error().is_some_and(|stack| {
        stack.errors().iter().any(|e| {
            let lib = e.library_code();
            let reason_code = e.reason_code();
            let by_code = match lib {
                ERR_LIB_RSA | ERR_LIB_EVP | ERR_LIB_DSA | ERR_LIB_X509 | ERR_LIB_ASN1
                | ERR_LIB_EC | ERR_LIB_ECDSA => true,
                ERR_LIB_SSL => matches!(
                    reason_code,
                    SSL_R_NO_SUITABLE_SIGNATURE_ALGORITHM
                        | SSL_R_BAD_SIGNATURE
                        | SSL_R_CERTIFICATE_VERIFY_FAILED
                        | SSL_R_CERT_LENGTH_MISMATCH
                        | SSL_R_DECRYPTION_FAILED
                        | SSL_R_NO_CERTIFICATES_RETURNED
                        | SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE
                        | SSL_R_SIGNATURE_FOR_NON_SIGNING_CERTIFICATE
                        | SSL_R_INVALID_CERTIFICATE_OR_ALG
                        | SSL_R_UNKNOWN_CERTIFICATE_TYPE
                        | SSL_R_WRONG_SIGNATURE_LENGTH
                        | SSL_R_WRONG_SIGNATURE_SIZE
                        | SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC
                        | SSL_R_BAD_ECC_CERT
                        | SSL_R_ECC_CERT_NOT_FOR_SIGNING
                        | SSL_R_LEGACY_SIGALG_DISALLOWED_OR_UNSUPPORTED
                        | SSL_R_SIGNATURE_ALGORITHMS_ERROR
                        | SSL_R_WRONG_SIGNATURE_TYPE
                        | SSL_R_NO_SHARED_SIGNATURE_ALGORITHMS
                        | SSL_R_WRONG_CERTIFICATE_TYPE
                ),
                _ => false,
            };
            let by_reason = e.reason().is_some_and(|r| {
                matches!(
                    r,
                    "bad signature"
                        | "wrong signature type"
                        | "wrong signature length"
                        | "wrong signature size"
                        | "invalid signature"
                        | "certificate verify failed"
                        | "peer did not return a certificate"
                        | "no certificates returned"
                )
            });
            by_code || by_reason
        })
    })
}

/// Errors specific to the CDTunnel protocol
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum CdTunnelError {
    #[error("CDTunnel packet too short")]
    PacketTooShort,
    #[error("CDTunnel packet invalid magic")]
    InvalidMagic,
    #[error("proclaimed packet size does not match actual size")]
    SizeMismatch,
}

impl CdTunnelError {
    pub fn sub_code(&self) -> i32 {
        match self {
            Self::PacketTooShort => 1,
            Self::InvalidMagic => 2,
            Self::SizeMismatch => 3,
        }
    }
}

/// Errors specific to the heartbeat service
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum HeartbeatError {
    #[error("device went to sleep")]
    SleepyTime,
    #[error("heartbeat timeout")]
    Timeout,
}

impl HeartbeatError {
    pub fn sub_code(&self) -> i32 {
        match self {
            Self::SleepyTime => 1,
            Self::Timeout => 2,
        }
    }
}

/// Comprehensive error type for all device communication failures
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum IdeviceError {
    // 1: I/O and transport errors
    #[error("paired device identity verification failed")]
    DeviceIdentityVerification,
    #[error("the network lockdown service did not negotiate TLS")]
    UnencryptedNetworkService,
    #[error("device socket io failed")]
    Socket(#[from] io::Error),
    #[cfg(feature = "rustls")]
    #[error("PEM parse failed")]
    PemParseFailed(#[from] rustls::pki_types::pem::Error),
    #[cfg(feature = "rustls")]
    #[error("TLS error")]
    Rustls(#[from] rustls::Error),
    #[cfg(all(feature = "openssl", not(feature = "rustls")))]
    #[error("TLS error")]
    Rustls(#[from] openssl::ssl::Error),
    #[cfg(feature = "rustls")]
    #[error("TLS verification build failed")]
    TlsBuilderFailed(#[from] rustls::server::VerifierBuilderError),
    #[cfg(all(feature = "openssl", not(feature = "rustls")))]
    #[error("TLS verification build failed")]
    TlsBuilderFailed(#[from] openssl::error::ErrorStack),
    #[error("Operation Timeout")]
    Timeout,

    // 2: Data format errors
    #[error("io on plist")]
    Plist(#[from] plist::Error),
    #[error("can't convert bytes to utf8")]
    Utf8(#[from] std::string::FromUtf8Error),
    #[error("failed to parse bytes as valid utf8")]
    Utf8Error,
    #[cfg(feature = "_serde_json")]
    #[error("JSON serialization failed")]
    Json(#[from] serde_json::Error),
    #[error("cannot parse string as IpAddr")]
    AddrParseError(#[from] std::net::AddrParseError),
    #[error("not enough bytes, expected {1}, got {0}")]
    NotEnoughBytes(usize, usize),
    #[error("integer overflow")]
    IntegerOverflow,
    #[cfg(feature = "_http")]
    #[error("HTTP request failed: {0}")]
    Http(String),

    // 3: Protocol/device response errors
    #[error("unexpected response from device: {0}")]
    UnexpectedResponse(String),
    #[error("this request was prohibited")]
    GetProhibited,
    #[error("unknown error `{0}` returned from device")]
    UnknownErrorType(String),
    #[error("internal error: {0}")]
    InternalError(String),

    // 4: Connection/session state errors
    #[error("no SSL session is active")]
    SessionInactive,
    #[error("device does not have pairing file")]
    InvalidHostID,
    #[error("no established connection")]
    NoEstablishedConnection,

    // 5: Device state errors
    #[error("not found")]
    NotFound,
    #[error("service not found")]
    ServiceNotFound,
    #[error("device not found")]
    DeviceNotFound,
    #[error("device locked")]
    DeviceLocked,
    #[error("Developer mode is not enabled")]
    DeveloperModeNotEnabled,
    #[error("unsupported watch key")]
    UnsupportedWatchKey,
    #[error("malformed command")]
    MalformedCommand,
    #[error("canceled by user")]
    CanceledByUser,
    #[error("bad build manifest")]
    BadBuildManifest,
    #[error("image not mounted")]
    ImageNotMounted,
    #[cfg(any(feature = "restore", feature = "preboard_service"))]
    #[error(transparent)]
    Restore(#[from] services::restore::RestoreError),

    // 6: Pairing errors (lockdown)
    #[cfg(feature = "pair")]
    #[error("pairing trust dialog pending")]
    PairingDialogResponsePending,
    #[cfg(feature = "pair")]
    #[error("user denied pairing trust")]
    UserDeniedPairing,
    #[cfg(feature = "pair")]
    #[error("device is locked")]
    PasswordProtected,

    // 7: FFI-specific errors
    #[error("invalid arguments were passed")]
    FfiInvalidArg,
    #[error("invalid string was passed")]
    FfiInvalidString,
    #[error("buffer passed is too small - needs {0}, got {1}")]
    FfiBufferTooSmall(usize, usize),

    #[cfg(any(
        feature = "debug_proxy",
        all(feature = "afc", feature = "installation_proxy")
    ))]
    #[error("invalid argument passed")]
    InvalidArgument,

    // Service-specific sub-error enums
    #[error(transparent)]
    Heartbeat(#[from] HeartbeatError),
    #[error(transparent)]
    CdTunnel(#[from] CdTunnelError),
    #[cfg(feature = "usbmuxd")]
    #[error(transparent)]
    Usbmuxd(#[from] usbmuxd::errors::UsbmuxdError),
    #[cfg(feature = "remote_pairing")]
    #[error(transparent)]
    RemotePairing(#[from] remote_pairing::errors::RemotePairingError),
    #[cfg(feature = "xpc")]
    #[error(transparent)]
    Xpc(#[from] xpc::errors::XpcError),
    #[cfg(feature = "dvt")]
    #[error(transparent)]
    Dvt(#[from] services::dvt::errors::DvtError),
    #[cfg(feature = "afc")]
    #[error("afc error: {0}")]
    Afc(#[from] afc::errors::AfcError),
    #[cfg(feature = "installation_proxy")]
    #[error(transparent)]
    InstallationProxy(#[from] services::installation_proxy::InstallationProxyError),
    #[cfg(feature = "core_device")]
    #[error(transparent)]
    CoreDevice(#[from] services::core_device::CoreDeviceError),
    #[cfg(feature = "cryptexd")]
    #[error(transparent)]
    Cryptexd(#[from] services::cryptexd::CryptexdError),

    // Feature-gated service errors (single-variant, not worth a sub-enum)
    #[cfg(feature = "misagent")]
    #[error("misagent operation failed")]
    MisagentFailure,
    #[cfg(feature = "crashreportcopymobile")]
    #[error("crash report mover sent the wrong response")]
    CrashReportMoverBadResponse(Vec<u8>),
    #[cfg(feature = "notification_proxy")]
    #[error("notification proxy died")]
    NotificationProxyDeath,
    #[cfg(feature = "installation_proxy")]
    #[error("Application verification failed: {0}")]
    ApplicationVerificationFailed(String),

    #[cfg(feature = "xctest")]
    #[error("application is not installed on the device")]
    AppNotInstalled,

    #[cfg(feature = "xctest")]
    #[error("test runner did not connect within the timeout")]
    TestRunnerTimeout,

    #[cfg(feature = "xctest")]
    #[error("test runner disconnected before the test plan completed")]
    TestRunnerDisconnected,

    #[cfg(feature = "xctest")]
    #[error("xctest session timed out after {0:.1}s")]
    XcTestTimeout(f64),
}

impl IdeviceError {
    /// Converts a device-reported error string to a typed error
    ///
    /// # Arguments
    /// * `e` - The error string from device
    /// * `context` - Full plist context containing additional error details
    ///
    /// # Returns
    /// Some(IdeviceError) if the string maps to a known error type, None otherwise
    fn from_device_error_type(e: &str, context: &plist::Dictionary) -> Option<Self> {
        if e.contains("NSDebugDescription=Canceled by user.") {
            return Some(Self::CanceledByUser);
        } else if e.contains("Developer mode is not enabled.") {
            return Some(Self::DeveloperModeNotEnabled);
        }
        match e {
            "GetProhibited" => Some(Self::GetProhibited),
            "InvalidHostID" => Some(Self::InvalidHostID),
            "SessionInactive" => Some(Self::SessionInactive),
            "DeviceLocked" => Some(Self::DeviceLocked),
            #[cfg(feature = "pair")]
            "PairingDialogResponsePending" => Some(Self::PairingDialogResponsePending),
            #[cfg(feature = "pair")]
            "UserDeniedPairing" => Some(Self::UserDeniedPairing),
            #[cfg(feature = "pair")]
            "PasswordProtected" => Some(Self::PasswordProtected),
            "UnsupportedWatchKey" => Some(Self::UnsupportedWatchKey),
            "MalformedCommand" => Some(Self::MalformedCommand),
            s if s == "InvalidService" || s.starts_with("InvalidService ") => {
                Some(Self::ServiceNotFound)
            }
            "InternalError" => {
                let detailed_error = context
                    .get("DetailedError")
                    .and_then(|d| d.as_string())
                    .unwrap_or("No context")
                    .to_string();

                if detailed_error.contains("There is no matching entry in the device map for") {
                    Some(Self::ImageNotMounted)
                } else {
                    Some(Self::InternalError(detailed_error))
                }
            }
            #[cfg(feature = "installation_proxy")]
            "ApplicationVerificationFailed" => {
                let msg = context
                    .get("ErrorDescription")
                    .and_then(|x| x.as_string())
                    .unwrap_or("No context")
                    .to_string();
                Some(Self::ApplicationVerificationFailed(msg))
            }
            _ => None,
        }
    }

    /// Returns the top-level error category code for FFI consumers.
    pub fn code(&self) -> i32 {
        match self {
            // 1: I/O and transport
            IdeviceError::DeviceIdentityVerification => 112,
            IdeviceError::UnencryptedNetworkService => 111,
            IdeviceError::Socket(_) => 1,
            #[cfg(feature = "rustls")]
            IdeviceError::PemParseFailed(_) => 2,
            #[cfg(any(feature = "rustls", feature = "openssl"))]
            IdeviceError::Rustls(_) => 3,
            #[cfg(any(feature = "rustls", feature = "openssl"))]
            IdeviceError::TlsBuilderFailed(_) => 4,
            IdeviceError::Timeout => 109,

            // 5: Data format
            IdeviceError::Plist(_) => 5,
            IdeviceError::Utf8(_) => 6,
            IdeviceError::Utf8Error => 7,
            #[cfg(feature = "_serde_json")]
            IdeviceError::Json(_) => 8,
            IdeviceError::AddrParseError(_) => 9,
            IdeviceError::NotEnoughBytes(_, _) => 10,
            IdeviceError::IntegerOverflow => 11,
            #[cfg(feature = "_http")]
            IdeviceError::Http(_) => 12,

            // 13: Protocol/device response
            IdeviceError::UnexpectedResponse(_) => 13,
            IdeviceError::GetProhibited => 14,
            IdeviceError::UnknownErrorType(_) => 15,
            IdeviceError::InternalError(_) => 16,

            // 17: Connection/session state
            IdeviceError::SessionInactive => 17,
            IdeviceError::InvalidHostID => 18,
            IdeviceError::NoEstablishedConnection => 19,

            // 20: Device state
            IdeviceError::NotFound => 20,
            IdeviceError::ServiceNotFound => 21,
            IdeviceError::DeviceNotFound => 22,
            IdeviceError::DeviceLocked => 23,
            IdeviceError::DeveloperModeNotEnabled => 24,
            IdeviceError::UnsupportedWatchKey => 25,
            IdeviceError::MalformedCommand => 26,
            IdeviceError::CanceledByUser => 27,
            IdeviceError::BadBuildManifest => 28,
            IdeviceError::ImageNotMounted => 29,

            // 30: Pairing (lockdown)
            #[cfg(feature = "pair")]
            IdeviceError::PairingDialogResponsePending => 30,
            #[cfg(feature = "pair")]
            IdeviceError::UserDeniedPairing => 31,
            #[cfg(feature = "pair")]
            IdeviceError::PasswordProtected => 32,

            // 33: FFI
            IdeviceError::FfiInvalidArg => 33,
            IdeviceError::FfiInvalidString => 34,
            IdeviceError::FfiBufferTooSmall(_, _) => 35,
            #[cfg(any(
                feature = "debug_proxy",
                all(feature = "afc", feature = "installation_proxy")
            ))]
            IdeviceError::InvalidArgument => 36,

            // 100+: Service sub-error enums
            IdeviceError::Heartbeat(_) => 100,
            IdeviceError::CdTunnel(_) => 101,
            #[cfg(feature = "usbmuxd")]
            IdeviceError::Usbmuxd(_) => 102,
            #[cfg(feature = "remote_pairing")]
            IdeviceError::RemotePairing(_) => 103,
            #[cfg(feature = "xpc")]
            IdeviceError::Xpc(_) => 104,
            #[cfg(feature = "dvt")]
            IdeviceError::Dvt(_) => 105,
            #[cfg(feature = "afc")]
            IdeviceError::Afc(_) => 106,
            #[cfg(feature = "installation_proxy")]
            IdeviceError::InstallationProxy(_) => 107,
            #[cfg(feature = "core_device")]
            IdeviceError::CoreDevice(_) => 108,
            #[cfg(feature = "cryptexd")]
            IdeviceError::Cryptexd(_) => 110,

            // 200+: Feature-gated single-variant service errors
            #[cfg(feature = "misagent")]
            IdeviceError::MisagentFailure => 200,
            #[cfg(feature = "crashreportcopymobile")]
            IdeviceError::CrashReportMoverBadResponse(_) => 201,
            #[cfg(feature = "notification_proxy")]
            IdeviceError::NotificationProxyDeath => 202,
            #[cfg(feature = "installation_proxy")]
            IdeviceError::ApplicationVerificationFailed(_) => 203,
            #[cfg(feature = "xctest")]
            IdeviceError::AppNotInstalled => 204,
            #[cfg(feature = "xctest")]
            IdeviceError::TestRunnerTimeout => 205,
            #[cfg(feature = "xctest")]
            IdeviceError::TestRunnerDisconnected => 206,
            #[cfg(feature = "xctest")]
            IdeviceError::XcTestTimeout(_) => 207,

            // 208: Restore (see RestoreError::sub_code for the specific failure)
            #[cfg(any(feature = "restore", feature = "preboard_service"))]
            IdeviceError::Restore(_) => 208,
        }
    }

    /// Returns the sub-error code within a category, or 0 if there is no sub-error.
    pub fn sub_code(&self) -> i32 {
        match self {
            IdeviceError::Heartbeat(e) => e.sub_code(),
            IdeviceError::CdTunnel(e) => e.sub_code(),
            #[cfg(feature = "usbmuxd")]
            IdeviceError::Usbmuxd(e) => e.sub_code(),
            #[cfg(feature = "remote_pairing")]
            IdeviceError::RemotePairing(e) => e.sub_code(),
            #[cfg(feature = "xpc")]
            IdeviceError::Xpc(e) => e.sub_code(),
            #[cfg(feature = "dvt")]
            IdeviceError::Dvt(e) => e.sub_code(),
            #[cfg(feature = "afc")]
            IdeviceError::Afc(e) => e.sub_code(),
            #[cfg(feature = "installation_proxy")]
            IdeviceError::InstallationProxy(e) => e.sub_code(),
            #[cfg(feature = "core_device")]
            IdeviceError::CoreDevice(e) => e.sub_code(),
            #[cfg(feature = "cryptexd")]
            IdeviceError::Cryptexd(e) => e.sub_code(),
            #[cfg(any(feature = "restore", feature = "preboard_service"))]
            IdeviceError::Restore(e) => e.sub_code(),
            _ => 0,
        }
    }
}

#[cfg(test)]
mod error_display_tests {
    use super::{Idevice, IdeviceError, read_exact_growing};
    use tokio::io::AsyncWriteExt;

    #[test]
    fn internal_error_display_includes_detail_message() {
        let err = IdeviceError::InternalError("invalid code signature".into());
        assert_eq!(err.to_string(), "internal error: invalid code signature");
    }

    #[tokio::test]
    async fn read_exact_growing_reads_exact_and_avoids_upfront_alloc_on_truncated_frame() {
        let mut out = vec![0xAA];
        read_exact_growing(&mut &b"hello world"[..], 5, &mut out)
            .await
            .unwrap();
        assert_eq!(out, b"\xAAhello");

        // Declare 64 MiB but provide only 10 bytes before EOF: must return UnexpectedEof,
        // restore `out` to its prior length, and never allocate anywhere near 64 MiB.
        let mut buf = Vec::new();
        let err = read_exact_growing(&mut &[7u8; 10][..], 64 * 1024 * 1024, &mut buf)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        assert!(buf.is_empty());
        assert!(
            buf.capacity() <= 128 * 1024,
            "unexpectedly large allocation for truncated frame: {}",
            buf.capacity()
        );
    }

    #[tokio::test]
    async fn read_plist_value_truncation_fails_with_unexpected_eof() {
        let (client, mut server) = tokio::io::duplex(256);
        server
            .write_all(&(64u32 * 1024 * 1024).to_be_bytes())
            .await
            .unwrap();
        server.write_all(b"short").await.unwrap();
        drop(server);

        let mut dev = Idevice::new(Box::new(client), "test");
        let err = dev.read_plist_value().await.unwrap_err();
        assert!(
            matches!(err, IdeviceError::Socket(ref io_err) if io_err.kind() == std::io::ErrorKind::UnexpectedEof),
            "expected UnexpectedEof socket error, got {err:?}"
        );
    }

    #[tokio::test]
    async fn send_plist_and_send_bplist_coalesce_header_and_body_into_single_write() {
        use std::io;
        use std::pin::Pin;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        #[derive(Debug)]
        struct WriteCountingStream {
            inner: tokio::io::DuplexStream,
            writes: Arc<AtomicUsize>,
        }
        impl AsyncRead for WriteCountingStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for WriteCountingStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.writes.fetch_add(1, Ordering::AcqRel);
                Pin::new(&mut self.inner).poll_write(cx, buf)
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

        let (client, server) = tokio::io::duplex(4096);
        let writes = Arc::new(AtomicUsize::new(0));
        let mut sender = Idevice::new(
            Box::new(WriteCountingStream {
                inner: client,
                writes: Arc::clone(&writes),
            }),
            "sender",
        );
        let mut receiver = Idevice::new(Box::new(server), "receiver");

        let mut dict = plist::Dictionary::new();
        dict.insert("Request".into(), "QueryType".into());
        dict.insert("Count".into(), 42u64.into());
        let value = plist::Value::Dictionary(dict);

        // 1) XML plist sends length prefix + body in a single `poll_write`.
        sender.send_plist(value.clone()).await.unwrap();
        assert_eq!(
            writes.load(Ordering::Acquire),
            1,
            "send_plist must issue a single write_all combining length header and XML body"
        );
        let got_xml = receiver.read_plist_value().await.unwrap();
        assert_eq!(got_xml, value);

        // 2) Binary plist also sends length prefix + body in a single `poll_write`.
        writes.store(0, Ordering::Release);
        sender.send_bplist(value.clone()).await.unwrap();
        assert_eq!(
            writes.load(Ordering::Acquire),
            1,
            "send_bplist must issue a single write_all combining length header and binary body"
        );
        let got_bin = receiver.read_plist_value().await.unwrap();
        assert_eq!(got_bin, value);
    }

    #[test]
    fn pretty_print_redacts_sensitive_keys_recursively_without_leaking_bytes() {
        let secret_host_key = b"-----BEGIN RSA PRIVATE KEY-----\nSUPERSECRET_HOST_KEY_BYTES";
        let secret_root_key = b"-----BEGIN RSA PRIVATE KEY-----\nSUPERSECRET_ROOT_KEY_BYTES";
        let secret_dev_key = b"SUPERSECRET_DEVICE_PRIVATE_KEY";
        let secret_escrow = [0xDEu8, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
        let secret_pair_blob = b"<plist>HostPrivateKey_RAW_BLOB_CONTENT</plist>";
        let public_key_bytes = [0x11u8, 0x22, 0x33, 0x44];

        let mut pair_record = plist::Dictionary::new();
        pair_record.insert(
            "HostPrivateKey".into(),
            plist::Value::Data(secret_host_key.to_vec()),
        );
        pair_record.insert(
            "RootPrivateKey".into(),
            plist::Value::Data(secret_root_key.to_vec()),
        );
        pair_record.insert(
            "DevicePrivateKey".into(),
            plist::Value::Data(secret_dev_key.to_vec()),
        );
        pair_record.insert(
            "EscrowBag".into(),
            plist::Value::Data(secret_escrow.to_vec()),
        );
        pair_record.insert(
            "DevicePublicKey".into(),
            plist::Value::Data(public_key_bytes.to_vec()),
        );
        pair_record.insert("HostID".into(), plist::Value::String("HOST-UUID-1".into()));

        let mut nested_pw = plist::Dictionary::new();
        nested_pw.insert("Password".into(), plist::Value::String("s3cr3t-pw!".into()));
        nested_pw.insert("NewPassword".into(), plist::Value::String("n3w-pw!".into()));

        let mut root = plist::Dictionary::new();
        root.insert("Request".into(), plist::Value::String("Pair".into()));
        root.insert("PairRecord".into(), plist::Value::Dictionary(pair_record));
        root.insert(
            "PairRecordData".into(),
            plist::Value::Data(secret_pair_blob.to_vec()),
        );
        root.insert(
            "Items".into(),
            plist::Value::Array(vec![plist::Value::Dictionary(nested_pw)]),
        );

        let dict_out = super::pretty_print_dictionary(&root);
        let val_out = super::pretty_print_plist(&plist::Value::Dictionary(root));

        for rendered in [&dict_out, &val_out] {
            // None of the secret byte previews (hex or ASCII) may leak.
            for forbidden in [
                "2D 2D 2D 2D",
                "DE AD BE EF",
                "3C 70 6C 69",
                "53 55 50 45",
                "SUPERSECRET",
                "s3cr3t-pw!",
                "n3w-pw!",
                "RAW_BLOB_CONTENT",
            ] {
                assert!(
                    !rendered.contains(forbidden),
                    "redacted debug plist leaked {forbidden:?}:\n{rendered}"
                );
            }
            // Non-sensitive fields remain useful for debugging, and redacted markers show lengths.
            assert!(rendered.contains("HOST-UUID-1"), "{rendered}");
            assert!(rendered.contains("11 22 33 44"), "{rendered}");
            assert!(
                rendered.contains(&format!("<redacted {} bytes>", secret_host_key.len())),
                "{rendered}"
            );
            assert!(
                rendered.contains(&format!("<redacted {} bytes>", secret_escrow.len())),
                "{rendered}"
            );
            assert!(
                rendered.contains(&format!("<redacted {} bytes>", secret_pair_blob.len())),
                "{rendered}"
            );
            assert!(rendered.contains("\"<redacted>\""), "{rendered}");
        }
    }

    #[tokio::test]
    async fn invalid_service_and_space_suffix_map_to_service_not_found_only() {
        let empty = plist::Dictionary::new();
        assert!(matches!(
            IdeviceError::from_device_error_type("InvalidService", &empty),
            Some(IdeviceError::ServiceNotFound)
        ));
        assert!(matches!(
            IdeviceError::from_device_error_type("InvalidService (not mounted)", &empty),
            Some(IdeviceError::ServiceNotFound)
        ));
        assert!(
            IdeviceError::from_device_error_type("InvalidServiceExtra", &empty).is_none(),
            "InvalidServiceExtra must NOT match ServiceNotFound"
        );

        // End-to-end through `Idevice::read_plist`.
        for (raw_err, expect_not_found) in [
            ("InvalidService", true),
            ("InvalidService (not mounted)", true),
            ("InvalidServiceExtra", false),
        ] {
            let (client, mut server) = tokio::io::duplex(4096);
            let msg = crate::plist!({ "Error": raw_err });
            let mut body = Vec::new();
            msg.to_writer_xml(&mut body).unwrap();
            server
                .write_all(&(body.len() as u32).to_be_bytes())
                .await
                .unwrap();
            server.write_all(&body).await.unwrap();
            drop(server);

            let mut dev = Idevice::new(Box::new(client), "test");
            let err = dev.read_plist().await.unwrap_err();
            if expect_not_found {
                assert!(
                    matches!(err, IdeviceError::ServiceNotFound),
                    "expected ServiceNotFound for {raw_err:?}, got {err:?}"
                );
            } else {
                assert!(
                    matches!(err, IdeviceError::UnknownErrorType(ref s) if s == "InvalidServiceExtra"),
                    "expected UnknownErrorType(\"InvalidServiceExtra\") for {raw_err:?}, got {err:?}"
                );
            }
        }
    }
}
