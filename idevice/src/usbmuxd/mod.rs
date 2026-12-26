//! USB Multiplexing Daemon (usbmuxd) Client
//!
//! Provides functionality for interacting with the usbmuxd service which manages
//! connections to iOS devices over USB and network and pairing files

use std::{
    net::{AddrParseError, SocketAddr},
    pin::Pin,
    str::FromStr,
};

#[cfg(not(unix))]
use std::net::{Ipv4Addr, SocketAddrV4};

use futures::Stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, warn};

use crate::{
    Idevice, IdeviceError, ReadWrite, pairing_file::PairingFile, provider::UsbmuxdProvider,
    usbmuxd::des::DeviceListResponse,
};

use errors::UsbmuxdError;

mod des;
pub mod errors;
mod raw_packet;
pub mod server;

pub use raw_packet::RawPacket;

/// Represents the connection type of a device
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Connection {
    /// Connected via USB
    Usb,
    /// Connected via network with specific IP address
    Network(SocketAddr),
    /// Unknown connection type with description
    Unknown(String),
}

/// Represents a device connected through usbmuxd
#[derive(Debug, Clone)]
pub struct UsbmuxdDevice {
    /// How the device is connected
    pub connection_type: Connection,
    /// Unique Device Identifier
    pub udid: String,
    /// usbmuxd-assigned device ID
    pub device_id: u32,
}

/// Listen events from the socket
#[derive(Debug, Clone)]
pub enum UsbmuxdListenEvent {
    Connected(UsbmuxdDevice),
    /// The mux ID
    Disconnected(u64),
}

/// Active connection to the usbmuxd service
#[derive(Debug)]
pub struct UsbmuxdConnection {
    socket: Box<dyn ReadWrite>,
    tag: u32,
}

/// Address of the usbmuxd service
#[allow(missing_copy_implementations)]
#[derive(Clone, Debug)]
pub enum UsbmuxdAddr {
    /// Unix domain socket path (Unix systems only)
    #[cfg(unix)]
    UnixSocket(String),
    /// TCP socket address
    TcpSocket(SocketAddr),
}

impl UsbmuxdAddr {
    /// Default TCP port for usbmuxd
    pub const DEFAULT_PORT: u16 = 27015;
    /// Default Unix socket path for usbmuxd
    pub const SOCKET_FILE: &'static str = "/var/run/usbmuxd";
    /// Connect timeout applied only to local loopback TCP sockets on Windows
    /// (where an absent Apple Devices listener can otherwise stall TCP SYN
    /// retries for ~2 s). Non-loopback remote `USBMUXD_SOCKET_ADDRESS` targets
    /// are never capped by this timeout.
    const WINDOWS_LOOPBACK_CONNECT_TIMEOUT: std::time::Duration =
        std::time::Duration::from_millis(500);

    fn tcp_connect_timeout_for(is_windows: bool, addr: SocketAddr) -> Option<std::time::Duration> {
        if is_windows && addr.ip().is_loopback() {
            Some(Self::WINDOWS_LOOPBACK_CONNECT_TIMEOUT)
        } else {
            None
        }
    }

    async fn connect_with_timeout<T, F>(
        fut: F,
        timeout: Option<std::time::Duration>,
    ) -> Result<T, IdeviceError>
    where
        F: std::future::Future<Output = std::io::Result<T>>,
    {
        match timeout {
            Some(dur) => tokio::time::timeout(dur, fut)
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "timed out connecting to loopback usbmuxd",
                    )
                })?
                .map_err(Into::into),
            None => Ok(fut.await?),
        }
    }

    /// Connects to the usbmuxd service
    ///
    /// # Returns
    /// A boxed transport stream
    ///
    /// # Errors
    /// Returns `IdeviceError` if connection fails
    pub async fn to_socket(&self) -> Result<Box<dyn ReadWrite>, IdeviceError> {
        Ok(match self {
            #[cfg(unix)]
            Self::UnixSocket(addr) => Box::new(tokio::net::UnixStream::connect(addr).await?),
            Self::TcpSocket(addr) => Box::new(
                Self::connect_with_timeout(
                    tokio::net::TcpStream::connect(addr),
                    Self::tcp_connect_timeout_for(cfg!(windows), *addr),
                )
                .await?,
            ),
        })
    }

    /// Creates a new usbmuxd connection
    ///
    /// # Arguments
    /// * `tag` - Connection tag/identifier
    ///
    /// # Returns
    /// A connected `UsbmuxdConnection`
    pub async fn connect(&self, tag: u32) -> Result<UsbmuxdConnection, IdeviceError> {
        let socket = self.to_socket().await?;
        Ok(UsbmuxdConnection::new(socket, tag))
    }

    /// Creates a UsbmuxdAddr from environment variable
    ///
    /// Checks `USBMUXD_SOCKET_ADDRESS` environment variable, falls back to default
    ///
    /// # Returns
    /// Configured UsbmuxdAddr or parse error
    pub fn from_env_var() -> Result<Self, AddrParseError> {
        Ok(match std::env::var("USBMUXD_SOCKET_ADDRESS") {
            Ok(var) => {
                #[cfg(unix)]
                if var.contains(':') {
                    Self::TcpSocket(SocketAddr::from_str(&var)?)
                } else {
                    Self::UnixSocket(var)
                }
                #[cfg(not(unix))]
                Self::TcpSocket(SocketAddr::from_str(&var)?)
            }
            Err(_) => Self::default(),
        })
    }
}

impl Default for UsbmuxdAddr {
    /// Creates default usbmuxd address based on platform:
    /// - Unix: Uses default socket path
    /// - Non-Unix: Uses localhost TCP port
    fn default() -> Self {
        #[cfg(not(unix))]
        {
            Self::TcpSocket(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(127, 0, 0, 1),
                Self::DEFAULT_PORT,
            )))
        }
        #[cfg(unix)]
        Self::UnixSocket(Self::SOCKET_FILE.to_string())
    }
}

impl UsbmuxdConnection {
    /// Binary PLIST protocol version
    pub const BINARY_PLIST_VERSION: u32 = 0;
    /// XML PLIST protocol version
    pub const XML_PLIST_VERSION: u32 = 1;

    /// Result message type
    pub const RESULT_MESSAGE_TYPE: u32 = 1;
    /// PLIST message type
    pub const PLIST_MESSAGE_TYPE: u32 = 8;

    /// Creates a default usbmuxd connection
    ///
    /// Uses default address based on platform
    ///
    /// # Returns
    /// Connected `UsbmuxdConnection` or error
    pub async fn default() -> Result<Self, IdeviceError> {
        let socket = UsbmuxdAddr::default().to_socket().await?;

        Ok(Self {
            socket: Box::new(socket),
            tag: 0,
        })
    }

    /// Creates a new usbmuxd connection
    ///
    /// # Arguments
    /// * `socket` - The transport stream
    /// * `tag` - Connection tag/identifier
    pub fn new(socket: Box<dyn ReadWrite>, tag: u32) -> Self {
        Self { socket, tag }
    }

    /// Lists all connected devices
    ///
    /// # Returns
    /// Vector of connected devices
    ///
    /// # Errors
    /// Returns `IdeviceError` if:
    /// - Communication fails
    /// - Response is malformed
    /// - Device info is incomplete
    pub async fn get_devices(&mut self) -> Result<Vec<UsbmuxdDevice>, IdeviceError> {
        let mut req = plist::Dictionary::new();
        req.insert("MessageType".into(), "ListDevices".into());
        req.insert("ClientVersionString".into(), "idevice-rs".into());
        req.insert("kLibUSBMuxVersion".into(), 3.into());
        self.write_plist(req).await?;
        let res = self.read_plist().await?;
        let res = plist::to_value(&res)?;
        let res = plist::from_value::<des::ListDevicesResponse>(&res)?;

        let devs = res
            .device_list
            .into_iter()
            .filter_map(|x| match x.into_usbmuxd_dev() {
                Ok(dev) => Some(dev),
                Err(err) => {
                    warn!("Skipping malformed usbmuxd device entry: {err}");
                    None
                }
            })
            .collect::<Vec<UsbmuxdDevice>>();

        Ok(devs)
    }

    /// Gets a specific device by UDID
    ///
    /// # Arguments
    /// * `udid` - The device UDID to find
    ///
    /// # Returns
    /// The matching device or error if not found
    pub async fn get_device(&mut self, udid: &str) -> Result<UsbmuxdDevice, IdeviceError> {
        let devices = self.get_devices().await?;
        match devices.into_iter().find(|x| x.udid == udid) {
            Some(d) => Ok(d),
            None => Err(IdeviceError::DeviceNotFound),
        }
    }

    /// Gets the pairing record for a device
    ///
    /// # Arguments
    /// * `udid` - The device UDID
    ///
    /// # Returns
    /// The pairing file or error
    pub async fn get_pair_record(&mut self, udid: &str) -> Result<PairingFile, IdeviceError> {
        debug!("Getting pair record for {udid}");
        let mut req = plist::Dictionary::new();
        req.insert("MessageType".into(), "ReadPairRecord".into());
        req.insert("PairRecordID".into(), udid.into());
        self.write_plist(req).await?;
        let res = self.read_plist().await?;

        match res.get("PairRecordData") {
            Some(plist::Value::Data(d)) => PairingFile::from_bytes(d),
            _ => Err(IdeviceError::UnexpectedResponse(
                "missing PairRecordData in pair record response".into(),
            )),
        }
    }

    /// Gets the BUID
    ///
    /// # Returns
    /// The BUID string or error
    pub async fn get_buid(&mut self) -> Result<String, IdeviceError> {
        let mut req = plist::Dictionary::new();
        req.insert("MessageType".into(), "ReadBUID".into());
        self.write_plist(req).await?;
        let mut res = self.read_plist().await?;

        match res.remove("BUID") {
            Some(plist::Value::String(s)) => Ok(s),
            _ => Err(IdeviceError::UnexpectedResponse(
                "missing BUID string in ReadBUID response".into(),
            )),
        }
    }

    /// Connects to a service on the device
    ///
    /// # Arguments
    /// * `device_id` - usbmuxd device ID
    /// * `port` - TCP port to connect to (host byte order)
    /// * `label` - Connection label
    ///
    /// # Returns
    /// An `Idevice` connection or error
    pub async fn connect_to_device(
        mut self,
        device_id: u32,
        port: u16,
        label: impl Into<String>,
    ) -> Result<Idevice, IdeviceError> {
        debug!("Connecting to device {device_id} on port {port}");
        let port = port.to_be();

        let mut req = plist::Dictionary::new();
        req.insert("MessageType".into(), "Connect".into());
        req.insert("DeviceID".into(), device_id.into());
        req.insert("PortNumber".into(), port.into());
        self.write_plist(req).await?;
        match self.read_plist().await?.get("Number") {
            Some(plist::Value::Integer(i)) => match i.as_unsigned() {
                Some(0) => Ok(Idevice::new(self.socket, label)),
                Some(1) => Err(UsbmuxdError::BadCommand.into()),
                Some(2) => Err(UsbmuxdError::BadDevice.into()),
                Some(3) => Err(UsbmuxdError::ConnectionRefused.into()),
                Some(6) => Err(UsbmuxdError::BadVersion.into()),
                _ => Err(IdeviceError::UnexpectedResponse(
                    "unknown usbmuxd connect error code".into(),
                )),
            },
            _ => Err(IdeviceError::UnexpectedResponse(
                "missing Number field in usbmuxd connect response".into(),
            )),
        }
    }

    /// Tells usbmuxd to save the pairing record in its storage
    ///
    /// # Arguments
    /// * `device_id` - usbmuxd device ID
    /// * `udid` - the device UDID/serial
    /// * `pair_record` - a serialized plist of the pair record
    pub async fn save_pair_record(
        &mut self,
        udid: &str,
        pair_record: Vec<u8>,
    ) -> Result<(), IdeviceError> {
        let req = crate::plist!(dict {
            "MessageType": "SavePairRecord",
            "PairRecordData": pair_record,
            "PairRecordID": udid,
        });
        self.write_plist(req).await?;
        let res = self.read_plist().await?;
        match res.get("Number").and_then(|x| x.as_unsigned_integer()) {
            Some(0) => Ok(()),
            _ => Err(IdeviceError::UnexpectedResponse(
                "SavePairRecord did not return success".into(),
            )),
        }
    }

    /// Tells usbmuxd to delete the pairing record from its storage
    ///
    /// # Arguments
    /// * `udid` - the device UDID/serial (`PairRecordID`)
    pub async fn delete_pair_record(&mut self, udid: &str) -> Result<(), IdeviceError> {
        let req = crate::plist!(dict {
            "MessageType": "DeletePairRecord",
            "PairRecordID": udid,
        });
        self.write_plist(req).await?;
        let res = self.read_plist().await?;
        match res.get("Number").and_then(|x| x.as_unsigned_integer()) {
            Some(0) => Ok(()),
            _ => Err(IdeviceError::UnexpectedResponse(
                "DeletePairRecord did not return success".into(),
            )),
        }
    }

    pub async fn listen<'a>(
        &'a mut self,
    ) -> Result<
        Pin<Box<dyn Stream<Item = Result<UsbmuxdListenEvent, IdeviceError>> + 'a + Send>>,
        IdeviceError,
    > {
        let req = crate::plist!(dict {
            "MessageType": "Listen",
        });
        self.write_plist(req).await?;

        // First, read the handshake response to confirm the "Listen" request was successful
        let res = self.read_plist().await?;
        match res.get("Number").and_then(|x| x.as_unsigned_integer()) {
            Some(0) => {
                // Success, now create the stream
                let stream = futures::stream::try_unfold(self, |conn| async move {
                    // This loop is to skip non-Attach/Detach messages
                    loop {
                        // Read the next packet. This will propagate IO errors.
                        let msg = conn.read_plist().await?;

                        if let Some(plist::Value::String(s)) = msg.get("MessageType") {
                            match s.as_str() {
                                "Attached" => {
                                    if let Ok(props) = plist::from_value::<DeviceListResponse>(
                                        &plist::Value::Dictionary(msg),
                                    ) {
                                        let dev: UsbmuxdDevice = match props.into_usbmuxd_dev() {
                                            Ok(d) => d,
                                            Err(e) => {
                                                warn!(
                                                    "Failed to convert props into usbmuxd device: {e:?}"
                                                );
                                                continue;
                                            }
                                        };

                                        let res = UsbmuxdListenEvent::Connected(dev);

                                        // Yield the device and the next state
                                        return Ok(Some((res, conn)));
                                    } else {
                                        warn!(
                                            "Received malformed message during listen (no device props and ID)"
                                        );
                                    }
                                }
                                "Detached" => {
                                    // Log it and continue the loop to wait for the next message
                                    if let Some(id) =
                                        msg.get("DeviceID").and_then(|v| v.as_unsigned_integer())
                                    {
                                        let res = UsbmuxdListenEvent::Disconnected(id);
                                        return Ok(Some((res, conn)));
                                    } else {
                                        debug!("Device detached (unknown ID)");
                                    }
                                    // Continue loop
                                }
                                _ => {
                                    // Unexpected message type, log and continue
                                    warn!("Received unexpected message type during listen: {}", s);
                                    // Continue loop
                                }
                            }
                        } else {
                            // Malformed message, log and continue
                            warn!("Received malformed message during listen (no MessageType)");
                            // Continue loop
                        }
                    }
                });

                // Box and Pin the stream
                Ok(Box::pin(stream))
            }
            _ => {
                // "Listen" request failed
                Err(IdeviceError::UnexpectedResponse(
                    "usbmuxd Listen request did not return success".into(),
                ))
            }
        }
    }

    /// Writes a PLIST message to usbmuxd
    async fn write_plist(&mut self, req: plist::Dictionary) -> Result<(), IdeviceError> {
        let raw = raw_packet::RawPacket::new(
            req,
            Self::XML_PLIST_VERSION,
            Self::PLIST_MESSAGE_TYPE,
            self.tag,
        );

        let raw: Vec<u8> = raw.into();
        self.socket.write_all(&raw).await?;

        Ok(())
    }

    /// Maximum allowed usbmuxd plist payload size (16 MiB).
    const MAX_PLIST_BYTES: usize = 16 * 1024 * 1024;

    /// Reads a PLIST message from usbmuxd
    async fn read_plist(&mut self) -> Result<plist::Dictionary, IdeviceError> {
        let mut header_buffer = [0; 16];
        self.socket.read_exact(&mut header_buffer).await?;

        // We are safe to unwrap as it only panics if the buffer isn't 4
        let packet_size = u32::from_le_bytes(header_buffer[..4].try_into().unwrap());
        if packet_size < 17 {
            debug!("body size hint from usbmuxd is too small");
            return Err(IdeviceError::Usbmuxd(UsbmuxdError::BadCommand));
        }
        let body_size = (packet_size - 16) as usize;
        if body_size > Self::MAX_PLIST_BYTES {
            debug!(
                "body size hint from usbmuxd exceeds limit: {body_size} > {}",
                Self::MAX_PLIST_BYTES
            );
            return Err(IdeviceError::UnexpectedResponse(format!(
                "usbmuxd plist too large: {body_size} bytes (max {})",
                Self::MAX_PLIST_BYTES
            )));
        }
        debug!("Reading {body_size} bytes from muxer");

        let mut body_buffer = Vec::new();
        crate::read_exact_growing(&mut self.socket, body_size, &mut body_buffer).await?;

        let res = plist::from_bytes(&body_buffer)?;
        debug!("Read from muxer: {}", crate::pretty_print_dictionary(&res));

        Ok(res)
    }
}

impl UsbmuxdDevice {
    /// Creates a provider for this device
    ///
    /// # Arguments
    /// * `addr` - usbmuxd address
    /// * `tag` - Connection tag
    /// * `label` - Connection label
    ///
    /// # Returns
    /// Configured `UsbmuxdProvider`
    pub fn to_provider(&self, addr: UsbmuxdAddr, label: impl Into<String>) -> UsbmuxdProvider {
        let label = label.into();

        UsbmuxdProvider {
            addr,
            tag: self.device_id,
            udid: self.udid.clone(),
            device_id: self.device_id,
            connection_type: self.connection_type.clone(),
            network_session: Default::default(),
            label,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mux_header(total_len: u32) -> [u8; 16] {
        let mut hdr = [0u8; 16];
        hdr[..4].copy_from_slice(&total_len.to_le_bytes());
        hdr[4..8].copy_from_slice(&UsbmuxdConnection::XML_PLIST_VERSION.to_le_bytes());
        hdr[8..12].copy_from_slice(&UsbmuxdConnection::PLIST_MESSAGE_TYPE.to_le_bytes());
        hdr[12..16].copy_from_slice(&1u32.to_le_bytes());
        hdr
    }

    #[tokio::test]
    async fn read_plist_enforces_size_cap_and_reads_valid_and_truncated_frames() {
        // 1) Valid XML plist parses cleanly via `read_exact_growing`.
        let xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
            <plist version=\"1.0\"><dict><key>MessageType</key><string>Result</string>\
            <key>Number</key><integer>0</integer></dict></plist>";
        let (client, mut peer) = tokio::io::duplex(4096);
        let mut frame = mux_header((16 + xml.len()) as u32).to_vec();
        frame.extend_from_slice(xml);
        peer.write_all(&frame).await.unwrap();
        let mut conn = UsbmuxdConnection::new(Box::new(client), 1);
        let dict = conn.read_plist().await.expect("valid usbmuxd plist");
        assert_eq!(
            dict.get("Number").and_then(plist::Value::as_signed_integer),
            Some(0)
        );

        // 2) Packet length < 17 is rejected with BadCommand.
        let (client, mut peer) = tokio::io::duplex(64);
        peer.write_all(&mux_header(16)).await.unwrap();
        let mut conn = UsbmuxdConnection::new(Box::new(client), 1);
        assert!(matches!(
            conn.read_plist().await,
            Err(IdeviceError::Usbmuxd(UsbmuxdError::BadCommand))
        ));

        // 3) Packet body exceeding MAX_PLIST_BYTES (16 MiB + 1) is rejected BEFORE reading body.
        let (client, mut peer) = tokio::io::duplex(64);
        let over_cap = (16 + UsbmuxdConnection::MAX_PLIST_BYTES + 1) as u32;
        peer.write_all(&mux_header(over_cap)).await.unwrap();
        // Keep `peer` alive without writing body bytes: if the cap weren't checked before
        // reading, `read_plist` would block waiting for 16 MiB+1 bytes instead of erroring immediately.
        let mut conn = UsbmuxdConnection::new(Box::new(client), 1);
        let err = tokio::time::timeout(std::time::Duration::from_secs(1), conn.read_plist())
            .await
            .expect("oversized usbmuxd frame must fail immediately without waiting for body")
            .expect_err("oversized usbmuxd frame must be rejected");
        assert!(
            matches!(err, IdeviceError::UnexpectedResponse(_)),
            "{err:?}"
        );
        drop(peer);

        // 4) Large-within-cap truncated frame (claims 16 MiB, peer closes after 8 bytes) fails
        //    with UnexpectedEof via `read_exact_growing`.
        let (client, mut peer) = tokio::io::duplex(64);
        let at_cap = (16 + UsbmuxdConnection::MAX_PLIST_BYTES) as u32;
        peer.write_all(&mux_header(at_cap)).await.unwrap();
        peer.write_all(b"partial!").await.unwrap();
        drop(peer);
        let mut conn = UsbmuxdConnection::new(Box::new(client), 1);
        let err = conn
            .read_plist()
            .await
            .expect_err("truncated 16 MiB frame must return UnexpectedEof");
        assert!(
            matches!(err, IdeviceError::Socket(ref io) if io.kind() == std::io::ErrorKind::UnexpectedEof),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn windows_loopback_connect_timeout_policy_and_enforcement() {
        let lo_v4: SocketAddr = "127.0.0.1:27015".parse().unwrap();
        let lo_v6: SocketAddr = "[::1]:27015".parse().unwrap();
        let lan_v4: SocketAddr = "192.168.1.50:27015".parse().unwrap();
        let lan_v6: SocketAddr = "[fd00::1]:27015".parse().unwrap();

        // Windows loopback targets get the 500 ms connect timeout.
        assert_eq!(
            UsbmuxdAddr::tcp_connect_timeout_for(true, lo_v4),
            Some(std::time::Duration::from_millis(500))
        );
        assert_eq!(
            UsbmuxdAddr::tcp_connect_timeout_for(true, lo_v6),
            Some(std::time::Duration::from_millis(500))
        );

        // Non-loopback targets (custom remote USBMUXD_SOCKET_ADDRESS) NEVER get the 500 ms cap,
        // and non-Windows platforms NEVER get it either.
        assert_eq!(UsbmuxdAddr::tcp_connect_timeout_for(true, lan_v4), None);
        assert_eq!(UsbmuxdAddr::tcp_connect_timeout_for(true, lan_v6), None);
        assert_eq!(UsbmuxdAddr::tcp_connect_timeout_for(false, lo_v4), None);
        assert_eq!(UsbmuxdAddr::tcp_connect_timeout_for(false, lo_v6), None);

        // Timeout helper returns TimedOut socket error on stall and passes through ready results.
        let err = UsbmuxdAddr::connect_with_timeout(
            std::future::pending::<std::io::Result<()>>(),
            Some(std::time::Duration::from_millis(15)),
        )
        .await
        .expect_err("stalled connect must time out");
        assert!(
            matches!(err, IdeviceError::Socket(ref io) if io.kind() == std::io::ErrorKind::TimedOut),
            "{err:?}"
        );

        let ok = UsbmuxdAddr::connect_with_timeout(
            std::future::ready(Ok::<u8, std::io::Error>(7)),
            Some(std::time::Duration::from_millis(500)),
        )
        .await
        .expect("ready connect must succeed");
        assert_eq!(ok, 7);
    }
}
