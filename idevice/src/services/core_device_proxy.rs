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

use crate::tunnel::{CdTunnel, TunnelInfo};
use crate::{Idevice, IdeviceError, IdeviceService, ReadWrite, obf};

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
    /// an explicit MTU (for example `1280` over Wi-Fi or
    /// [`crate::tunnel::DEFAULT_MTU`]).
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
        let socket = idevice.take_socket()?;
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
        // The inner stream is Box<dyn crate::ReadWrite> but jktcp wants Box<dyn jktcp::ReadWrite>.
        // Both traits have the same bounds, and IdeviceSocket implements both.
        // Re-box through the jktcp trait.
        let mtu = self.tunnel.info.mtu as usize;
        let stream: Box<dyn crate::ReadWrite> = self.tunnel.into_inner();
        let mut adapter = crate::tcp::adapter::Adapter::new(Box::new(stream), our_ip, their_ip);
        adapter.set_mss(mtu.min(8192) - 60);
        Ok(adapter)
    }
}
