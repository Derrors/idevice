// Jackson Coxson

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use serde::Deserialize;
use tracing::debug;

#[cfg(not(windows))]
use libc::{AF_INET, AF_INET6};

#[cfg(windows)]
const AF_INET: i32 = 2;
#[cfg(windows)]
const AF_INET6: i32 = 23;

use crate::{
    IdeviceError,
    usbmuxd::{Connection, UsbmuxdDevice},
};

#[derive(Deserialize)]
pub struct ListDevicesResponse {
    #[serde(rename = "DeviceList")]
    pub device_list: Vec<DeviceListResponse>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct DeviceListResponse {
    #[serde(rename = "DeviceID")]
    pub device_id: u32,
    #[serde(rename = "Properties")]
    pub properties: DevicePropertiesResponse,
}

#[derive(Clone, Debug, Deserialize)]
pub struct DevicePropertiesResponse {
    #[serde(rename = "ConnectionType")]
    pub connection_type: String,
    #[serde(rename = "NetworkAddress")]
    pub network_address: Option<plist::Data>,
    #[serde(rename = "InterfaceIndex")]
    pub interface_index: Option<u32>,
    #[serde(rename = "SerialNumber")]
    pub serial_number: String,
}

impl DeviceListResponse {
    pub fn into_usbmuxd_dev(self) -> Result<UsbmuxdDevice, IdeviceError> {
        self.try_into()
    }
}

impl TryFrom<DeviceListResponse> for UsbmuxdDevice {
    type Error = IdeviceError;

    fn try_from(dev: DeviceListResponse) -> Result<Self, Self::Error> {
        let connection_type = match dev.properties.connection_type.as_str() {
            "Network" => {
                let bytes: Vec<u8> = dev
                    .properties
                    .network_address
                    .ok_or_else(|| {
                        IdeviceError::UnexpectedResponse("missing NetworkAddress".into())
                    })?
                    .into();
                Connection::Network(network_address(&bytes, dev.properties.interface_index)?)
            }
            "USB" => Connection::Usb,
            _ => Connection::Unknown(dev.properties.connection_type),
        };
        debug!("Connection type: {connection_type:?}");
        Ok(UsbmuxdDevice {
            connection_type,
            udid: dev.properties.serial_number,
            device_id: dev.device_id,
        })
    }
}

/// Darwin and other BSDs encode sa_len followed by sa_family. Linux and Windows
/// encode a native 16-bit sa_family instead. The advertised port isn't a service port.
fn network_address(bytes: &[u8], interface: Option<u32>) -> Result<SocketAddr, IdeviceError> {
    let malformed = || IdeviceError::UnexpectedResponse("invalid usbmuxd NetworkAddress".into());
    let header: [u8; 2] = bytes.get(..2).ok_or_else(malformed)?.try_into().unwrap();
    let (is_v6, darwin_le_scope) = match header {
        [16, 2] => (false, true),
        [28, 30] => (true, true),
        [16, family] if i32::from(family) == AF_INET => (false, false),
        [28, family] if i32::from(family) == AF_INET6 => (true, false),
        _ if i32::from(u16::from_ne_bytes(header)) == AF_INET => (false, false),
        _ if i32::from(u16::from_ne_bytes(header)) == AF_INET6 => (true, false),
        _ => return Err(malformed()),
    };
    let addr = if is_v6 {
        let data = bytes.get(..28).ok_or_else(malformed)?;
        let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&data[8..24]).unwrap());
        let scope_bytes: [u8; 4] = data[24..28].try_into().unwrap();
        let raw_scope = if darwin_le_scope {
            u32::from_le_bytes(scope_bytes)
        } else {
            u32::from_ne_bytes(scope_bytes)
        };
        let scope = if raw_scope == 0 && ip.is_unicast_link_local() {
            interface.unwrap_or(0)
        } else {
            raw_scope
        };
        if ip.is_unicast_link_local() && scope == 0 {
            return Err(malformed());
        }
        SocketAddr::V6(SocketAddrV6::new(ip, 0, 0, scope))
    } else {
        let data = bytes.get(..16).ok_or_else(malformed)?;
        SocketAddr::from((Ipv4Addr::new(data[4], data[5], data[6], data[7]), 0))
    };
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sockaddr_v6(header: [u8; 2], ip: Ipv6Addr, scope_bytes: [u8; 4]) -> [u8; 28] {
        let mut buf = [0u8; 28];
        buf[0..2].copy_from_slice(&header);
        buf[8..24].copy_from_slice(&ip.octets());
        buf[24..28].copy_from_slice(&scope_bytes);
        buf
    }

    #[test]
    fn link_local_ipv6_uses_interface_fallback_when_scope_zero() {
        let ip: Ipv6Addr = "fe80::1".parse().unwrap();
        let bytes = sockaddr_v6([28, 30], ip, 0u32.to_le_bytes());
        assert_eq!(
            network_address(&bytes, Some(14)).unwrap(),
            SocketAddr::V6(SocketAddrV6::new(ip, 0, 0, 14))
        );
        assert!(network_address(&bytes, None).is_err());
    }

    #[test]
    fn global_and_ula_ipv6_do_not_inherit_interface_index_scope() {
        for addr_str in ["2001:db8::1", "fd12:3456:789a::1"] {
            let ip: Ipv6Addr = addr_str.parse().unwrap();
            let bytes = sockaddr_v6([28, 30], ip, 0u32.to_le_bytes());
            assert_eq!(
                network_address(&bytes, Some(14)).unwrap(),
                SocketAddr::V6(SocketAddrV6::new(ip, 0, 0, 0))
            );
        }
    }

    #[test]
    fn parses_bsd_and_native_sockaddr_in6_headers() {
        let ip: Ipv6Addr = "fe80::42".parse().unwrap();
        let bsd_bytes = sockaddr_v6([28, AF_INET6 as u8], ip, 7u32.to_ne_bytes());
        assert_eq!(
            network_address(&bsd_bytes, None).unwrap(),
            SocketAddr::V6(SocketAddrV6::new(ip, 0, 0, 7))
        );

        let native_bytes = sockaddr_v6((AF_INET6 as u16).to_ne_bytes(), ip, 9u32.to_ne_bytes());
        assert_eq!(
            network_address(&native_bytes, None).unwrap(),
            SocketAddr::V6(SocketAddrV6::new(ip, 0, 0, 9))
        );
    }

    #[test]
    fn parses_ipv4_darwin_and_native_headers() {
        let mut darwin = [0u8; 16];
        darwin[0..2].copy_from_slice(&[16, 2]);
        darwin[4..8].copy_from_slice(&[192, 168, 1, 20]);
        assert_eq!(
            network_address(&darwin, Some(5)).unwrap(),
            SocketAddr::from((Ipv4Addr::new(192, 168, 1, 20), 0))
        );

        let mut native = [0u8; 16];
        native[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
        native[4..8].copy_from_slice(&[10, 0, 0, 5]);
        assert_eq!(
            network_address(&native, None).unwrap(),
            SocketAddr::from((Ipv4Addr::new(10, 0, 0, 5), 0))
        );
    }
}
