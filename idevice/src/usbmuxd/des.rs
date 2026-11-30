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

/// Darwin encodes sa_len followed by sa_family. Alternative daemons may use
/// their native 16-bit family instead. The advertised port isn't a service port.
fn network_address(bytes: &[u8], interface: Option<u32>) -> Result<SocketAddr, IdeviceError> {
    let malformed = || IdeviceError::UnexpectedResponse("invalid usbmuxd NetworkAddress".into());
    let header: [u8; 2] = bytes.get(..2).ok_or_else(malformed)?.try_into().unwrap();
    let is_v6 = match header {
        [16, 2] => false,
        [28, 30] => true,
        _ if i32::from(u16::from_ne_bytes(header)) == AF_INET => false,
        _ if i32::from(u16::from_ne_bytes(header)) == AF_INET6 => true,
        _ => return Err(malformed()),
    };
    let addr = if is_v6 {
        let data = bytes.get(..28).ok_or_else(malformed)?;
        let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&data[8..24]).unwrap());
        let scope_bytes: [u8; 4] = data[24..28].try_into().unwrap();
        let scope = if matches!(header, [28, 30]) {
            u32::from_le_bytes(scope_bytes)
        } else {
            u32::from_ne_bytes(scope_bytes)
        };
        let scope = if scope == 0 {
            interface.unwrap_or(0)
        } else {
            scope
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
