// Jackson Coxson

use tracing::debug;

use super::errors::AfcError;
use crate::{Idevice, IdeviceError};

use super::opcode::AfcOpcode;

#[derive(Clone, Copy, Debug)]
pub struct AfcPacketHeader {
    pub magic: u64,
    pub entire_len: u64,
    pub header_payload_len: u64,
    pub packet_num: u64,
    pub operation: AfcOpcode,
}

#[derive(Clone, Debug)]
pub struct AfcPacket {
    pub header: AfcPacketHeader,
    pub header_payload: Vec<u8>,
    pub payload: Vec<u8>,
}

/// Maximum AFC packet length (`entire_len`) accepted from a peer (64 MiB).
const MAX_AFC_PACKET_LEN: u64 = 64 * 1024 * 1024;

impl AfcPacketHeader {
    pub const LEN: u64 = 40;

    /// Validate length invariants on a parsed header and return
    /// `(header_payload_size, payload_size)` without risking underflow or
    /// unbounded allocations.
    pub(crate) fn validated_body_sizes(&self) -> Result<(usize, usize), IdeviceError> {
        if self.entire_len > MAX_AFC_PACKET_LEN {
            return Err(IdeviceError::UnexpectedResponse(format!(
                "AFC entire_len ({}) exceeds maximum ({MAX_AFC_PACKET_LEN})",
                self.entire_len
            )));
        }
        let header_payload_size =
            self.header_payload_len
                .checked_sub(Self::LEN)
                .ok_or_else(|| {
                    IdeviceError::UnexpectedResponse(format!(
                        "AFC header_payload_len ({}) < header size ({})",
                        self.header_payload_len,
                        Self::LEN
                    ))
                })?;
        let payload_size = self
            .entire_len
            .checked_sub(self.header_payload_len)
            .ok_or_else(|| {
                IdeviceError::UnexpectedResponse(format!(
                    "AFC entire_len ({}) < header_payload_len ({})",
                    self.entire_len, self.header_payload_len
                ))
            })?;
        Ok((header_payload_size as usize, payload_size as usize))
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut res = Vec::with_capacity(Self::LEN as usize);

        res.extend_from_slice(&self.magic.to_le_bytes());
        res.extend_from_slice(&self.entire_len.to_le_bytes());
        res.extend_from_slice(&self.header_payload_len.to_le_bytes());
        res.extend_from_slice(&self.packet_num.to_le_bytes());
        res.extend_from_slice(&(self.operation as u64).to_le_bytes());

        res
    }

    pub async fn read(reader: &mut Idevice) -> Result<Self, IdeviceError> {
        let header_bytes = reader.read_raw(Self::LEN as usize).await?;
        let (chunks, _) = header_bytes.as_chunks::<8>();
        let res = Self {
            magic: u64::from_le_bytes(chunks[0]),
            entire_len: u64::from_le_bytes(chunks[1]),
            header_payload_len: u64::from_le_bytes(chunks[2]),
            packet_num: u64::from_le_bytes(chunks[3]),
            operation: match AfcOpcode::try_from(u64::from_le_bytes(chunks[4])) {
                Ok(o) => o,
                Err(_) => {
                    return Err(AfcError::UnknownOpcode.into());
                }
            },
        };
        if res.magic != super::MAGIC {
            return Err(AfcError::InvalidMagic.into());
        }
        Ok(res)
    }
}

impl AfcPacket {
    pub fn serialize(&self) -> Vec<u8> {
        let mut res = Vec::new();

        res.extend_from_slice(&self.header.serialize());
        res.extend_from_slice(&self.header_payload);
        res.extend_from_slice(&self.payload);

        res
    }

    pub async fn read(reader: &mut Idevice) -> Result<Self, IdeviceError> {
        let header = AfcPacketHeader::read(reader).await?;
        debug!("afc header: {header:?}");
        let (header_payload_size, payload_size) = header.validated_body_sizes()?;
        let header_payload = reader.read_raw(header_payload_size).await?;

        let payload = if payload_size == 0 {
            Vec::new() // no payload
        } else {
            reader.read_raw(payload_size).await?
        };

        let res = Self {
            header,
            header_payload,
            payload,
        };
        debug!("Recv afc: {res:?}");
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(entire_len: u64, header_payload_len: u64) -> AfcPacketHeader {
        AfcPacketHeader {
            magic: super::super::MAGIC,
            entire_len,
            header_payload_len,
            packet_num: 1,
            operation: AfcOpcode::Status,
        }
    }

    #[test]
    fn afc_header_rejects_underflow_and_oversized_lengths() {
        assert!(header(40, 39).validated_body_sizes().is_err());
        assert!(header(40, 41).validated_body_sizes().is_err());
        assert!(header(u64::MAX, 40).validated_body_sizes().is_err());
        assert_eq!(header(100, 48).validated_body_sizes().unwrap(), (8, 52));
    }
}
