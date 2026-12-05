// Jackson Coxson

use tracing::debug;

use crate::IdeviceError;
use crate::xpc::errors::XpcError;

/// Fixed HTTP/2 frame header size: 3-byte length, 1-byte type, 1-byte flags,
/// 4-byte stream id.
const FRAME_HEADER_LEN: usize = 9;

/// Mask clearing the reserved high bit (R) in HTTP/2 31-bit stream IDs and
/// WINDOW_UPDATE increments (RFC 9113 §4.1, §6.9).
const U31_MASK: u32 = 0x7FFF_FFFF;

pub trait HttpFrame {
    fn serialize(&self) -> Vec<u8>;
}

#[derive(Debug)]
#[allow(dead_code)] // we don't care about frames from the device
pub enum Frame {
    Settings(SettingsFrame),
    WindowUpdate(WindowUpdateFrame),
    Headers(HeadersFrame),
    Data(DataFrame),
    RstStream(RstStreamFrame),
    Ping(PingFrame),
    /// Frame types we do not actively use (`PRIORITY`, `PUSH_PROMISE`,
    /// `CONTINUATION`, or future extension types). RFC 9113 §4.1 requires
    /// ignoring unknown frame types rather than tearing down the connection.
    Unknown {
        frame_type: u8,
        stream_id: u32,
        flags: u8,
    },
}

impl Frame {
    /// Parse a single frame from the front of `buf`.
    ///
    /// Returns `Ok(None)` when `buf` does not yet hold a complete frame (the
    /// caller should read more bytes and retry). On success returns the frame
    /// and how many bytes it consumed, so the caller can drain exactly that much
    /// — this keeps frame reassembly cancellation-safe: a partially-received
    /// frame stays buffered until it is whole. GOAWAY surfaces as an error.
    pub fn parse(buf: &[u8]) -> Result<Option<(Self, usize)>, IdeviceError> {
        if buf.len() < FRAME_HEADER_LEN {
            return Ok(None);
        }
        let frame_len = u32::from_be_bytes([0x00, buf[0], buf[1], buf[2]]) as usize;
        let frame_type = buf[3];
        let flags = buf[4];
        // RFC 9113 §4.1: reserved high bit MUST be ignored when receiving.
        let stream_id = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & U31_MASK;

        let total = FRAME_HEADER_LEN + frame_len;
        if buf.len() < total {
            return Ok(None);
        }
        let body = &buf[FRAME_HEADER_LEN..total];

        let frame = match frame_type {
            0x00 => {
                // RFC 9113 §6.1: DATA frames MUST be associated with a stream;
                // stream_id 0 is a connection-level PROTOCOL_ERROR.
                if stream_id == 0 {
                    return Err(IdeviceError::UnexpectedResponse(
                        "HTTP/2 DATA frame received with stream_id 0".into(),
                    ));
                }
                // RFC 9113 §6.1: handle optional PADDED flag (0x08). Flow
                // control counts the entire frame payload length including pad
                // length byte and padding (RFC 9113 §6.9.1).
                let payload = if flags & 0x08 != 0 {
                    if body.is_empty() {
                        return Err(IdeviceError::UnexpectedResponse(
                            "padded HTTP/2 DATA frame missing pad length".into(),
                        ));
                    }
                    let pad_len = body[0] as usize;
                    if 1 + pad_len > body.len() {
                        return Err(IdeviceError::UnexpectedResponse(
                            "HTTP/2 DATA frame pad length exceeds frame payload".into(),
                        ));
                    }
                    body[1..body.len() - pad_len].to_vec()
                } else {
                    body.to_vec()
                };
                Self::Data(DataFrame {
                    stream_id,
                    payload,
                    wire_len: frame_len as u32,
                    end_stream: flags & 0x01 != 0,
                })
            }
            0x01 => Self::Headers(HeadersFrame { stream_id }),
            0x03 => {
                // RFC 9113 §6.4: RST_STREAM MUST NOT have stream_id 0.
                if stream_id == 0 {
                    return Err(IdeviceError::UnexpectedResponse(
                        "HTTP/2 RST_STREAM frame received with stream_id 0".into(),
                    ));
                }
                Self::RstStream(RstStreamFrame { stream_id })
            }
            0x04 => {
                if !body.len().is_multiple_of(6) {
                    return Err(IdeviceError::UnexpectedResponse(
                        "HTTP/2 SETTINGS frame length is not a multiple of 6".into(),
                    ));
                }
                // settings: a sequence of (u16 identifier, u32 value) entries
                let mut settings = Vec::new();
                let mut i = 0;
                while i + 6 <= body.len() {
                    let setting_type = u16::from_be_bytes([body[i], body[i + 1]]);
                    let value =
                        u32::from_be_bytes([body[i + 2], body[i + 3], body[i + 4], body[i + 5]]);
                    match setting_type {
                        0x03 => settings.push(Setting::MaxConcurrentStreams(value)),
                        0x04 => settings.push(Setting::InitialWindowSize(value)),
                        // RFC 9113 §6.5.2: endpoints MUST ignore unknown or
                        // unsupported SETTINGS parameters.
                        _ => debug!(
                            "Ignoring unsupported HTTP/2 setting 0x{setting_type:04x}={value}"
                        ),
                    }
                    i += 6;
                }
                Self::Settings(SettingsFrame {
                    settings,
                    stream_id,
                    flags,
                })
            }
            0x06 => {
                if body.len() != 8 {
                    return Err(IdeviceError::UnexpectedResponse(
                        "HTTP/2 PING frame body was not 8 bytes".into(),
                    ));
                }
                let mut data = [0u8; 8];
                data.copy_from_slice(body);
                Self::Ping(PingFrame {
                    data,
                    ack: flags & 0x01 != 0,
                })
            }
            0x07 => {
                let msg = if body.len() < 8 {
                    "<MISSING>".to_string()
                } else {
                    String::from_utf8_lossy(&body[8..]).to_string()
                };
                return Err(XpcError::HttpGoAway(msg).into());
            }
            0x08 => {
                if body.len() != 4 {
                    return Err(IdeviceError::UnexpectedResponse(
                        "HTTP/2 window update frame body was not 4 bytes".into(),
                    ));
                }
                // RFC 9113 §6.9: reserved high bit MUST be ignored when receiving.
                let window = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) & U31_MASK;
                Self::WindowUpdate(WindowUpdateFrame {
                    increment_size: window,
                    stream_id,
                })
            }
            _ => Self::Unknown {
                frame_type,
                stream_id,
                flags,
            },
        };

        Ok(Some((frame, total)))
    }
}

#[derive(Debug, Clone)]
pub struct SettingsFrame {
    pub settings: Vec<Setting>,
    pub stream_id: u32,
    pub flags: u8,
}

#[derive(Debug, Clone)]
pub enum Setting {
    MaxConcurrentStreams(u32),
    InitialWindowSize(u32),
}

impl Setting {
    fn serialize(&self) -> [u8; 6] {
        let (id, value) = match self {
            Setting::MaxConcurrentStreams(m) => (0x0003u16, *m),
            Setting::InitialWindowSize(s) => (0x0004u16, *s),
        };
        let id = id.to_be_bytes();
        let value = value.to_be_bytes();
        [id[0], id[1], value[0], value[1], value[2], value[3]]
    }
}

impl HttpFrame for SettingsFrame {
    fn serialize(&self) -> Vec<u8> {
        let payload_len = self.settings.len() * 6;
        let len_bytes = (payload_len as u32).to_be_bytes();
        let mut res = Vec::with_capacity(FRAME_HEADER_LEN + payload_len);
        res.extend_from_slice(&[len_bytes[1], len_bytes[2], len_bytes[3], 0x04, self.flags]);
        res.extend_from_slice(&(self.stream_id & U31_MASK).to_be_bytes());
        for setting in &self.settings {
            res.extend_from_slice(&setting.serialize());
        }
        res
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingFrame {
    pub data: [u8; 8],
    pub ack: bool,
}

impl HttpFrame for PingFrame {
    fn serialize(&self) -> Vec<u8> {
        let mut res = Vec::with_capacity(FRAME_HEADER_LEN + 8);
        res.extend_from_slice(&[
            0x00,
            0x00,
            0x08,
            0x06,
            if self.ack { 0x01 } else { 0x00 },
            0x00,
            0x00,
            0x00,
            0x00,
        ]);
        res.extend_from_slice(&self.data);
        res
    }
}

#[derive(Debug, Clone, Copy)]
pub struct WindowUpdateFrame {
    pub increment_size: u32,
    pub stream_id: u32,
}

impl WindowUpdateFrame {
    /// Fixed-size 13-byte wire encoding with reserved high bits cleared.
    pub fn to_bytes(self) -> [u8; 13] {
        let sid = (self.stream_id & U31_MASK).to_be_bytes();
        let inc = (self.increment_size & U31_MASK).to_be_bytes();
        [
            0x00, 0x00, 0x04, 0x08, 0x00, sid[0], sid[1], sid[2], sid[3], inc[0], inc[1], inc[2],
            inc[3],
        ]
    }
}

impl HttpFrame for WindowUpdateFrame {
    fn serialize(&self) -> Vec<u8> {
        self.to_bytes().to_vec()
    }
}

#[derive(Debug, Clone)]
/// We don't actually care about this frame according to spec. This is just to open new channels.
pub struct HeadersFrame {
    pub stream_id: u32,
}

impl HttpFrame for HeadersFrame {
    fn serialize(&self) -> Vec<u8> {
        let mut res = Vec::with_capacity(FRAME_HEADER_LEN);
        res.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x04]);
        res.extend_from_slice(&(self.stream_id & U31_MASK).to_be_bytes());
        res
    }
}

#[derive(Debug, Clone)]
pub struct RstStreamFrame {
    pub stream_id: u32,
}

#[derive(Debug, Clone)]
pub struct DataFrame {
    pub stream_id: u32,
    pub payload: Vec<u8>,
    /// Wire payload length for flow-control accounting (equals `payload.len()`
    /// unless the frame was PADDED).
    pub wire_len: u32,
    /// Sets END_STREAM, marking this as the last frame we send on the stream.
    pub end_stream: bool,
}

impl HttpFrame for DataFrame {
    fn serialize(&self) -> Vec<u8> {
        let len_bytes = (self.payload.len() as u32).to_be_bytes();
        let mut res = Vec::with_capacity(FRAME_HEADER_LEN + self.payload.len());
        res.extend_from_slice(&[
            len_bytes[1],
            len_bytes[2],
            len_bytes[3],
            0x00,
            if self.end_stream { 0x01 } else { 0x00 },
        ]);
        res.extend_from_slice(&(self.stream_id & U31_MASK).to_be_bytes());
        res.extend_from_slice(&self.payload);
        res
    }
}
