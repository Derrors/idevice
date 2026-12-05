//! iOS Device OsTraceRelay Service Abstraction
//! Note that there are unknown fields that will hopefully be filled in the future.
//! Huge thanks to pymobiledevice3 for the struct implementation
//! https://github.com/doronz88/pymobiledevice3/blob/master/pymobiledevice3/services/os_trace.py

use chrono::{DateTime, NaiveDateTime};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use crate::{Idevice, IdeviceError, IdeviceService, obf};

/// Client for interacting with the iOS device OsTraceRelay service
#[derive(Debug)]
pub struct OsTraceRelayClient {
    /// The underlying device connection with established OsTraceRelay service
    pub idevice: Idevice,
}

impl IdeviceService for OsTraceRelayClient {
    /// Returns the OsTraceRelay service name as registered with lockdownd
    fn service_name() -> std::borrow::Cow<'static, str> {
        obf!("com.apple.os_trace_relay")
    }

    async fn from_stream(idevice: Idevice) -> Result<Self, crate::IdeviceError> {
        Ok(Self { idevice })
    }

    fn get_socket(&mut self) -> Option<&mut Box<dyn crate::ReadWrite>> {
        self.idevice.socket_mut()
    }
}

/// An initialized client for receiving logs
#[derive(Debug)]
pub struct OsTraceRelayReceiver {
    inner: OsTraceRelayClient,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsTraceLog {
    pub pid: u32,
    pub timestamp: NaiveDateTime,
    pub level: LogLevel,
    pub image_name: String,
    pub filename: String,
    pub message: String,
    pub label: Option<SyslogLabel>,
    /// Unique process ID (the activity stream's `procid` field). Equals `pid` in
    /// practice on iOS.
    pub procid: u64,
    /// ID of the thread that emitted the entry (the stream's `thread` field).
    pub thread_id: u64,
    /// Load address offset of the log call site within the sender image. Pair
    /// with `image_uuid` to symbolicate.
    pub image_offset: u32,
    /// UUID of the sender image, i.e. the one named by `image_name`.
    pub image_uuid: uuid::Uuid,
    /// UUID of the process' main executable, i.e. the one named by `filename`.
    pub process_image_uuid: uuid::Uuid,
    /// Raw monotonic device timestamp in mach ticks.
    pub mach_timestamp: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyslogLabel {
    pub subsystem: String,
    pub category: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Copy)]
pub enum LogLevel {
    Notice = 0,
    Info = 1,
    Debug = 2,
    Error = 10,
    Fault = 11,
}

/// `StreamFlags` bitmask for `StartActivity` (Apple's private
/// `os_activity_stream_flag_t`).
pub mod stream_flags {
    pub const PAYLOAD: u64 = 0x04;
    pub const HISTORICAL: u64 = 0x08;
    pub const CALLSTACK: u64 = 0x10;
    pub const DEBUG: u64 = 0x20;
    /// Default flags used by [`super::OsTraceRelayClient::start_trace`]
    /// (`PAYLOAD | HISTORICAL | CALLSTACK | DEBUG` = 60).
    pub const DEFAULT: u64 = PAYLOAD | HISTORICAL | CALLSTACK | DEBUG;
    /// Live activity stream without historical backlog or debug-level traffic
    /// (`PAYLOAD | CALLSTACK` = 20). Avoids forcing every process on the device
    /// to emit debug messages.
    pub const LIVE: u64 = PAYLOAD | CALLSTACK;
}

impl OsTraceRelayClient {
    /// Starts the stream of logs from the relay using the default
    /// `MessageFilter` (`65_535`) and [`stream_flags::DEFAULT`] (`60`).
    ///
    /// # Arguments
    /// * `pid` - An optional pid to stream logs from
    pub async fn start_trace(self, pid: Option<u32>) -> Result<OsTraceRelayReceiver, IdeviceError> {
        self.start_trace_with_flags(pid, 65_535, stream_flags::DEFAULT)
            .await
    }

    /// Starts the stream of logs from the relay with explicit `message_filter`
    /// and `stream_flags` (see [`stream_flags`]).
    pub async fn start_trace_with_flags(
        mut self,
        pid: Option<u32>,
        message_filter: u64,
        stream_flags: u64,
    ) -> Result<OsTraceRelayReceiver, IdeviceError> {
        let pid = match pid {
            Some(p) => p as i64,
            None => -1,
        };
        let req = crate::plist!({
            "Request": "StartActivity",
            "Pid": pid,
            "MessageFilter": message_filter,
            "StreamFlags": stream_flags
        });

        self.idevice.send_bplist(req).await?;

        // Read a single byte
        self.idevice.read_raw(1).await?;

        // Result
        let res = self.idevice.read_plist().await?;

        match res.get("Status").and_then(|x| x.as_string()) {
            Some(r) => {
                if r == "RequestSuccessful" {
                    Ok(OsTraceRelayReceiver { inner: self })
                } else {
                    Err(IdeviceError::UnexpectedResponse(
                        "Status was not RequestSuccessful in StartActivity response".into(),
                    ))
                }
            }
            None => Err(IdeviceError::UnexpectedResponse(
                "missing Status in StartActivity response".into(),
            )),
        }
    }

    /// Get the list of available PIDs
    pub async fn get_pid_list(&mut self) -> Result<Vec<u64>, IdeviceError> {
        let req = crate::plist!({
            "Request": "PidList"
        });

        self.idevice.send_bplist(req).await?;

        // Read a single byte
        self.idevice.read_raw(1).await?;

        // Result
        let res = self.idevice.read_plist().await?;

        // Device returns { "Payload": { "<pid>": { "ProcessName": "..." }, ... } }
        // where the PIDs are the string keys of the Payload dictionary.
        if let Some(payload) = res.get("Payload").and_then(|x| x.as_dictionary()) {
            payload
                .keys()
                .map(|k| {
                    k.parse::<u64>().map_err(|_| {
                        IdeviceError::UnexpectedResponse(format!(
                            "PidList Payload key is not a valid PID: {k}"
                        ))
                    })
                })
                .collect()
        } else {
            Err(IdeviceError::UnexpectedResponse(
                "missing Payload dictionary in PidList response".into(),
            ))
        }
    }

    /// Create a log archive and write it to the provided writer
    pub async fn create_archive<W: tokio::io::AsyncWrite + Unpin>(
        &mut self,
        out: &mut W,
        size_limit: Option<u64>,
        age_limit: Option<u64>,
        start_time: Option<u64>,
    ) -> Result<(), IdeviceError> {
        let req = crate::plist!({
            "Request": "CreateArchive",
            "SizeLimit":? size_limit,
            "AgeLimit":? age_limit,
            "StartTime":? start_time,
        });

        self.idevice.send_bplist(req).await?;

        // Read a single byte
        if self.idevice.read_raw(1).await?[0] != 1 {
            return Err(IdeviceError::UnexpectedResponse(
                "expected leading byte 0x01 in CreateArchive response".into(),
            ));
        }

        // Check status
        let res = self.idevice.read_plist().await?;
        match res.get("Status").and_then(|x| x.as_string()) {
            Some("RequestSuccessful") => {}
            _ => {
                return Err(IdeviceError::UnexpectedResponse(
                    "Status was not RequestSuccessful in CreateArchive response".into(),
                ));
            }
        }

        // Read archive data
        const MAX_ARCHIVE_CHUNK_LEN: u32 = 64 * 1024 * 1024;
        loop {
            match self.idevice.read_raw(1).await {
                Ok(data) if data[0] == 0x03 => {
                    let length_bytes = self.idevice.read_raw(4).await?;
                    let length = u32::from_le_bytes([
                        length_bytes[0],
                        length_bytes[1],
                        length_bytes[2],
                        length_bytes[3],
                    ]);
                    if length > MAX_ARCHIVE_CHUNK_LEN {
                        return Err(IdeviceError::UnexpectedResponse(format!(
                            "os_trace_relay archive chunk length ({length}) exceeds maximum ({MAX_ARCHIVE_CHUNK_LEN})"
                        )));
                    }
                    let data = self.idevice.read_raw(length as usize).await?;
                    out.write_all(&data).await?;
                }
                Err(IdeviceError::Socket(_)) => break,
                _ => {
                    return Err(IdeviceError::UnexpectedResponse(
                        "unexpected data format in archive stream".into(),
                    ));
                }
            }
        }

        Ok(())
    }
}

impl OsTraceRelayReceiver {
    /// Get the next log from the relay.
    ///
    /// Non-log activity entries (such as iOS `os_signpost` packets whose level
    /// byte is outside the standard `os_log` levels) are skipped cleanly because
    /// the length-prefixed `0x02` framing keeps the stream in step. Structurally
    /// unreadable entries are also skipped up to a consecutive cap, while stream
    /// framing errors (EOF, wrong leading tag, oversized packet) return an error
    /// immediately.
    ///
    /// # Errors
    /// Returns an error if the connection drops, framing is out of step, or
    /// too many consecutive entries are structurally malformed.
    pub async fn next(&mut self) -> Result<OsTraceLog, IdeviceError> {
        const MAX_OS_TRACE_PACKET_LEN: u32 = 4 * 1024 * 1024;
        const MAX_CONSECUTIVE_MALFORMED: usize = 64;

        let mut malformed = 0usize;
        loop {
            // Read 0x02, at the beginning of each packet
            if self.inner.idevice.read_raw(1).await?[0] != 0x02 {
                return Err(IdeviceError::UnexpectedResponse(
                    "expected leading byte 0x02 at start of log packet".into(),
                ));
            }

            // Read the len of the packet
            let pl = self.inner.idevice.read_raw(4).await?;
            let packet_length = u32::from_le_bytes([pl[0], pl[1], pl[2], pl[3]]);
            if packet_length > MAX_OS_TRACE_PACKET_LEN {
                return Err(IdeviceError::UnexpectedResponse(format!(
                    "os_trace_relay packet length ({packet_length}) exceeds maximum ({MAX_OS_TRACE_PACKET_LEN})"
                )));
            }

            let packet = self.inner.idevice.read_raw(packet_length as usize).await?;
            // Skip legitimate non-log entries (e.g. WebKit/Safari os_signpost bursts)
            // without counting them as stream corruption.
            if let Some(&level_byte) = packet.get(68)
                && packet.len() >= ENTRY_HEADER_LEN
                && LogLevel::try_from(level_byte).is_err()
            {
                tracing::trace!(
                    "os_trace_relay: skipped non-log entry (level=0x{level_byte:02x}, {packet_length} bytes)"
                );
                continue;
            }
            match parse_log_packet(&packet) {
                Ok(log) => return Ok(log),
                Err(e) => {
                    malformed += 1;
                    tracing::debug!(
                        "os_trace_relay: skipped malformed entry ({packet_length} bytes, {malformed}/{MAX_CONSECUTIVE_MALFORMED}): {e}"
                    );
                    if malformed >= MAX_CONSECUTIVE_MALFORMED {
                        return Err(e);
                    }
                }
            }
        }
    }
}

/// Parses a single binary `os_trace_relay` entry payload (after the leading
/// `0x02` tag and 4-byte length prefix).
fn parse_log_packet(packet: &[u8]) -> Result<OsTraceLog, IdeviceError> {
    if packet.len() < ENTRY_HEADER_LEN {
        return Err(IdeviceError::UnexpectedResponse(
            "log packet shorter than the fixed entry header".into(),
        ));
    }

    // 9 bytes of padding
    let packet = &packet[9..];

    // Parse PID (4 bytes)
    let pid = u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]);
    let packet = &packet[4..];

    // The next 42 bytes hold the procid, then the process' main executable
    // UUID at +8. The rest is unidentified.
    let procid = read_u64(packet, 0);
    let process_image_uuid = read_uuid(packet, 8);
    let packet = &packet[42..];

    // Parse timestamp (seconds + microseconds)
    let seconds = u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]);
    let packet = &packet[8..]; // skip 4 bytes padding after seconds
    let microseconds = u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]);
    let packet = &packet[4..];

    // Skip 1 byte padding
    let packet = &packet[1..];

    // Parse log level
    let log_level = packet[0];
    let log_level: LogLevel = log_level.try_into()?;
    let packet = &packet[1..];

    // The next 38 bytes hold the raw mach timestamp at +4, the emitting
    // thread's ID at +14, and the sender image's UUID at +22.
    let mach_timestamp = read_u64(packet, 4);
    let thread_id = read_u64(packet, 14);
    let image_uuid = read_uuid(packet, 22);
    let packet = &packet[38..];

    // Parse string sizes
    let image_name_size = u16::from_le_bytes([packet[0], packet[1]]) as usize;
    let packet = &packet[2..];
    let message_size = u16::from_le_bytes([packet[0], packet[1]]) as usize;
    let packet = &packet[2..];

    // Skip 2 bytes, then the sender image offset
    let packet = &packet[2..];
    let image_offset = u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]);
    let packet = &packet[4..];

    // Parse subsystem and category sizes
    let subsystem_size = u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]) as usize;
    let packet = &packet[4..];
    let category_size = u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]) as usize;
    let packet = &packet[4..];

    // Skip 4 bytes
    let mut packet = &packet[4..];

    // Parse filename (null-terminated string)
    let filename_end =
        packet
            .iter()
            .position(|&b| b == 0)
            .ok_or(IdeviceError::UnexpectedResponse(
                "filename not null-terminated in log packet".into(),
            ))?;
    let filename = String::from_utf8_lossy(&packet[..filename_end]).into_owned();
    packet = &packet[filename_end + 1..];

    // Parse length-prefixed NUL-terminated fields safely (no unchecked slice / -1 underflow).
    let image_name = take_cstr(&mut packet, image_name_size, "image_name")?;
    let message = take_cstr(&mut packet, message_size, "message")?;

    // Parse label if subsystem and category exist
    let label = if subsystem_size > 0 && category_size > 0 && !packet.is_empty() {
        let subsystem = take_cstr(&mut packet, subsystem_size, "subsystem")?;
        let category = take_cstr(&mut packet, category_size, "category")?;

        Some(SyslogLabel {
            subsystem,
            category,
        })
    } else {
        None
    };

    let timestamp = match DateTime::from_timestamp(seconds as i64, microseconds) {
        Some(t) => t.naive_local(),
        None => {
            return Err(IdeviceError::UnexpectedResponse(
                "invalid timestamp in log packet".into(),
            ));
        }
    };

    Ok(OsTraceLog {
        pid,
        timestamp,
        level: log_level,
        image_name,
        filename,
        message,
        label,
        procid,
        thread_id,
        image_offset,
        image_uuid,
        process_image_uuid,
        mach_timestamp,
    })
}

/// Consumes `size` bytes from `buf` and returns a lossy UTF-8 string with any
/// trailing NUL byte stripped. Rejects truncated fields without panicking.
fn take_cstr(buf: &mut &[u8], size: usize, field: &str) -> Result<String, IdeviceError> {
    if size > buf.len() {
        return Err(IdeviceError::UnexpectedResponse(format!(
            "os_trace_relay {field} size ({size}) exceeds remaining packet ({} bytes)",
            buf.len()
        )));
    }
    let (raw, rest) = buf.split_at(size);
    *buf = rest;
    let trimmed = raw.strip_suffix(b"\0").unwrap_or(raw);
    Ok(String::from_utf8_lossy(trimmed).into_owned())
}

impl TryFrom<u8> for LogLevel {
    type Error = IdeviceError;

    fn try_from(value: u8) -> Result<Self, IdeviceError> {
        Ok(match value {
            0 => Self::Notice,
            1 => Self::Info,
            2 => Self::Debug,
            0x10 => Self::Error,
            0x11 => Self::Fault,
            _ => {
                return Err(IdeviceError::UnexpectedResponse(format!(
                    "unknown log level byte value: 0x{value:02x}"
                )));
            }
        })
    }
}

#[cfg(feature = "rsd")]
impl crate::RsdService for OsTraceRelayClient {
    fn rsd_service_name() -> std::borrow::Cow<'static, str> {
        crate::obf!("com.apple.os_trace_relay.shim.remote")
    }
    async fn from_stream(stream: Box<dyn crate::ReadWrite>) -> Result<Self, crate::IdeviceError> {
        let mut idevice = crate::Idevice::new(stream, "");
        idevice.rsd_checkin().await?;
        Ok(Self { idevice })
    }
}

/// Size of the fixed header at the start of every binary syslog entry. Every
/// fixed-offset field below lives inside it.
const ENTRY_HEADER_LEN: usize = 129;

/// Reads a little-endian `u64` at `offset` within `buf`, which the caller has
/// already length-checked against [`ENTRY_HEADER_LEN`].
fn read_u64(buf: &[u8], offset: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[offset..offset + 8]);
    u64::from_le_bytes(b)
}

/// Reads a 16-byte UUID at `offset` within `buf`, which the caller has already
/// length-checked against [`ENTRY_HEADER_LEN`].
fn read_uuid(buf: &[u8], offset: usize) -> uuid::Uuid {
    let mut b = [0u8; 16];
    b.copy_from_slice(&buf[offset..offset + 16]);
    uuid::Uuid::from_bytes(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_log_packet_handles_zero_len_and_rejects_truncated_fields() {
        // Build a valid minimal packet with 0-length image_name and message (no -1 underflow).
        let mut pkt = vec![0u8; ENTRY_HEADER_LEN];
        pkt.extend_from_slice(b"app\0");
        let parsed = parse_log_packet(&pkt).unwrap();
        assert_eq!(parsed.filename, "app");
        assert_eq!(parsed.image_name, "");
        assert_eq!(parsed.message, "");

        // Claim image_name_size = 500 when 0 bytes follow filename -> Err, not panic.
        let mut bad = vec![0u8; ENTRY_HEADER_LEN];
        bad[107..109].copy_from_slice(&500u16.to_le_bytes());
        bad.extend_from_slice(b"app\0");
        assert!(parse_log_packet(&bad).is_err());
    }

    fn framed_packet(level: u8, filename: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; ENTRY_HEADER_LEN];
        pkt[68] = level;
        pkt.extend_from_slice(filename);
        pkt.push(0);
        let mut out = Vec::with_capacity(5 + pkt.len());
        out.push(0x02);
        out.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
        out.extend_from_slice(&pkt);
        out
    }

    #[tokio::test]
    async fn receiver_skips_non_log_signposts_and_caps_malformed_bursts() {
        let (client_io, mut peer_io) = tokio::io::duplex(256 * 1024);
        let mut wire = Vec::new();
        // Even a burst of >64 os_signpost (0x40) entries followed by a valid Notice succeeds.
        for _ in 0..80 {
            wire.extend_from_slice(&framed_packet(0x40, b"Safari"));
        }
        wire.extend_from_slice(&framed_packet(0x00, b"SpringBoard"));
        peer_io.write_all(&wire).await.unwrap();
        drop(peer_io);

        let mut rx = OsTraceRelayReceiver {
            inner: OsTraceRelayClient {
                idevice: Idevice::new(Box::new(client_io), "test"),
            },
        };
        let entry = rx.next().await.unwrap();
        assert_eq!(entry.filename, "SpringBoard");
        assert_eq!(entry.level, LogLevel::Notice);

        // Sustained run of 64 structurally malformed packets (truncated below ENTRY_HEADER_LEN) still errors.
        let (client_io, mut peer_io) = tokio::io::duplex(64 * 1024);
        let mut bad_burst = Vec::new();
        for _ in 0..64 {
            bad_burst.push(0x02);
            bad_burst.extend_from_slice(&4u32.to_le_bytes());
            bad_burst.extend_from_slice(&[0u8; 4]);
        }
        peer_io.write_all(&bad_burst).await.unwrap();
        drop(peer_io);

        let mut rx = OsTraceRelayReceiver {
            inner: OsTraceRelayClient {
                idevice: Idevice::new(Box::new(client_io), "test"),
            },
        };
        assert!(rx.next().await.is_err());
    }
}
