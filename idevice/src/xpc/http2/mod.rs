// Jackson Coxson

use frame::HttpFrame;
use std::collections::{HashMap, VecDeque};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, warn};

use crate::{IdeviceError, ReadWrite};

pub mod frame;
pub use frame::Setting;

const HTTP2_MAGIC: &[u8] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".as_bytes();

/// HTTP/2 default initial flow-control window for both the connection and each
/// stream (RFC 9113 §6.9.2). The peer can raise the per-stream default via a
/// SETTINGS `InitialWindowSize`.
const DEFAULT_WINDOW: i64 = 65535;

/// Maximum legal HTTP/2 flow-control window size (`2^31 - 1`, RFC 9113 §6.9.1).
const MAX_WINDOW_SIZE: i64 = 0x7FFF_FFFF;

/// Upper bound on how long [`Http2Client::send`] waits for the peer to replenish
/// a stalled flow-control window before failing with `TimedOut`.
const DEFAULT_FLOW_CONTROL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub struct Http2Client<R: ReadWrite> {
    inner: R,
    cache: HashMap<u32, VecDeque<Vec<u8>>>,
    /// How many payload octets we may still send on the connection as a whole
    /// before the peer must replenish it with a connection-level WINDOW_UPDATE.
    conn_send_window: i64,
    /// Per-stream remaining send window. Lazily seeded to `peer_initial_window`.
    stream_send_windows: HashMap<u32, i64>,
    /// The peer's current SETTINGS `InitialWindowSize` — the window each *new*
    /// stream starts with.
    peer_initial_window: i64,
    /// Our advertised connection-level receive window capacity, used to pick
    /// the threshold at which inbound bytes trigger a coalesced WINDOW_UPDATE.
    local_conn_window: u32,
    /// Our advertised per-stream `InitialWindowSize`, used to pick the per-stream
    /// WINDOW_UPDATE coalescing threshold.
    local_initial_window: u32,
    /// Inbound connection bytes received since our last connection WINDOW_UPDATE.
    conn_unacked_recv: u32,
    /// Per-stream inbound bytes received since our last stream WINDOW_UPDATE.
    stream_unacked_recv: HashMap<u32, u32>,
    /// Maximum wait for a peer `WINDOW_UPDATE` when our send window is exhausted.
    flow_control_timeout: Duration,
    /// Raw inbound bytes not yet parsed into a whole frame. Persisting this
    /// across reads keeps [`Self::pump`] cancellation-safe: a partially-received
    /// frame survives a dropped read.
    recv_buf: Vec<u8>,
    /// Reusable heap-allocated scratch buffer for [`Self::next_frame`] reads so
    /// a 16 KiB array never inflates the stack/future size of async callers.
    read_scratch: Box<[u8]>,
    /// Outbound HTTP/2 frame bytes queued for `inner` that have not finished
    /// writing yet. Persisting this across awaits keeps control-frame writes in
    /// [`Self::pump`] cancellation-safe so dropping a `read` future or hitting a
    /// pre-send flow-control timeout can never leave a torn frame on the wire.
    write_buf: Vec<u8>,
    /// Number of leading bytes in `write_buf` already accepted by `inner`.
    write_pos: usize,
    /// Set when an incomplete multi-frame payload send (timeout, cancellation,
    /// or error) or an unrecoverable transport/protocol error leaves the HTTP/2
    /// connection or stream framing desynchronized. Once set, subsequent calls
    /// fail fast rather than corrupting the peer stream.
    poisoned: bool,
    /// Streams we finished pushing an outbound file transfer on. The device
    /// resets them once it has the payload, so a RST_STREAM for one of these is
    /// normal completion rather than an error.
    finished_file_transfer_streams: std::collections::HashSet<u32>,
}

impl<R: ReadWrite> Http2Client<R> {
    /// Writes the magic and inits the caches
    pub async fn new(mut inner: R) -> Result<Self, IdeviceError> {
        inner.write_all(HTTP2_MAGIC).await?;
        inner.flush().await?;
        Ok(Self {
            inner,
            cache: HashMap::new(),
            conn_send_window: DEFAULT_WINDOW,
            stream_send_windows: HashMap::new(),
            peer_initial_window: DEFAULT_WINDOW,
            local_conn_window: DEFAULT_WINDOW as u32,
            local_initial_window: DEFAULT_WINDOW as u32,
            conn_unacked_recv: 0,
            stream_unacked_recv: HashMap::new(),
            flow_control_timeout: DEFAULT_FLOW_CONTROL_TIMEOUT,
            recv_buf: Vec::new(),
            read_scratch: vec![0u8; 16384].into_boxed_slice(),
            write_buf: Vec::new(),
            write_pos: 0,
            poisoned: false,
            finished_file_transfer_streams: std::collections::HashSet::new(),
        })
    }

    fn ensure_healthy(&self) -> Result<(), IdeviceError> {
        if self.poisoned {
            return Err(IdeviceError::Socket(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "HTTP/2 connection poisoned after incomplete write or fatal error",
            )));
        }
        Ok(())
    }

    fn queue_frame(&mut self, bytes: &[u8]) {
        self.write_buf.extend_from_slice(bytes);
    }

    /// Drains all queued outbound frame bytes and flushes `inner`.
    ///
    /// Cancel-safe: each `inner.write` advances `self.write_pos` by the exact
    /// byte count written, so dropping this future on `Pending` leaves the
    /// unsent frame suffix intact for the next call. Transport errors poison
    /// the connection so no subsequent call can write after a failed stream.
    async fn drain_write_buf(&mut self) -> Result<(), IdeviceError> {
        while self.write_pos < self.write_buf.len() {
            match self.inner.write(&self.write_buf[self.write_pos..]).await {
                Ok(0) => {
                    self.poisoned = true;
                    return Err(IdeviceError::Socket(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "HTTP/2 transport wrote 0 bytes",
                    )));
                }
                Ok(n) => self.write_pos += n,
                Err(e) => {
                    self.poisoned = true;
                    return Err(e.into());
                }
            }
        }
        if !self.write_buf.is_empty() {
            self.write_buf.clear();
            self.write_pos = 0;
        }
        if let Err(e) = self.inner.flush().await {
            self.poisoned = true;
            return Err(e.into());
        }
        Ok(())
    }

    /// Override how long outbound sends wait for the peer to replenish a closed
    /// HTTP/2 flow-control window before failing with `ErrorKind::TimedOut`.
    #[allow(dead_code)]
    pub fn set_flow_control_timeout(&mut self, timeout: Duration) {
        self.flow_control_timeout = timeout;
    }

    /// Compute the threshold (in bytes) at which we emit a coalesced
    /// `WINDOW_UPDATE` for a receive window of `window_size`.
    ///
    /// Targets 1/4 of the window clamped to `[16 KiB, 256 KiB]` — e.g. 16 KiB
    /// for the default 64 KiB window and 256 KiB for RemoteXPC's 1 MiB window —
    /// while never exceeding half the window so tiny windows cannot deadlock.
    fn window_update_threshold(window_size: u32) -> u32 {
        let target = (window_size / 4).clamp(16 * 1024, 256 * 1024);
        target.min((window_size / 2).max(1))
    }

    /// Read the next whole frame, buffering raw bytes in `recv_buf` until one is
    /// complete. Cancellation-safe: the single `read` is cancel-safe (no bytes
    /// lost if the future is dropped on `Pending`), and any bytes already
    /// buffered persist in `self` for the next call.
    async fn next_frame(&mut self) -> Result<frame::Frame, IdeviceError> {
        loop {
            match frame::Frame::parse(&self.recv_buf) {
                Ok(Some((frame, consumed))) => {
                    self.recv_buf.drain(..consumed);
                    return Ok(frame);
                }
                Ok(None) => {}
                Err(e) => {
                    self.poisoned = true;
                    return Err(e);
                }
            }
            let n = match self.inner.read(&mut self.read_scratch).await {
                Ok(n) => n,
                Err(e) => {
                    self.poisoned = true;
                    return Err(e.into());
                }
            };
            if n == 0 {
                self.poisoned = true;
                return Err(IdeviceError::UnexpectedResponse(
                    "HTTP/2 connection closed by peer".into(),
                ));
            }
            self.recv_buf.extend_from_slice(&self.read_scratch[..n]);
        }
    }

    pub(crate) fn queue_settings(
        &mut self,
        settings: Vec<frame::Setting>,
        stream_id: u32,
    ) -> Result<(), IdeviceError> {
        self.ensure_healthy()?;
        for setting in &settings {
            if let frame::Setting::InitialWindowSize(size) = setting {
                self.local_initial_window = *size;
            }
        }
        let frame = frame::SettingsFrame {
            settings,
            stream_id,
            flags: 0,
        }
        .serialize();
        self.queue_frame(&frame);
        Ok(())
    }

    #[cfg(test)]
    pub async fn set_settings(
        &mut self,
        settings: Vec<frame::Setting>,
        stream_id: u32,
    ) -> Result<(), IdeviceError> {
        self.queue_settings(settings, stream_id)?;
        self.drain_write_buf().await
    }

    pub(crate) fn queue_window_update(
        &mut self,
        increment_size: u32,
        stream_id: u32,
    ) -> Result<(), IdeviceError> {
        self.ensure_healthy()?;
        let frame = frame::WindowUpdateFrame {
            increment_size,
            stream_id,
        }
        .to_bytes();
        self.queue_frame(&frame);
        if stream_id == 0 {
            self.local_conn_window = self
                .local_conn_window
                .saturating_add(increment_size)
                .min(0x7FFF_FFFF);
        }
        Ok(())
    }

    #[cfg(test)]
    pub async fn window_update(
        &mut self,
        increment_size: u32,
        stream_id: u32,
    ) -> Result<(), IdeviceError> {
        self.queue_window_update(increment_size, stream_id)?;
        self.drain_write_buf().await
    }

    pub(crate) fn queue_open_stream(&mut self, stream_id: u32) -> Result<(), IdeviceError> {
        self.ensure_healthy()?;
        // Sometimes Apple is silly and sends data to a stream that isn't open
        self.cache.entry(stream_id).or_default();
        let frame = frame::HeadersFrame { stream_id }.serialize();
        self.queue_frame(&frame);
        Ok(())
    }

    pub async fn open_stream(&mut self, stream_id: u32) -> Result<(), IdeviceError> {
        self.queue_open_stream(stream_id)?;
        self.drain_write_buf().await
    }

    /// Flush all queued outbound HTTP/2 frames to the underlying transport in
    /// one coalesced write/flush pass.
    pub(crate) async fn flush(&mut self) -> Result<(), IdeviceError> {
        self.ensure_healthy()?;
        self.drain_write_buf().await
    }

    pub async fn send(&mut self, payload: Vec<u8>, stream_id: u32) -> Result<(), IdeviceError> {
        self.send_slice(&payload, stream_id, false).await
    }

    /// Sends `payload` and closes our half of the stream with END_STREAM.
    ///
    /// Used to finish an outbound file transfer: the device resets the stream
    /// once it has the payload, and [`Self::pump`] treats that reset as normal
    /// completion rather than an error.
    pub async fn send_end_stream(
        &mut self,
        payload: Vec<u8>,
        stream_id: u32,
    ) -> Result<(), IdeviceError> {
        self.send_slice(&payload, stream_id, true).await
    }

    #[cfg(test)]
    pub(crate) fn has_stream_cache(&self, stream_id: u32) -> bool {
        self.cache.contains_key(&stream_id)
    }

    /// Queue flow-controlled DATA frame(s) for `payload` into `write_buf`
    /// without flushing yet (flushing only if the peer's send window is
    /// currently exhausted and we must await a `WINDOW_UPDATE`).
    ///
    /// Always emits `end_stream = false`; callers needing `END_STREAM` must go
    /// through [`Self::send_end_stream`] / [`Self::send_slice`] so
    /// `finished_file_transfer_streams` is updated strictly after
    /// `drain_write_buf()` succeeds.
    pub(crate) async fn queue_data_frames(
        &mut self,
        payload: &[u8],
        stream_id: u32,
    ) -> Result<(), IdeviceError> {
        self.queue_data_frames_inner(payload, stream_id, false)
            .await
    }

    async fn queue_data_frames_inner(
        &mut self,
        payload: &[u8],
        stream_id: u32,
        end_stream: bool,
    ) -> Result<(), IdeviceError> {
        const MAX_FRAME_SIZE: usize = 16384;
        self.ensure_healthy()?;

        // Always send at least one frame, even for an empty payload. An empty
        // DATA frame costs no flow-control window, so queue it directly.
        if payload.is_empty() {
            let frame = frame::DataFrame {
                stream_id,
                payload: Vec::new(),
                wire_len: 0,
                end_stream,
            }
            .serialize();
            self.queue_frame(&frame);
            return Ok(());
        }

        let mut offset = 0usize;
        while offset < payload.len() {
            // Respect the peer's flow-control window: slice each DATA frame to
            // `min(remaining, MAX_FRAME_SIZE, avail)` so a peer advertising
            // `InitialWindowSize < 16384` (or a partially consumed window) still
            // makes forward progress instead of deadlocking waiting for 16 KiB.
            if self.available_send_window(stream_id) <= 0 {
                // Flush anything already written in this send loop before waiting
                // on the peer, otherwise a buffered transport would hide those
                // frames from the peer and deadlock WINDOW_UPDATE.
                if !self.write_buf.is_empty() {
                    self.drain_write_buf().await?;
                }
                let timeout = self.flow_control_timeout;
                crate::time::timeout(timeout, async {
                    while self.available_send_window(stream_id) <= 0 {
                        self.pump().await?;
                    }
                    Ok::<(), IdeviceError>(())
                })
                .await
                .map_err(|_| {
                    IdeviceError::Socket(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "timed out waiting for HTTP/2 WINDOW_UPDATE",
                    ))
                })??;
            }

            let avail = self
                .available_send_window(stream_id)
                .min(MAX_FRAME_SIZE as i64) as usize;
            let take = (payload.len() - offset).min(avail);
            let is_last = offset + take == payload.len();
            // Once a multi-frame payload starts queuing chunks, any timeout,
            // error, or dropped future before the final chunk finishes leaves
            // a truncated higher-level message on `stream_id`. Mark poisoned
            // until every frame of the payload has been serialized into the
            // cancel-safe `write_buf` (subsequent `drain_write_buf` re-poisons
            // on any transport write/flush error).
            if offset == 0 && !is_last {
                self.poisoned = true;
            }
            let frame = frame::DataFrame {
                stream_id,
                payload: payload[offset..offset + take].to_vec(),
                wire_len: take as u32,
                // Only the last chunk carries END_STREAM.
                end_stream: end_stream && is_last,
            }
            .serialize();
            self.queue_frame(&frame);
            self.conn_send_window -= take as i64;
            *self
                .stream_send_windows
                .get_mut(&stream_id)
                .expect("seeded by available_send_window above") -= take as i64;
            offset += take;
        }
        self.poisoned = false;
        Ok(())
    }

    /// Internal borrowed-slice send path so callers like
    /// [`crate::xpc::RemoteXpcClient::send_file_transfer`] do not need to clone
    /// large `&[u8]` payloads into a `Vec<u8>` before framing.
    pub(crate) async fn send_slice(
        &mut self,
        payload: &[u8],
        stream_id: u32,
        end_stream: bool,
    ) -> Result<(), IdeviceError> {
        self.ensure_healthy()?;
        if !self.write_buf.is_empty() {
            self.drain_write_buf().await?;
        }
        self.queue_data_frames_inner(payload, stream_id, end_stream)
            .await?;
        self.drain_write_buf().await?;
        if end_stream {
            self.finished_file_transfer_streams.insert(stream_id);
        }
        Ok(())
    }

    /// The remaining send window for `stream_id`, seeding it to the peer's current
    /// initial window size the first time we touch the stream.
    fn stream_send_window(&mut self, stream_id: u32) -> i64 {
        *self
            .stream_send_windows
            .entry(stream_id)
            .or_insert(self.peer_initial_window)
    }

    /// Effective send window for `stream_id`: the tighter of the connection and
    /// stream windows.
    fn available_send_window(&mut self, stream_id: u32) -> i64 {
        self.conn_send_window
            .min(self.stream_send_window(stream_id))
    }

    /// Reads the next buffered payload from whichever of `stream_ids` produces
    /// one first, returning it with the stream it came from.
    pub async fn read_any(&mut self, stream_ids: &[u32]) -> Result<(u32, Vec<u8>), IdeviceError> {
        self.ensure_healthy()?;
        for id in stream_ids {
            self.cache.entry(*id).or_default();
        }
        loop {
            for id in stream_ids {
                if let Some(d) = self.cache.get_mut(id).and_then(|c| c.pop_front()) {
                    return Ok((*id, d));
                }
            }
            self.pump().await?;
        }
    }

    pub async fn read(&mut self, stream_id: u32) -> Result<Vec<u8>, IdeviceError> {
        self.ensure_healthy()?;
        self.cache.entry(stream_id).or_default();
        loop {
            // Return any frame already buffered for this stream.
            if let Some(d) = self.cache.get_mut(&stream_id).and_then(|c| c.pop_front()) {
                return Ok(d);
            }
            self.pump().await?;
        }
    }

    /// Read and handle a single inbound frame: ack SETTINGS (applying any
    /// `InitialWindowSize` change), answer PINGs, apply WINDOW_UPDATEs to our
    /// send windows, coalesce receive-window replenishment for inbound DATA,
    /// and buffer that DATA by stream. GOAWAY / unexpected RST_STREAM surface
    /// as errors.
    async fn pump(&mut self) -> Result<(), IdeviceError> {
        if !self.write_buf.is_empty() {
            self.drain_write_buf().await?;
        }
        let frame = self.next_frame().await?;
        match frame {
            frame::Frame::Settings(settings_frame) if settings_frame.flags & 0x01 == 0 => {
                // Adjust every existing stream's send window by the delta in the
                // new InitialWindowSize (RFC 9113 §6.9.2), then ack on stream 0.
                for setting in &settings_frame.settings {
                    if let frame::Setting::InitialWindowSize(new) = setting {
                        if (*new as i64) > MAX_WINDOW_SIZE {
                            self.poisoned = true;
                            return Err(IdeviceError::UnexpectedResponse(
                                "HTTP/2 SETTINGS InitialWindowSize exceeds 2^31-1".into(),
                            ));
                        }
                        let delta = *new as i64 - self.peer_initial_window;
                        self.peer_initial_window = *new as i64;
                        for w in self.stream_send_windows.values_mut() {
                            let updated = w.saturating_add(delta);
                            if updated > MAX_WINDOW_SIZE {
                                self.poisoned = true;
                                return Err(IdeviceError::UnexpectedResponse(
                                    "HTTP/2 stream send window overflow after SETTINGS".into(),
                                ));
                            }
                            *w = updated;
                        }
                    }
                }
                let ack = frame::SettingsFrame {
                    settings: Vec::new(),
                    stream_id: 0,
                    flags: 1,
                }
                .serialize();
                self.queue_frame(&ack);
                self.drain_write_buf().await?;
            }
            frame::Frame::Ping(ping) if !ping.ack => {
                let ack = frame::PingFrame {
                    data: ping.data,
                    ack: true,
                }
                .serialize();
                self.queue_frame(&ack);
                self.drain_write_buf().await?;
            }
            frame::Frame::WindowUpdate(w) => {
                if w.increment_size > 0 {
                    if w.stream_id == 0 {
                        let updated = self
                            .conn_send_window
                            .saturating_add(w.increment_size as i64);
                        if updated > MAX_WINDOW_SIZE {
                            self.poisoned = true;
                            return Err(IdeviceError::UnexpectedResponse(
                                "HTTP/2 connection flow-control window overflow".into(),
                            ));
                        }
                        self.conn_send_window = updated;
                    } else {
                        let initial = self.peer_initial_window;
                        let entry = self
                            .stream_send_windows
                            .entry(w.stream_id)
                            .or_insert(initial);
                        let updated = entry.saturating_add(w.increment_size as i64);
                        if updated > MAX_WINDOW_SIZE {
                            self.poisoned = true;
                            return Err(IdeviceError::UnexpectedResponse(
                                "HTTP/2 stream flow-control window overflow".into(),
                            ));
                        }
                        *entry = updated;
                    }
                }
            }
            frame::Frame::RstStream(rst) => {
                self.stream_unacked_recv.remove(&rst.stream_id);
                self.stream_send_windows.remove(&rst.stream_id);
                if self.finished_file_transfer_streams.remove(&rst.stream_id) {
                    debug!(
                        "Device reset finished file transfer stream {}",
                        rst.stream_id
                    );
                } else {
                    return Err(crate::xpc::errors::XpcError::HttpStreamReset.into());
                }
            }
            frame::Frame::Data(data_frame) => {
                debug!(
                    "Got data frame for {} with {} bytes",
                    data_frame.stream_id,
                    data_frame.payload.len()
                );

                let wire_len = data_frame.wire_len;
                let stream_id = data_frame.stream_id;
                let end_stream = data_frame.end_stream;
                // Cache the payload BEFORE any await so a cancelled pump (the poll
                // tick interrupting `recv_push`) can never drop it.
                self.cache
                    .entry(stream_id)
                    .or_insert_with(|| {
                        // Apple sometimes sends data before the stream is "open".
                        warn!("Received message for stream ID {stream_id} not in cache");
                        VecDeque::new()
                    })
                    .push_back(data_frame.payload);

                if wire_len > 0 {
                    self.conn_unacked_recv = self.conn_unacked_recv.saturating_add(wire_len);
                }
                if end_stream {
                    // Peer closed its send half of this stream; no stream-level
                    // WINDOW_UPDATE is needed anymore.
                    self.stream_unacked_recv.remove(&stream_id);
                } else if wire_len > 0 {
                    let entry = self.stream_unacked_recv.entry(stream_id).or_insert(0);
                    *entry = entry.saturating_add(wire_len);
                }

                let conn_threshold = Self::window_update_threshold(self.local_conn_window);
                let stream_threshold = Self::window_update_threshold(self.local_initial_window);
                let stream_pending = if end_stream {
                    0
                } else {
                    self.stream_unacked_recv
                        .get(&stream_id)
                        .copied()
                        .unwrap_or(0)
                };

                if self.conn_unacked_recv >= conn_threshold || stream_pending >= stream_threshold {
                    // Coalesce conn + stream WINDOW_UPDATE into a single
                    // contiguous buffer, deduct counters as soon as the frames
                    // are committed to `write_buf`, then drain cancel-safely.
                    let conn_inc = self.conn_unacked_recv.min(0x7FFF_FFFF);
                    let stream_inc = stream_pending.min(0x7FFF_FFFF);
                    let mut buf = [0u8; 26];
                    let mut used = 0usize;
                    if conn_inc > 0 {
                        let f = frame::WindowUpdateFrame {
                            increment_size: conn_inc,
                            stream_id: 0,
                        }
                        .to_bytes();
                        buf[used..used + 13].copy_from_slice(&f);
                        used += 13;
                    }
                    if stream_inc > 0 {
                        let f = frame::WindowUpdateFrame {
                            increment_size: stream_inc,
                            stream_id,
                        }
                        .to_bytes();
                        buf[used..used + 13].copy_from_slice(&f);
                        used += 13;
                    }
                    if used > 0 {
                        self.queue_frame(&buf[..used]);
                        self.conn_unacked_recv = self.conn_unacked_recv.saturating_sub(conn_inc);
                        if stream_inc > 0
                            && let Some(rem) = self.stream_unacked_recv.get_mut(&stream_id)
                        {
                            *rem = rem.saturating_sub(stream_inc);
                            if *rem == 0 {
                                self.stream_unacked_recv.remove(&stream_id);
                            }
                        }
                        self.drain_write_buf().await?;
                    }
                }
            }
            frame::Frame::Unknown {
                frame_type,
                stream_id,
                ..
            } => {
                debug!("Ignoring HTTP/2 frame type 0x{frame_type:02x} on stream {stream_id}");
            }
            _ => {
                // SETTINGS ack / PING ack / HEADERS — nothing to do.
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use frame::{
        DataFrame, Frame, HttpFrame, PingFrame, Setting, SettingsFrame, WindowUpdateFrame,
    };

    /// Read a single complete HTTP/2 frame from the peer half of a duplex stream.
    async fn read_peer_frame<R: AsyncReadExt + Unpin>(peer: &mut R) -> Frame {
        let mut hdr = [0u8; 9];
        peer.read_exact(&mut hdr).await.unwrap();
        let len = u32::from_be_bytes([0, hdr[0], hdr[1], hdr[2]]) as usize;
        let mut buf = Vec::with_capacity(9 + len);
        buf.extend_from_slice(&hdr);
        buf.resize(9 + len, 0);
        peer.read_exact(&mut buf[9..]).await.unwrap();
        let (frame, consumed) = Frame::parse(&buf).unwrap().unwrap();
        assert_eq!(consumed, buf.len());
        frame
    }

    async fn read_magic<R: AsyncReadExt + Unpin>(peer: &mut R) {
        let mut magic = [0u8; 24];
        peer.read_exact(&mut magic).await.unwrap();
        assert_eq!(&magic, HTTP2_MAGIC);
    }

    #[test]
    fn frame_parse_masks_reserved_bits_ignores_unknown_settings_and_frames() {
        // 1) Stream ID reserved high bit (0x8000_0003 -> 3) & PADDED DATA.
        let padded_data = [
            0x00, 0x00, 0x06, // len = 6 (1 pad len + 3 data + 2 pad)
            0x00, // DATA
            0x09, // END_STREAM | PADDED
            0x80, 0x00, 0x00, 0x03, // stream_id with reserved bit set
            0x02, // pad_len = 2
            b'a', b'b', b'c', 0x00, 0x00,
        ];
        let (frame, n) = Frame::parse(&padded_data).unwrap().unwrap();
        assert_eq!(n, padded_data.len());
        match frame {
            Frame::Data(d) => {
                assert_eq!(d.stream_id, 3);
                assert_eq!(d.payload, b"abc");
                assert_eq!(d.wire_len, 6);
                assert!(d.end_stream);
            }
            other => panic!("expected Data, got {other:?}"),
        }

        // 2) WINDOW_UPDATE reserved high bit on both stream_id and increment.
        let wu = [
            0x00, 0x00, 0x04, 0x08, 0x00, 0x80, 0x00, 0x00, 0x05, 0x80, 0x00, 0x04, 0x00,
        ];
        let (frame, _) = Frame::parse(&wu).unwrap().unwrap();
        match frame {
            Frame::WindowUpdate(w) => {
                assert_eq!(w.stream_id, 5);
                assert_eq!(w.increment_size, 1024);
            }
            other => panic!("expected WindowUpdate, got {other:?}"),
        }

        // 3) SETTINGS with unknown parameters (0x01, 0x05, 0x08) ignored cleanly.
        let settings = [
            0x00, 0x00, 0x18, // 4 entries * 6 = 24 bytes
            0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x10,
            0x00, // unknown 0x01
            0x00, 0x04, 0x00, 0x01, 0x00, 0x00, // InitialWindowSize(65536)
            0x00, 0x05, 0x00, 0x00, 0x40, 0x00, // unknown 0x05
            0x00, 0x08, 0x00, 0x00, 0x00, 0x01, // unknown 0x08
        ];
        let (frame, _) = Frame::parse(&settings).unwrap().unwrap();
        match frame {
            Frame::Settings(s) => {
                assert_eq!(s.settings.len(), 1);
                assert!(matches!(s.settings[0], Setting::InitialWindowSize(65536)));
            }
            other => panic!("expected Settings, got {other:?}"),
        }

        // 4) PRIORITY (0x02) and extension frame (0xfe) parse as Unknown.
        let priority = [
            0x00, 0x00, 0x05, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0, 16,
        ];
        assert!(matches!(
            Frame::parse(&priority).unwrap().unwrap().0,
            Frame::Unknown {
                frame_type: 0x02,
                stream_id: 1,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn pump_auto_replies_to_ping_and_ignores_unknown_frames() {
        let (client_io, mut peer_io) = tokio::io::duplex(64 * 1024);
        let mut client = Http2Client::new(client_io).await.unwrap();
        read_magic(&mut peer_io).await;

        let ping = PingFrame {
            data: *b"12345678",
            ack: false,
        }
        .serialize();
        let unknown = [0x00, 0x00, 0x02, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 1, 2];
        let data = DataFrame {
            stream_id: 1,
            payload: b"hello".to_vec(),
            wire_len: 5,
            end_stream: false,
        }
        .serialize();
        peer_io.write_all(&ping).await.unwrap();
        peer_io.write_all(&unknown).await.unwrap();
        peer_io.write_all(&data).await.unwrap();

        let got = client.read(1).await.unwrap();
        assert_eq!(got, b"hello");

        let reply = read_peer_frame(&mut peer_io).await;
        match reply {
            Frame::Ping(p) => {
                assert!(p.ack);
                assert_eq!(&p.data, b"12345678");
            }
            other => panic!("expected PING ACK, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn send_slices_to_small_peer_initial_window_without_deadlocking() {
        let (client_io, mut peer_io) = tokio::io::duplex(64 * 1024);
        let mut client = Http2Client::new(client_io).await.unwrap();
        read_magic(&mut peer_io).await;

        // Peer advertises InitialWindowSize = 4096 (< MAX_FRAME_SIZE 16384).
        let peer_settings = SettingsFrame {
            settings: vec![Setting::InitialWindowSize(4096)],
            stream_id: 0,
            flags: 0,
        }
        .serialize();
        peer_io.write_all(&peer_settings).await.unwrap();
        // Trigger SETTINGS processing via pump.
        client.pump().await.unwrap();
        let ack = read_peer_frame(&mut peer_io).await;
        assert!(matches!(ack, Frame::Settings(s) if s.flags == 1));

        let payload = vec![0x5au8; 10_000];
        let expected = payload.clone();
        let send_task = tokio::spawn(async move {
            client.send(payload, 1).await.unwrap();
            client
        });

        let mut received = Vec::new();
        while received.len() < expected.len() {
            match read_peer_frame(&mut peer_io).await {
                Frame::Data(d) => {
                    assert!(
                        d.payload.len() <= 4096,
                        "frame exceeded peer InitialWindowSize: {}",
                        d.payload.len()
                    );
                    received.extend_from_slice(&d.payload);
                    if received.len() < expected.len() {
                        let wu = WindowUpdateFrame {
                            increment_size: d.payload.len() as u32,
                            stream_id: 1,
                        }
                        .to_bytes();
                        peer_io.write_all(&wu).await.unwrap();
                    }
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        send_task.await.unwrap();
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn send_times_out_when_peer_withholds_window_update() {
        let (client_io, mut peer_io) = tokio::io::duplex(256 * 1024);
        let mut client = Http2Client::new(client_io).await.unwrap();
        read_magic(&mut peer_io).await;
        client.set_flow_control_timeout(Duration::from_millis(50));

        // 70_000 > default 65_535 window; peer never sends WINDOW_UPDATE.
        let err = client.send(vec![0u8; 70_000], 1).await.unwrap_err();
        match err {
            IdeviceError::Socket(io) => assert_eq!(io.kind(), std::io::ErrorKind::TimedOut),
            other => panic!("expected Socket(TimedOut), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn window_update_coalesces_to_threshold_and_skips_closed_stream() {
        let (client_io, mut peer_io) = tokio::io::duplex(1024 * 1024);
        let mut client = Http2Client::new(client_io).await.unwrap();
        read_magic(&mut peer_io).await;

        // Match RemoteXpcClient::do_handshake (1 MiB window -> 256 KiB threshold).
        client
            .set_settings(vec![Setting::InitialWindowSize(1_048_576)], 0)
            .await
            .unwrap();
        client.window_update(983_041, 0).await.unwrap();
        let _ = read_peer_frame(&mut peer_io).await; // SETTINGS
        let _ = read_peer_frame(&mut peer_io).await; // initial conn WINDOW_UPDATE

        // Send 15 * 16 KiB = 240 KiB (< 256 KiB threshold) on stream 3.
        let chunk = vec![0x11u8; 16 * 1024];
        for _ in 0..15 {
            let f = DataFrame {
                stream_id: 3,
                payload: chunk.clone(),
                wire_len: chunk.len() as u32,
                end_stream: false,
            }
            .serialize();
            peer_io.write_all(&f).await.unwrap();
            assert_eq!(client.read(3).await.unwrap().len(), 16 * 1024);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(20), read_peer_frame(&mut peer_io))
                .await
                .is_err(),
            "must not emit WINDOW_UPDATE before 256 KiB threshold"
        );

        // 16th frame crosses 256 KiB -> emits exactly 1 conn + 1 stream WINDOW_UPDATE.
        let f = DataFrame {
            stream_id: 3,
            payload: chunk.clone(),
            wire_len: chunk.len() as u32,
            end_stream: false,
        }
        .serialize();
        peer_io.write_all(&f).await.unwrap();
        assert_eq!(client.read(3).await.unwrap().len(), 16 * 1024);

        match read_peer_frame(&mut peer_io).await {
            Frame::WindowUpdate(w) => {
                assert_eq!(w.stream_id, 0);
                assert_eq!(w.increment_size, 256 * 1024);
            }
            other => panic!("expected conn WINDOW_UPDATE, got {other:?}"),
        }
        match read_peer_frame(&mut peer_io).await {
            Frame::WindowUpdate(w) => {
                assert_eq!(w.stream_id, 3);
                assert_eq!(w.increment_size, 256 * 1024);
            }
            other => panic!("expected stream WINDOW_UPDATE, got {other:?}"),
        }

        // Now send 256 KiB on stream 5 ending with END_STREAM: only conn
        // WINDOW_UPDATE should be emitted (no stream update on closed stream).
        for i in 0..16 {
            let f = DataFrame {
                stream_id: 5,
                payload: chunk.clone(),
                wire_len: chunk.len() as u32,
                end_stream: i == 15,
            }
            .serialize();
            peer_io.write_all(&f).await.unwrap();
            assert_eq!(client.read(5).await.unwrap().len(), 16 * 1024);
        }
        match read_peer_frame(&mut peer_io).await {
            Frame::WindowUpdate(w) => {
                assert_eq!(w.stream_id, 0);
                assert_eq!(w.increment_size, 256 * 1024);
            }
            other => panic!("expected conn WINDOW_UPDATE on END_STREAM, got {other:?}"),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(20), read_peer_frame(&mut peer_io))
                .await
                .is_err(),
            "must not emit stream WINDOW_UPDATE after END_STREAM"
        );
    }

    #[test]
    fn rejects_stream_zero_data_and_rst_stream() {
        let data0 = DataFrame {
            stream_id: 0,
            payload: b"hi".to_vec(),
            wire_len: 2,
            end_stream: false,
        }
        .serialize();
        assert!(matches!(
            Frame::parse(&data0),
            Err(IdeviceError::UnexpectedResponse(_))
        ));

        // RST_STREAM (type 0x03), length 4, stream_id 0, error code 0.
        let rst0 = [0x00, 0x00, 0x04, 0x03, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(matches!(
            Frame::parse(&rst0),
            Err(IdeviceError::UnexpectedResponse(_))
        ));
    }

    #[tokio::test]
    async fn rejects_window_update_overflow() {
        let (client_io, mut peer_io) = tokio::io::duplex(64 * 1024);
        let mut client = Http2Client::new(client_io).await.unwrap();
        read_magic(&mut peer_io).await;

        // Default conn send window is 65_535; adding 0x7FFF_FFFF overflows 2^31 - 1.
        let wu = WindowUpdateFrame {
            increment_size: 0x7FFF_FFFF,
            stream_id: 0,
        }
        .to_bytes();
        peer_io.write_all(&wu).await.unwrap();
        assert!(matches!(
            client.read(1).await,
            Err(IdeviceError::UnexpectedResponse(_))
        ));
        // Fatal protocol error poisons the connection for subsequent calls.
        assert!(matches!(
            client.read(1).await,
            Err(IdeviceError::Socket(io)) if io.kind() == std::io::ErrorKind::BrokenPipe
        ));
    }

    #[tokio::test]
    async fn partial_send_timeout_poisons_connection_against_subsequent_calls() {
        let (client_io, mut peer_io) = tokio::io::duplex(256 * 1024);
        let mut client = Http2Client::new(client_io).await.unwrap();
        read_magic(&mut peer_io).await;
        client.set_flow_control_timeout(Duration::from_millis(40));

        // 70_000 > default 65_535 window: 65_535 bytes are written on stream 1,
        // then waiting for WINDOW_UPDATE times out leaving a truncated message.
        let err = client.send(vec![0xaa; 70_000], 1).await.unwrap_err();
        assert!(matches!(
            err,
            IdeviceError::Socket(io) if io.kind() == std::io::ErrorKind::TimedOut
        ));

        // Every subsequent operation on the poisoned client must fail fast with BrokenPipe
        // instead of appending a new message onto the truncated stream or blocking.
        assert!(matches!(
            client.send(b"after".to_vec(), 1).await,
            Err(IdeviceError::Socket(io)) if io.kind() == std::io::ErrorKind::BrokenPipe
        ));
        assert!(matches!(
            client.read(1).await,
            Err(IdeviceError::Socket(io)) if io.kind() == std::io::ErrorKind::BrokenPipe
        ));
        assert!(matches!(
            client.read_any(&[1, 3]).await,
            Err(IdeviceError::Socket(io)) if io.kind() == std::io::ErrorKind::BrokenPipe
        ));
        assert!(matches!(
            client.open_stream(5).await,
            Err(IdeviceError::Socket(io)) if io.kind() == std::io::ErrorKind::BrokenPipe
        ));
    }

    #[tokio::test]
    async fn zero_byte_send_timeout_keeps_connection_usable_after_window_recovers() {
        let (client_io, mut peer_io) = tokio::io::duplex(256 * 1024);
        let mut client = Http2Client::new(client_io).await.unwrap();
        read_magic(&mut peer_io).await;
        client.set_flow_control_timeout(Duration::from_millis(40));

        // Exhaust the default 65_535-byte window cleanly with a complete message.
        let fill = vec![0x11u8; 65_535];
        let send_fill = tokio::spawn(async move {
            client.send(fill, 1).await.unwrap();
            client
        });
        let mut drained = 0usize;
        while drained < 65_535 {
            match read_peer_frame(&mut peer_io).await {
                Frame::Data(d) => drained += d.payload.len(),
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        let mut client = send_fill.await.unwrap();

        // Next send starts with window == 0 -> times out before sending any bytes of "hello".
        let err = client.send(b"hello".to_vec(), 1).await.unwrap_err();
        assert!(matches!(
            err,
            IdeviceError::Socket(io) if io.kind() == std::io::ErrorKind::TimedOut
        ));

        // Replenish conn + stream 1 window; because zero bytes of "hello" were transmitted,
        // the connection remains unpoisoned and the retried send succeeds cleanly.
        for stream_id in [0u32, 1u32] {
            let wu = WindowUpdateFrame {
                increment_size: 4096,
                stream_id,
            }
            .to_bytes();
            peer_io.write_all(&wu).await.unwrap();
        }
        client.send(b"hello".to_vec(), 1).await.unwrap();
        match read_peer_frame(&mut peer_io).await {
            Frame::Data(d) => {
                assert_eq!(d.stream_id, 1);
                assert_eq!(d.payload, b"hello");
            }
            other => panic!("expected Data(\"hello\"), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn cancelled_multi_frame_send_poisons_connection() {
        let (client_io, mut peer_io) = tokio::io::duplex(256 * 1024);
        let mut client = Http2Client::new(client_io).await.unwrap();
        read_magic(&mut peer_io).await;
        // Flow-control timeout is long, so the outer tokio::time::timeout drops `send`
        // while it is mid-payload awaiting WINDOW_UPDATE.
        client.set_flow_control_timeout(Duration::from_secs(30));

        let timed_out = tokio::time::timeout(
            Duration::from_millis(30),
            client.send(vec![0x22; 70_000], 1),
        )
        .await;
        assert!(
            timed_out.is_err(),
            "outer timeout must cancel send mid-payload"
        );

        assert!(matches!(
            client.send(b"after".to_vec(), 1).await,
            Err(IdeviceError::Socket(io)) if io.kind() == std::io::ErrorKind::BrokenPipe
        ));
    }

    #[tokio::test]
    async fn cancelled_pump_write_preserves_partial_frame_without_tearing() {
        use std::pin::Pin;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        #[derive(Debug)]
        struct GatedWrite {
            inner: tokio::io::DuplexStream,
            /// Allow up to `limit` bytes to pass through, then stall writes until `released` is true.
            limit: Arc<AtomicUsize>,
            written: usize,
            released: Arc<AtomicBool>,
        }

        impl AsyncRead for GatedWrite {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for GatedWrite {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                if !self.released.load(Ordering::Acquire) {
                    let cap = self.limit.load(Ordering::Acquire);
                    if self.written >= cap {
                        // Wake periodically? No, the test cancels this future then releases the gate.
                        return Poll::Pending;
                    }
                    let take = (cap - self.written).min(buf.len());
                    match Pin::new(&mut self.inner).poll_write(cx, &buf[..take]) {
                        Poll::Ready(Ok(n)) => {
                            self.written += n;
                            return Poll::Ready(Ok(n));
                        }
                        other => return other,
                    }
                }
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                if !self.released.load(Ordering::Acquire)
                    && self.written >= self.limit.load(Ordering::Acquire)
                {
                    return Poll::Pending;
                }
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (raw_client, mut peer_io) = tokio::io::duplex(64 * 1024);
        // Allow the 24-byte HTTP/2 magic + only the first 5 bytes of the 17-byte PING ACK.
        let limit = Arc::new(AtomicUsize::new(HTTP2_MAGIC.len() + 5));
        let released = Arc::new(AtomicBool::new(false));
        let gated = GatedWrite {
            inner: raw_client,
            limit: limit.clone(),
            written: 0,
            released: released.clone(),
        };

        let mut client = Http2Client::new(gated).await.unwrap();
        read_magic(&mut peer_io).await;

        // Peer sends PING + DATA("ok") on stream 1.
        let ping = PingFrame {
            data: *b"ABCDEFGH",
            ack: false,
        }
        .serialize();
        let data = DataFrame {
            stream_id: 1,
            payload: b"ok".to_vec(),
            wire_len: 2,
            end_stream: false,
        }
        .serialize();
        peer_io.write_all(&ping).await.unwrap();
        peer_io.write_all(&data).await.unwrap();

        // First `read` starts writing the 17-byte PING ACK, writes 5 bytes, stalls on byte 6, and is cancelled.
        let cancelled = tokio::time::timeout(Duration::from_millis(30), client.read(1)).await;
        assert!(
            cancelled.is_err(),
            "read must stall mid-PING-ACK and be cancelled"
        );

        // Unblock writes and call `read(1)` again: must finish the exact remaining 12 bytes of PING ACK
        // without tearing or duplicating the frame, then return DATA("ok").
        released.store(true, Ordering::Release);
        let got = client.read(1).await.unwrap();
        assert_eq!(got, b"ok");

        match read_peer_frame(&mut peer_io).await {
            Frame::Ping(p) => {
                assert!(p.ack);
                assert_eq!(&p.data, b"ABCDEFGH");
            }
            other => panic!("expected intact PING ACK after cancelled write, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn failed_end_stream_does_not_mask_subsequent_rst_stream() {
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        // Case 1: send_end_stream times out before transmitting (offset == 0, connection stays usable).
        // A peer RST_STREAM on that stream must surface as HttpStreamReset, not be swallowed as normal finish.
        {
            let (client_io, mut peer_io) = tokio::io::duplex(256 * 1024);
            let mut client = Http2Client::new(client_io).await.unwrap();
            read_magic(&mut peer_io).await;
            client.set_flow_control_timeout(Duration::from_millis(30));

            let fill = vec![0x33u8; 65_535];
            let send_fill = tokio::spawn(async move {
                client.send(fill, 1).await.unwrap();
                client
            });
            let mut drained = 0usize;
            while drained < 65_535 {
                match read_peer_frame(&mut peer_io).await {
                    Frame::Data(d) => drained += d.payload.len(),
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
            let mut client = send_fill.await.unwrap();

            let err = client
                .send_end_stream(b"tail".to_vec(), 1)
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                IdeviceError::Socket(io) if io.kind() == std::io::ErrorKind::TimedOut
            ));
            assert!(
                !client.finished_file_transfer_streams.contains(&1),
                "failed send_end_stream must not mark stream as finished"
            );

            // Peer sends RST_STREAM (type 0x03) on stream 1.
            let rst = [0x00, 0x00, 0x04, 0x03, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
            peer_io.write_all(&rst).await.unwrap();
            let rst_err = client.read(1).await.unwrap_err();
            assert!(
                matches!(
                    rst_err,
                    IdeviceError::Xpc(crate::xpc::errors::XpcError::HttpStreamReset)
                ),
                "RST_STREAM after failed send_end_stream must return HttpStreamReset, got {rst_err:?}"
            );
        }

        // Case 2: transport write fails during drain_write_buf on send_end_stream (both empty & non-empty).
        // The stream must not be inserted into finished_file_transfer_streams before drain succeeds.
        #[derive(Debug)]
        struct FailAfterMagic {
            inner: tokio::io::DuplexStream,
            written: usize,
        }
        impl AsyncRead for FailAfterMagic {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for FailAfterMagic {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                if self.written >= HTTP2_MAGIC.len() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "simulated write error during END_STREAM",
                    )));
                }
                let allow = (HTTP2_MAGIC.len() - self.written).min(buf.len());
                match Pin::new(&mut self.inner).poll_write(cx, &buf[..allow]) {
                    Poll::Ready(Ok(n)) => {
                        self.written += n;
                        Poll::Ready(Ok(n))
                    }
                    other => other,
                }
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        for payload in [Vec::new(), b"final".to_vec()] {
            let (raw_client, mut peer_io) = tokio::io::duplex(64 * 1024);
            let mut client = Http2Client::new(FailAfterMagic {
                inner: raw_client,
                written: 0,
            })
            .await
            .unwrap();
            read_magic(&mut peer_io).await;

            assert!(matches!(
                client.send_end_stream(payload, 3).await,
                Err(IdeviceError::Socket(io)) if io.kind() == std::io::ErrorKind::BrokenPipe
            ));
            assert!(
                !client.finished_file_transfer_streams.contains(&3),
                "stream must not be marked finished when drain_write_buf fails"
            );
        }

        // Case 3: successful send_end_stream DOES accept the peer's subsequent RST_STREAM as normal completion.
        {
            let (client_io, mut peer_io) = tokio::io::duplex(64 * 1024);
            let mut client = Http2Client::new(client_io).await.unwrap();
            read_magic(&mut peer_io).await;

            client.send_end_stream(b"done".to_vec(), 1).await.unwrap();
            match read_peer_frame(&mut peer_io).await {
                Frame::Data(d) => {
                    assert_eq!(d.stream_id, 1);
                    assert_eq!(d.payload, b"done");
                    assert!(d.end_stream);
                }
                other => panic!("expected DATA+END_STREAM, got {other:?}"),
            }

            let rst = [0x00, 0x00, 0x04, 0x03, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
            let next = DataFrame {
                stream_id: 3,
                payload: b"ok".to_vec(),
                wire_len: 2,
                end_stream: false,
            }
            .serialize();
            peer_io.write_all(&rst).await.unwrap();
            peer_io.write_all(&next).await.unwrap();
            assert_eq!(client.read(3).await.unwrap(), b"ok");
        }
    }

    #[tokio::test]
    async fn http2_futures_keep_read_scratch_off_stack_and_read_large_frames() {
        let (client_io, mut peer_io) = tokio::io::duplex(128 * 1024);
        let mut client = Http2Client::new(client_io).await.unwrap();
        read_magic(&mut peer_io).await;

        {
            let next_fut = client.next_frame();
            assert!(
                std::mem::size_of_val(&next_fut) < 4096,
                "next_frame() future must not embed 16 KiB stack buffer, got {} bytes",
                std::mem::size_of_val(&next_fut)
            );
        }
        {
            let read_fut = client.read(1);
            assert!(
                std::mem::size_of_val(&read_fut) < 4096,
                "read() future must not embed 16 KiB stack buffer, got {} bytes",
                std::mem::size_of_val(&read_fut)
            );
        }
        {
            let send_fut = client.send(Vec::new(), 1);
            assert!(
                std::mem::size_of_val(&send_fut) < 4096,
                "send() future must not embed 16 KiB stack buffer, got {} bytes",
                std::mem::size_of_val(&send_fut)
            );
        }

        // Functional check: reading a >16 KiB DATA frame across multiple `read_scratch` cycles succeeds.
        let payload: Vec<u8> = (0..24 * 1024usize).map(|i| (i % 251) as u8).collect();
        let frame = DataFrame {
            stream_id: 1,
            payload: payload.clone(),
            wire_len: payload.len() as u32,
            end_stream: false,
        }
        .serialize();
        peer_io.write_all(&frame).await.unwrap();
        let got = client.read(1).await.unwrap();
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn queue_data_frames_multi_frame_resets_poisoned_and_queue_open_stream_seeds_cache() {
        let (client_io, mut peer_io) = tokio::io::duplex(128 * 1024);
        let mut client = Http2Client::new(client_io).await.unwrap();
        let mut magic = [0u8; 24];
        peer_io.read_exact(&mut magic).await.unwrap();

        client.queue_open_stream(1).unwrap();
        client.queue_open_stream(3).unwrap();
        assert!(
            client.cache.contains_key(&1),
            "stream 1 cache must be seeded"
        );
        assert!(
            client.cache.contains_key(&3),
            "stream 3 cache must be seeded"
        );

        // Multi-frame payload (> 16 KiB MAX_FRAME_SIZE) queued via `queue_data_frames`
        // must clear `self.poisoned` once all frames are serialized into `write_buf`
        // so `flush()` and follow-up calls succeed.
        let payload: Vec<u8> = (0..24 * 1024usize)
            .map(|i| ((i * 13) % 251) as u8)
            .collect();
        client.queue_data_frames(&payload, 1).await.unwrap();
        assert!(
            !client.poisoned,
            "completed multi-frame queue_data_frames must not leave connection poisoned"
        );
        client
            .flush()
            .await
            .expect("flush after multi-frame queue_data_frames must succeed");

        assert!(
            matches!(read_peer_frame(&mut peer_io).await, Frame::Headers(h) if h.stream_id == 1)
        );
        assert!(
            matches!(read_peer_frame(&mut peer_io).await, Frame::Headers(h) if h.stream_id == 3)
        );
        let mut received = Vec::new();
        while received.len() < payload.len() {
            match read_peer_frame(&mut peer_io).await {
                Frame::Data(d) => {
                    assert_eq!(d.stream_id, 1);
                    assert!(!d.end_stream);
                    received.extend_from_slice(&d.payload);
                }
                other => panic!("expected DATA frame, got {other:?}"),
            }
        }
        assert_eq!(received, payload);

        // Follow-up queued frame + flush continues working cleanly.
        client.queue_data_frames(b"after", 3).await.unwrap();
        client.flush().await.unwrap();
        match read_peer_frame(&mut peer_io).await {
            Frame::Data(d) => {
                assert_eq!(d.stream_id, 3);
                assert_eq!(d.payload, b"after");
            }
            other => panic!("expected follow-up DATA frame, got {other:?}"),
        }
    }
}
