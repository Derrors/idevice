//! Lifetime of all off-tunnel TCP connections for a single network attachment.
use std::{
    net::{Shutdown, TcpStream},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

#[cfg(any(feature = "usbmuxd", feature = "tcp"))]
use crate::IdeviceError;
use crate::time::Instant;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Status {
    #[default]
    Open,
    Disconnected,
    IdentityFailed,
}

#[cfg(any(feature = "usbmuxd", feature = "tcp"))]
impl Status {
    fn check(self) -> Result<(), IdeviceError> {
        match self {
            Self::Open => Ok(()),
            Self::Disconnected => Err(IdeviceError::DeviceNotFound),
            Self::IdentityFailed => Err(IdeviceError::DeviceIdentityVerification),
        }
    }
}

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_RETRY_BACKOFF: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct State {
    status: Status,
    authenticated: bool,
    retry_after: Option<Instant>,
    connect_timeout: Duration,
    retry_backoff: Duration,
    sockets: Vec<Weak<TcpStream>>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            status: Status::Open,
            authenticated: false,
            retry_after: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            retry_backoff: DEFAULT_RETRY_BACKOFF,
            sockets: Vec::new(),
        }
    }
}

#[cfg(any(feature = "usbmuxd", feature = "tcp"))]
impl State {
    fn check(&self) -> Result<(), IdeviceError> {
        self.status.check()?;
        if self.retry_after.is_some_and(|next| Instant::now() < next) {
            return Err(IdeviceError::Socket(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "wireless endpoint refused TLS; retry later",
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub struct NetworkSession(Arc<Mutex<State>>);

impl NetworkSession {
    pub fn identity_failed(&self) -> bool {
        self.0.lock().unwrap().status == Status::IdentityFailed
    }

    /// Override the TCP connect timeout used for off-tunnel network dials
    /// (default: 10 seconds).
    pub fn set_connect_timeout(&self, timeout: Duration) {
        self.0.lock().unwrap().connect_timeout = timeout;
    }

    /// Override the backoff window applied after a pre-TLS refusal on an
    /// unauthenticated network attachment (default: 30 seconds).
    pub fn set_retry_backoff(&self, backoff: Duration) {
        self.0.lock().unwrap().retry_backoff = backoff;
    }

    pub fn disconnect(&self) {
        self.close(Status::Disconnected);
    }

    /// Record that at least one connection on this attachment completed paired
    /// TLS authentication.
    pub(crate) fn mark_authenticated(&self) {
        let mut state = self.0.lock().unwrap();
        state.authenticated = true;
        state.retry_after = None;
    }

    /// A pre-TLS refusal has no authenticated identity. Rate-limit new dials of
    /// an unauthenticated attachment without locking out an already-authenticated
    /// session due to a transient error on an ephemeral service port.
    pub(crate) fn defer_retry(&self) {
        let mut state = self.0.lock().unwrap();
        if !state.authenticated {
            let backoff = state.retry_backoff;
            state.retry_after = Some(Instant::now() + backoff);
        }
    }

    #[cfg(test)]
    pub(crate) fn is_retry_deferred(&self) -> bool {
        self.0
            .lock()
            .unwrap()
            .retry_after
            .is_some_and(|next| Instant::now() < next)
    }

    pub(crate) fn reject_identity(&self) {
        self.close(Status::IdentityFailed);
    }

    fn close(&self, status: Status) {
        let mut state = self.0.lock().unwrap();
        if state.status == Status::Open {
            state.status = status;
            for socket in state.sockets.drain(..).filter_map(|s| s.upgrade()) {
                let _ = socket.shutdown(Shutdown::Both);
            }
        }
    }

    #[cfg(any(feature = "usbmuxd", feature = "tcp"))]
    pub(crate) async fn connect(
        &self,
        address: std::net::SocketAddr,
    ) -> Result<Box<dyn crate::ReadWrite>, IdeviceError> {
        let connect_timeout = {
            let state = self.0.lock().unwrap();
            state.check()?;
            state.connect_timeout
        };
        let socket = crate::time::timeout(connect_timeout, tokio::net::TcpStream::connect(address))
            .await
            .map_err(|_| {
                IdeviceError::Socket(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("TCP connect to {address} timed out after {connect_timeout:?}"),
                ))
            })??;
        socket.set_nodelay(true)?;
        configure_tcp_liveness(&socket);
        let socket = socket.into_std()?;
        let shutdown_handle = Arc::new(socket.try_clone()?);
        let stream = tokio::net::TcpStream::from_std(socket)?;

        // Close may have run during connect. Register before exposing any I/O.
        let mut state = self.0.lock().unwrap();
        state.check()?;
        state.sockets.retain(|s| s.strong_count() != 0);
        state.sockets.push(Arc::downgrade(&shutdown_handle));
        Ok(Box::new(io::TrackedSocket {
            stream,
            _shutdown_handle: shutdown_handle,
        }))
    }
}

/// Enable TCP keepalive probes (and Linux `TCP_USER_TIMEOUT`) on wireless
/// sockets so a silent peer disappearance (iPhone leaving Wi-Fi or sleeping)
/// surfaces in ~30s instead of hanging for hours on half-open sockets.
#[cfg(all(any(feature = "usbmuxd", feature = "tcp"), not(target_arch = "wasm32")))]
fn configure_tcp_liveness(socket: &tokio::net::TcpStream) {
    let keepalive = socket2::TcpKeepalive::new().with_time(Duration::from_secs(15));
    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "windows",
    ))]
    let keepalive = keepalive
        .with_interval(Duration::from_secs(5))
        .with_retries(3);

    let sock_ref = socket2::SockRef::from(socket);
    let _ = sock_ref.set_tcp_keepalive(&keepalive);
    #[cfg(any(
        target_os = "android",
        target_os = "cygwin",
        target_os = "fuchsia",
        target_os = "linux",
    ))]
    let _ = sock_ref.set_tcp_user_timeout(Some(Duration::from_secs(30)));
}

#[cfg(all(any(feature = "usbmuxd", feature = "tcp"), target_arch = "wasm32"))]
fn configure_tcp_liveness(_socket: &tokio::net::TcpStream) {}

#[cfg(any(feature = "usbmuxd", feature = "tcp"))]
mod io {
    use std::{
        io,
        pin::Pin,
        sync::Arc,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    // The shutdown handle follows the socket through TLS, CDTunnel, and any
    // extracted service streams. Dropping the stream closes both descriptors.
    #[derive(Debug)]
    pub(super) struct TrackedSocket {
        pub(super) stream: tokio::net::TcpStream,
        pub(super) _shutdown_handle: Arc<std::net::TcpStream>,
    }

    impl AsyncRead for TrackedSocket {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for TrackedSocket {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.stream).poll_write(cx, buf)
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
        }

        fn is_write_vectored(&self) -> bool {
            self.stream.is_write_vectored()
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defer_retry_only_applies_before_authentication() {
        let session = NetworkSession::default();
        assert!(!session.is_retry_deferred());

        session.defer_retry();
        assert!(session.is_retry_deferred());

        session.mark_authenticated();
        assert!(!session.is_retry_deferred());

        // Once authenticated, transient defer_retry calls must not freeze the session.
        session.defer_retry();
        assert!(!session.is_retry_deferred());

        // Identity failure still revokes an authenticated session immediately.
        session.reject_identity();
        assert!(session.identity_failed());
    }

    #[test]
    fn retry_backoff_is_configurable() {
        let session = NetworkSession::default();
        session.set_retry_backoff(Duration::ZERO);
        session.defer_retry();
        assert!(!session.is_retry_deferred());
    }
}
