//! Lifetime of all off-tunnel TCP connections for a single network attachment.
use std::{
    net::{Shutdown, TcpStream},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use crate::IdeviceError;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Status {
    #[default]
    Open,
    Disconnected,
    IdentityFailed,
}

impl Status {
    fn check(self) -> Result<(), IdeviceError> {
        match self {
            Self::Open => Ok(()),
            Self::Disconnected => Err(IdeviceError::DeviceNotFound),
            Self::IdentityFailed => Err(IdeviceError::DeviceIdentityVerification),
        }
    }
}

#[derive(Debug, Default)]
struct State {
    status: Status,
    retry_after: Option<Instant>,
    sockets: Vec<Weak<TcpStream>>,
}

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

    pub fn disconnect(&self) {
        self.close(Status::Disconnected);
    }

    /// A pre-TLS refusal has no authenticated identity. Rate-limit new dials of
    /// this attachment without closing its authenticated sibling connections.
    pub(crate) fn defer_retry(&self) {
        self.0.lock().unwrap().retry_after = Some(Instant::now() + Duration::from_secs(30));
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

    #[cfg(feature = "usbmuxd")]
    pub(crate) async fn connect(
        &self,
        address: std::net::SocketAddr,
    ) -> Result<Box<dyn crate::ReadWrite>, IdeviceError> {
        self.0.lock().unwrap().check()?;
        let socket = tokio::net::TcpStream::connect(address).await?;
        socket.set_nodelay(true)?;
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

#[cfg(feature = "usbmuxd")]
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

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }
}
