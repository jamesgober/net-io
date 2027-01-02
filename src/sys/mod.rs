//! The only place in the crate that may use `unsafe`: calls into the operating
//! system that `std` does not expose.
//!
//! Every function here is safe to call and takes owned or borrowed handles; no
//! raw pointer or raw descriptor leaves this module. Every OS function,
//! constant, and struct declared below is listed in `dev/SYS-SURFACE.md`, and
//! the declarations are cross-checked against `libc` and `windows-sys`
//! (dev-dependencies only) by the `layout` tests in each platform module.
//!
//! Most socket work goes through `std` itself (creation of accepted sockets,
//! reads, writes, read timeouts, shutdown); this layer adds options that must
//! be set before `bind`, linger and keepalive tuning, waits on several sockets,
//! non-blocking sends on Unix, handle inheritance on Windows, and the
//! descriptor limit.

#![allow(unsafe_code)]

#[cfg(not(any(
    all(
        any(target_os = "linux", target_os = "macos", target_os = "freebsd"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(windows, any(target_arch = "x86_64", target_arch = "aarch64")),
)))]
compile_error!(
    "net-io declares its OS surface for x86_64 and aarch64 on Linux, macOS, FreeBSD, and \
     Windows; the std-only fallback for other targets arrives in 0.6"
);

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::*;

#[cfg(all(feature = "reactor", unix))]
mod poll;
#[cfg(all(feature = "reactor", unix))]
pub(crate) use poll::{PollEvent, Registered, WAKE_KEY};

#[cfg(all(feature = "reactor", target_os = "linux"))]
mod epoll;
#[cfg(all(feature = "reactor", target_os = "linux"))]
pub(crate) use epoll::{PollWaker, Poller, WriteArm};

#[cfg(all(feature = "reactor", any(target_os = "macos", target_os = "freebsd")))]
mod kqueue;
#[cfg(all(feature = "reactor", any(target_os = "macos", target_os = "freebsd")))]
pub(crate) use kqueue::{PollWaker, Poller, WriteArm};

#[cfg(all(feature = "reactor", windows))]
mod iocp;
#[cfg(all(feature = "reactor", windows))]
pub(crate) use iocp::{
    Associated, Finished, InFlight, OpKind, PollWaker, Port, Started, is_aborted,
};

#[cfg(all(windows, feature = "local"))]
mod pipe;
#[cfg(all(windows, feature = "local"))]
pub(crate) use pipe::{
    Descriptor, PipeParams, PipeServer, PipeStream, current_user_sid, is_name_taken, is_no_pipe,
    owner_sddl, pipe_connect, process_user_and_start,
};

mod kill;

mod kick;
pub(crate) use kick::{Kick, Refused as KickRefused, os as kick_os};

use std::io::{self, IoSlice, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

/// A connected stream socket: TCP, or a Unix domain socket (feature `local`).
#[derive(Debug)]
pub(crate) enum Stream {
    Tcp(TcpStream),
    #[cfg(all(unix, feature = "local"))]
    Unix(std::os::unix::net::UnixStream),
    #[cfg(all(windows, feature = "local"))]
    Pipe(PipeStream),
}

impl Stream {
    pub(crate) fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(s) => (&mut &*s).read(buf),
            #[cfg(all(unix, feature = "local"))]
            Stream::Unix(s) => (&mut &*s).read(buf),
            #[cfg(all(windows, feature = "local"))]
            Stream::Pipe(p) => p.read(buf),
        }
    }

    #[cfg_attr(unix, allow(dead_code))]
    pub(crate) fn write(&self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(s) => (&mut &*s).write(buf),
            #[cfg(all(unix, feature = "local"))]
            Stream::Unix(s) => (&mut &*s).write(buf),
            #[cfg(all(windows, feature = "local"))]
            Stream::Pipe(p) => p.write(buf),
        }
    }

    #[cfg_attr(unix, allow(dead_code))]
    pub(crate) fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        match self {
            Stream::Tcp(s) => (&mut &*s).write_vectored(bufs),
            #[cfg(all(unix, feature = "local"))]
            Stream::Unix(s) => (&mut &*s).write_vectored(bufs),
            #[cfg(all(windows, feature = "local"))]
            Stream::Pipe(p) => p.write_vectored(bufs),
        }
    }

    #[cfg_attr(windows, allow(dead_code))]
    pub(crate) fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Stream::Tcp(s) => s.set_read_timeout(timeout),
            #[cfg(all(unix, feature = "local"))]
            Stream::Unix(s) => s.set_read_timeout(timeout),
            #[cfg(all(windows, feature = "local"))]
            Stream::Pipe(_) => Ok(()),
        }
    }

    pub(crate) fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        match self {
            Stream::Tcp(s) => s.shutdown(how),
            #[cfg(all(unix, feature = "local"))]
            Stream::Unix(s) => s.shutdown(how),
            // No half-close: the peer sees the end of stream at the close.
            #[cfg(all(windows, feature = "local"))]
            Stream::Pipe(_) => Ok(()),
        }
    }

    pub(crate) fn set_nonblocking(&self, on: bool) -> io::Result<()> {
        match self {
            Stream::Tcp(s) => s.set_nonblocking(on),
            #[cfg(all(unix, feature = "local"))]
            Stream::Unix(s) => s.set_nonblocking(on),
            #[cfg(all(windows, feature = "local"))]
            Stream::Pipe(_) => Ok(()),
        }
    }

    /// The owned Unix stream, when this is one.
    #[cfg(all(unix, feature = "local"))]
    pub(crate) fn into_unix(self) -> Option<std::os::unix::net::UnixStream> {
        match self {
            Stream::Unix(s) => Some(s),
            Stream::Tcp(_) => None,
        }
    }

    /// The owned TCP stream, when this is one.
    pub(crate) fn into_tcp(self) -> Option<TcpStream> {
        match self {
            Stream::Tcp(s) => Some(s),
            #[cfg(all(unix, feature = "local"))]
            Stream::Unix(_) => None,
            #[cfg(all(windows, feature = "local"))]
            Stream::Pipe(_) => None,
        }
    }

    /// The TCP stream, when this is one.
    pub(crate) fn tcp(&self) -> Option<&TcpStream> {
        match self {
            Stream::Tcp(s) => Some(s),
            #[cfg(all(unix, feature = "local"))]
            Stream::Unix(_) => None,
            #[cfg(all(windows, feature = "local"))]
            Stream::Pipe(_) => None,
        }
    }

    /// How many bytes wait to be read, without reading them.
    pub(crate) fn bytes_waiting(&self) -> io::Result<usize> {
        bytes_waiting(self)
    }

    /// Bytes waiting, without consuming them (TCP only).
    pub(crate) fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.peek(buf),
            #[cfg(all(unix, feature = "local"))]
            Stream::Unix(_) => Err(io::Error::from(io::ErrorKind::Unsupported)),
            #[cfg(all(windows, feature = "local"))]
            Stream::Pipe(_) => Err(io::Error::from(io::ErrorKind::Unsupported)),
        }
    }

    /// Waits until this stream is ready for `interest`, `wake` fires, or `timeout`
    /// passes.
    pub(crate) fn wait(
        &self,
        interest: Interest,
        wake: Option<&Wake>,
        timeout: Option<Duration>,
    ) -> io::Result<Ready> {
        #[cfg(all(windows, feature = "local"))]
        if let Stream::Pipe(p) = self {
            return p.wait(interest, wake, timeout);
        }
        wait(self.sock(), interest, wake, timeout)
    }

    /// What the peer did, from a one-byte peek that never waits and reads nothing.
    pub(crate) fn peer_state(&self) -> PeerState {
        match peek_one(self) {
            Ok(0) => PeerState::Fin,
            Ok(_) => PeerState::Bytes,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => PeerState::Quiet,
            Err(e) if e.kind() == io::ErrorKind::Unsupported => PeerState::Unknown,
            Err(e) => PeerState::Failed(e),
        }
    }

    /// The connection's pending failure (`SO_ERROR`), cleared by reading it: a reset
    /// queued behind bytes not read yet.
    pub(crate) fn take_failure(&self) -> Option<io::Error> {
        #[cfg(all(windows, feature = "local"))]
        if let Stream::Pipe(_) = self {
            return None;
        }
        take_error(self.sock()).ok().flatten()
    }

    /// A reset instead of a FIN at close.
    pub(crate) fn set_abortive(&self) {
        #[cfg(all(windows, feature = "local"))]
        if let Stream::Pipe(p) = self {
            return p.set_abortive();
        }
        let _ = set_linger(self.sock(), Some(Duration::ZERO));
    }

    /// Whether a shutdown of the write side reaches the peer before the close. Where
    /// it does not, a linger would only wait for a peer that waits for us.
    pub(crate) fn half_closes(&self) -> bool {
        #[cfg(all(windows, feature = "local"))]
        if let Stream::Pipe(_) = self {
            return false;
        }
        true
    }

    /// The pipe's raw handle, when this is a pipe.
    #[cfg(all(windows, feature = "local", feature = "reactor"))]
    pub(crate) fn pipe_handle(&self) -> Option<std::os::windows::io::RawHandle> {
        match self {
            Stream::Pipe(p) => Some(p.raw()),
            _ => None,
        }
    }
}

#[cfg(unix)]
impl std::os::fd::AsFd for Stream {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        match self {
            Stream::Tcp(s) => s.as_fd(),
            #[cfg(feature = "local")]
            Stream::Unix(s) => s.as_fd(),
        }
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsSocket for Stream {
    fn as_socket(&self) -> std::os::windows::io::BorrowedSocket<'_> {
        match self {
            Stream::Tcp(s) => s.as_socket(),
            #[cfg(feature = "local")]
            Stream::Pipe(p) => p.as_sock(),
        }
    }
}
#[cfg(feature = "reactor")]
pub(crate) use kill::KillSink;
pub(crate) use kill::{KillSlot, SlotLease};

#[cfg(any(test, net_io_shim))]
pub(crate) mod shim;

/// One received datagram as the control messages describe it.
#[cfg(feature = "udp")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Meta {
    pub len: usize,
    pub from: std::net::SocketAddr,
    pub truncated: bool,
    /// The local address it was sent to, when packet info was asked for.
    pub destination: Option<std::net::IpAddr>,
    /// Its ECN field: the low two bits of the TOS or traffic class byte.
    pub ecn: u8,
    /// The size of each datagram of a coalesced run (receive offload), the last
    /// possibly shorter; 0 for a single datagram.
    pub segment: usize,
}

/// What a wait is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Interest {
    /// Bytes to read (or end of stream, or an error).
    Read,
    /// Room to write (or an error).
    Write,
    /// The peer's FIN or a failure, not bytes alone, where the OS can tell
    /// ([`HANGUP_WAIT`]); elsewhere the same as `Read`.
    Hangup,
}

/// Whether a wait for [`Interest::Hangup`] ignores bytes and still sees a FIN queued
/// behind them (Linux `POLLRDHUP`).
pub(crate) const HANGUP_WAIT: bool = cfg!(target_os = "linux");

/// What a one-byte peek found on a stream; nothing is read.
#[derive(Debug)]
pub(crate) enum PeerState {
    /// Nothing queued; the peer is still open.
    Quiet,
    /// Bytes are queued (a FIN or a reset may be behind them).
    Bytes,
    /// The peer sent FIN, with nothing queued before it.
    Fin,
    /// The connection failed (a reset).
    Failed(io::Error),
    /// This kind of stream cannot be peeked (a Windows named pipe).
    Unknown,
}

/// How a wait ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ready {
    /// The socket is ready for the interest (or has an error to report).
    Socket,
    /// The wake channel fired.
    Woken,
    /// The timeout passed.
    TimedOut,
}

/// What a listening socket handed to this process is (inheritance, hand-off,
/// adoption).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SockKind {
    /// A TCP listener bound to this address.
    Tcp(std::net::SocketAddr),
    /// A Unix stream listener bound to this path: empty when unnamed; a Linux
    /// abstract name keeps its leading NUL.
    #[cfg(unix)]
    Unix(Vec<u8>),
}

/// Why a socket handed to this process cannot be a listener.
#[derive(Debug)]
#[cfg_attr(windows, allow(dead_code))]
pub(crate) enum KindError {
    /// Not a socket (or not an open descriptor).
    NotASocket,
    /// A socket, but not listening.
    NotListening,
    /// Not a stream socket of a family net-io serves.
    WrongKind,
    /// An OS call failed.
    Os(io::Error),
}

/// How an `accept` failure is handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AcceptFailure {
    /// Only this connection failed; count it and keep accepting.
    PerConnection,
    /// Out of descriptors: run the reserve-descriptor routine and back off.
    /// (Windows reports exhaustion as pressure: handles do not come from a small table.)
    #[cfg_attr(windows, allow(dead_code))]
    Descriptors,
    /// Out of buffers or memory: back off.
    Pressure,
    /// The listener itself is broken: close it.
    ListenerFailed,
}

/// The kind of a bind or connect failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AddrFailure {
    InUse,
    NotAvailable,
    Permission,
    Refused,
    HostUnreachable,
    NetworkUnreachable,
    TimedOut,
    Other,
}

/// Converts a timeout to the millisecond argument of `poll` / `WSAPoll`
/// (rounded up, so a wait never ends early; `-1` for no timeout).
pub(crate) fn poll_millis(timeout: Option<Duration>) -> i32 {
    match timeout {
        None => -1,
        Some(d) => {
            let ms = d
                .as_millis()
                .saturating_add(u128::from(d.subsec_nanos() % 1_000_000 != 0));
            i32::try_from(ms).unwrap_or(i32::MAX)
        }
    }
}

/// Retries an operation that failed with `EINTR`.
pub(crate) fn retry_interrupted<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match op() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_poll_millis_rounds_up_and_caps() {
        assert_eq!(poll_millis(None), -1);
        assert_eq!(poll_millis(Some(Duration::from_millis(5))), 5);
        assert_eq!(poll_millis(Some(Duration::from_micros(1))), 1);
        assert_eq!(poll_millis(Some(Duration::from_secs(u64::MAX))), i32::MAX);
        assert_eq!(poll_millis(Some(Duration::ZERO)), 0);
    }

    #[test]
    fn test_retry_interrupted_retries_then_returns() {
        let mut n = 0;
        let r = retry_interrupted(|| {
            n += 1;
            if n < 3 {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            } else {
                Ok(n)
            }
        });
        assert_eq!(r.unwrap(), 3);
    }
}
