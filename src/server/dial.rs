//! Dialed connections (D-256): what to dial, and the session a dial brings.

use std::net::SocketAddr;
use std::time::Duration;

use crate::id::WorkerId;
use crate::session::Session;
#[cfg(feature = "reactor")]
use crate::{
    error::{CloseReason, TimeoutKind},
    info::ConnectionInfo,
    session::{Input, Output, ParkedFin, SessionContext, Step},
};

/// The connect timeout when none is set, as `TcpConnection::connect`'s.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// What a dial connects to, and how: [`ServerHandle::dial`](crate::ServerHandle::dial)
/// and [`SessionContext::dial`].
///
/// Addresses only: no name is looked up on a worker. A caller that has a name
/// resolves it first, on a thread of its own, and dials an address.
///
/// ```
/// use std::time::Duration;
/// let spec = net_io::DialSpec::tcp("127.0.0.1:8080".parse().unwrap())
///     .timeout(Duration::from_secs(2))
///     .idle(Duration::from_secs(30));
/// # let _ = spec;
/// ```
#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialSpec {
    pub(crate) addr: SocketAddr,
    pub(crate) worker: Option<WorkerId>,
    pub(crate) timeout: Duration,
    pub(crate) idle: Option<Duration>,
}

impl DialSpec {
    /// A TCP connection to `addr`.
    pub fn tcp(addr: SocketAddr) -> DialSpec {
        DialSpec {
            addr,
            worker: None,
            timeout: DEFAULT_TIMEOUT,
            idle: None,
        }
    }

    /// The reactor worker that runs the connection. Without it,
    /// `SessionContext::dial` uses the caller's own worker (both ends on one
    /// thread: no lock between them, and a post from one to the other wakes
    /// nothing) and `ServerHandle::dial` the least loaded worker.
    ///
    /// If the worker's inbox is full, the dial is refused with `Busy`; it never
    /// goes to another worker.
    pub fn worker(mut self, worker: WorkerId) -> DialSpec {
        self.worker = Some(worker);
        self
    }

    /// How long the connect may take, on the worker's timer wheel (no thread
    /// waits). Default 10 seconds. When it passes, the connection closes with
    /// `CloseReason::DialFailed(OsErrorClass::TimedOut)`. Zero is refused by
    /// `dial` with `InvalidConfig { field: "timeout", reason: Zero }`.
    pub fn timeout(mut self, timeout: Duration) -> DialSpec {
        self.timeout = timeout;
        self
    }

    /// The connection's idle timeout once connected, in place of the server's
    /// `idle_timeout`. A pool closes its upstream connections before the
    /// upstream's own keep-alive timeout does, or races the upstream's close;
    /// the caller knows the upstream, the server's limits do not. Zero is
    /// refused by `dial` with `InvalidConfig { field: "idle", reason: Zero }`.
    pub fn idle(mut self, idle: Duration) -> DialSpec {
        self.idle = Some(idle);
        self
    }
}

/// A dial on its way to a worker: the spec and the caller's session, in one
/// allocation (`Box<Dialed<dyn Session>>`). Without the reactor nothing reads
/// it: every dial is refused before it reaches a worker.
#[cfg_attr(not(feature = "reactor"), allow(dead_code))]
pub(crate) struct Dialed<S: ?Sized> {
    pub(crate) addr: SocketAddr,
    pub(crate) timeout: Duration,
    pub(crate) idle: Option<Duration>,
    pub(crate) session: S,
}

/// The boxed form every dial takes once its session's type is erased.
pub(crate) type DialBox = Box<Dialed<dyn Session>>;

/// Boxes `session` with the parts of `spec` a worker needs.
pub(crate) fn boxed(spec: &DialSpec, session: impl Session) -> DialBox {
    Box::new(Dialed {
        addr: spec.addr,
        timeout: spec.timeout,
        idle: spec.idle,
        session,
    })
}

/// The session a connection holds: the factory's, or the one its dial brought.
/// One branch per call; a server that never dials only ever takes the first arm.
#[cfg(feature = "reactor")]
pub(crate) enum Held<S> {
    Own(S),
    Dialed(DialBox),
}

#[cfg(feature = "reactor")]
macro_rules! each {
    ($self:ident, $s:ident => $e:expr) => {
        match $self {
            Held::Own($s) => $e,
            Held::Dialed(d) => {
                let $s = &mut d.session;
                $e
            }
        }
    };
}

#[cfg(feature = "reactor")]
impl<S: Session> Session for Held<S> {
    #[inline]
    fn on_open(&mut self, cx: &mut SessionContext<'_>) -> Step {
        each!(self, s => s.on_open(cx))
    }

    #[inline]
    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        each!(self, s => s.on_data(cx, input))
    }

    #[inline]
    fn on_writable(&mut self, cx: &mut SessionContext<'_>) -> Step {
        each!(self, s => s.on_writable(cx))
    }

    #[inline]
    fn on_wake(&mut self, cx: &mut SessionContext<'_>, token: u32, value: u64) -> Step {
        each!(self, s => s.on_wake(cx, token, value))
    }

    #[inline]
    fn on_timeout(&mut self, cx: &mut SessionContext<'_>, which: TimeoutKind) -> Step {
        each!(self, s => s.on_timeout(cx, which))
    }

    #[inline]
    fn on_drain(&mut self, cx: &mut SessionContext<'_>) -> Step {
        each!(self, s => s.on_drain(cx))
    }

    #[inline]
    fn on_peer_closed(&mut self, cx: &mut SessionContext<'_>) -> Step {
        each!(self, s => s.on_peer_closed(cx))
    }

    #[inline]
    fn on_peer_closed_while_parked(&mut self, cx: &mut SessionContext<'_>) -> ParkedFin {
        each!(self, s => s.on_peer_closed_while_parked(cx))
    }

    #[inline]
    fn on_denied(&mut self, code: u16, output: &mut Output) {
        each!(self, s => s.on_denied(code, output))
    }

    #[inline]
    fn on_close(&mut self, info: &ConnectionInfo, reason: CloseReason) {
        each!(self, s => s.on_close(info, reason))
    }
}

/// Starts a dial for `SessionContext::dial`: set by the reactor, absent on the
/// blocking driver and on standalone connections.
pub(crate) trait Dialer {
    fn dial(
        &self,
        spec: &DialSpec,
        session: DialBox,
    ) -> Result<crate::id::ConnectionId, crate::error::NetError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dial_spec_defaults_and_setters() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let spec = DialSpec::tcp(addr);
        assert_eq!(spec.timeout, Duration::from_secs(10));
        assert_eq!((spec.worker, spec.idle), (None, None));
        let spec = spec
            .worker(WorkerId(2))
            .timeout(Duration::from_millis(50))
            .idle(Duration::from_secs(4));
        assert_eq!(spec.worker, Some(WorkerId(2)));
        assert_eq!(spec.timeout, Duration::from_millis(50));
        assert_eq!(spec.idle, Some(Duration::from_secs(4)));
    }
}
