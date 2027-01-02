//! A session that wrote a request waits for the reply to begin under its own limit
//! (`SessionContext::await_reply`, D-261): no idle or read timeout and no inbound
//! rate until the first byte; the exchange deadline still runs; the first byte
//! ends the wait; calling it again starts a new wait; output still queued keeps
//! its write timeout; a FIN or reset reaches the session at once. And the
//! per-connection read and write timeouts (`set_read_timeout`,
//! `set_write_timeout`). Every driver.

mod common;

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{DRIVERS, addr, client};
use net_io::{
    AllowAll, CloseReason, ConnectionInfo, DriverKind, Input, Limits, LimitsBuilder, ListenerSpec,
    MinRate, Server, ServerBuilder, Session, SessionContext, Step, TimeoutKind,
};

/// What `big` queues: more than loopback buffers hold, so the send blocks.
const BIG: usize = 32 << 20;

/// What the session does on open, and after an interim answer.
#[derive(Clone, Copy, Default)]
struct Plan {
    within: Duration,
    exchange: Option<Duration>,
    /// After `100\n`, wait again for this long.
    again: Option<Duration>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    /// Queue `BIG` bytes after the request.
    big: bool,
}

#[derive(Default)]
struct Log {
    opened: Option<Instant>,
    /// When the first reply byte arrived, and when each read after it did.
    first: Option<Instant>,
    arrivals: Vec<Instant>,
    got: Vec<u8>,
    answered: bool,
    timeouts: Vec<TimeoutKind>,
    closed: Option<(CloseReason, Instant)>,
}

type Shared = Arc<Mutex<Log>>;

/// Writes `req\n`, then waits for `ok\n` as `plan` says.
struct Asker {
    plan: Plan,
    left: usize,
    log: Shared,
}

impl Asker {
    fn more(&mut self, cx: &mut SessionContext<'_>) -> Step {
        let chunk = [b'z'; 16 << 10];
        while self.left > 0 {
            let n = cx
                .output()
                .push_partial(&chunk[..chunk.len().min(self.left)]);
            if n == 0 {
                break;
            }
            self.left -= n;
        }
        Step::Write
    }
}

impl Session for Asker {
    fn on_open(&mut self, cx: &mut SessionContext<'_>) -> Step {
        self.log.lock().unwrap().opened = Some(Instant::now());
        assert_eq!(cx.output().push_partial(b"req\n"), 4);
        if let Some(x) = self.plan.exchange {
            cx.set_exchange_deadline(Some(cx.now() + x));
        }
        cx.await_reply(self.plan.within);
        cx.set_read_timeout(self.plan.read_timeout);
        cx.set_write_timeout(self.plan.write_timeout);
        if self.plan.big {
            self.left = BIG;
            return self.more(cx);
        }
        Step::Write
    }

    fn on_writable(&mut self, cx: &mut SessionContext<'_>) -> Step {
        if self.left > 0 {
            return self.more(cx);
        }
        Step::Read
    }

    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        let mut log = self.log.lock().unwrap();
        let now = Instant::now();
        log.first.get_or_insert(now);
        log.arrivals.push(now);
        log.got.extend_from_slice(input.bytes());
        let n = input.bytes().len();
        input.consume(n);
        if let Some(rest) = log.got.strip_prefix(b"100\n") {
            let rest = rest.to_vec();
            log.got = rest;
            if let Some(again) = self.plan.again {
                cx.await_reply(again);
            }
        }
        if log.got.ends_with(b"ok\n") {
            log.answered = true;
            return Step::Close;
        }
        Step::Read
    }

    fn on_timeout(&mut self, _cx: &mut SessionContext<'_>, which: TimeoutKind) -> Step {
        self.log.lock().unwrap().timeouts.push(which);
        Step::Close
    }

    fn on_close(&mut self, _info: &ConnectionInfo, reason: CloseReason) {
        self.log.lock().unwrap().closed = Some((reason, Instant::now()));
    }
}

fn limits() -> LimitsBuilder {
    Limits::builder()
        .tick(Duration::from_millis(10))
        .min_rate(MinRate::off())
}

/// One worker; each connection runs an `Asker` with `plan`.
fn server(driver: DriverKind, limits: Limits, plan: Plan, log: &Shared) -> Server {
    let log = log.clone();
    let server = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0"))
        .driver(driver)
        .workers(1)
        .limits(limits)
        .sessions(move |_: &ConnectionInfo| Asker {
            plan,
            left: 0,
            log: log.clone(),
        })
        .gate(AllowAll)
        .build()
        .expect("build");
    server.open_door().expect("open");
    server
}

/// Connects and reads the request.
fn asked(server: &Server) -> TcpStream {
    let mut s = client(addr(server));
    common::read_timeout(&s, Duration::from_secs(10));
    let mut req = [0u8; 4];
    s.read_exact(&mut req).expect("request");
    assert_eq!(&req, b"req\n");
    s
}

/// Waits for the close and returns its reason and how long after the open.
fn closed(log: &Shared) -> (CloseReason, Duration) {
    let until = Instant::now() + Duration::from_secs(15);
    loop {
        {
            let l = log.lock().unwrap();
            if let (Some((reason, at)), Some(opened)) = (l.closed, l.opened) {
                return (reason, at.duration_since(opened));
            }
        }
        assert!(Instant::now() < until, "never closed");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Reads until the server closes or resets (the peer of a timed-out connection).
fn drain_to_end(s: &mut TcpStream) {
    let mut buf = [0u8; 64 << 10];
    loop {
        match s.read(&mut buf) {
            Ok(0) => return,
            Ok(_) => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                panic!("the server never closed")
            }
            Err(_) => return,
        }
    }
}

// ---- 1. what the wait runs under ---------------------------------------------------

#[test]
fn test_a_reply_may_take_longer_than_the_read_and_idle_timeouts() {
    for &driver in DRIVERS {
        let log = Shared::default();
        // The inbound rate on as well: nothing is expected, so nothing is slow.
        let rate = MinRate {
            grace: Duration::from_millis(100),
            check: Duration::from_millis(50),
            ..MinRate::new(1024, Duration::from_secs(1))
        };
        let l = limits()
            .read_timeout(Duration::from_millis(200))
            .idle_timeout(Duration::from_millis(200))
            .min_rate(rate)
            .build()
            .unwrap();
        let plan = Plan {
            within: Duration::from_secs(5),
            ..Plan::default()
        };
        let server = server(driver, l, plan, &log);
        let mut s = asked(&server);
        std::thread::sleep(Duration::from_millis(900));
        s.write_all(b"ok\n").unwrap();
        let (reason, _) = closed(&log);
        let l = log.lock().unwrap();
        assert!(l.answered, "{driver:?}: {reason:?} {:?}", l.timeouts);
        assert_eq!(reason, CloseReason::SessionClosed, "{driver:?}");
    }
}

#[test]
fn test_a_reply_that_does_not_begin_in_time_closes_with_its_own_reason() {
    for &driver in DRIVERS {
        let log = Shared::default();
        // Shorter read and idle timeouts: the reply's limit is what ends it.
        let l = limits()
            .read_timeout(Duration::from_millis(100))
            .idle_timeout(Duration::from_millis(100))
            .build()
            .unwrap();
        let plan = Plan {
            within: Duration::from_millis(400),
            ..Plan::default()
        };
        let server = server(driver, l, plan, &log);
        let mut s = asked(&server);
        drain_to_end(&mut s);
        let (reason, after) = closed(&log);
        assert_eq!(reason, CloseReason::ReplyTimeout, "{driver:?}");
        assert_eq!(reason.as_str(), "reply_timeout");
        assert_eq!(
            log.lock().unwrap().timeouts,
            [TimeoutKind::Reply],
            "{driver:?}"
        );
        assert!(after >= Duration::from_millis(350), "{driver:?}: {after:?}");
        assert!(after < Duration::from_secs(5), "{driver:?}: {after:?}");
        assert_eq!(server.stats().timeouts, 1, "{driver:?}");
    }
}

#[test]
fn test_the_exchange_deadline_runs_through_the_wait() {
    for &driver in DRIVERS {
        let log = Shared::default();
        let plan = Plan {
            within: Duration::from_secs(10),
            exchange: Some(Duration::from_millis(300)),
            ..Plan::default()
        };
        let server = server(driver, limits().build().unwrap(), plan, &log);
        let mut s = asked(&server);
        drain_to_end(&mut s);
        let (reason, after) = closed(&log);
        assert_eq!(reason, CloseReason::ExchangeDeadline, "{driver:?}");
        assert_eq!(
            log.lock().unwrap().timeouts,
            [TimeoutKind::Exchange],
            "{driver:?}"
        );
        assert!(after < Duration::from_secs(5), "{driver:?}: {after:?}");
    }
}

#[test]
fn test_after_the_first_byte_the_exchange_deadline_cuts_a_trickle_the_read_timeout_allows() {
    for &driver in DRIVERS {
        let log = Shared::default();
        let l = limits()
            .read_timeout(Duration::from_millis(500))
            .build()
            .unwrap();
        let plan = Plan {
            within: Duration::from_secs(10),
            exchange: Some(Duration::from_millis(1_200)),
            ..Plan::default()
        };
        let server = server(driver, l, plan, &log);
        let mut s = asked(&server);
        // One byte every 0.2 x the read timeout: never a read timeout, with room
        // for a loaded host's late sleeps.
        let until = Instant::now() + Duration::from_secs(5);
        while Instant::now() < until && s.write_all(b"x").is_ok() {
            std::thread::sleep(Duration::from_millis(100));
        }
        let (reason, after) = closed(&log);
        // The longest silence the server saw between reads: a read timeout after a
        // gap under the limit would be net-io's fault, over it the host's.
        let gap = {
            let l = log.lock().unwrap();
            l.arrivals
                .windows(2)
                .map(|w| w[1].duration_since(w[0]))
                .max()
                .unwrap_or_default()
        };
        assert_eq!(
            reason,
            CloseReason::ExchangeDeadline,
            "{driver:?}: longest gap between reads {gap:?}"
        );
        assert!(after < Duration::from_secs(4), "{driver:?}: {after:?}");
    }
}

// ---- 2. the first byte, and waiting again -------------------------------------------

#[test]
fn test_the_first_byte_ends_the_wait_and_the_read_timeout_runs_from_it() {
    for &driver in DRIVERS {
        let log = Shared::default();
        let l = limits()
            .read_timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let plan = Plan {
            within: Duration::from_secs(10),
            ..Plan::default()
        };
        let server = server(driver, l, plan, &log);
        let mut s = asked(&server);
        std::thread::sleep(Duration::from_millis(100));
        s.write_all(b"o").unwrap();
        drain_to_end(&mut s);
        let (reason, after) = closed(&log);
        assert_eq!(reason, CloseReason::ReadTimeout, "{driver:?}");
        assert_eq!(log.lock().unwrap().got, b"o", "{driver:?}");
        assert!(after < Duration::from_secs(5), "{driver:?}: {after:?}");
    }
}

#[test]
fn test_a_session_waits_again_after_an_interim_answer() {
    for &driver in DRIVERS {
        let log = Shared::default();
        let l = limits()
            .read_timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let plan = Plan {
            within: Duration::from_secs(5),
            again: Some(Duration::from_secs(5)),
            ..Plan::default()
        };
        let server = server(driver, l, plan, &log);
        let mut s = asked(&server);
        std::thread::sleep(Duration::from_millis(100));
        s.write_all(b"100\n").unwrap();
        // Longer than the read timeout: only the second wait covers it.
        std::thread::sleep(Duration::from_millis(800));
        s.write_all(b"ok\n").unwrap();
        let (reason, _) = closed(&log);
        let l = log.lock().unwrap();
        assert!(l.answered, "{driver:?}: {reason:?} {:?}", l.timeouts);
    }
}

#[test]
fn test_a_second_wait_that_runs_out_ends_as_a_reply_timeout() {
    for &driver in DRIVERS {
        let log = Shared::default();
        let l = limits()
            .read_timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let plan = Plan {
            within: Duration::from_secs(5),
            again: Some(Duration::from_millis(300)),
            ..Plan::default()
        };
        let server = server(driver, l, plan, &log);
        let mut s = asked(&server);
        s.write_all(b"100\n").unwrap();
        drain_to_end(&mut s);
        let (reason, after) = closed(&log);
        assert_eq!(reason, CloseReason::ReplyTimeout, "{driver:?}");
        assert!(after < Duration::from_secs(3), "{driver:?}: {after:?}");
    }
}

#[test]
fn test_without_a_second_wait_the_read_timeout_follows_an_interim_answer() {
    for &driver in DRIVERS {
        let log = Shared::default();
        let l = limits()
            .read_timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let plan = Plan {
            within: Duration::from_secs(5),
            ..Plan::default()
        };
        let server = server(driver, l, plan, &log);
        let mut s = asked(&server);
        std::thread::sleep(Duration::from_millis(100));
        s.write_all(b"100\n").unwrap();
        drain_to_end(&mut s);
        let (reason, _) = closed(&log);
        assert_eq!(reason, CloseReason::ReadTimeout, "{driver:?}");
    }
}

// ---- 3. output still queued ----------------------------------------------------------

#[test]
fn test_output_still_queued_keeps_its_write_timeout() {
    for &driver in DRIVERS {
        let log = Shared::default();
        let l = limits()
            .write_timeout(Duration::from_millis(300))
            .build()
            .unwrap();
        let plan = Plan {
            within: Duration::from_secs(30),
            big: true,
            ..Plan::default()
        };
        let server = server(driver, l, plan, &log);
        // Takes the request and nothing more: the rest fills the buffers.
        let _s = asked(&server);
        let (reason, after) = closed(&log);
        assert_eq!(reason, CloseReason::WriteTimeout, "{driver:?}");
        assert!(after < Duration::from_secs(10), "{driver:?}: {after:?}");
    }
}

#[test]
fn test_a_connection_sets_its_own_write_timeout() {
    for &driver in DRIVERS {
        let log = Shared::default();
        let l = limits()
            .write_timeout(Duration::from_secs(60))
            .build()
            .unwrap();
        let plan = Plan {
            within: Duration::from_secs(60),
            write_timeout: Some(Duration::from_millis(300)),
            big: true,
            ..Plan::default()
        };
        let server = server(driver, l, plan, &log);
        let _s = asked(&server);
        let (reason, after) = closed(&log);
        assert_eq!(reason, CloseReason::WriteTimeout, "{driver:?}");
        assert!(after < Duration::from_secs(10), "{driver:?}: {after:?}");
    }
}

#[test]
fn test_the_reply_limit_counts_from_the_call_not_from_the_last_byte_sent() {
    for &driver in DRIVERS {
        let log = Shared::default();
        let plan = Plan {
            within: Duration::from_millis(1_500),
            big: true,
            ..Plan::default()
        };
        let server = server(driver, limits().build().unwrap(), plan, &log);
        let mut s = asked(&server);
        // The output takes longer than `within` to go out: the client reads it late.
        std::thread::sleep(Duration::from_millis(2_500));
        // The flush is over once the last bytes are in the server's send buffer,
        // not once they are read: where loopback buffers hold megabytes (FreeBSD),
        // the reply timeout's reset may discard the tail before the client reads it.
        let mut buf = vec![0u8; 1 << 20];
        let mut left = BIG;
        let mut reset = false;
        while left > 0 {
            match s.read(&mut buf[..left.min(1 << 20)]) {
                Ok(0) => panic!("{driver:?}: closed gracefully with {left} bytes left"),
                Ok(n) => left -= n,
                Err(e) if e.kind() == ErrorKind::ConnectionReset => {
                    reset = true;
                    break;
                }
                Err(e) => panic!("{driver:?}: the body: {e:?}"),
            }
        }
        let read = Instant::now();
        if !reset {
            drain_to_end(&mut s);
        }
        let (reason, _) = closed(&log);
        let at = log.lock().unwrap().closed.map(|(_, at)| at).unwrap();
        assert_eq!(reason, CloseReason::ReplyTimeout, "{driver:?}");
        // Already past `within` when the output was out: it ends then, not 1.5 s later.
        let late = at.saturating_duration_since(read);
        assert!(late < Duration::from_millis(750), "{driver:?}: {late:?}");
    }
}

#[test]
fn test_a_connection_sets_its_own_read_timeout() {
    for &driver in DRIVERS {
        let log = Shared::default();
        let l = limits()
            .read_timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let plan = Plan {
            within: Duration::from_secs(5),
            read_timeout: Some(Duration::from_secs(5)),
            ..Plan::default()
        };
        let server = server(driver, l, plan, &log);
        let mut s = asked(&server);
        s.write_all(b"o").unwrap();
        // Longer than the listener's read timeout, well inside the connection's.
        std::thread::sleep(Duration::from_millis(700));
        s.write_all(b"k\n").unwrap();
        let (reason, _) = closed(&log);
        let l = log.lock().unwrap();
        assert!(l.answered, "{driver:?}: {reason:?} {:?}", l.timeouts);
    }
}

// ---- 4. the peer's end ---------------------------------------------------------------

#[test]
fn test_a_fin_during_the_wait_reaches_the_session_at_once() {
    for &driver in DRIVERS {
        let log = Shared::default();
        let plan = Plan {
            within: Duration::from_secs(30),
            ..Plan::default()
        };
        let server = server(driver, limits().build().unwrap(), plan, &log);
        let s = asked(&server);
        s.shutdown(Shutdown::Write).unwrap();
        let (reason, after) = closed(&log);
        assert_eq!(reason, CloseReason::PeerClosed, "{driver:?}");
        assert!(after < Duration::from_secs(5), "{driver:?}: {after:?}");
    }
}

#[test]
fn test_a_reset_during_the_wait_reaches_the_session_at_once() {
    for &driver in DRIVERS {
        let log = Shared::default();
        let plan = Plan {
            within: Duration::from_secs(30),
            ..Plan::default()
        };
        let server = server(driver, limits().build().unwrap(), plan, &log);
        let mut c = net_io::connect(addr(&server)).expect("connect");
        let mut req = [0u8; 4];
        c.recv_exact(&mut req).expect("request");
        c.abort();
        let (reason, after) = closed(&log);
        assert_eq!(reason, CloseReason::PeerReset, "{driver:?}");
        assert!(after < Duration::from_secs(5), "{driver:?}: {after:?}");
    }
}

#[test]
fn test_a_drain_waits_for_a_connection_that_waits_for_its_reply() {
    for &driver in DRIVERS {
        let log = Shared::default();
        let l = limits()
            .idle_timeout(Duration::from_millis(100))
            .build()
            .unwrap();
        let plan = Plan {
            within: Duration::from_secs(10),
            ..Plan::default()
        };
        let server = server(driver, l, plan, &log);
        let mut s = asked(&server);
        let drainer = std::thread::spawn(move || {
            let r = server.drain(Instant::now() + Duration::from_secs(10));
            drop(server);
            r
        });
        std::thread::sleep(Duration::from_millis(400));
        s.write_all(b"ok\n").unwrap();
        let _ = drainer.join().expect("drain");
        let l = log.lock().unwrap();
        assert!(l.answered, "{driver:?}: {:?} {:?}", l.closed, l.timeouts);
    }
}

// ---- 5. a dialed upstream --------------------------------------------------------------

#[cfg(feature = "reactor")]
#[test]
fn test_a_dialed_upstream_waits_for_its_reply() {
    use std::net::{SocketAddr, TcpListener};

    let log = Shared::default();
    // A dial runs under the server's limits.
    let l = limits()
        .read_timeout(Duration::from_millis(200))
        .idle_timeout(Duration::from_millis(200))
        .max_dialed(4)
        .build()
        .unwrap();
    let plan = Plan {
        within: Duration::from_secs(5),
        ..Plan::default()
    };
    let server = server(DriverKind::Reactor, l, plan, &log);
    let up = TcpListener::bind("127.0.0.1:0").expect("bind");
    let at: SocketAddr = up.local_addr().expect("addr");
    server
        .handle()
        .dial(
            net_io::DialSpec::tcp(at),
            Asker {
                plan,
                left: 0,
                log: log.clone(),
            },
        )
        .expect("dial");
    let (mut far, _) = up.accept().expect("accept");
    common::read_timeout(&far, Duration::from_secs(10));
    let mut req = [0u8; 4];
    far.read_exact(&mut req).expect("request");
    std::thread::sleep(Duration::from_millis(700));
    far.write_all(b"ok\n").unwrap();
    let (reason, _) = closed(&log);
    let l = log.lock().unwrap();
    assert!(l.answered, "{reason:?} {:?}", l.timeouts);
}

// ---- 6. a reply that began, with no phase set ------------------------------------------
//
// The request goes out in `on_open` and the session never sets a phase: once the
// reply began, net-io must not take consumed input after that request for a finished
// exchange. Accepted connections on every driver, and a dialed one on the reactor.

/// Each case: the driver, and whether the far end is a dialed upstream.
fn cases() -> Vec<(DriverKind, bool)> {
    let mut v: Vec<(DriverKind, bool)> = DRIVERS.iter().map(|&d| (d, false)).collect();
    if cfg!(feature = "reactor") {
        v.push((DriverKind::Reactor, true));
    }
    v
}

/// The far end, once it has read the request: a client of `server`, or the upstream
/// a session on `server` dialed.
fn far_end(server: &Server, dialed: bool, plan: Plan, log: &Shared) -> TcpStream {
    if !dialed {
        return asked(server);
    }
    #[cfg(feature = "reactor")]
    {
        let up = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let at = up.local_addr().expect("addr");
        server
            .handle()
            .dial(
                net_io::DialSpec::tcp(at),
                Asker {
                    plan,
                    left: 0,
                    log: log.clone(),
                },
            )
            .expect("dial");
        let (mut far, _) = up.accept().expect("accept");
        common::read_timeout(&far, Duration::from_secs(10));
        let mut req = [0u8; 4];
        far.read_exact(&mut req).expect("request");
        assert_eq!(&req, b"req\n");
        far
    }
    #[cfg(not(feature = "reactor"))]
    {
        let _ = (plan, log);
        unreachable!("dials need the reactor")
    }
}

#[test]
fn test_a_reply_that_began_runs_under_the_read_timeout_not_the_idle_timeout() {
    for (driver, dialed) in cases() {
        let log = Shared::default();
        // A short idle timeout: a connection taken for idle would end at 100 ms.
        let l = limits()
            .idle_timeout(Duration::from_millis(100))
            .read_timeout(Duration::from_secs(30))
            .max_dialed(4)
            .build()
            .unwrap();
        let plan = Plan {
            within: Duration::from_secs(10),
            read_timeout: Some(Duration::from_millis(800)),
            ..Plan::default()
        };
        let server = server(driver, l, plan, &log);
        let mut far = far_end(&server, dialed, plan, &log);
        std::thread::sleep(Duration::from_millis(100));
        far.write_all(b"par").unwrap();
        drain_to_end(&mut far);
        let (reason, _) = closed(&log);
        let l = log.lock().unwrap();
        let (_, at) = l.closed.unwrap();
        let after = at.duration_since(l.first.expect("the first bytes"));
        let case = (driver, dialed);
        assert_eq!(reason, CloseReason::ReadTimeout, "{case:?}");
        assert_eq!(l.got, b"par", "{case:?}");
        // The connection's own read timeout (800 ms), not the idle timeout (100 ms).
        assert!(after >= Duration::from_millis(500), "{case:?}: {after:?}");
        assert!(after < Duration::from_secs(5), "{case:?}: {after:?}");
    }
}

#[test]
fn test_a_drain_in_the_middle_of_a_reply_lets_it_arrive_whole() {
    for (driver, dialed) in cases() {
        let log = Shared::default();
        let l = limits()
            .idle_timeout(Duration::from_millis(100))
            .max_dialed(4)
            .build()
            .unwrap();
        let plan = Plan {
            within: Duration::from_secs(10),
            read_timeout: Some(Duration::from_secs(10)),
            ..Plan::default()
        };
        let server = server(driver, l, plan, &log);
        let mut far = far_end(&server, dialed, plan, &log);
        far.write_all(b"o").unwrap();
        // The first byte is in before the drain begins.
        assert!(
            common::eventually(Duration::from_secs(5), || log
                .lock()
                .unwrap()
                .first
                .is_some()),
            "{driver:?} {dialed}: the first byte never arrived"
        );
        let drainer = std::thread::spawn(move || {
            let r = server.drain(Instant::now() + Duration::from_secs(10));
            drop(server);
            r
        });
        std::thread::sleep(Duration::from_millis(400));
        far.write_all(b"k\n").unwrap();
        let _ = drainer.join().expect("drain");
        let l = log.lock().unwrap();
        let case = (driver, dialed);
        assert!(
            l.answered,
            "{case:?}: {:?} {:?} {:?}",
            l.got, l.closed, l.timeouts
        );
        assert_eq!(l.got, b"ok\n", "{case:?}");
    }
}
