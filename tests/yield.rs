//! `Step::Yield` gives the worker back between turns (D-251).
//!
//! The session's role comes from the first line a client sends:
//! - `y`: yields until the test says stop, counting its turns;
//! - `e...`: echoes each line;
//! - `p`: parks until a post, then answers `w`;
//! - `t<ms>`: parks for that long, then answers `t`;
//! - `q<ms>`: yields for that long sending nothing, then answers `done`;
//! - `f`: yields for ever, pushing 16 KiB each turn;
//! - `x<ms>`: sets the exchange deadline that far ahead and yields for ever;
//! - `z`: yields for ever with no deadline, counting its turns.

mod common;

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{DRIVERS, addr, eventually};
use net_io::{
    CloseReason, Completer, ConnectionId, ConnectionInfo, DriverKind, Input, KillReason, Limits,
    ListenerSpec, MinRate, Server, ServerBuilder, Session, SessionContext, Step, TimeoutKind,
};

const WAIT: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Shared {
    /// Turns taken by all yielders, in order.
    seq: AtomicU64,
    /// Yielders that took their first turn.
    started: AtomicU64,
    /// Gaps are measured for turns whose previous turn came at or after this.
    steady_from: AtomicU64,
    gap_min: AtomicU64,
    gap_max: AtomicU64,
    stop: AtomicBool,
    parked: Mutex<Option<(Completer, ConnectionId)>>,
    /// The connection yielding for ever with no deadline (`z`).
    endless: Mutex<Option<ConnectionId>>,
    closed: Mutex<Vec<&'static str>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Unknown,
    Yielder,
    Echo,
    Parked,
    Quiet(Instant),
    Flood,
    Endless,
    Unbounded,
    Done,
}

struct Mixed {
    shared: Arc<Shared>,
    role: Role,
    last: u64,
}

impl Mixed {
    fn turn(&mut self) {
        let seq = self.shared.seq.fetch_add(1, Ordering::Relaxed) + 1;
        if self.last == 0 {
            self.shared.started.fetch_add(1, Ordering::Relaxed);
        } else if self.last >= self.shared.steady_from.load(Ordering::Relaxed) {
            let gap = seq - self.last;
            self.shared.gap_min.fetch_min(gap, Ordering::Relaxed);
            self.shared.gap_max.fetch_max(gap, Ordering::Relaxed);
        }
        self.last = seq;
    }
}

fn millis(line: &[u8]) -> Duration {
    let text = std::str::from_utf8(&line[1..]).expect("utf8");
    Duration::from_millis(text.parse().expect("millis"))
}

impl Session for Mixed {
    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        let Some(end) = input.bytes().iter().position(|&b| b == b'\n') else {
            return Step::Read;
        };
        let line = input.bytes()[..end].to_vec();
        input.consume(end + 1);
        match (self.role, line.first()) {
            (Role::Echo, _) | (Role::Unknown, Some(b'e')) => {
                self.role = Role::Echo;
                cx.output().push(&line).expect("push");
                cx.output().push(b"\n").expect("push");
                Step::Write
            }
            (Role::Unknown, Some(b'y')) => {
                self.role = Role::Yielder;
                Step::Yield
            }
            (_, Some(b'p')) => {
                self.role = Role::Parked;
                *self.shared.parked.lock().expect("parked") = Some((cx.completer(), cx.info().id));
                Step::Park { until: None }
            }
            (_, Some(b't')) => Step::Park {
                until: Some(Instant::now() + millis(&line)),
            },
            (Role::Unknown, Some(b'q')) => {
                self.role = Role::Quiet(Instant::now() + millis(&line));
                Step::Yield
            }
            (Role::Unknown, Some(b'f')) => {
                self.role = Role::Flood;
                Step::Yield
            }
            (Role::Unknown, Some(b'x')) => {
                self.role = Role::Endless;
                cx.set_exchange_deadline(Some(Instant::now() + millis(&line)));
                Step::Yield
            }
            (Role::Unknown, Some(b'z')) => {
                self.role = Role::Unbounded;
                *self.shared.endless.lock().expect("endless") = Some(cx.info().id);
                Step::Yield
            }
            _ => Step::Close,
        }
    }

    fn on_writable(&mut self, cx: &mut SessionContext<'_>) -> Step {
        match self.role {
            Role::Yielder => {
                if self.shared.stop.load(Ordering::Relaxed) {
                    self.role = Role::Done;
                    return Step::Read;
                }
                self.turn();
                Step::Yield
            }
            Role::Quiet(until) => {
                if Instant::now() < until {
                    return Step::Yield;
                }
                self.role = Role::Done;
                cx.output().push(b"done\n").expect("push");
                Step::Write
            }
            Role::Flood => {
                let _ = cx.output().push(&[b'f'; 16 << 10]);
                Step::Yield
            }
            Role::Endless => Step::Yield,
            Role::Unbounded => {
                self.turn();
                Step::Yield
            }
            _ => Step::Read,
        }
    }

    fn on_wake(&mut self, cx: &mut SessionContext<'_>, _: u32, _: u64) -> Step {
        cx.output().push(b"w\n").expect("push");
        Step::Write
    }

    fn on_timeout(&mut self, cx: &mut SessionContext<'_>, kind: TimeoutKind) -> Step {
        if kind != TimeoutKind::Park || self.role == Role::Parked {
            return Step::Close;
        }
        cx.output().push(b"t\n").expect("push");
        Step::Write
    }

    fn on_close(&mut self, _: &ConnectionInfo, reason: CloseReason) {
        self.shared
            .closed
            .lock()
            .expect("closed")
            .push(reason.as_str());
    }
}

fn server(driver: DriverKind, shared: &Arc<Shared>, limits: Limits) -> Server {
    let shared = shared.clone();
    let server = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0"))
        .driver(driver)
        .workers(1)
        .limits(limits)
        .sessions(move |_: &ConnectionInfo| Mixed {
            shared: shared.clone(),
            role: Role::Unknown,
            last: 0,
        })
        .build()
        .expect("server");
    server.open_door().expect("open");
    server
}

fn connect(a: SocketAddr) -> TcpStream {
    let s = TcpStream::connect(a).expect("connect");
    s.set_nodelay(true).expect("nodelay");
    s.set_read_timeout(Some(WAIT)).expect("timeout");
    s
}

fn line(s: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match s.read(&mut b) {
            Ok(0) => return out,
            Ok(_) if b[0] == b'\n' => return out,
            Ok(_) => out.push(b[0]),
            Err(e) => panic!("read: {e}"),
        }
    }
}

#[cfg(feature = "reactor")]
/// As many yielders as the descriptor limit allows, up to `want`: each takes a
/// client and a server descriptor in this process.
fn yielders_allowed(want: u64) -> u64 {
    net_io::descriptor_limit().map_or(want, |n| want.min(n.saturating_sub(128) / 2))
}

/// 1,000 connections yield on one reactor worker. Each pass resumes every one of
/// them exactly once, in order, and an echo, a post, and a park deadline are
/// served between passes, not after the queue runs dry.
#[test]
#[cfg(feature = "reactor")]
fn test_a_thousand_yielders_share_a_worker_with_an_echo() {
    let n = yielders_allowed(1000);
    if n < 1000 {
        eprintln!("descriptor limit: {n} yielders instead of 1000");
    }
    let shared = Arc::new(Shared {
        gap_min: AtomicU64::new(u64::MAX),
        steady_from: AtomicU64::new(u64::MAX),
        ..Shared::default()
    });
    let cap = n as u32 + 16;
    let limits = Limits::builder()
        .max_connections(cap)
        .max_per_listener(cap)
        .max_per_source(cap, net_io::PrefixPolicy::DEFAULT)
        .build()
        .expect("limits");
    let s = server(DriverKind::Reactor, &shared, limits);
    let a = addr(&s);
    // The busy worker accepts only between passes, so the clients connect in
    // batches the listen queue holds: a full queue resets the next connect on
    // FreeBSD (`net.inet.tcp.syncache.rst_on_sock_fail`).
    let mut yielders = Vec::new();
    for i in 0..n {
        let mut c = connect(a);
        c.write_all(b"y\n").expect("send");
        yielders.push(c);
        if (i + 1) % 64 == 0 {
            assert!(
                eventually(WAIT, || shared.started.load(Ordering::Relaxed) > i),
                "{} of {} yielders started",
                shared.started.load(Ordering::Relaxed),
                i + 1
            );
        }
    }
    assert!(
        eventually(WAIT, || shared.started.load(Ordering::Relaxed) == n),
        "{} of {n} yielders started",
        shared.started.load(Ordering::Relaxed)
    );
    // Every yielder is on the queue: from two passes on, each turn's previous one
    // was in a full pass.
    let seq = shared.seq.load(Ordering::Relaxed);
    shared.steady_from.store(seq + 2 * n, Ordering::Relaxed);

    let mut echo = connect(a);
    let mut echo_max = Duration::ZERO;
    let begun = shared.seq.load(Ordering::Relaxed);
    let measured = Instant::now();
    for round in 0..300 {
        let msg = format!("e{round}\n");
        let t = Instant::now();
        echo.write_all(msg.as_bytes()).expect("echo send");
        assert_eq!(line(&mut echo), msg.trim_end().as_bytes());
        echo_max = echo_max.max(t.elapsed());
    }
    let turns = shared.seq.load(Ordering::Relaxed) - begun;
    let pass = measured.elapsed().as_secs_f64() / (turns as f64 / n as f64);

    let mut parked = connect(a);
    let mut post_max = Duration::ZERO;
    for _ in 0..50 {
        parked.write_all(b"p\n").expect("park send");
        let (completer, id) = loop {
            if let Some(p) = shared.parked.lock().expect("parked").take() {
                break p;
            }
            std::thread::sleep(Duration::from_micros(200));
        };
        let t = Instant::now();
        completer.post(id, 1, 0).expect("post");
        assert_eq!(line(&mut parked), b"w");
        post_max = post_max.max(t.elapsed());
    }

    let mut timed = connect(a);
    let mut late_max = Duration::ZERO;
    for _ in 0..20 {
        let t = Instant::now();
        timed.write_all(b"t20\n").expect("timer send");
        assert_eq!(line(&mut timed), b"t");
        late_max = late_max.max(t.elapsed().saturating_sub(Duration::from_millis(20)));
    }

    shared.stop.store(true, Ordering::Relaxed);
    let (lo, hi) = (
        shared.gap_min.load(Ordering::Relaxed),
        shared.gap_max.load(Ordering::Relaxed),
    );
    eprintln!(
        "{n} yielders: pass {:.2} ms; longest echo round trip {echo_max:?}, post to answer \
         {post_max:?}, park deadline late by {late_max:?}; turns between a yielder's turns \
         {lo}..={hi}",
        pass * 1000.0
    );
    assert_eq!(
        (lo, hi),
        (n, n),
        "each pass resumes every yielder exactly once"
    );
    for (what, d) in [
        ("echo", echo_max),
        ("post", post_max),
        ("park deadline", late_max),
    ] {
        assert!(d < Duration::from_secs(1), "{what} waited {d:?}");
    }
    drop(yielders);
}

/// A chain of yields that sends nothing for longer than the write timeout (and
/// than the idle and read timeouts) is not closed by any of them, on any driver.
#[test]
fn test_a_long_yield_chain_outlives_the_write_timeout() {
    for &driver in DRIVERS {
        let shared = Arc::new(Shared::default());
        let limits = Limits::builder()
            .write_timeout(Duration::from_millis(200))
            .idle_timeout(Duration::from_millis(150))
            .read_timeout(Duration::from_millis(150))
            .build()
            .expect("limits");
        let s = server(driver, &shared, limits);
        let mut c = connect(addr(&s));
        let t = Instant::now();
        c.write_all(b"q800\n").expect("send");
        assert_eq!(line(&mut c), b"done", "{driver:?}: {:?}", shared.closed);
        assert!(t.elapsed() >= Duration::from_millis(800), "{driver:?}");
        assert!(
            shared.closed.lock().expect("closed").is_empty(),
            "{driver:?}"
        );
    }
}

/// A chain whose peer stops reading is still closed by the write timeout, once
/// the socket is full and the flush waits for the peer.
#[test]
fn test_a_yield_chain_to_a_peer_that_stops_reading_times_out() {
    for &driver in DRIVERS {
        let shared = Arc::new(Shared::default());
        let limits = Limits::builder()
            .write_timeout(Duration::from_millis(300))
            .min_rate(MinRate::off())
            .build()
            .expect("limits");
        let s = server(driver, &shared, limits);
        let mut c = connect(addr(&s));
        c.write_all(b"f\n").expect("send");
        assert!(
            eventually(WAIT, || !shared.closed.lock().expect("closed").is_empty()),
            "{driver:?}: never closed"
        );
        assert_eq!(
            *shared.closed.lock().expect("closed"),
            ["write_timeout"],
            "{driver:?}"
        );
        drop(c);
    }
}

/// The exchange deadline ends a chain that never ends by itself.
#[test]
fn test_the_exchange_deadline_ends_an_endless_yield_chain() {
    for &driver in DRIVERS {
        let shared = Arc::new(Shared::default());
        let s = server(driver, &shared, Limits::builder().build().expect("limits"));
        let mut c = connect(addr(&s));
        let t = Instant::now();
        c.write_all(b"x300\n").expect("send");
        let mut b = [0u8; 16];
        match c.read(&mut b) {
            Ok(0) => {}
            Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
            other => panic!("{driver:?}: {other:?}"),
        }
        let took = t.elapsed();
        assert!(
            took >= Duration::from_millis(290) && took < Duration::from_secs(3),
            "{driver:?}: {took:?}"
        );
        assert!(eventually(WAIT, || !shared
            .closed
            .lock()
            .expect("closed")
            .is_empty()));
        assert_eq!(
            *shared.closed.lock().expect("closed"),
            ["exchange_deadline"],
            "{driver:?}"
        );
    }
}

/// Starts a `z` chain (no exchange deadline) and waits until it has taken 1,000
/// turns.
fn endless_chain(driver: DriverKind, shared: &Arc<Shared>) -> (Server, TcpStream, ConnectionId) {
    let s = server(driver, shared, Limits::builder().build().expect("limits"));
    let mut c = connect(addr(&s));
    c.write_all(b"z\n").expect("send");
    assert!(
        eventually(WAIT, || shared.seq.load(Ordering::Relaxed) >= 1_000),
        "{driver:?}: the chain never ran"
    );
    let id = shared.endless.lock().expect("endless").expect("id");
    (s, c, id)
}

/// The peer sees the connection end: FIN or reset.
fn ended(c: &mut TcpStream, driver: DriverKind) {
    let mut b = [0u8; 16];
    match c.read(&mut b) {
        Ok(0) => {}
        Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
        other => panic!("{driver:?}: {other:?}"),
    }
}

/// A kill ends a chain that never ends by itself and has no exchange deadline.
#[test]
fn test_a_kill_ends_an_endless_yield_chain() {
    for &driver in DRIVERS {
        let shared = Arc::new(Shared::default());
        let (s, mut c, id) = endless_chain(driver, &shared);
        let t = Instant::now();
        assert!(s.handle().kill(id, KillReason(9)), "{driver:?}");
        ended(&mut c, driver);
        assert!(t.elapsed() < Duration::from_secs(3), "{driver:?}");
        assert!(eventually(WAIT, || !shared
            .closed
            .lock()
            .expect("closed")
            .is_empty()));
        assert_eq!(
            *shared.closed.lock().expect("closed"),
            ["killed"],
            "{driver:?}"
        );
    }
}

/// A server stop whose drain deadline passes ends a chain that never ends by
/// itself and has no exchange deadline.
#[test]
fn test_a_drain_deadline_ends_an_endless_yield_chain() {
    for &driver in DRIVERS {
        let shared = Arc::new(Shared::default());
        let (s, mut c, _) = endless_chain(driver, &shared);
        let t = Instant::now();
        let report = s.shutdown(Instant::now() + Duration::from_millis(300));
        let took = t.elapsed();
        assert_eq!((report.graceful, report.killed), (0, 1), "{driver:?}");
        assert!(
            took >= Duration::from_millis(290) && took < Duration::from_secs(3),
            "{driver:?}: {took:?}"
        );
        ended(&mut c, driver);
        assert!(eventually(WAIT, || !shared
            .closed
            .lock()
            .expect("closed")
            .is_empty()));
        assert_eq!(
            *shared.closed.lock().expect("closed"),
            ["drain_deadline"],
            "{driver:?}"
        );
    }
}
