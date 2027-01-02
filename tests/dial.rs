//! Dialed connections (D-256): `ServerHandle::dial` and `SessionContext::dial`
//! open an outgoing TCP connection that runs on a worker with the caller's
//! session, under the server's limits, gate, timers, drain and kill.

#![cfg(feature = "reactor")]

mod common;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use common::{addr, client, eventually};
use net_io::{
    AdmitStage, Admitted, AllowAll, CloseReason, ConfigReason, ConnectionId, ConnectionInfo,
    Denial, DialSpec, DriverKind, Event, EventSink, Gate, GateTag, Input, KillReason, Lane, Limits,
    ListenerSpec, NetError, OsErrorClass, Refusal, RefusalCause, Server, ServerBuilder,
    ServerHandle, Session, SessionContext, Step, WorkerId, WriteCheck,
};

const WORKERS: u16 = 4;
const WAIT: Duration = Duration::from_secs(10);

/// What the dialed sessions of one test report.
#[derive(Default)]
struct Log {
    /// Lines per dial tag: "open <worker>", "data <bytes>", "close <reason>".
    lines: Mutex<HashMap<u32, Vec<String>>>,
    /// Dialed session objects alive now.
    live: AtomicUsize,
    /// Dial-failed events: (id, class, code).
    failed: Mutex<Vec<(ConnectionId, OsErrorClass, i32)>>,
    /// Admissions the gate saw, by stage.
    stages: Mutex<Vec<AdmitStage>>,
    /// The gate refuses dials while set.
    refuse_dials: AtomicBool,
    /// The gate panics on dials while set.
    panic_dials: AtomicBool,
    handle: OnceLock<ServerHandle>,
    /// Where a client session dials, and what it got back.
    upstream: OnceLock<SocketAddr>,
    errors: Mutex<Vec<String>>,
}

impl Log {
    fn push(&self, tag: u32, line: String) {
        self.lines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(tag)
            .or_default()
            .push(line);
    }

    fn of(&self, tag: u32) -> Vec<String> {
        self.lines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&tag)
            .cloned()
            .unwrap_or_default()
    }

    /// Waits for `tag`'s close line and returns every line.
    fn closed(&self, tag: u32) -> Vec<String> {
        let done = eventually(WAIT, || {
            self.of(tag).iter().any(|l| l.starts_with("close "))
        });
        assert!(done, "dial {tag} never closed: {:?}", self.of(tag));
        self.of(tag)
    }

    fn error(&self, what: String) {
        self.errors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(what);
    }
}

/// A dialed session: reports what happens to it, greets with `hello` when it
/// opens if asked, and stays open until the peer or a limit closes it.
struct Probe {
    tag: u32,
    log: Arc<Log>,
    greet: bool,
}

impl Probe {
    fn new(tag: u32, log: &Arc<Log>) -> Probe {
        log.live.fetch_add(1, Ordering::AcqRel);
        Probe {
            tag,
            log: log.clone(),
            greet: false,
        }
    }

    fn greeting(mut self) -> Probe {
        self.greet = true;
        self
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.log.live.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Session for Probe {
    fn on_open(&mut self, cx: &mut SessionContext<'_>) -> Step {
        self.log
            .push(self.tag, format!("open {}", cx.worker().get()));
        if self.greet {
            let _ = cx.output().push(b"hello\n");
            return Step::Write;
        }
        Step::Read
    }

    fn on_data(&mut self, _cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        let text = String::from_utf8_lossy(input.bytes()).into_owned();
        let n = input.bytes().len();
        input.consume(n);
        self.log.push(self.tag, format!("data {text}"));
        Step::Read
    }

    fn on_wake(&mut self, _cx: &mut SessionContext<'_>, token: u32, value: u64) -> Step {
        self.log.push(self.tag, format!("wake {token} {value}"));
        Step::Read
    }

    fn on_close(&mut self, _info: &ConnectionInfo, reason: CloseReason) {
        self.log.push(self.tag, format!("close {reason:?}"));
    }
}

/// Counts admissions by stage; refuses dials while asked to.
#[derive(Clone)]
struct Watch(Arc<Log>);

impl Gate for Watch {
    type Ticket = ();

    fn admit(&self, _info: &ConnectionInfo, stage: AdmitStage) -> Result<Admitted<()>, Refusal> {
        self.0
            .stages
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(stage);
        if stage == AdmitStage::Dialed && self.0.panic_dials.load(Ordering::Acquire) {
            panic!("the gate panics, on purpose");
        }
        if stage == AdmitStage::Dialed && self.0.refuse_dials.load(Ordering::Acquire) {
            return Err(Refusal::Reset { code: 41 });
        }
        Ok(Admitted {
            lane: Lane(1),
            ticket: (),
            tag: GateTag(5),
        })
    }

    fn readmit(&self, _ticket: &mut (), _info: &ConnectionInfo) -> Result<(), Refusal> {
        Ok(())
    }

    fn check(&self, _ticket: &mut (), _write: &WriteCheck) -> Result<(), Denial> {
        Ok(())
    }
}

/// A dialed session that panics in `on_open` or in `on_close`.
struct Bomb {
    probe: Probe,
    in_open: bool,
}

impl Session for Bomb {
    fn on_open(&mut self, cx: &mut SessionContext<'_>) -> Step {
        assert!(!self.in_open, "on_open panics, on purpose");
        self.probe.on_open(cx)
    }

    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        self.probe.on_data(cx, input)
    }

    fn on_close(&mut self, info: &ConnectionInfo, reason: CloseReason) {
        self.probe.on_close(info, reason);
        assert!(self.in_open, "on_close panics, on purpose");
    }
}

/// Keeps `Event::DialFailed`.
struct Sink(Arc<Log>);

impl EventSink for Sink {
    fn event(&self, event: &Event) {
        if let Event::DialFailed { id, class, code } = event {
            self.0
                .failed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((*id, *class, *code));
        }
    }
}

/// A client session: on any input, dials the upstream from its worker and
/// answers with its own worker.
struct Client {
    log: Arc<Log>,
    dialed: Option<ConnectionId>,
}

impl Session for Client {
    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        let race = input.bytes() == b"race";
        let n = input.bytes().len();
        input.consume(n);
        if race {
            // A post the worker accepts, then a kill: the worker closes the
            // dial first (kills before posts in a turn), so the post is stale.
            let (Some(id), Some(handle)) = (self.dialed, self.log.handle.get()) else {
                return Step::Close;
            };
            if let Err(e) = cx.completer().post(id, 5, 5) {
                self.log.error(format!("post: {e:?}"));
            }
            let _ = handle.kill(id, KillReason(4));
            let _ = cx.output().push(b"raced\n");
            return Step::Write;
        }
        let Some(upstream) = self.log.upstream.get() else {
            self.log.error("no upstream".to_owned());
            return Step::Close;
        };
        let probe = Probe::new(100, &self.log).greeting();
        match cx.dial(DialSpec::tcp(*upstream), probe) {
            Ok(id) => self.dialed = Some(id),
            Err(e) => {
                self.log.error(format!("dial: {e}"));
                return Step::Close;
            }
        }
        let worker = cx.worker().get();
        let _ = cx.output().push(format!("{worker}\n").as_bytes());
        Step::Write
    }
}

fn server_with(log: &Arc<Log>, limits: Limits) -> Server {
    let l = log.clone();
    let server = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0").name("main"))
        .driver(DriverKind::Reactor)
        .workers(WORKERS)
        .limits(limits)
        .sessions(move |_info: &ConnectionInfo| Client {
            log: l.clone(),
            dialed: None,
        })
        .gate(Watch(log.clone()))
        .events(Sink(log.clone()))
        .build()
        .expect("build");
    let _ = log.handle.set(server.handle());
    server.open_door().expect("open");
    server
}

fn server(log: &Arc<Log>) -> Server {
    server_with(
        log,
        Limits::builder().max_dialed(64).build().expect("limits"),
    )
}

/// A listener the test accepts on, and its address.
fn upstream() -> (TcpListener, SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let a = l.local_addr().expect("addr");
    (l, a)
}

/// An address nothing listens on: a port just let go.
fn closed_port() -> SocketAddr {
    let (l, a) = upstream();
    drop(l);
    a
}

/// An address that never answers: TEST-NET-1 (RFC 5737), routed nowhere.
fn blackhole() -> SocketAddr {
    "192.0.2.1:9".parse().expect("addr")
}

fn accept(l: &TcpListener) -> TcpStream {
    l.set_nonblocking(false).expect("blocking");
    let (s, _) = l.accept().expect("accept");
    // The server may already have closed it (a session that panicked): macOS then
    // refuses the timeout, and the read that follows sees the close.
    common::read_timeout(&s, WAIT);
    s
}

fn read_line(s: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    while s.read(&mut b).expect("read") == 1 && b[0] != b'\n' {
        out.push(b[0]);
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn settled(server: &Server, log: &Log) -> bool {
    eventually(WAIT, || {
        server.stats().open == 0 && log.live.load(Ordering::Acquire) == 0
    })
}

// ---- 1. where a dial runs -------------------------------------------------------

#[test]
fn test_a_dial_opens_on_the_worker_it_names() {
    let log = Arc::new(Log::default());
    let server = server(&log);
    let (l, a) = upstream();
    for (tag, w) in [(1u32, 3u16), (2, 1), (3, 2), (4, 0)] {
        let spec = DialSpec::tcp(a).worker(WorkerId::for_testing(w));
        let id = server
            .handle()
            .dial(spec, Probe::new(tag, &log).greeting())
            .expect("dial");
        assert_ne!(id.get(), 0);
        let mut far = accept(&l);
        assert_eq!(read_line(&mut far), "hello");
        assert_eq!(log.of(tag)[0], format!("open {w}"));
    }
    let stats = server.stats();
    assert_eq!(stats.dialed, 4);
    assert_eq!(stats.dial_failed, 0);
    assert!(
        log.stages
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .all(|s| *s == AdmitStage::Dialed)
    );
    let _ = server.shutdown(Instant::now() + WAIT);
    assert_eq!(log.live.load(Ordering::Acquire), 0);
}

#[test]
fn test_a_session_dials_onto_its_own_worker_by_default() {
    let log = Arc::new(Log::default());
    let server = server(&log);
    let (l, a) = upstream();
    let _ = log.upstream.set(a);
    let mut c = client(addr(&server));
    c.write_all(b"go").expect("write");
    let mine = read_line(&mut c);
    let mut far = accept(&l);
    assert_eq!(read_line(&mut far), "hello");
    assert_eq!(log.of(100)[0], format!("open {mine}"));
    let errors = log.errors.lock().unwrap_or_else(PoisonError::into_inner);
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn test_a_post_that_races_a_kill_is_counted_stale_and_never_delivered() {
    let log = Arc::new(Log::default());
    let server = server(&log);
    let (l, a) = upstream();
    let _ = log.upstream.set(a);
    let mut c = client(addr(&server));
    c.write_all(b"go").expect("write");
    let _mine = read_line(&mut c);
    let mut far = accept(&l);
    assert_eq!(read_line(&mut far), "hello");
    let stale = server.stats().stale_completions;
    c.write_all(b"race").expect("write");
    assert_eq!(read_line(&mut c), "raced");
    let lines = log.closed(100);
    assert_eq!(
        lines.last().map(String::as_str),
        Some(format!("close {:?}", CloseReason::Killed(KillReason(4))).as_str())
    );
    assert!(lines.iter().all(|l| !l.starts_with("wake")), "{lines:?}");
    assert!(eventually(WAIT, || server.stats().stale_completions > stale));
    let errors = log.errors.lock().unwrap_or_else(PoisonError::into_inner);
    assert!(errors.is_empty(), "{errors:?}");
}

// ---- 2. a dial that does not connect -----------------------------------------------

#[test]
fn test_a_refused_dial_closes_with_dial_failed_and_no_open() {
    let log = Arc::new(Log::default());
    let server = server(&log);
    let id = server
        .handle()
        .dial(DialSpec::tcp(closed_port()), Probe::new(1, &log))
        .expect("dial");
    let lines = log.closed(1);
    assert_eq!(
        lines,
        vec![format!(
            "close {:?}",
            CloseReason::DialFailed(OsErrorClass::Refused)
        )]
    );
    let failed = log
        .failed
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(failed.len(), 1);
    assert_eq!((failed[0].0, failed[0].1), (id, OsErrorClass::Refused));
    assert_ne!(failed[0].2, 0, "the raw error is kept");
    assert!(settled(&server, &log));
    let stats = server.stats();
    assert_eq!((stats.dialed, stats.dial_failed), (1, 1));
    assert_eq!(
        stats.closed_for(CloseReason::DialFailed(OsErrorClass::Other(0))),
        1
    );
}

#[test]
fn test_a_dial_that_gets_no_answer_fails_at_its_timeout() {
    let log = Arc::new(Log::default());
    let server = server(&log);
    let timeout = Duration::from_millis(300);
    let started = Instant::now();
    server
        .handle()
        .dial(
            DialSpec::tcp(blackhole()).timeout(timeout),
            Probe::new(1, &log),
        )
        .expect("dial");
    let lines = log.closed(1);
    let took = started.elapsed();
    if lines
        == [format!(
            "close {:?}",
            CloseReason::DialFailed(OsErrorClass::Unreachable)
        )]
    {
        // A host with no route for TEST-NET-1 says so at once: nothing to time.
        return;
    }
    assert_eq!(
        lines,
        vec![format!(
            "close {:?}",
            CloseReason::DialFailed(OsErrorClass::TimedOut)
        )]
    );
    assert!(took >= timeout, "{took:?}");
    assert!(took < timeout + Duration::from_secs(2), "{took:?}");
    let failed = log
        .failed
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(failed.len(), 1);
    assert_eq!((failed[0].1, failed[0].2), (OsErrorClass::TimedOut, 0));
    assert!(settled(&server, &log));
}

// ---- 3. max_dialed ----------------------------------------------------------------

#[test]
fn test_max_dialed_refuses_before_the_gate_is_asked() {
    let log = Arc::new(Log::default());
    let server = server_with(
        &log,
        Limits::builder().max_dialed(1).build().expect("limits"),
    );
    let (l, a) = upstream();
    server
        .handle()
        .dial(DialSpec::tcp(a), Probe::new(1, &log).greeting())
        .expect("first");
    let mut far = accept(&l);
    assert_eq!(read_line(&mut far), "hello");
    let asked = log
        .stages
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .len();
    let err = server
        .handle()
        .dial(DialSpec::tcp(a), Probe::new(2, &log))
        .expect_err("at the cap");
    assert!(
        matches!(
            err,
            NetError::Refused {
                cause: RefusalCause::DialCap(1)
            }
        ),
        "{err:?}"
    );
    assert_eq!(err.to_string(), "dial refused: max_dialed (1) reached");
    assert_eq!(
        log.stages
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len(),
        asked,
        "the gate was not asked"
    );
    // The refused session was dropped, no hook run.
    assert!(log.of(2).is_empty());
    assert_eq!(log.live.load(Ordering::Acquire), 1);
    assert_eq!(server.stats().refused_for(RefusalCause::DialCap(0)), 1);
    // The slot comes back when the first closes.
    drop(far);
    log.closed(1);
    assert!(eventually(WAIT, || server
        .handle()
        .dial(DialSpec::tcp(a), Probe::new(3, &log))
        .is_ok()));
}

#[test]
fn test_max_dialed_defaults_to_zero_and_says_so() {
    let log = Arc::new(Log::default());
    let server = server_with(&log, Limits::default());
    let err = server
        .handle()
        .dial(DialSpec::tcp(closed_port()), Probe::new(1, &log))
        .expect_err("off until set");
    assert!(
        matches!(
            err,
            NetError::Refused {
                cause: RefusalCause::DialCap(0)
            }
        ),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        "dial refused: max_dialed is 0 (set Limits::max_dialed to allow dials)"
    );
    assert_eq!(log.live.load(Ordering::Acquire), 0);
}

// ---- 4. the gate ------------------------------------------------------------------

#[test]
fn test_a_gate_that_refuses_the_target_stops_the_dial_before_any_socket() {
    let log = Arc::new(Log::default());
    let server = server(&log);
    log.refuse_dials.store(true, Ordering::Release);
    let (l, a) = upstream();
    let err = server
        .handle()
        .dial(DialSpec::tcp(a), Probe::new(1, &log))
        .expect_err("gate");
    assert!(
        matches!(
            err,
            NetError::Refused {
                cause: RefusalCause::Gate(41)
            }
        ),
        "{err:?}"
    );
    assert!(log.of(1).is_empty());
    assert_eq!(log.live.load(Ordering::Acquire), 0);
    l.set_nonblocking(true).expect("nonblocking");
    std::thread::sleep(Duration::from_millis(100));
    assert!(l.accept().is_err(), "no connection was made");
    assert_eq!(server.stats().dialed, 0);
    assert_eq!(server.stats().open, 0);
}

// ---- 5. a kill --------------------------------------------------------------------

#[test]
fn test_a_kill_while_connecting_closes_with_killed() {
    let log = Arc::new(Log::default());
    let server = server(&log);
    let id = server
        .handle()
        .dial(DialSpec::tcp(blackhole()), Probe::new(1, &log))
        .expect("dial");
    std::thread::sleep(Duration::from_millis(100));
    let lines = log.of(1);
    if lines.iter().any(|l| l.contains("Unreachable")) {
        return;
    }
    assert!(server.handle().kill(id, KillReason(7)), "found");
    let lines = log.closed(1);
    assert_eq!(
        lines,
        vec![format!("close {:?}", CloseReason::Killed(KillReason(7)))]
    );
    assert!(settled(&server, &log));
    assert_eq!(server.stats().dial_failed, 0, "a kill is not a failure");
}

#[test]
fn test_a_kill_right_after_the_dial_is_not_lost() {
    let log = Arc::new(Log::default());
    let server = server(&log);
    let (l, a) = upstream();
    for tag in 0..50u32 {
        let id = server
            .handle()
            .dial(DialSpec::tcp(a), Probe::new(tag, &log))
            .expect("dial");
        assert!(server.handle().kill(id, KillReason(3)), "dial {tag} found");
    }
    for tag in 0..50u32 {
        let lines = log.closed(tag);
        assert_eq!(
            lines.last().map(String::as_str),
            Some(format!("close {:?}", CloseReason::Killed(KillReason(3))).as_str()),
            "dial {tag}: {lines:?}"
        );
    }
    drop(l);
    assert!(settled(&server, &log));
}

// ---- panics ---------------------------------------------------------------------

#[test]
fn test_a_panic_in_the_dialed_on_open_closes_it_and_leaves_no_count() {
    let log = Arc::new(Log::default());
    let server = server(&log);
    let (l, a) = upstream();
    let bomb = Bomb {
        probe: Probe::new(1, &log),
        in_open: true,
    };
    server.handle().dial(DialSpec::tcp(a), bomb).expect("dial");
    // The panic may reset the connection while it still waits in the accept queue:
    // the BSDs then report it as aborted, which is the same outcome.
    l.set_nonblocking(false).expect("blocking");
    match l.accept() {
        Ok(_) => {}
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::ConnectionAborted, "{e:?}"),
    }
    let lines = log.closed(1);
    assert_eq!(
        lines,
        vec![format!("close {:?}", CloseReason::SessionPanicked)]
    );
    assert!(settled(&server, &log));
    assert!(server.stats().session_panics >= 1);
    // The slot came back: another dial at the same cap goes through.
    server
        .handle()
        .dial(DialSpec::tcp(a), Probe::new(2, &log).greeting())
        .expect("dial");
    let mut far = accept(&l);
    assert_eq!(read_line(&mut far), "hello");
}

#[test]
fn test_a_panic_in_the_dialed_on_close_still_gives_everything_back() {
    let log = Arc::new(Log::default());
    let server = server_with(
        &log,
        Limits::builder().max_dialed(1).build().expect("limits"),
    );
    let (l, a) = upstream();
    let bomb = Bomb {
        probe: Probe::new(1, &log).greeting(),
        in_open: false,
    };
    server.handle().dial(DialSpec::tcp(a), bomb).expect("dial");
    let mut far = accept(&l);
    assert_eq!(read_line(&mut far), "hello");
    drop(far);
    log.closed(1);
    assert!(settled(&server, &log));
    // max_dialed is 1: a new dial proves the slot was given back.
    server
        .handle()
        .dial(DialSpec::tcp(a), Probe::new(2, &log).greeting())
        .expect("the slot came back");
    let mut far = accept(&l);
    assert_eq!(read_line(&mut far), "hello");
}

#[test]
fn test_a_gate_that_panics_refuses_the_dial() {
    let log = Arc::new(Log::default());
    let server = server(&log);
    log.panic_dials.store(true, Ordering::Release);
    let (l, a) = upstream();
    let err = server
        .handle()
        .dial(DialSpec::tcp(a), Probe::new(1, &log))
        .expect_err("fail closed");
    assert!(
        matches!(
            err,
            NetError::Refused {
                cause: RefusalCause::Gate(0)
            }
        ),
        "{err:?}"
    );
    assert_eq!(log.live.load(Ordering::Acquire), 0);
    l.set_nonblocking(true).expect("nonblocking");
    std::thread::sleep(Duration::from_millis(100));
    assert!(l.accept().is_err(), "no connection was made");
    assert_eq!((server.stats().dialed, server.stats().open), (0, 0));
}

// ---- 6. drain ---------------------------------------------------------------------

#[test]
fn test_a_drain_closes_an_idle_dial_and_allows_new_ones() {
    let log = Arc::new(Log::default());
    let server = server(&log);
    let (l, a) = upstream();
    server
        .handle()
        .dial(DialSpec::tcp(a), Probe::new(1, &log).greeting())
        .expect("dial");
    let mut far = accept(&l);
    assert_eq!(read_line(&mut far), "hello");
    let handle = server.handle();
    let drainer = std::thread::spawn(move || server.shutdown(Instant::now() + WAIT));
    // The idle dialed connection goes at once.
    let lines = log.closed(1);
    assert_eq!(lines.last().map(String::as_str), Some("close Drained"));
    let _ = handle;
    let report = drainer.join().expect("drain");
    let _ = report;
    assert_eq!(log.live.load(Ordering::Acquire), 0);
}

#[test]
fn test_dials_are_allowed_during_a_drain_and_refused_once_stopping() {
    let log = Arc::new(Log::default());
    let server = server(&log);
    let (l, a) = upstream();
    // A client keeps the drain open, once the server has taken it: a connection
    // still in the backlog is not open, and a drain with nothing open ends at once.
    let mut c = client(addr(&server));
    assert!(eventually(WAIT, || server.stats().open == 1));
    let handle = server.handle();
    let drainer = std::thread::spawn(move || {
        let r = server.drain(Instant::now() + Duration::from_millis(800));
        drop(server);
        r
    });
    std::thread::sleep(Duration::from_millis(100));
    handle
        .dial(DialSpec::tcp(a), Probe::new(1, &log).greeting())
        .expect("a dial during a drain");
    let mut far = accept(&l);
    assert_eq!(read_line(&mut far), "hello");
    let _ = drainer.join().expect("drain");
    let _ = c.write_all(b"x");
    let err = handle
        .dial(DialSpec::tcp(a), Probe::new(2, &log))
        .expect_err("stopped");
    assert!(matches!(err, NetError::ShuttingDown), "{err:?}");
}

// ---- 7. how a dialed connection ends ---------------------------------------------------

/// The fault the G-11 prototype had (ROADMAP): an upstream kept in a pool and
/// closed by the server at its idle timeout must never be lent again, and a post
/// to it afterwards never reaches a later connection on the same slot.
#[test]
fn test_a_dial_closed_at_its_idle_timeout_is_never_reached_again() {
    let log = Arc::new(Log::default());
    let server = server(&log);
    let (l, a) = upstream();
    let first = WorkerId::first();
    let old = server
        .handle()
        .dial(
            DialSpec::tcp(a)
                .worker(first)
                .idle(Duration::from_millis(200)),
            Probe::new(1, &log).greeting(),
        )
        .expect("dial");
    let mut far = accept(&l);
    assert_eq!(read_line(&mut far), "hello");
    let lines = log.closed(1);
    assert_eq!(lines.last().map(String::as_str), Some("close Idle"));
    // A later connection takes the freed slot on the same worker.
    let new = server
        .handle()
        .dial(
            DialSpec::tcp(a).worker(first),
            Probe::new(2, &log).greeting(),
        )
        .expect("dial");
    assert_ne!(new, old);
    let mut far2 = accept(&l);
    assert_eq!(read_line(&mut far2), "hello");
    // A pool that still held the old id: its kill finds nothing, its post is
    // refused, and the new connection hears neither.
    assert!(!server.handle().kill(old, KillReason(9)));
    let completer = server.handle().completer(first).expect("completer");
    assert!(completer.post(old, 7, 7).is_err());
    std::thread::sleep(Duration::from_millis(100));
    let lines = log.of(2);
    assert!(
        lines
            .iter()
            .all(|l| !l.starts_with("wake") && !l.starts_with("close")),
        "{lines:?}"
    );
}

#[test]
fn test_a_dial_ends_on_the_peers_fin_and_on_its_reset() {
    let log = Arc::new(Log::default());
    let server = server(&log);
    let (l, a) = upstream();
    server
        .handle()
        .dial(DialSpec::tcp(a), Probe::new(1, &log).greeting())
        .expect("dial");
    let mut far = accept(&l);
    assert_eq!(read_line(&mut far), "hello");
    far.write_all(b"bye").expect("write");
    drop(far);
    let lines = log.closed(1);
    assert_eq!(lines.last().map(String::as_str), Some("close PeerClosed"));
    assert!(lines.iter().any(|l| l == "data bye"), "{lines:?}");

    server
        .handle()
        .dial(DialSpec::tcp(a), Probe::new(2, &log).greeting())
        .expect("dial");
    // A reset: the greeting is left unread, so the close sends RST.
    let far = accept(&l);
    std::thread::sleep(Duration::from_millis(200));
    drop(far);
    let lines = log.closed(2);
    assert!(
        lines
            .last()
            .is_some_and(|l| l == "close PeerReset" || l == "close PeerClosed"),
        "{lines:?}"
    );
    assert!(settled(&server, &log));
}

// ---- 8. the blocking driver; the arguments ------------------------------------------------

#[test]
fn test_the_blocking_driver_refuses_a_dial() {
    let server = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0"))
        .driver(DriverKind::Blocking)
        .workers(2)
        .limits(Limits::builder().max_dialed(8).build().expect("limits"))
        .handler(|_conn| Ok(()))
        .gate(AllowAll)
        .build()
        .expect("build");
    let log = Arc::new(Log::default());
    let err = server
        .handle()
        .dial(DialSpec::tcp(closed_port()), Probe::new(1, &log))
        .expect_err("reactor only");
    assert!(
        matches!(
            err,
            NetError::InvalidConfig {
                field: "driver",
                reason: ConfigReason::Inconsistent
            }
        ),
        "{err:?}"
    );
    assert_eq!(log.live.load(Ordering::Acquire), 0);
}

#[test]
fn test_bad_arguments_are_refused() {
    let log = Arc::new(Log::default());
    let server = server(&log);
    let a = closed_port();
    let h = server.handle();
    let zero = h
        .dial(
            DialSpec::tcp(a).timeout(Duration::ZERO),
            Probe::new(1, &log),
        )
        .expect_err("zero timeout");
    assert!(
        matches!(
            zero,
            NetError::InvalidConfig {
                field: "timeout",
                reason: ConfigReason::Zero
            }
        ),
        "{zero:?}"
    );
    let idle = h
        .dial(DialSpec::tcp(a).idle(Duration::ZERO), Probe::new(1, &log))
        .expect_err("zero idle");
    assert!(
        matches!(
            idle,
            NetError::InvalidConfig {
                field: "idle",
                reason: ConfigReason::Zero
            }
        ),
        "{idle:?}"
    );
    let worker = h
        .dial(
            DialSpec::tcp(a).worker(WorkerId::for_testing(WORKERS)),
            Probe::new(1, &log),
        )
        .expect_err("no such worker");
    assert!(
        matches!(
            worker,
            NetError::InvalidConfig {
                field: "worker",
                reason: ConfigReason::TooLarge { max }
            } if max == u64::from(WORKERS - 1)
        ),
        "{worker:?}"
    );
    assert_eq!(log.live.load(Ordering::Acquire), 0);
    assert_eq!(server.stats().dialed, 0);
}

// Test 10, the descriptor check counting max_dialed, is a unit test in
// src/limits.rs (`test_the_descriptor_check_counts_max_dialed`).
