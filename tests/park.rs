//! A parked connection hears its peer's FIN and reset, and reads nothing (D-250).
//!
//! The session answers newline-terminated requests: each one parks the connection,
//! and the park's deadline (or a post) writes the answer. Every test runs on each
//! driver this build has.

mod common;

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{DRIVERS, addr, client, eventually};
use net_io::{
    CloseReason, Completer, ConnectionId, ConnectionInfo, DriverKind, Input, KillReason,
    ListenerSpec, ParkedFin, Server, ServerBuilder, Session, SessionContext, Step, TimeoutKind,
};

const WAIT: Duration = Duration::from_secs(5);
/// How long each request parks before its answer, unless a post comes first.
const PARK: Duration = Duration::from_millis(1500);
/// How soon a FIN or a reset during a park must be seen.
const SEEN: Duration = Duration::from_millis(700);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Ev {
    Request(Vec<u8>),
    ParkedFin,
    PeerClosed,
    Closed(&'static str),
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<(Instant, Ev)>>>);

impl Log {
    fn push(&self, ev: Ev) {
        self.0.lock().expect("log").push((Instant::now(), ev));
    }

    fn events(&self) -> Vec<Ev> {
        self.0
            .lock()
            .expect("log")
            .iter()
            .map(|(_, e)| e.clone())
            .collect()
    }

    fn when(&self, want: &Ev) -> Option<Instant> {
        self.0
            .lock()
            .expect("log")
            .iter()
            .find(|(_, e)| e == want)
            .map(|(t, _)| *t)
    }

    fn count(&self, want: &Ev) -> usize {
        self.events().iter().filter(|e| *e == want).count()
    }

    fn closed(&self) -> Option<&'static str> {
        self.events().iter().find_map(|e| match e {
            Ev::Closed(r) => Some(*r),
            _ => None,
        })
    }
}

/// Where the test finds a parked connection's completer, to post its answer.
type Posts = Arc<Mutex<Option<(Completer, ConnectionId)>>>;

/// What a post does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OnWake {
    /// Writes the answer.
    Answer,
    /// Writes nothing (`Write` with an empty output), and `on_writable` parks again.
    Repark,
    /// Parks: the post came while the session was reading a partial request.
    Park,
}

struct Parker {
    log: Log,
    on_fin: ParkedFin,
    posts: Option<Posts>,
    park: Duration,
    current: Vec<u8>,
    on_wake: OnWake,
    reparked: bool,
}

impl Parker {
    fn answer(&mut self, cx: &mut SessionContext<'_>) -> Step {
        let mut reply = b"re:".to_vec();
        reply.extend_from_slice(&self.current);
        reply.push(b'\n');
        let _ = cx.output().push(&reply);
        Step::Write
    }
}

impl Session for Parker {
    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        let Some(end) = input.bytes().iter().position(|&b| b == b'\n') else {
            if let Some(posts) = &self.posts {
                *posts.lock().expect("posts") = Some((cx.completer(), cx.info().id));
            }
            return Step::Read;
        };
        self.current = input.bytes()[..end].to_vec();
        input.consume(end + 1);
        self.log.push(Ev::Request(self.current.clone()));
        if let Some(posts) = &self.posts {
            *posts.lock().expect("posts") = Some((cx.completer(), cx.info().id));
        }
        Step::Park {
            until: Some(Instant::now() + self.park),
        }
    }

    fn on_wake(&mut self, cx: &mut SessionContext<'_>, _: u32, _: u64) -> Step {
        match self.on_wake {
            OnWake::Answer => self.answer(cx),
            OnWake::Repark => {
                self.reparked = true;
                Step::Write
            }
            OnWake::Park => Step::Park {
                until: Some(Instant::now() + self.park),
            },
        }
    }

    fn on_writable(&mut self, _: &mut SessionContext<'_>) -> Step {
        if std::mem::take(&mut self.reparked) {
            return Step::Park {
                until: Some(Instant::now() + self.park),
            };
        }
        Step::Read
    }

    fn on_timeout(&mut self, cx: &mut SessionContext<'_>, which: TimeoutKind) -> Step {
        match which {
            TimeoutKind::Park => self.answer(cx),
            _ => Step::Close,
        }
    }

    fn on_peer_closed_while_parked(&mut self, _: &mut SessionContext<'_>) -> ParkedFin {
        self.log.push(Ev::ParkedFin);
        self.on_fin
    }

    fn on_peer_closed(&mut self, _: &mut SessionContext<'_>) -> Step {
        self.log.push(Ev::PeerClosed);
        Step::Close
    }

    fn on_close(&mut self, _: &ConnectionInfo, reason: CloseReason) {
        self.log.push(Ev::Closed(reason.as_str()));
    }
}

fn server_with(
    driver: DriverKind,
    log: &Log,
    on_fin: ParkedFin,
    posts: Option<Posts>,
    park: Duration,
) -> Server {
    server_waking(driver, log, on_fin, posts, park, OnWake::Answer)
}

fn server_waking(
    driver: DriverKind,
    log: &Log,
    on_fin: ParkedFin,
    posts: Option<Posts>,
    park: Duration,
    on_wake: OnWake,
) -> Server {
    let log = log.clone();
    let server = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0"))
        .driver(driver)
        .workers(1)
        .sessions(move |_: &ConnectionInfo| Parker {
            log: log.clone(),
            on_fin,
            posts: posts.clone(),
            park,
            current: Vec::new(),
            on_wake,
            reparked: false,
        })
        .build()
        .expect("server");
    server.open_door().expect("open");
    server
}

fn server(driver: DriverKind, log: &Log, on_fin: ParkedFin) -> Server {
    server_with(driver, log, on_fin, None, PARK)
}

/// Waits until the server logged `n` requests.
fn requests(log: &Log, n: usize) {
    assert!(
        eventually(WAIT, || log
            .events()
            .iter()
            .filter(|e| matches!(e, Ev::Request(_)))
            .count()
            >= n),
        "{n} requests never arrived: {:?}",
        log.events()
    );
}

/// Reads one line.
fn line(s: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match s.read(&mut b) {
            Ok(0) => return out,
            Ok(_) if b[0] == b'\n' => return out,
            Ok(_) => out.push(b[0]),
            Err(e) => panic!("read: {e:?} after {:?}", String::from_utf8_lossy(&out)),
        }
    }
}

/// Whether the server closed: end of stream, or a reset.
fn ends(s: &mut TcpStream) -> bool {
    let mut b = [0u8; 16];
    match s.read(&mut b) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => matches!(
            e.kind(),
            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
        ),
    }
}

/// Whether a FIN behind bytes sent during the park is seen while parked.
const BLOCKING_SEES_FIN_BEHIND_BYTES: bool = cfg!(target_os = "linux");
const REACTOR_SEES_FIN_BEHIND_BYTES: bool = cfg!(unix);

fn sees_fin_behind_bytes(driver: DriverKind) -> bool {
    match driver {
        DriverKind::Blocking => BLOCKING_SEES_FIN_BEHIND_BYTES,
        _ => REACTOR_SEES_FIN_BEHIND_BYTES,
    }
}

fn connect(a: SocketAddr) -> TcpStream {
    client(a)
}

/// Test 1: a FIN during a park is reported within a tick; with the default the park
/// goes on and the answer still reaches the half-closed client.
#[test]
fn test_fin_during_a_park_is_reported_and_answered() {
    for &driver in DRIVERS {
        let log = Log::default();
        let s = server(driver, &log, ParkedFin::KeepParking);
        let mut c = connect(addr(&s));
        c.write_all(b"a\n").expect("send");
        requests(&log, 1);
        let fin = Instant::now();
        c.shutdown(Shutdown::Write).expect("shutdown");
        assert!(
            eventually(SEEN, || log.count(&Ev::ParkedFin) == 1),
            "{driver:?}: the FIN was not reported: {:?}",
            log.events()
        );
        let seen = log.when(&Ev::ParkedFin).expect("seen");
        assert!(seen.duration_since(fin) < SEEN, "{driver:?}");
        assert_eq!(line(&mut c), b"re:a", "{driver:?}");
        assert!(ends(&mut c), "{driver:?}");
        assert!(eventually(WAIT, || log.closed().is_some()), "{driver:?}");
        assert_eq!(
            log.events(),
            vec![
                Ev::Request(b"a".to_vec()),
                Ev::ParkedFin,
                Ev::PeerClosed,
                Ev::Closed("peer_closed"),
            ],
            "{driver:?}"
        );
    }
}

/// Test 1, `Next`: the session ends the park on the FIN.
#[test]
fn test_fin_during_a_park_can_end_it() {
    for &driver in DRIVERS {
        let log = Log::default();
        let s = server(driver, &log, ParkedFin::Next(Step::Close));
        let mut c = connect(addr(&s));
        c.write_all(b"a\n").expect("send");
        requests(&log, 1);
        let fin = Instant::now();
        c.shutdown(Shutdown::Write).expect("shutdown");
        assert!(ends(&mut c), "{driver:?}");
        assert!(fin.elapsed() < PARK, "{driver:?}: closed by the deadline");
        assert!(eventually(WAIT, || log.closed().is_some()), "{driver:?}");
        assert_eq!(log.count(&Ev::ParkedFin), 1, "{driver:?}");
        assert_eq!(log.count(&Ev::PeerClosed), 0, "{driver:?}");
    }
}

/// Test 2: a reset during a park closes the connection within a tick.
#[test]
fn test_a_reset_during_a_park_closes_it() {
    for &driver in DRIVERS {
        let log = Log::default();
        let s = server(driver, &log, ParkedFin::KeepParking);
        let mut c = net_io::connect(addr(&s)).expect("connect");
        c.send_all(b"a\n").expect("send");
        requests(&log, 1);
        let reset = Instant::now();
        c.abort();
        assert!(
            eventually(SEEN, || log.closed().is_some()),
            "{driver:?}: the reset was not seen: {:?}",
            log.events()
        );
        assert!(reset.elapsed() < PARK, "{driver:?}");
        assert_eq!(log.closed(), Some("peer_reset"), "{driver:?}");
        assert_eq!(log.count(&Ev::ParkedFin), 0, "{driver:?}");
        assert_eq!(
            s.stats().closed_for(CloseReason::PeerReset),
            1,
            "{driver:?}"
        );
    }
}

/// Test 3: a request sent during a park stays unread until the park ends.
#[test]
fn test_requests_sent_during_a_park_stay_unread() {
    for &driver in DRIVERS {
        let log = Log::default();
        let s = server(driver, &log, ParkedFin::KeepParking);
        let mut c = connect(addr(&s));
        c.write_all(b"a\n").expect("send");
        requests(&log, 1);
        c.write_all(b"b\n").expect("send");
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            log.events(),
            vec![Ev::Request(b"a".to_vec())],
            "{driver:?}: read during the park"
        );
        assert_eq!(line(&mut c), b"re:a", "{driver:?}");
        assert_eq!(line(&mut c), b"re:b", "{driver:?}");
        assert_eq!(log.count(&Ev::ParkedFin), 0, "{driver:?}");
    }
}

/// Test 3: two requests then a FIN during the park: both are answered, and only
/// then come the end of stream, `on_peer_closed`, and the close.
#[test]
fn test_two_requests_and_a_fin_during_a_park_are_all_answered() {
    for &driver in DRIVERS {
        let log = Log::default();
        let s = server(driver, &log, ParkedFin::KeepParking);
        let mut c = connect(addr(&s));
        c.write_all(b"first\n").expect("send");
        requests(&log, 1);
        c.write_all(b"GET /a\nGET /b\n").expect("send");
        c.shutdown(Shutdown::Write).expect("shutdown");
        assert_eq!(line(&mut c), b"re:first", "{driver:?}");
        assert_eq!(line(&mut c), b"re:GET /a", "{driver:?}");
        assert_eq!(line(&mut c), b"re:GET /b", "{driver:?}");
        assert!(ends(&mut c), "{driver:?}");
        assert!(eventually(WAIT, || log.closed().is_some()), "{driver:?}");
        let ev = log.events();
        let tail: Vec<Ev> = ev
            .iter()
            .filter(|e| !matches!(e, Ev::ParkedFin))
            .cloned()
            .collect();
        assert_eq!(
            tail,
            vec![
                Ev::Request(b"first".to_vec()),
                Ev::Request(b"GET /a".to_vec()),
                Ev::Request(b"GET /b".to_vec()),
                Ev::PeerClosed,
                Ev::Closed("peer_closed"),
            ],
            "{driver:?}"
        );
        // Reported at most once, and only where the OS can see a FIN behind bytes.
        let reported = log.count(&Ev::ParkedFin);
        if sees_fin_behind_bytes(driver) {
            assert_eq!(reported, 1, "{driver:?}: {ev:?}");
        } else {
            assert!(reported <= 1, "{driver:?}: {ev:?}");
        }
    }
}

/// Test 4: a FIN behind bytes sent during the park, in both orders: with the bytes,
/// and later, after the park looked at the bytes. Seen while parked on Linux (both
/// drivers) and the macOS and FreeBSD reactor; elsewhere the bytes and the close are
/// still delivered in order when the park ends.
#[test]
fn test_a_fin_behind_bytes_is_reported_where_the_os_can_tell() {
    for &driver in DRIVERS {
        for later in [false, true] {
            let log = Log::default();
            let s = server(driver, &log, ParkedFin::KeepParking);
            let mut c = connect(addr(&s));
            c.write_all(b"a\n").expect("send");
            requests(&log, 1);
            c.write_all(b"b\n").expect("send");
            if later {
                std::thread::sleep(Duration::from_millis(200));
            }
            let fin = Instant::now();
            c.shutdown(Shutdown::Write).expect("shutdown");
            if sees_fin_behind_bytes(driver) {
                assert!(
                    eventually(SEEN, || log.count(&Ev::ParkedFin) == 1),
                    "{driver:?} later={later}: not reported: {:?}",
                    log.events()
                );
                let seen = log.when(&Ev::ParkedFin).expect("seen");
                assert!(seen.duration_since(fin) < SEEN, "{driver:?} later={later}");
            }
            assert_eq!(line(&mut c), b"re:a", "{driver:?} later={later}");
            assert_eq!(line(&mut c), b"re:b", "{driver:?} later={later}");
            assert!(ends(&mut c), "{driver:?} later={later}");
            assert!(eventually(WAIT, || log.closed().is_some()), "{driver:?}");
            assert_eq!(
                log.closed(),
                Some("peer_closed"),
                "{driver:?} later={later}"
            );
            assert!(log.count(&Ev::ParkedFin) <= 1, "{driver:?} later={later}");
        }
    }
}

/// Test 6: no post is lost against a parked connection, over thousands of rounds,
/// each post at its own offset from the park.
#[test]
fn test_no_wake_is_lost_against_a_parked_connection() {
    for &driver in DRIVERS {
        let log = Log::default();
        let posts: Posts = Arc::default();
        let s = server_with(
            driver,
            &log,
            ParkedFin::KeepParking,
            Some(posts.clone()),
            Duration::from_secs(10),
        );
        let mut c = connect(addr(&s));
        let rounds = if driver == DriverKind::Blocking {
            6000
        } else {
            1000
        };
        for round in 0..rounds {
            *posts.lock().expect("posts") = None;
            c.write_all(b"r\n").expect("send");
            // The session stored its completer just before it parked: offsets from 0
            // to a few microseconds land around the park's checks and its wait.
            let parked = Instant::now();
            let (completer, id) = loop {
                if let Some(p) = posts.lock().expect("posts").take() {
                    break p;
                }
                assert!(
                    parked.elapsed() < WAIT,
                    "{driver:?} round {round}: never parked"
                );
                std::hint::spin_loop();
            };
            for _ in 0..(round % 256) * 4 {
                std::hint::spin_loop();
            }
            let posted = Instant::now();
            completer.post(id, 1, round as u64).expect("post");
            assert_eq!(line(&mut c), b"re:r", "{driver:?} round {round}");
            assert!(
                posted.elapsed() < Duration::from_secs(2),
                "{driver:?} round {round}: the post waited {:?}",
                posted.elapsed()
            );
        }
    }
}

/// Test 6: FINs and kills racing posts against a parked connection. A FIN never
/// costs the answer; a kill closes with `Killed` and is never reported as a FIN.
#[test]
fn test_fins_and_kills_racing_posts_lose_nothing() {
    for &driver in DRIVERS {
        for kill in [false, true] {
            let log = Log::default();
            let posts: Posts = Arc::default();
            let s = server_with(
                driver,
                &log,
                ParkedFin::KeepParking,
                Some(posts.clone()),
                Duration::from_secs(10),
            );
            let a = addr(&s);
            let rounds = 200;
            for round in 0..rounds {
                // One thread serves one connection at a time on the blocking pool: the
                // last round's close must be counted before this one connects, or the
                // cap refuses it.
                assert!(
                    eventually(WAIT, || s.stats().closed >= round as u64),
                    "{driver:?} kill={kill} round {round}: {:?}",
                    s.stats()
                );
                let mut c = connect(a);
                c.write_all(b"r\n").expect("send");
                let parked = Instant::now();
                let (completer, id) = loop {
                    if let Some(p) = posts.lock().expect("posts").take() {
                        break p;
                    }
                    assert!(
                        parked.elapsed() < WAIT,
                        "{driver:?} kill={kill} round {round}: never parked: {:?} {:?}",
                        log.events().iter().rev().take(4).collect::<Vec<_>>(),
                        s.stats()
                    );
                    std::thread::yield_now();
                };
                let racer = std::thread::spawn({
                    let handle = s.handle();
                    let c2 = c.try_clone().expect("clone");
                    move || {
                        for _ in 0..(round % 32) * 50 {
                            std::hint::spin_loop();
                        }
                        if kill {
                            handle.kill(id, KillReason(9));
                        } else {
                            let _ = c2.shutdown(Shutdown::Write);
                        }
                    }
                });
                for _ in 0..(round % 17) * 50 {
                    std::hint::spin_loop();
                }
                let _ = completer.post(id, 1, 0);
                racer.join().expect("racer");
                if kill {
                    // Answered or killed: either way it ends, and soon.
                    let mut buf = Vec::new();
                    let _ = c.read_to_end(&mut buf);
                } else {
                    assert_eq!(line(&mut c), b"re:r", "{driver:?} round {round}");
                    assert!(ends(&mut c), "{driver:?} round {round}");
                }
            }
            assert!(
                eventually(WAIT, || log.count(&Ev::Closed("killed"))
                    + log.count(&Ev::Closed("peer_closed"))
                    + log.count(&Ev::Closed("session_closed"))
                    >= rounds),
                "{driver:?} kill={kill}: {:?}",
                log.events()
                    .iter()
                    .filter(|e| matches!(e, Ev::Closed(_)))
                    .count()
            );
            if kill {
                assert_eq!(
                    log.count(&Ev::ParkedFin),
                    0,
                    "{driver:?}: a kill read as a FIN"
                );
            }
        }
    }
}

/// Test 7: a kill during a park closes with `Killed`, never with a FIN report.
#[test]
fn test_a_kill_during_a_park_closes_with_killed() {
    for &driver in DRIVERS {
        let log = Log::default();
        let posts: Posts = Arc::default();
        let s = server_with(
            driver,
            &log,
            ParkedFin::KeepParking,
            Some(posts.clone()),
            PARK,
        );
        let mut c = connect(addr(&s));
        c.write_all(b"a\n").expect("send");
        requests(&log, 1);
        let (_, id) = posts.lock().expect("posts").take().expect("parked");
        let killed = Instant::now();
        assert!(s.handle().kill(id, KillReason(7)), "{driver:?}");
        assert!(ends(&mut c), "{driver:?}");
        assert!(killed.elapsed() < PARK, "{driver:?}");
        assert!(eventually(WAIT, || log.closed().is_some()), "{driver:?}");
        assert_eq!(log.closed(), Some("killed"), "{driver:?}");
        assert_eq!(log.count(&Ev::ParkedFin), 0, "{driver:?}");
    }
}

/// A park that begins in the same turn as the previous one ended (a post, an empty
/// `Write`, `on_writable` parks again) still hears the FIN.
#[test]
fn test_a_park_right_after_a_park_hears_a_fin() {
    for &driver in DRIVERS {
        let log = Log::default();
        let posts: Posts = Arc::default();
        let s = server_waking(
            driver,
            &log,
            ParkedFin::Next(Step::Close),
            Some(posts.clone()),
            PARK,
            OnWake::Repark,
        );
        let mut c = connect(addr(&s));
        c.write_all(b"a\n").expect("send");
        requests(&log, 1);
        let (completer, id) = posts.lock().expect("posts").take().expect("parked");
        completer.post(id, 1, 0).expect("post");
        std::thread::sleep(Duration::from_millis(100));
        let fin = Instant::now();
        c.shutdown(Shutdown::Write).expect("shutdown");
        assert!(ends(&mut c), "{driver:?}");
        assert!(
            fin.elapsed() < SEEN,
            "{driver:?}: the second park did not hear the FIN: {:?}",
            log.events()
        );
        assert!(eventually(WAIT, || log.closed().is_some()), "{driver:?}");
        assert_eq!(log.count(&Ev::ParkedFin), 1, "{driver:?}");
    }
}

/// A park that begins while a receive is out (a post during a partial request)
/// still hears the FIN.
#[test]
fn test_a_park_during_a_partial_request_hears_a_fin() {
    for &driver in DRIVERS {
        let log = Log::default();
        let posts: Posts = Arc::default();
        let s = server_waking(
            driver,
            &log,
            ParkedFin::Next(Step::Close),
            Some(posts.clone()),
            PARK,
            OnWake::Park,
        );
        let mut c = connect(addr(&s));
        c.write_all(b"partial").expect("send");
        let parked = Instant::now();
        let (completer, id) = loop {
            if let Some(p) = posts.lock().expect("posts").take() {
                break p;
            }
            assert!(parked.elapsed() < WAIT, "{driver:?}: never read");
            std::thread::sleep(Duration::from_millis(1));
        };
        completer.post(id, 1, 0).expect("post");
        std::thread::sleep(Duration::from_millis(100));
        let fin = Instant::now();
        c.shutdown(Shutdown::Write).expect("shutdown");
        assert!(ends(&mut c), "{driver:?}");
        assert!(
            fin.elapsed() < SEEN,
            "{driver:?}: the park did not hear the FIN: {:?}",
            log.events()
        );
        assert!(eventually(WAIT, || log.closed().is_some()), "{driver:?}");
        assert_eq!(log.count(&Ev::ParkedFin), 1, "{driver:?}");
    }
}
