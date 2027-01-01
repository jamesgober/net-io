//! The pattern `SessionContext::dial` documents, run whole (D-256): a client
//! session dials an upstream, parks, and is woken by the dialed session's post.
//!
//! Four endings: the answer arrives (and the upstream connection is kept for
//! reuse); the upstream refuses (502); the client leaves while the dial is still
//! connecting (the dial opens, sees that, and closes); the client leaves in the
//! middle of the answer (the upstream connection is not kept).

#![cfg(feature = "reactor")]

mod common;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use common::{addr, client, eventually};
use net_io::{
    AllowAll, CloseReason, Completer, ConnectionId, ConnectionInfo, DialSpec, DriverKind, Input,
    Limits, ListenerSpec, OsErrorClass, ParkedFin, Server, ServerBuilder, Session, SessionContext,
    Step, WorkerId,
};

const WAIT: Duration = Duration::from_secs(10);

/// One exchange: what the client session and its dialed session share.
struct Pair {
    client: ConnectionId,
    completer: Completer,
    request: String,
    state: Mutex<PairState>,
}

#[derive(Default)]
struct PairState {
    answer: Option<String>,
    failed: Option<CloseReason>,
    gone: bool,
}

impl Pair {
    fn state(&self) -> std::sync::MutexGuard<'_, PairState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tells the client something changed. A client that is gone is never
    /// reached: the post is refused, or counted stale if it closed after.
    fn tell(&self) {
        let _ = self.completer.post(self.client, 0, 0);
    }
}

/// What the test watches.
#[derive(Default)]
struct World {
    upstream: OnceLock<SocketAddr>,
    refusing: OnceLock<SocketAddr>,
    /// Upstream connections kept for reuse after a finished answer.
    pooled: AtomicUsize,
    /// Dialed sessions that found their client gone, and where.
    saw_gone: Mutex<Vec<&'static str>>,
    /// How dialed connections ended.
    upstream_closed: Mutex<Vec<CloseReason>>,
    /// Client sessions closed so far.
    clients_closed: AtomicUsize,
    /// The worker a blocker holds, and its release.
    blocked: OnceLock<u16>,
    release: AtomicBool,
    dialed_live: AtomicUsize,
}

impl World {
    fn gone_at(&self, at: &'static str) {
        self.saw_gone
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(at);
    }
}

// ---- the client side ------------------------------------------------------------

struct Client {
    world: Arc<World>,
    pair: Option<Arc<Pair>>,
}

impl Session for Client {
    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        let Some(end) = input.bytes().iter().position(|&b| b == b'\n') else {
            return Step::Read;
        };
        let line = String::from_utf8_lossy(&input.bytes()[..end]).into_owned();
        input.consume(end + 1);
        if line == "BLOCK" {
            // Holds this worker, so a dial sent to it waits in its inbox.
            let _ = self.world.blocked.set(cx.worker().get());
            while !self.world.release.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(2));
            }
            return Step::Read;
        }
        let (target, worker, leave) = match line.as_str() {
            "GET" | "SLOW" => (self.world.upstream.get(), None, false),
            "REFUSED" => (self.world.refusing.get(), None, false),
            "LEAVE" => (
                self.world.upstream.get(),
                self.world.blocked.get().map(|w| WorkerId::for_testing(*w)),
                true,
            ),
            _ => return Step::Close,
        };
        let Some(target) = target else {
            return Step::Close;
        };
        let pair = Arc::new(Pair {
            client: cx.info().id,
            completer: cx.completer(),
            request: format!("{line}\n"),
            state: Mutex::new(PairState::default()),
        });
        let mut spec = DialSpec::tcp(*target).idle(Duration::from_secs(5));
        if let Some(w) = worker {
            spec = spec.worker(w);
        }
        let upstream = Upstream::new(pair.clone(), &self.world);
        if cx.dial(spec, upstream).is_err() {
            let _ = cx.output().push(b"503\n");
            return Step::Write;
        }
        self.pair = Some(pair);
        if leave {
            // The client goes before the dial has even connected.
            return Step::Close;
        }
        Step::Park {
            until: Some(cx.now() + WAIT),
        }
    }

    fn on_wake(&mut self, cx: &mut SessionContext<'_>, _token: u32, _value: u64) -> Step {
        let Some(pair) = self.pair.as_ref() else {
            return Step::Read;
        };
        let reply = {
            let s = pair.state();
            match (&s.answer, &s.failed) {
                (Some(a), _) => format!("200 {a}\n"),
                (None, Some(r)) => format!("502 {}\n", r.as_str()),
                (None, None) => return Step::Park { until: None },
            }
        };
        self.pair = None;
        let _ = cx.output().push(reply.as_bytes());
        Step::Write
    }

    fn on_peer_closed_while_parked(&mut self, _cx: &mut SessionContext<'_>) -> ParkedFin {
        // The client gave up.
        ParkedFin::Next(Step::Close)
    }

    fn on_close(&mut self, _info: &ConnectionInfo, _reason: CloseReason) {
        if let Some(pair) = self.pair.take() {
            pair.state().gone = true;
        }
        self.world.clients_closed.fetch_add(1, Ordering::AcqRel);
    }
}

// ---- the dialed side ------------------------------------------------------------

struct Upstream {
    pair: Arc<Pair>,
    world: Arc<World>,
    got: Vec<u8>,
}

impl Upstream {
    fn new(pair: Arc<Pair>, world: &Arc<World>) -> Upstream {
        world.dialed_live.fetch_add(1, Ordering::AcqRel);
        Upstream {
            pair,
            world: world.clone(),
            got: Vec::new(),
        }
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.world.dialed_live.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Session for Upstream {
    fn on_open(&mut self, cx: &mut SessionContext<'_>) -> Step {
        if self.pair.state().gone {
            self.world.gone_at("open");
            return Step::Close;
        }
        let _ = cx.output().push(self.pair.request.as_bytes());
        Step::Write
    }

    fn on_data(&mut self, _cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        self.got.extend_from_slice(input.bytes());
        let n = input.bytes().len();
        input.consume(n);
        let gone = self.pair.state().gone;
        let Some(end) = self.got.iter().position(|&b| b == b'\n') else {
            if gone {
                // Mid-answer and nobody to give it to: not reusable.
                self.world.gone_at("partial");
                return Step::Close;
            }
            return Step::Read;
        };
        if gone {
            self.world.gone_at("answer");
            return Step::Close;
        }
        let answer = String::from_utf8_lossy(&self.got[..end]).into_owned();
        self.got.drain(..=end);
        self.pair.state().answer = Some(answer);
        self.pair.tell();
        // A finished answer: the connection may serve the next exchange.
        self.world.pooled.fetch_add(1, Ordering::AcqRel);
        Step::Read
    }

    fn on_close(&mut self, _info: &ConnectionInfo, reason: CloseReason) {
        self.world
            .upstream_closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(reason);
        let told = {
            let mut s = self.pair.state();
            if s.answer.is_none() && !s.gone {
                s.failed = Some(reason);
                true
            } else {
                false
            }
        };
        if told {
            self.pair.tell();
        }
    }
}

// ---- the test harness -----------------------------------------------------------

fn server(world: &Arc<World>) -> Server {
    let w = world.clone();
    let server = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0"))
        .driver(DriverKind::Reactor)
        .workers(4)
        .limits(Limits::builder().max_dialed(64).build().expect("limits"))
        .sessions(move |_info: &ConnectionInfo| Client {
            world: w.clone(),
            pair: None,
        })
        .gate(AllowAll)
        .build()
        .expect("build");
    server.open_door().expect("open");
    server
}

fn line(s: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match s.read(&mut b) {
            Ok(1) if b[0] != b'\n' => out.push(b[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn accept(l: &TcpListener) -> TcpStream {
    let (s, _) = l.accept().expect("accept");
    s.set_read_timeout(Some(WAIT)).expect("timeout");
    s
}

fn settled(server: &Server, world: &World) -> bool {
    eventually(WAIT, || {
        server.stats().open == 0 && world.dialed_live.load(Ordering::Acquire) == 0
    })
}

#[test]
fn test_the_answer_arrives() {
    let world = Arc::new(World::default());
    let up = TcpListener::bind("127.0.0.1:0").expect("bind");
    let _ = world.upstream.set(up.local_addr().expect("addr"));
    let server = server(&world);
    let mut c = client(addr(&server));
    c.write_all(b"GET\n").expect("write");
    let mut far = accept(&up);
    assert_eq!(line(&mut far), "GET");
    far.write_all(b"pong\n").expect("answer");
    assert_eq!(line(&mut c), "200 pong");
    assert_eq!(world.pooled.load(Ordering::Acquire), 1);
    drop(c);
    drop(far);
    assert!(settled(&server, &world));
}

#[test]
fn test_the_upstream_refuses() {
    let world = Arc::new(World::default());
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr")
    };
    let _ = world.refusing.set(closed);
    let server = server(&world);
    let mut c = client(addr(&server));
    c.write_all(b"REFUSED\n").expect("write");
    assert_eq!(line(&mut c), "502 dial_failed");
    assert_eq!(
        world
            .upstream_closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_slice(),
        [CloseReason::DialFailed(OsErrorClass::Refused)]
    );
    assert_eq!(world.pooled.load(Ordering::Acquire), 0);
    drop(c);
    assert!(settled(&server, &world));
}

#[test]
fn test_the_client_leaves_while_the_dial_connects() {
    let world = Arc::new(World::default());
    let up = TcpListener::bind("127.0.0.1:0").expect("bind");
    let _ = world.upstream.set(up.local_addr().expect("addr"));
    let server = server(&world);
    // Hold one worker: the dial is sent there and waits in its inbox.
    let mut blocker = client(addr(&server));
    blocker.write_all(b"BLOCK\n").expect("write");
    assert!(eventually(WAIT, || world.blocked.get().is_some()));
    let mut c = client(addr(&server));
    c.write_all(b"LEAVE\n").expect("write");
    c.shutdown(Shutdown::Write).expect("fin");
    // The client session is gone before the dial's worker has even taken it.
    assert!(eventually(WAIT, || world
        .clients_closed
        .load(Ordering::Acquire)
        == 1));
    world.release.store(true, Ordering::Release);
    // The dial connects, opens, sees the client gone, and closes: no request.
    let mut far = accept(&up);
    assert_eq!(line(&mut far), "", "nothing was sent");
    assert!(eventually(WAIT, || {
        world
            .saw_gone
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_slice()
            == ["open"]
    }));
    assert_eq!(world.pooled.load(Ordering::Acquire), 0);
    drop(blocker);
    drop(c);
    assert!(settled(&server, &world));
}

#[test]
fn test_the_client_leaves_in_the_middle_of_the_answer() {
    let world = Arc::new(World::default());
    let up = TcpListener::bind("127.0.0.1:0").expect("bind");
    let _ = world.upstream.set(up.local_addr().expect("addr"));
    let server = server(&world);
    let mut c = client(addr(&server));
    c.write_all(b"SLOW\n").expect("write");
    let mut far = accept(&up);
    assert_eq!(line(&mut far), "SLOW");
    far.write_all(b"par").expect("part");
    std::thread::sleep(Duration::from_millis(100));
    // The client gives up.
    c.shutdown(Shutdown::Write).expect("fin");
    assert!(eventually(WAIT, || world
        .clients_closed
        .load(Ordering::Acquire)
        == 1));
    far.write_all(b"t").expect("more");
    // The upstream connection is closed, not kept.
    let mut rest = [0u8; 8];
    let end = Instant::now() + WAIT;
    while Instant::now() < end {
        match far.read(&mut rest) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    assert_eq!(
        world
            .saw_gone
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_slice(),
        ["partial"]
    );
    assert_eq!(world.pooled.load(Ordering::Acquire), 0);
    drop(c);
    assert!(settled(&server, &world));
}
