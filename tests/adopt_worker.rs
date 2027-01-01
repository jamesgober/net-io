//! `AdoptSpec::worker` (D-254): an adopted connection runs on the reactor worker
//! it names, a worker the server lacks or the blocking pool is refused, and a
//! session that opens a connection and adopts it onto its own worker gets the
//! other end's post without a wake.

#![cfg(feature = "reactor")]

mod common;

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use common::{addr, client};
use net_io::{
    AdoptSpec, AllowAll, ConfigReason, ConnectionId, ConnectionInfo, DriverKind, Input,
    ListenerSpec, NetError, Origin, Server, ServerBuilder, ServerHandle, Session, SessionContext,
    Step, WorkerId,
};

const WORKERS: u16 = 4;

/// What the sessions of one server share with the test.
#[derive(Default)]
struct Shared {
    handle: OnceLock<ServerHandle>,
    /// Where the upstream listener is, for a client session that dials it.
    upstream: OnceLock<SocketAddr>,
    /// The client connection waiting for its upstream's post.
    client: Mutex<Option<ConnectionId>>,
    /// The worker each adopted connection opened on.
    adopted_on: Mutex<Vec<WorkerId>>,
    /// What went wrong inside a session, for the test to report.
    errors: Mutex<Vec<String>>,
}

impl Shared {
    fn error(&self, what: String) {
        self.errors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(what);
    }
}

/// An adopted connection says which worker it runs on, then posts to the
/// client that adopted it, if one is waiting. A client connection, on any
/// input, dials the upstream, adopts it onto its own worker, and waits for the
/// adopted end's post, which it answers with its worker and the post's value.
struct Conn {
    shared: Arc<Shared>,
    adopted: bool,
}

impl Session for Conn {
    fn on_open(&mut self, cx: &mut SessionContext<'_>) -> Step {
        if !self.adopted {
            return Step::Read;
        }
        let worker = cx.worker();
        self.shared
            .adopted_on
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(worker);
        let _ = cx.output().push(format!("{}\n", worker.get()).as_bytes());
        let waiting = self
            .shared
            .client
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(id) = waiting {
            if let Err(e) = cx.completer().post(id, 1, u64::from(worker.get())) {
                self.shared.error(format!("post: {e}"));
            }
        }
        Step::Write
    }

    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        let n = input.bytes().len();
        input.consume(n);
        if self.adopted {
            return Step::Read;
        }
        let (Some(handle), Some(upstream)) = (self.shared.handle.get(), self.shared.upstream.get())
        else {
            self.shared.error("not set up".to_owned());
            return Step::Close;
        };
        *self
            .shared
            .client
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(cx.info().id);
        // Blocking, in a test: the worker waits for a local connect.
        let conn = match net_io::connect(upstream) {
            Ok(c) => c,
            Err(e) => {
                self.shared.error(format!("connect: {e}"));
                return Step::Close;
            }
        };
        if let Err(e) = handle.adopt(conn, AdoptSpec::new("main").worker(cx.worker())) {
            self.shared.error(format!("adopt: {e}"));
            return Step::Close;
        }
        Step::Read
    }

    fn on_wake(&mut self, cx: &mut SessionContext<'_>, _token: u32, value: u64) -> Step {
        let worker = cx.worker().get();
        let _ = cx.output().push(format!("{worker} {value}\n").as_bytes());
        Step::Write
    }
}

fn reactor(shared: &Arc<Shared>) -> Server {
    let s = shared.clone();
    let server = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0").name("main"))
        .driver(DriverKind::Reactor)
        .workers(WORKERS)
        .sessions(move |info: &ConnectionInfo| Conn {
            shared: s.clone(),
            adopted: info.origin == Origin::Adopted,
        })
        .gate(AllowAll)
        .build()
        .expect("build");
    let _ = shared.handle.set(server.handle());
    server.open_door().expect("open");
    server
}

/// A line from `stream`, within five seconds.
fn line(stream: &TcpStream) -> String {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let mut reader = BufReader::new(stream);
    let mut text = String::new();
    reader.read_line(&mut text).expect("a line");
    text.trim_end().to_owned()
}

#[test]
fn test_an_adopt_runs_on_the_worker_it_names() {
    let shared = Arc::new(Shared::default());
    let server = reactor(&shared);
    let upstream = TcpListener::bind("127.0.0.1:0").expect("bind");
    // Twice round the workers, in an order the least-loaded pick would not give.
    for i in [3u16, 1, 2, 0, 0, 3, 1, 2] {
        let conn = net_io::connect(upstream.local_addr().expect("addr")).expect("connect");
        let (theirs, _) = upstream.accept().expect("accept");
        server
            .adopt(
                conn,
                AdoptSpec::new("main").worker(WorkerId::for_testing(i)),
            )
            .expect("adopt");
        assert_eq!(line(&theirs), i.to_string(), "ran on the named worker");
    }
    let errors = shared.errors.lock().unwrap_or_else(PoisonError::into_inner);
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn test_an_adopt_naming_a_worker_the_server_lacks_is_refused() {
    let shared = Arc::new(Shared::default());
    let server = reactor(&shared);
    let upstream = TcpListener::bind("127.0.0.1:0").expect("bind");
    let conn = net_io::connect(upstream.local_addr().expect("addr")).expect("connect");
    let err = server
        .adopt(
            conn,
            AdoptSpec::new("main").worker(WorkerId::for_testing(WORKERS)),
        )
        .expect_err("no such worker");
    assert!(
        matches!(
            err,
            NetError::InvalidConfig {
                field: "worker",
                reason: ConfigReason::TooLarge { max }
            } if max == u64::from(WORKERS - 1)
        ),
        "{err:?}"
    );
    assert!(
        shared
            .adopted_on
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    );
}

#[test]
fn test_the_blocking_pool_refuses_a_named_worker() {
    let server = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0").name("main"))
        .driver(DriverKind::Blocking)
        .workers(2)
        .handler(|_conn| Ok(()))
        .gate(AllowAll)
        .build()
        .expect("build");
    let upstream = TcpListener::bind("127.0.0.1:0").expect("bind");
    let conn = net_io::connect(upstream.local_addr().expect("addr")).expect("connect");
    let err = server
        .adopt(conn, AdoptSpec::new("main").worker(WorkerId::first()))
        .expect_err("one queue");
    assert!(
        matches!(
            err,
            NetError::InvalidConfig {
                field: "worker",
                reason: ConfigReason::Inconsistent
            }
        ),
        "{err:?}"
    );
}

#[test]
fn test_a_session_adopts_onto_its_own_worker_and_hears_the_other_end() {
    let shared = Arc::new(Shared::default());
    let server = reactor(&shared);
    let upstream = TcpListener::bind("127.0.0.1:0").expect("bind");
    let _ = shared.upstream.set(upstream.local_addr().expect("addr"));
    for round in 0..8 {
        let mut c = client(addr(&server));
        let started = Instant::now();
        c.write_all(b"go").expect("write");
        let (theirs, _) = upstream.accept().expect("accept");
        let opened_on = line(&theirs);
        // "<client's worker> <the worker the post came from>"
        let answer = line(&c);
        let waited = started.elapsed();
        let mut parts = answer.split(' ');
        let (mine, posted) = (parts.next(), parts.next());
        assert_eq!(mine, posted, "round {round}: one worker, {answer:?}");
        assert_eq!(mine, Some(opened_on.as_str()), "round {round}");
        // Nothing wakes the worker for the adopt or the post: if either waited
        // for a wake, it would wait for the next timer instead.
        assert!(waited < Duration::from_secs(2), "round {round}: {waited:?}");
    }
    let errors = shared.errors.lock().unwrap_or_else(PoisonError::into_inner);
    assert!(errors.is_empty(), "{errors:?}");
}
