//! A worker that stalls past a connection's deadline, with that connection's bytes,
//! FIN, or room to send already waiting, serves them; it does not cut the connection
//! for time it spent elsewhere (D-260). A worker's turn takes what is ready before it
//! judges deadlines, and a connection whose result the worker has not seen yet gets
//! one more turn. A flood does not hold the deadlines off: an idle or trickling
//! connection still ends within its limit and a turn.
//!
//! `NET_IO_STALL_CONNECTIONS` sets the many-connections case (default 50, within
//! macOS's stock 256 descriptors); the `idle` CI job runs 1,000 under a raised limit.

#![cfg(feature = "reactor")]

mod common;

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{addr, client};
use net_io::{
    AdoptSpec, AllowAll, CloseReason, ConnectionInfo, DriverKind, Input, Limits, LimitsBuilder,
    ListenerSpec, MinRate, PrefixPolicy, Server, ServerBuilder, Session, SessionContext, Step,
};

/// How long the worker stalls: well past every limit below.
const STALL: Duration = Duration::from_millis(1_500);

/// What `big` asks for: more than loopback buffers hold, so the send blocks.
const BIG: usize = 32 << 20;

/// Answers each line; `stall` blocks the worker first, `big` answers `BIG` bytes.
/// Notes why the connection closed.
#[derive(Default)]
struct Lines {
    left: usize,
    closed: Option<Closes>,
}

impl Lines {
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

impl Session for Lines {
    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        let Some(end) = input.bytes().iter().position(|&b| b == b'\n') else {
            return Step::Read;
        };
        let line = input.bytes()[..=end].to_vec();
        input.consume(end + 1);
        match line.as_slice() {
            b"stall\n" => std::thread::sleep(STALL),
            b"big\n" => {
                self.left = BIG;
                return self.more(cx);
            }
            _ => {}
        }
        let taken = cx.output().push_partial(&line);
        assert_eq!(taken, line.len());
        Step::Write
    }

    fn on_writable(&mut self, cx: &mut SessionContext<'_>) -> Step {
        if self.left > 0 {
            return self.more(cx);
        }
        Step::Read
    }

    fn on_close(&mut self, info: &ConnectionInfo, reason: CloseReason) {
        if let Some(closed) = &self.closed {
            closed
                .lock()
                .unwrap()
                .push((info.peer.socket_addr(), reason));
        }
    }
}

fn server(limits: Limits) -> Server {
    noting(limits, Arc::new(Mutex::new(Vec::new())))
}

/// Each closed connection's peer address and reason.
type Closes = Arc<Mutex<Vec<(Option<std::net::SocketAddr>, CloseReason)>>>;

/// `server`, noting each close in `closed`.
fn noting(limits: Limits, closed: Closes) -> Server {
    let server = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0").name("main"))
        .driver(DriverKind::Reactor)
        .workers(1)
        .limits(limits)
        .sessions(move |_: &ConnectionInfo| Lines {
            left: 0,
            closed: Some(closed.clone()),
        })
        .gate(AllowAll)
        .build()
        .expect("build");
    server.open_door().expect("open");
    server
}

fn limits() -> LimitsBuilder {
    Limits::builder().tick(Duration::from_millis(10))
}

/// Sends `stall` on its own connection, so the one worker blocks for `STALL`;
/// returns once the worker has it.
fn stall_the_worker(server: &Server) -> std::thread::JoinHandle<()> {
    let mut s = client(addr(server));
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let t = std::thread::spawn(move || {
        s.write_all(b"stall\n").unwrap();
        let mut back = [0u8; 6];
        s.read_exact(&mut back).unwrap();
    });
    std::thread::sleep(Duration::from_millis(100));
    t
}

fn answer(s: &mut TcpStream, want: &[u8]) -> Result<(), String> {
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut got = vec![0u8; want.len()];
    match s.read_exact(&mut got) {
        Ok(()) if got == want => Ok(()),
        Ok(()) => Err(format!("got {:?}", String::from_utf8_lossy(&got))),
        Err(e) => Err(format!("{e}")),
    }
}

#[test]
fn test_an_idle_connection_whose_request_arrived_during_a_stall_is_served() {
    let server = server(
        limits()
            .idle_timeout(Duration::from_millis(400))
            .build()
            .unwrap(),
    );
    let mut waiting = client(addr(&server));
    let stalled = stall_the_worker(&server);
    // Within its idle timeout; the worker sees it only after the stall.
    waiting.write_all(b"ping\n").unwrap();
    let r = answer(&mut waiting, b"ping\n");
    stalled.join().unwrap();
    r.unwrap();
}

#[test]
fn test_a_request_finished_during_a_stall_is_served_past_the_read_timeout() {
    let server = server(
        limits()
            .read_timeout(Duration::from_millis(400))
            .build()
            .unwrap(),
    );
    let mut waiting = client(addr(&server));
    waiting.write_all(b"pi").unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let stalled = stall_the_worker(&server);
    waiting.write_all(b"ng\n").unwrap();
    let r = answer(&mut waiting, b"ping\n");
    stalled.join().unwrap();
    r.unwrap();
}

#[test]
fn test_a_request_and_fin_sent_during_a_stall_are_answered_and_closed_cleanly() {
    let server = server(
        limits()
            .idle_timeout(Duration::from_millis(400))
            .build()
            .unwrap(),
    );
    let mut waiting = client(addr(&server));
    let stalled = stall_the_worker(&server);
    waiting.write_all(b"ping\n").unwrap();
    waiting.shutdown(Shutdown::Write).unwrap();
    waiting
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut got = Vec::new();
    let r = waiting.read_to_end(&mut got);
    stalled.join().unwrap();
    r.unwrap();
    assert_eq!(got, b"ping\n");
}

#[test]
fn test_a_fin_alone_sent_during_a_stall_is_the_peer_closing_not_idle() {
    let closed: Closes = Arc::new(Mutex::new(Vec::new()));
    let server = noting(
        limits()
            .idle_timeout(Duration::from_millis(400))
            .build()
            .unwrap(),
        closed.clone(),
    );
    let mut waiting = client(addr(&server));
    let me = waiting.local_addr().ok();
    waiting.write_all(b"ping\n").unwrap();
    answer(&mut waiting, b"ping\n").unwrap();
    let stalled = stall_the_worker(&server);
    // No byte, only the end: nothing for a byte count to see.
    waiting.shutdown(Shutdown::Write).unwrap();
    let mut rest = Vec::new();
    let r = waiting.read_to_end(&mut rest);
    stalled.join().unwrap();
    r.unwrap();
    let mine = || {
        closed
            .lock()
            .unwrap()
            .iter()
            .find(|(peer, _)| *peer == me)
            .map(|(_, reason)| *reason)
    };
    let began = Instant::now();
    while mine().is_none() && began.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(20));
    }
    // Only this connection: the stall's own one closes when its client thread gets
    // to it, which on a loaded machine may be after its idle timeout.
    let got = mine();
    assert!(
        matches!(got, Some(CloseReason::PeerClosed)),
        "{got:?} of {:?}",
        closed.lock().unwrap()
    );
}

#[test]
fn test_a_connection_accepted_during_a_stall_is_served() {
    let server = server(
        limits()
            .idle_timeout(Duration::from_millis(400))
            .handshake_timeout(Duration::from_millis(400))
            .build()
            .unwrap(),
    );
    let stalled = stall_the_worker(&server);
    // Connected while the worker is away: its clock may start at the accept.
    let mut late = client(addr(&server));
    std::thread::sleep(Duration::from_millis(100));
    late.write_all(b"ping\n").unwrap();
    let r = answer(&mut late, b"ping\n");
    stalled.join().unwrap();
    r.unwrap();
}

#[test]
fn test_a_connection_adopted_during_a_stall_is_served() {
    // The adopt lies in the worker's inbox through the stall, its request with it.
    let server = server(
        limits()
            .idle_timeout(Duration::from_millis(400))
            .handshake_timeout(Duration::from_millis(400))
            .build()
            .unwrap(),
    );
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let dialed = net_io::connect(upstream.local_addr().unwrap()).unwrap();
    let (mut far, _) = upstream.accept().unwrap();
    let stalled = stall_the_worker(&server);
    server.adopt(dialed, AdoptSpec::new("main")).unwrap();
    far.write_all(b"ping\n").unwrap();
    std::thread::sleep(Duration::from_millis(600));
    let r = answer(&mut far, b"ping\n");
    stalled.join().unwrap();
    r.unwrap();
}

#[test]
fn test_room_to_send_made_during_a_stall_keeps_the_connection() {
    let server = server(
        limits()
            .write_timeout(Duration::from_millis(400))
            .build()
            .unwrap(),
    );
    let mut big = client(addr(&server));
    big.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    big.write_all(b"big\n").unwrap();
    // Let the send fill the buffers and block.
    std::thread::sleep(Duration::from_millis(200));
    let stalled = stall_the_worker(&server);
    // Now read everything: room is made while the worker is away, and after.
    let mut total = 0usize;
    let mut buf = vec![0u8; 256 << 10];
    let mut err = None;
    while total < BIG {
        match big.read(&mut buf) {
            Ok(0) => {
                err = Some(format!("closed after {total} bytes"));
                break;
            }
            Ok(n) => total += n,
            Err(e) => {
                err = Some(format!("after {total} bytes: {e}"));
                break;
            }
        }
    }
    stalled.join().unwrap();
    assert!(err.is_none(), "{err:?}");
}

#[test]
fn test_bytes_that_meet_the_rate_are_counted_though_the_worker_stalled() {
    // 64 B/s over 2 s after a 1 ms grace: the 10 bytes before the stall miss it, the
    // 1,000 with those sent during it meet it, counted over the whole time.
    let rate = MinRate {
        grace: Duration::from_millis(1),
        check: Duration::from_millis(100),
        ..MinRate::new(64, Duration::from_secs(2))
    };
    let server = server(limits().min_rate(rate).build().unwrap());
    let mut waiting = client(addr(&server));
    let head = vec![b'a'; 10];
    waiting.write_all(&head).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let stalled = stall_the_worker(&server);
    let mut rest = vec![b'b'; 990];
    rest.push(b'\n');
    waiting.write_all(&rest).unwrap();
    let mut want = head;
    want.extend_from_slice(&rest);
    let r = answer(&mut waiting, &want);
    stalled.join().unwrap();
    r.unwrap();
}

#[test]
fn test_many_connections_with_requests_waiting_after_a_stall_are_all_served() {
    let count: usize = std::env::var("NET_IO_STALL_CONNECTIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(50);
    let cap = u32::try_from(count + 16).unwrap();
    let server = server(
        limits()
            .max_connections(cap)
            .max_per_source(cap, PrefixPolicy::DEFAULT)
            .backlog(4096)
            .idle_timeout(Duration::from_millis(1_200))
            .build()
            .unwrap(),
    );
    let mut conns: Vec<TcpStream> = (0..count).map(|_| client(addr(&server))).collect();
    let stalled = stall_the_worker(&server);
    for c in &mut conns {
        c.write_all(b"ping\n").unwrap();
    }
    // The stall outlasts every idle timeout; all their requests wait.
    let mut failed = Vec::new();
    for (i, c) in conns.iter_mut().enumerate() {
        if let Err(e) = answer(c, b"ping\n") {
            failed.push(format!("{i}: {e}"));
        }
    }
    stalled.join().unwrap();
    assert!(
        failed.is_empty(),
        "{} of {count} failed, first {:?}",
        failed.len(),
        failed.first()
    );
}

/// A client that echoes lines as fast as it can, keeping the one worker busy.
fn flood(server: &Server) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let stop = Arc::new(AtomicBool::new(false));
    let mut s = client(addr(server));
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let flag = stop.clone();
    let t = std::thread::spawn(move || {
        let mut msg = vec![b'f'; 1023];
        msg.push(b'\n');
        let mut back = vec![0u8; msg.len()];
        while !flag.load(Ordering::Relaxed) {
            if s.write_all(&msg).is_err() || s.read_exact(&mut back).is_err() {
                break;
            }
        }
    });
    (stop, t)
}

/// How long until the server closes `s`: the read ends or fails then.
fn closed_after(s: &mut TcpStream, began: Instant) -> Duration {
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut buf = [0u8; 16];
    loop {
        match s.read(&mut buf) {
            Ok(0) => return began.elapsed(),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                panic!("not closed within 10 s")
            }
            Err(_) => return began.elapsed(),
        }
    }
}

#[test]
fn test_a_flood_does_not_hold_off_an_idle_deadline() {
    let server = server(
        limits()
            .idle_timeout(Duration::from_millis(300))
            .build()
            .unwrap(),
    );
    let (stop, flooder) = flood(&server);
    std::thread::sleep(Duration::from_millis(100));
    let began = Instant::now();
    let mut idle = client(addr(&server));
    let took = closed_after(&mut idle, began);
    stop.store(true, Ordering::Relaxed);
    flooder.join().unwrap();
    // The limit, one tick of reprieve, and a turn of the flood; generous for CI.
    assert!(took >= Duration::from_millis(290), "{took:?}");
    assert!(took < Duration::from_millis(1_300), "{took:?}");
}

#[test]
fn test_a_flood_does_not_save_a_trickler() {
    let rate = MinRate {
        grace: Duration::from_millis(200),
        check: Duration::from_millis(100),
        ..MinRate::new(256, Duration::from_secs(2))
    };
    let server = server(limits().min_rate(rate).build().unwrap());
    let (stop, flooder) = flood(&server);
    std::thread::sleep(Duration::from_millis(100));
    let began = Instant::now();
    let mut slow = client(addr(&server));
    let mut writer = slow.try_clone().unwrap();
    let trickle = std::thread::spawn(move || {
        while writer.write_all(b"t").is_ok() {
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    let took = closed_after(&mut slow, began);
    stop.store(true, Ordering::Relaxed);
    flooder.join().unwrap();
    let _ = trickle.join();
    // The grace and a check (10 B/s never meets 256 B/s), then a turn; generous.
    assert!(took < Duration::from_secs(2), "{took:?}");
}
