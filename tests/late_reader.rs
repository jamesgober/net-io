//! A reader that runs late judges its peer by what the peer sent, not by how long
//! the reader was away: bytes and the end of stream already waiting are taken before
//! a deadline or the minimum rate fails the connection (D-260). A peer that sends
//! slowly on purpose still fails, however slowly the reader reads.

mod common;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::addr;
use net_io::{
    AllowAll, CloseReason, ConnectOptions, ConnectionInfo, Direction, DriverKind, Input, Limits,
    ListenerSpec, MinRate, NetError, ServerBuilder, Session, SessionContext, Step, TcpConnection,
};

/// 256 B/s over 2 s, judged from 200 ms on, every 100 ms.
fn rate() -> MinRate {
    MinRate {
        grace: Duration::from_millis(200),
        check: Duration::from_millis(100),
        ..MinRate::new(256, Duration::from_secs(2))
    }
}

fn connect(addr: SocketAddr) -> TcpConnection {
    let limits = Limits::builder().min_rate(rate()).build().expect("limits");
    TcpConnection::connect_with(addr, ConnectOptions::new().limits(limits)).expect("connect")
}

/// A server that reads one request, answers `answer` and closes.
fn answers(answer: Vec<u8>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().expect("accept");
        let mut req = [0u8; 4];
        s.read_exact(&mut req).expect("request");
        s.write_all(&answer).expect("answer");
        // Dropped: the FIN follows the answer at once.
    });
    addr
}

/// Reads to the end of stream through a 64-byte buffer.
fn read_all(c: &mut TcpConnection) -> Result<Vec<u8>, NetError> {
    let mut got = Vec::new();
    let mut buf = [0u8; 64];
    loop {
        match c.recv(&mut buf)? {
            0 => return Ok(got),
            n => got.extend_from_slice(&buf[..n]),
        }
    }
}

#[test]
fn test_a_late_reader_takes_the_answer_and_end_of_stream_waiting() {
    let mut c = connect(answers(b"old".to_vec()));
    c.send_all(b"req\n").unwrap();
    // Away well past the grace: the answer and its FIN arrive meanwhile.
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(read_all(&mut c).unwrap(), b"old");
}

#[test]
fn test_a_late_reader_takes_an_answer_larger_than_its_buffer() {
    let answer = vec![b'x'; 20_000];
    let mut c = connect(answers(answer.clone()));
    c.send_all(b"req\n").unwrap();
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(read_all(&mut c).unwrap(), answer);
}

#[test]
fn test_a_trickler_fails_against_a_slow_reader() {
    // One byte every 100 ms (10 B/s), never done.
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().expect("accept");
        let mut req = [0u8; 4];
        s.read_exact(&mut req).expect("request");
        while s.write_all(b"t").is_ok() {
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    let mut c = connect(addr);
    c.send_all(b"req\n").unwrap();
    let began = Instant::now();
    let mut buf = [0u8; 64];
    let err = loop {
        match c.recv(&mut buf) {
            Ok(0) => panic!("the trickler never closes"),
            Ok(_) => std::thread::sleep(Duration::from_millis(300)),
            Err(e) => break e,
        }
        assert!(
            began.elapsed() < Duration::from_secs(10),
            "the trickler lived on"
        );
    };
    let took = began.elapsed();
    assert!(
        matches!(
            err,
            NetError::SlowPeer {
                direction: Direction::In
            }
        ),
        "{err:?}"
    );
    // The grace, one check, and at most two of the reader's pauses: one hand-over of
    // what waited, then the failing check. Generous for a loaded host.
    assert!(took < Duration::from_secs(3), "{took:?}");
}

/// Reads one line; `pi` alone makes the worker sleep past the read timeout first.
struct LateLine;

impl Session for LateLine {
    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        let Some(end) = input.bytes().iter().position(|&b| b == b'\n') else {
            if input.bytes() == b"pi" {
                std::thread::sleep(Duration::from_millis(800));
            }
            return Step::Read;
        };
        let line = input.bytes()[..=end].to_vec();
        input.consume(end + 1);
        cx.output().push_partial(&line);
        Step::Write
    }
}

#[test]
fn test_a_blocking_worker_that_reads_late_takes_the_rest_of_the_request() {
    let server = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0"))
        .driver(DriverKind::Blocking)
        .limits(
            Limits::builder()
                .read_timeout(Duration::from_millis(300))
                .build()
                .expect("limits"),
        )
        .sessions(|_: &ConnectionInfo| LateLine)
        .gate(AllowAll)
        .build()
        .expect("build");
    server.open_door().expect("open");
    let mut s = std::net::TcpStream::connect(addr(&server)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(b"pi").unwrap();
    std::thread::sleep(Duration::from_millis(100));
    // Inside the read timeout; the worker is asleep and reads it only after.
    s.write_all(b"ng\n").unwrap();
    let mut got = [0u8; 5];
    s.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ping\n");
}

/// Reads until the end of stream, sleeping past the read timeout at the first
/// bytes, and notes why it closed.
struct LateEnd(Arc<Mutex<Option<CloseReason>>>);

impl Session for LateEnd {
    fn on_data(&mut self, _cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        let n = input.bytes().len();
        input.consume(n);
        std::thread::sleep(Duration::from_millis(800));
        Step::Read
    }

    fn on_close(&mut self, _info: &ConnectionInfo, reason: CloseReason) {
        *self.0.lock().unwrap() = Some(reason);
    }
}

/// Why a blocking server whose session sleeps at the first bytes closed, when the
/// client sends one byte and then, during the sleep, only its FIN.
fn late_end_reason(limits: Limits) -> Option<CloseReason> {
    let reason = Arc::new(Mutex::new(None));
    let seen = reason.clone();
    let server = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0"))
        .driver(DriverKind::Blocking)
        .limits(limits)
        .sessions(move |_: &ConnectionInfo| LateEnd(seen.clone()))
        .gate(AllowAll)
        .build()
        .expect("build");
    server.open_door().expect("open");
    let mut s = std::net::TcpStream::connect(addr(&server)).unwrap();
    s.write_all(b"x").unwrap();
    std::thread::sleep(Duration::from_millis(100));
    // Only the FIN waits when the worker wakes: no byte to count.
    s.shutdown(Shutdown::Write).unwrap();
    let began = Instant::now();
    while reason.lock().unwrap().is_none() && began.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(20));
    }
    let got = reason.lock().unwrap().clone();
    got
}

#[test]
fn test_a_blocking_worker_that_reads_late_sees_the_end_of_stream_waiting() {
    let limits = Limits::builder()
        .read_timeout(Duration::from_millis(300))
        .idle_timeout(Duration::from_millis(300))
        .build()
        .expect("limits");
    let got = late_end_reason(limits);
    assert!(matches!(got, Some(CloseReason::PeerClosed)), "{got:?}");
}

#[test]
fn test_a_blocking_worker_below_the_rate_sees_the_end_of_stream_waiting() {
    // One byte in 800 ms misses 256 B/s; the FIN behind it has no bytes for the
    // count (FIONREAD reports 0), and is the end, not a slow peer.
    let limits = Limits::builder()
        .read_timeout(Duration::from_secs(10))
        .idle_timeout(Duration::from_secs(10))
        .min_rate(rate())
        .build()
        .expect("limits");
    let got = late_end_reason(limits);
    assert!(matches!(got, Some(CloseReason::PeerClosed)), "{got:?}");
}
