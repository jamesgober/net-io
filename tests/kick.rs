//! Waking a blocking worker out of its receive (D-248): on Linux a signal ends the
//! receive, elsewhere the worker polls first. Either way no wake is lost, and the
//! owner can choose the signal or turn it off.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{addr, client};
use net_io::{
    AllowAll, Completer, ConfigReason, ConnectionId, ConnectionInfo, DriverKind, Input,
    ListenerSpec, NetError, ServerBuilder, Session, SessionContext, Step, WakeSignal,
};

type Opened = mpsc::Sender<(Completer, ConnectionId)>;

/// Hands out its completer, swallows input, and writes each post's value on a line.
struct Poster(Opened);

impl Session for Poster {
    fn on_open(&mut self, cx: &mut SessionContext<'_>) -> Step {
        let _ = self.0.send((cx.completer(), cx.info().id));
        Step::Read
    }
    fn on_data(&mut self, _: &mut SessionContext<'_>, input: &mut Input) -> Step {
        let n = input.bytes().len();
        input.consume(n);
        Step::Read
    }
    fn on_wake(&mut self, cx: &mut SessionContext<'_>, _: u32, value: u64) -> Step {
        let _ = cx.output().push(format!("{value}\n").as_bytes());
        Step::Write
    }
    fn on_writable(&mut self, _: &mut SessionContext<'_>) -> Step {
        Step::Read
    }
}

fn poster_server(
    signal: WakeSignal,
) -> (net_io::Server, mpsc::Receiver<(Completer, ConnectionId)>) {
    let (tx, rx) = mpsc::channel();
    let tx = Mutex::new(tx);
    let server = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0"))
        .driver(DriverKind::Blocking)
        .workers(2)
        .wake_signal(signal)
        .sessions(move |_: &ConnectionInfo| Poster(tx.lock().expect("lock").clone()))
        .gate(AllowAll)
        .build()
        .expect("build");
    server.open_door().expect("open");
    (server, rx)
}

/// Posts race a worker that keeps receiving (a writer keeps it busy): each post
/// is answered within two seconds, so a wake that missed the receive would fail.
#[test]
fn test_wakes_racing_receives_are_never_lost() {
    const POSTS: u64 = 2_000;
    for signal in [WakeSignal::Auto, WakeSignal::Off] {
        let (server, rx) = poster_server(signal);
        let c = client(addr(&server));
        c.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let (completer, id) = rx.recv_timeout(Duration::from_secs(5)).expect("opened");
        let mut writer = c.try_clone().expect("clone");
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop2 = stop.clone();
        // Bytes now and then, so the worker goes in and out of its receive while
        // posts arrive, at every offset from them.
        let busy = std::thread::spawn(move || {
            let mut n = 0u32;
            while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
                if writer.write_all(b"x").is_err() {
                    break;
                }
                n = n.wrapping_add(1);
                if n % 7 == 0 {
                    std::thread::yield_now();
                }
            }
        });
        let mut lines = BufReader::new(c);
        for v in 1..=POSTS {
            loop {
                match completer.post(id, 1, v) {
                    Ok(()) => break,
                    Err(net_io::PostError::Full) => std::thread::yield_now(),
                    Err(e) => panic!("{signal:?}: post {v}: {e}"),
                }
            }
            let mut line = String::new();
            let n = lines
                .read_line(&mut line)
                .unwrap_or_else(|e| panic!("{signal:?}: post {v} lost: {e}"));
            assert!(n > 0, "{signal:?}: closed at post {v}");
            assert_eq!(line.trim(), v.to_string(), "{signal:?}");
        }
        // Nothing was closed under the posts (checked before the client goes).
        assert_eq!(server.stats().closed, 0, "{signal:?}");
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        drop(lines);
        let _ = busy.join();
        let _ = server.shutdown(Instant::now() + Duration::from_secs(2));
    }
}

/// A drain reaches idle connections at once, kick or poll, many times over.
#[test]
fn test_drains_reach_idle_receivers() {
    for signal in [WakeSignal::Auto, WakeSignal::Off] {
        for round in 0..20 {
            let server = echo_server(signal, 2);
            let mut conns: Vec<_> = (0..2).map(|_| client(addr(&server))).collect();
            // One exchange each, so both are past their first request (a drain
            // leaves a connection that has sent nothing alone for
            // `first_request_grace`) and between exchanges.
            for c in &mut conns {
                c.write_all(b"x").expect("write");
                let mut one = [0u8; 1];
                std::io::Read::read_exact(c, &mut one).expect("echo");
            }
            // Let both settle into their receive.
            std::thread::sleep(Duration::from_millis(20));
            let report = server.shutdown(Instant::now() + Duration::from_secs(5));
            assert!(
                report.took < Duration::from_millis(500),
                "{signal:?} round {round}: {:?}",
                report.took
            );
            assert_eq!(report.graceful, 2, "{signal:?} round {round}: {report:?}");
            for c in &mut conns {
                assert!(common::closed_by_server(c), "{signal:?} round {round}");
            }
        }
    }
}

#[test]
fn test_the_signal_in_use_is_reported() {
    let (server, _rx) = poster_server(WakeSignal::Auto);
    let s = server.wake_signal();
    if cfg!(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )) {
        let s = s.expect("a free realtime signal");
        // Auto again takes the same one: net-io holds it already.
        let (again, _rx) = poster_server(WakeSignal::Auto);
        assert_eq!(again.wake_signal(), Some(s));
        // Naming the one net-io holds is accepted.
        let (named, _rx) = poster_server(WakeSignal::Number(s));
        assert_eq!(named.wake_signal(), Some(s));
    } else {
        assert_eq!(s, None);
    }
    let (off, _rx) = poster_server(WakeSignal::Off);
    assert_eq!(off.wake_signal(), None);
}

#[test]
fn test_a_named_signal_must_be_realtime() {
    let built = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0"))
        .driver(DriverKind::Blocking)
        .wake_signal(WakeSignal::Number(10))
        .sessions(|_: &ConnectionInfo| Poster(mpsc::channel().0))
        .gate(AllowAll)
        .build();
    if cfg!(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )) {
        assert!(matches!(
            built,
            Err(NetError::InvalidConfig {
                field: "wake_signal",
                reason: ConfigReason::TooSmall { .. }
            })
        ));
    } else {
        // Other systems never use a signal; the choice is ignored.
        assert!(built.is_ok());
    }
}

/// A realtime signal the program handles itself is never taken: naming it fails,
/// and `Auto` passes it by.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn test_a_signal_with_a_handler_is_never_taken() {
    extern "C" fn mine(_: libc::c_int) {}
    // SAFETY: test only; installs a handler that does nothing on SIGRTMIN + 1,
    // a signal no other test uses.
    let s = unsafe {
        let s = libc::SIGRTMIN() + 1;
        let mut act: libc::sigaction = std::mem::zeroed();
        act.sa_sigaction = mine as extern "C" fn(libc::c_int) as usize;
        assert_eq!(libc::sigaction(s, &act, std::ptr::null_mut()), 0);
        s
    };
    let built = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0"))
        .driver(DriverKind::Blocking)
        .wake_signal(WakeSignal::Number(s))
        .sessions(|_: &ConnectionInfo| Poster(mpsc::channel().0))
        .gate(AllowAll)
        .build();
    assert!(matches!(
        built,
        Err(NetError::InvalidConfig {
            field: "wake_signal",
            reason: ConfigReason::InUse
        })
    ));
    let (server, _rx) = poster_server(WakeSignal::Auto);
    assert_ne!(server.wake_signal(), Some(s));
}

/// The reactor never uses a signal.
#[cfg(feature = "reactor")]
#[test]
fn test_the_reactor_takes_no_signal() {
    let server = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0"))
        .driver(DriverKind::Reactor)
        .sessions(|_: &ConnectionInfo| Poster(mpsc::channel().0))
        .gate(AllowAll)
        .build()
        .expect("build");
    assert_eq!(server.wake_signal(), None);
}

/// Echoes what it reads.
struct Echo;

fn echo_server(signal: WakeSignal, workers: u16) -> net_io::Server {
    let server = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0"))
        .driver(DriverKind::Blocking)
        .workers(workers)
        .wake_signal(signal)
        .sessions(|_: &ConnectionInfo| Echo)
        .gate(AllowAll)
        .build()
        .expect("build");
    server.open_door().expect("open");
    server
}

impl Session for Echo {
    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        let taken = cx.output().push_partial(input.bytes());
        input.consume(taken);
        Step::Write
    }
}

/// A drain racing a request that arrives as the worker is kicked: whatever the
/// order, the request is answered or the connection closes as drained, the read
/// never waits out a timeout, and nothing is killed at the deadline.
#[test]
fn test_a_drain_racing_a_request_ends_cleanly() {
    for signal in [WakeSignal::Auto, WakeSignal::Off] {
        for round in 0..200u32 {
            let server = echo_server(signal, 1);
            let mut c = client(addr(&server));
            c.set_read_timeout(Some(Duration::from_secs(3)))
                .expect("timeout");
            // One exchange first, so the connection is past its first request.
            c.write_all(b"a").expect("write");
            let mut one = [0u8; 1];
            std::io::Read::read_exact(&mut c, &mut one).expect("first reply");
            let report = std::thread::scope(|s| {
                let drain = s.spawn(|| server.drain(Instant::now() + Duration::from_secs(5)));
                // Offsets from 0 to about 200 us, so the request lands before,
                // during and after the kick.
                let spin = Instant::now();
                while spin.elapsed() < Duration::from_micros(u64::from(round)) {
                    std::hint::spin_loop();
                }
                let _ = c.write_all(b"b");
                let mut got = [0u8; 1];
                let started = Instant::now();
                match std::io::Read::read(&mut c, &mut got) {
                    // Answered, or closed as drained: both are clean.
                    Ok(1) => assert_eq!(&got, b"b", "{signal:?} round {round}"),
                    Ok(_) => {}
                    // A reset (Windows says aborted) when the close beat the reply.
                    Err(e) => assert!(
                        matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                        ),
                        "{signal:?} round {round}: {e} after {:?}",
                        started.elapsed()
                    ),
                }
                // The FIN ends the close linger of an answered connection, which
                // otherwise holds the drain for its length.
                let _ = c.shutdown(std::net::Shutdown::Write);
                drain.join().expect("drain")
            });
            assert_eq!(report.killed, 0, "{signal:?} round {round}: {report:?}");
            assert!(
                report.took < Duration::from_secs(2),
                "{signal:?} round {round}: {report:?}"
            );
        }
    }
}
