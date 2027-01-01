//! Two servers in one process on one listening socket from `release_listeners`, as a
//! supervisor restarts a service in place (register R-43, serve-net's restart test):
//! under load the new server starts, the old one closes its door and drains, and no
//! connection is refused, reset, or left unanswered.
//!
//! Each server has headroom over the load (64 workers, and a per-source cap to
//! match): the blocking driver's caps are one connection per worker and 16 per
//! source by default, and a new server whose workers start slowly on a loaded host
//! refuses at those caps with a reset, which is what R-43 turned out to be.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use net_io::{
    AllowAll, ConnectOptions, ConnectionId, ConnectionInfo, DriverKind, Event, EventSink, Input,
    Limits, ListenerHandle, ListenerSpec, NetError, PrefixPolicy, Server, ServerBuilder, Session,
    SessionContext, Step, TcpConnection,
};

/// The test's clock: every line of a trace is in milliseconds from here.
fn since_start() -> f64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs_f64() * 1e3
}

/// What each server did with each connection, by the client's port, so a failure
/// shows which server took the connection and when it closed it (register R-57).
#[derive(Default)]
struct Trace {
    lines: Mutex<Vec<(u16, String)>>,
    ports: Mutex<HashMap<ConnectionId, u16>>,
}

impl Trace {
    fn for_port(&self, port: u16) -> Vec<String> {
        let lines = self.lines.lock().expect("lock");
        lines
            .iter()
            .filter(|(p, _)| *p == port)
            .map(|(_, l)| l.clone())
            .collect()
    }
}

/// A server's events into the shared trace, marked with its word.
struct Traced(&'static str, Arc<Trace>);

impl EventSink for Traced {
    fn event(&self, event: &Event) {
        let t = since_start();
        let (port, line) = match *event {
            Event::Accepted { id, peer, .. } => {
                let port = peer.map_or(0, |p| p.port());
                self.1.ports.lock().expect("lock").insert(id, port);
                (port, format!("{t:.1} ms {} accepted {id:?}", self.0))
            }
            Event::Closed {
                id,
                reason,
                bytes_in,
                bytes_out,
                lifetime,
            } => {
                let port = self.1.ports.lock().expect("lock").remove(&id).unwrap_or(0);
                (
                    port,
                    format!(
                        "{t:.1} ms {} closed {id:?}: {reason:?}, {bytes_in} in, {bytes_out} out, open {lifetime:?}",
                        self.0
                    ),
                )
            }
            Event::Refused { peer, cause } => (
                peer.map_or(0, |p| p.port()),
                format!("{t:.1} ms {} refused: {cause:?}", self.0),
            ),
            _ => return,
        };
        self.1.lines.lock().expect("lock").push((port, line));
    }
}

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n";

/// A client-side shortage of local ports (a shared host's TIME_WAIT), not a refusal.
fn out_of_ports(e: &NetError) -> bool {
    let codes: &[i32] = if cfg!(windows) {
        &[10048, 10049, 10055]
    } else {
        &[98, 99, 48, 49]
    };
    matches!(e, NetError::AddrNotAvailable { .. })
        || e.os_error_code().is_some_and(|c| codes.contains(&c))
}

/// One request on a new connection, written before the reply is read as an HTTP
/// client does: the server's word, or what went wrong.
///
/// The client resets once it has the reply. The server closes first, so a
/// graceful close here would leave the server a TIME_WAIT entry for every
/// connection, and Windows drops a SYN whose four-tuple matches one (register
/// R-53): with thousands of loopback connections a client could reuse a port and
/// wait 21 s for an answer. The reset ends the server's side at once.
fn one_request(addr: SocketAddr) -> Result<(), String> {
    let begun = since_start();
    let mut tries = 0;
    let options = ConnectOptions::new().timeout(Duration::from_secs(10));
    let mut c = loop {
        match TcpConnection::connect_with(addr, options.clone()) {
            Ok(c) => break c,
            Err(e) if out_of_ports(&e) && tries < 100 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(format!("connect: {e}")),
        }
    };
    let port = c.local_addr().port();
    let connected = since_start();
    let at = |what: String| {
        format!(
            "port {port}: {what} (began {begun:.1} ms, connected {connected:.1} ms, now {:.1} ms)",
            since_start()
        )
    };
    c.send_all(REQUEST).map_err(|e| at(format!("write: {e}")))?;
    let mut got = Vec::new();
    let mut first = None;
    let mut buf = [0u8; 64];
    loop {
        match c.recv(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                first.get_or_insert_with(since_start);
                got.extend_from_slice(&buf[..n]);
            }
            Err(e) => {
                return Err(at(format!(
                    "read after {:?} (first byte at {first:.1?} ms): {e}",
                    String::from_utf8_lossy(&got)
                )));
            }
        }
    }
    c.abort();
    if got == b"old" || got == b"new" {
        Ok(())
    } else {
        Err(at(format!("reply: {got:?}")))
    }
}

/// Answers one whole request with its server's word, then closes.
struct Reply(&'static [u8]);

impl Session for Reply {
    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        if !input.bytes().windows(4).any(|w| w == b"\r\n\r\n") {
            return Step::Read;
        }
        let n = input.bytes().len();
        input.consume(n);
        let _ = cx.output().push_partial(self.0);
        Step::Close
    }
}

/// Two handles on one listening socket, as a supervisor holds it.
fn shared_socket() -> (SocketAddr, ListenerHandle, ListenerHandle) {
    let holder = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0"))
        .handler(|_c: &mut TcpConnection| Ok(()))
        .gate(AllowAll)
        .build()
        .expect("holder");
    let addr = holder.listeners()[0].local.socket_addr().expect("tcp");
    let first = holder
        .release_listeners()
        .expect("release")
        .pop()
        .expect("one");
    let second = holder
        .release_listeners()
        .expect("release")
        .pop()
        .expect("two");
    let _ = holder.shutdown(Instant::now());
    (addr, first, second)
}

fn serve(handle: ListenerHandle, word: &'static [u8], trace: &Arc<Trace>) -> Server {
    let name = if word == b"old" { "old" } else { "new" };
    let server = ServerBuilder::new()
        .listener(ListenerSpec::adopt(handle))
        .driver(driver())
        .workers(64)
        .limits(
            Limits::builder()
                .max_per_source(64, PrefixPolicy::DEFAULT)
                .build()
                .expect("limits"),
        )
        .sessions(move |_: &ConnectionInfo| Reply(word))
        .gate(AllowAll)
        .events(Traced(name, trace.clone()))
        .build()
        .expect("serve");
    server.open_door().expect("open");
    server
}

/// The blocking pool, as serve-net runs it; `NET_IO_HANDOFF_DRIVER=reactor` runs
/// the same test on the reactor.
fn driver() -> DriverKind {
    match std::env::var("NET_IO_HANDOFF_DRIVER").as_deref() {
        Ok("reactor") => DriverKind::Reactor,
        _ => DriverKind::Blocking,
    }
}

/// Each failure with what both servers did with its connection.
fn explain(failed: &[&String], trace: &Trace) -> String {
    let mut out = String::new();
    for f in failed {
        out.push_str(f);
        out.push('\n');
        let port = f
            .strip_prefix("port ")
            .and_then(|r| r.split(':').next())
            .and_then(|p| p.parse::<u16>().ok());
        match port {
            Some(port) => {
                let lines = trace.for_port(port);
                if lines.is_empty() {
                    out.push_str("    no server accepted or refused this port\n");
                }
                for l in lines {
                    out.push_str("    ");
                    out.push_str(&l);
                    out.push('\n');
                }
            }
            None => out.push_str("    (no port: the connect failed)\n"),
        }
    }
    out
}

/// Four clients, each making one request after another until `stop`: when each
/// began, and how it ended.
type Log = Arc<Mutex<Vec<(Instant, Result<(), String>)>>>;

fn clients(
    addr: SocketAddr,
    stop: &Arc<AtomicBool>,
    log: &Log,
) -> Vec<std::thread::JoinHandle<()>> {
    (0..4)
        .map(|_| {
            let (stop, log) = (stop.clone(), log.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let begun = Instant::now();
                    let r = one_request(addr);
                    log.lock().expect("lock").push((begun, r));
                }
            })
        })
        .collect()
}

#[test]
fn test_restart_in_process_refuses_and_resets_nothing() {
    let (addr, first, second) = shared_socket();
    let trace = Arc::new(Trace::default());
    let old = serve(first, b"old", &trace);
    let stop = Arc::new(AtomicBool::new(false));
    let log: Log = Arc::default();
    let running = clients(addr, &stop, &log);
    std::thread::sleep(Duration::from_millis(100));
    // The new server starts on the same socket, then the old one leaves.
    let new = serve(second, b"new", &trace);
    std::thread::sleep(Duration::from_millis(50));
    let closing = since_start();
    old.close_door();
    let report = old.shutdown(Instant::now() + Duration::from_secs(5));
    let stopped = since_start();
    assert_eq!(report.killed, 0, "{report:?}");
    std::thread::sleep(Duration::from_millis(100));
    stop.store(true, Ordering::Relaxed);
    for c in running {
        c.join().expect("client");
    }
    let log = log.lock().expect("lock");
    assert!(log.iter().any(|(_, r)| r.is_ok()));
    let failed: Vec<_> = log.iter().filter_map(|(_, r)| r.as_ref().err()).collect();
    assert!(
        failed.is_empty(),
        "failed in the restart (old door closed at {closing:.1} ms, old stopped at {stopped:.1} ms, {report:?}):\n{}",
        explain(&failed, &trace)
    );
    let _ = new.shutdown(Instant::now() + Duration::from_secs(2));
}

/// The old server dies (dropped at once, no drain) before the new one starts: for a
/// moment only the supervisor's handle holds the socket, and connections wait in its
/// backlog with their requests. Every request begun after the drop is answered by
/// the new server (serve-net's kill before the new server starts).
#[test]
fn test_a_server_dropped_before_the_new_one_starts_leaves_nothing_unanswered() {
    let (addr, first, second) = shared_socket();
    let trace = Arc::new(Trace::default());
    let old = serve(first, b"old", &trace);
    let stop = Arc::new(AtomicBool::new(false));
    let log: Log = Arc::default();
    let running = clients(addr, &stop, &log);
    std::thread::sleep(Duration::from_millis(100));
    let _ = old.shutdown(Instant::now());
    let dropped = Instant::now();
    std::thread::sleep(Duration::from_millis(50));
    let new = serve(second, b"new", &trace);
    // Until a request begun after the drop is served, not for a fixed time: on a
    // loaded host the first ones can take longer than any short window.
    let until = Instant::now() + Duration::from_secs(30);
    std::thread::sleep(Duration::from_millis(300));
    while Instant::now() < until
        && !log
            .lock()
            .expect("lock")
            .iter()
            .any(|(begun, r)| *begun > dropped && r.is_ok())
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    stop.store(true, Ordering::Relaxed);
    for c in running {
        c.join().expect("client");
    }
    let log = log.lock().expect("lock");
    let late: Vec<_> = log
        .iter()
        .filter(|(begun, r)| *begun > dropped && r.is_err())
        .map(|(begun, r)| (begun.duration_since(dropped), r))
        .collect();
    if !late.is_empty() {
        let failed: Vec<&String> = late.iter().filter_map(|(_, r)| r.as_ref().err()).collect();
        panic!(
            "failed after the drop: {late:?}\n{}",
            explain(&failed, &trace)
        );
    }
    let served = log
        .iter()
        .filter(|(begun, r)| *begun > dropped && r.is_ok())
        .count();
    assert!(served > 0, "nothing served after the drop");
    let _ = new.shutdown(Instant::now() + Duration::from_secs(2));
}
