//! The G-11 cheap test: how close a forwarder on net-io's reactor comes to
//! nginx when client and upstream are joined by posts, before any outgoing
//! connection support is built into net-io.
//!
//! ```text
//! g11-bench proxy <listen> <origin> <workers> <cross|own> [reuse-port]
//! g11-bench sum <listen> <origin> <workers>
//! g11-bench lean <listen> <origin> <workers>
//! g11-bench layers <origin>
//! g11-bench serve-net <listen> <workers>
//! ```
//!
//! `sum` and `layers` are in `sum.rs`: `own` with the HTTP and proxy work a
//! real forwarder does, and that work timed layer by layer.
//!
//! `proxy` forwards each kept-alive `GET` to `origin` over a pool of upstream
//! connections, one pool per worker. An upstream connection is dialed with a
//! blocking connect the first time a worker needs one, then adopted into the
//! same server (`Server::adopt`). With `cross` the server places it on the
//! least-loaded worker, so a request and its answer usually cross threads,
//! each crossing a post and a wake. With `own` it is adopted onto the client's
//! worker (`AdoptSpec::worker`), so both posts stay on one thread and wake
//! nothing. Bytes are copied from one side's input into a shared buffer and
//! from there into the other side's output: two copies each way, which the
//! G-11 design would not make. Only what a forwarder must do is done: no head
//! rewrite (measured apart, in proxy-net's core bench), no retries.
//!
//! `serve-net` answers a fixed page with serve-net alone: how fast the HTTP
//! layer above net-io is by itself.
//!
//! Both print `accepted <n>` once a second, so a script can see how
//! `SO_REUSEPORT` spread the connections over processes.

mod sum;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use net_io::{
    AdoptSpec, AllowAll, CloseReason, Completer, ConnectionId, ConnectionInfo, DriverKind, Input,
    Limits, ListenOptions, ListenerSpec, Origin, PrefixPolicy, ServerBuilder, ServerHandle,
    Session, SessionContext, Step,
};

/// Every connection comes from 127.0.0.1; net-io caps one source at 256 by
/// default.
const PER_SOURCE: u32 = 4_000;

/// Output a connection may hold: room for the 64 KiB answer and its head
/// (net-io's default is 64 KiB).
const OUTPUT_BUDGET: u32 = 256 * 1024;

/// A client connection and the upstream connection serving it, for the
/// length of one request.
struct Pair {
    /// The worker whose pool the pair belongs to.
    home: u16,
    state: Mutex<PairState>,
}

#[derive(Default)]
struct PairState {
    /// The request, waiting for the upstream connection.
    request: Vec<u8>,
    /// The answer as it arrives.
    answer: Vec<u8>,
    client: Option<(ConnectionId, Completer)>,
    upstream: Option<(ConnectionId, Completer)>,
    /// The upstream connection closed: the pair is never lent again.
    dead: bool,
    /// The client left before its answer came: the upstream connection puts
    /// the pair back in its pool once the answer is complete.
    abandoned: bool,
}

impl Pair {
    fn lock(&self) -> MutexGuard<'_, PairState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Proxy {
    origin: SocketAddr,
    own: bool,
    handle: OnceLock<ServerHandle>,
    /// Idle pairs, one list per worker.
    pools: Vec<Mutex<Vec<Arc<Pair>>>>,
    /// Pairs whose upstream connection is being adopted, by its local port:
    /// the adopted connection's session finds its pair here.
    adopting: Mutex<HashMap<u16, Arc<Pair>>>,
}

impl Proxy {
    fn pool(&self, worker: u16) -> MutexGuard<'_, Vec<Arc<Pair>>> {
        self.pools[usize::from(worker)]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// An idle pair of this worker, or a new one with a new upstream connection.
    /// A pair whose upstream closed while it was idle (the idle timeout) is dropped.
    fn take(&self, cx: &SessionContext<'_>) -> Option<Arc<Pair>> {
        let home = cx.worker().get();
        loop {
            let Some(p) = self.pool(home).pop() else {
                break;
            };
            if !p.lock().dead {
                return Some(p);
            }
        }
        let conn = net_io::connect(self.origin).ok()?;
        let port = conn.local_addr().port();
        let pair = Arc::new(Pair {
            home,
            state: Mutex::new(PairState::default()),
        });
        self.adopting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(port, pair.clone());
        let mut spec = AdoptSpec::new("front");
        if self.own {
            spec = spec.worker(cx.worker());
        }
        match self.handle.get()?.adopt(conn, spec) {
            Ok(_) => Some(pair),
            Err(e) => {
                eprintln!("adopt: {e}");
                self.adopting
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&port);
                None
            }
        }
    }
}

const BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

enum Role {
    Client { pair: Option<Arc<Pair>> },
    Upstream { pair: Option<Arc<Pair>> },
}

struct Conn {
    proxy: Arc<Proxy>,
    role: Role,
}

impl Session for Conn {
    fn on_open(&mut self, cx: &mut SessionContext<'_>) -> Step {
        let Role::Upstream { pair: Some(pair) } = &self.role else {
            return if matches!(self.role, Role::Upstream { .. }) {
                Step::Close
            } else {
                Step::Read
            };
        };
        let mut st = pair.lock();
        st.upstream = Some((cx.info().id, cx.completer()));
        if st.request.is_empty() {
            return Step::Read;
        }
        let _ = cx.output().push(&st.request);
        st.request.clear();
        Step::Write
    }

    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        match &mut self.role {
            Role::Client { pair } => {
                let Some(end) = head_end(input.bytes()) else {
                    return Step::Read;
                };
                // A pair whose upstream closed since `take` looked is dropped too.
                let (p, upstream) = loop {
                    let Some(p) = self.proxy.take(cx) else {
                        let _ = cx.output().push(BAD_GATEWAY);
                        return Step::Close;
                    };
                    let mut st = p.lock();
                    if st.dead {
                        continue;
                    }
                    st.request.extend_from_slice(&input.bytes()[..end]);
                    st.client = Some((cx.info().id, cx.completer()));
                    let upstream = st.upstream.as_ref().map(|(id, c)| (*id, c.clone()));
                    drop(st);
                    break (p, upstream);
                };
                input.consume(end);
                // Not yet open: the upstream's `on_open` sends the request.
                if let Some((id, c)) = upstream {
                    let _ = c.post(id, 1, 0);
                }
                *pair = Some(p);
                Step::Park { until: None }
            }
            Role::Upstream { pair } => {
                let Some(p) = pair else {
                    return Step::Close;
                };
                let mut st = p.lock();
                st.answer.extend_from_slice(input.bytes());
                input.consume(input.bytes().len());
                if answer_complete(&st.answer) {
                    if let Some((id, c)) = &st.client {
                        let _ = c.post(*id, 2, 0);
                    } else if st.abandoned {
                        st.answer.clear();
                        st.abandoned = false;
                        drop(st);
                        self.proxy.pool(p.home).push(p.clone());
                    }
                }
                Step::Read
            }
        }
    }

    fn on_wake(&mut self, cx: &mut SessionContext<'_>, _token: u32, _value: u64) -> Step {
        match &mut self.role {
            Role::Upstream { pair: Some(p) } => {
                let mut st = p.lock();
                if st.request.is_empty() {
                    return Step::Read;
                }
                let _ = cx.output().push(&st.request);
                st.request.clear();
                Step::Write
            }
            Role::Upstream { pair: None } => Step::Close,
            Role::Client { pair } => {
                let Some(p) = pair.take() else {
                    return Step::Read;
                };
                let dead = {
                    let mut st = p.lock();
                    if st.dead {
                        true
                    } else {
                        let _ = cx.output().push(&st.answer);
                        st.answer.clear();
                        st.client = None;
                        false
                    }
                };
                if dead {
                    let _ = cx.output().push(BAD_GATEWAY);
                    return Step::Close;
                }
                self.proxy.pool(p.home).push(p);
                Step::Write
            }
        }
    }

    fn on_close(&mut self, _info: &ConnectionInfo, _reason: CloseReason) {
        match &mut self.role {
            Role::Upstream { pair: Some(p) } => {
                let mut st = p.lock();
                st.dead = true;
                if let Some((id, c)) = &st.client {
                    let _ = c.post(*id, 2, 0);
                }
            }
            Role::Client { pair } => {
                // Gone with a request out: the upstream finishes reading the answer
                // and gives the pair back, unless its answer is already complete.
                if let Some(p) = pair.take() {
                    let mut st = p.lock();
                    st.client = None;
                    if st.dead {
                        return;
                    }
                    if !st.answer.is_empty() && answer_complete(&st.answer) {
                        st.answer.clear();
                        drop(st);
                        self.proxy.pool(p.home).push(p);
                    } else {
                        st.abandoned = true;
                    }
                }
            }
            Role::Upstream { pair: None } => {}
        }
    }
}

/// Where the head ends, just past its blank line.
fn head_end(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Whether `b` holds a whole answer with a `Content-Length`.
fn answer_complete(b: &[u8]) -> bool {
    let Some(end) = head_end(b) else {
        return false;
    };
    let head = &b[..end];
    let len = head
        .split(|&c| c == b'\n')
        .find_map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let colon = line.iter().position(|&c| c == b':')?;
            if !line[..colon].eq_ignore_ascii_case(b"content-length") {
                return None;
            }
            std::str::from_utf8(&line[colon + 1..])
                .ok()?
                .trim()
                .parse::<usize>()
                .ok()
        })
        .unwrap_or(0);
    b.len() >= end + len
}

fn proxy(listen: SocketAddr, origin: SocketAddr, workers: u16, own: bool, reuse_port: bool) {
    let proxy = Arc::new(Proxy {
        origin,
        own,
        handle: OnceLock::new(),
        pools: (0..workers).map(|_| Mutex::new(Vec::new())).collect(),
        adopting: Mutex::new(HashMap::new()),
    });
    let limits = Limits::builder()
        .max_per_source(PER_SOURCE, PrefixPolicy::DEFAULT)
        // A 64 KiB answer and its head go out in one push.
        .output_budget(OUTPUT_BUDGET)
        .build()
        .expect("limits");
    let p = proxy.clone();
    let server = ServerBuilder::new()
        .listener(
            ListenerSpec::tcp_with(listen, ListenOptions::new().reuse_port(reuse_port))
                .name("front"),
        )
        .driver(DriverKind::Reactor)
        .workers(workers)
        .limits(limits)
        .sessions(move |info: &ConnectionInfo| {
            let role = if info.origin == Origin::Adopted {
                let port = info.local.socket_addr().map_or(0, |a| a.port());
                let pair = p
                    .adopting
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&port);
                Role::Upstream { pair }
            } else {
                Role::Client { pair: None }
            };
            Conn {
                proxy: p.clone(),
                role,
            }
        })
        .gate(AllowAll)
        .build()
        .expect("build");
    let _ = proxy.handle.set(server.handle());
    server.open_door().expect("open");
    loop {
        println!("accepted {}", server.stats().accepted);
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn serve_net(listen: SocketAddr, workers: u16) {
    use serve_net::{KeepAlive, ListenerSpec, Server, Workers};
    let running = Server::builder()
        .listener(ListenerSpec::tcp("bench", listen.to_string()))
        .workers(Workers::reactor(workers))
        .keep_alive(KeepAlive::new().max_requests(u32::MAX))
        .limits(serve_net::Limits::new().max_connections(PER_SOURCE))
        .transport_limits(
            serve_net::net_io::Limits::builder()
                .max_per_source(PER_SOURCE, serve_net::net_io::PrefixPolicy::DEFAULT)
                .build()
                .expect("transport limits"),
        )
        .serve(serve_net::handler(|_req, reply| {
            reply.status(200).body_static(b"ok");
        }))
        .expect("serve-net server");
    running.wait();
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let addr = |i: usize| -> SocketAddr {
        args.get(i)
            .and_then(|a| a.parse().ok())
            .expect("an address")
    };
    let number = |i: usize| -> u16 {
        args.get(i)
            .and_then(|a| a.parse().ok())
            .expect("a worker count")
    };
    match args.first().map(String::as_str) {
        Some("proxy") => {
            let own = match args.get(4).map(String::as_str) {
                Some("own") => true,
                Some("cross") => false,
                _ => panic!("cross or own"),
            };
            let reuse = args.get(5).is_some_and(|a| a == "reuse-port");
            proxy(addr(1), addr(2), number(3), own, reuse);
        }
        Some("serve-net") => serve_net(addr(1), number(2)),
        Some("sum") => sum::proxy(addr(1), addr(2), number(3), false),
        Some("lean") => sum::proxy(addr(1), addr(2), number(3), true),
        Some("layers") => sum::layers(addr(1)),
        _ => {
            eprintln!("g11-bench proxy <listen> <origin> <workers> <cross|own> [reuse-port]");
            eprintln!("g11-bench sum <listen> <origin> <workers>");
            eprintln!("g11-bench lean <listen> <origin> <workers>");
            eprintln!("g11-bench layers <origin>");
            eprintln!("g11-bench serve-net <listen> <workers>");
            std::process::exit(2);
        }
    }
}
