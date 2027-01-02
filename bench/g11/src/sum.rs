//! The forwarder with what a real one does on top of `own`: the request head
//! parsed by http-net's `ServerConn` with serve-net's default limits,
//! proxy-net's route match, endpoint pick and request rewrite, the request
//! written by http-net's `ClientConn`, the answer parsed by it (length or
//! chunked framing), proxy-net's response rewrite, and the answer written to
//! the client by `ServerConn` in the framing it came in.
//!
//! `lean` is the same work with no allocation per request: field lists on
//! the stack, buffers and field lists kept and cleared, the answer head
//! written from borrowed fields by `ServerConn::write_head`, and the upstream
//! request head written straight into the output. http-net has no borrowed
//! request writer yet, so `lean` writes the head itself and tells
//! `ClientConn` a GET was sent by sending it a kept request into a scratch
//! buffer: a stand-in for a `ClientConn::write_head` that would do both.
//!
//! `layers` times each of those steps alone, on canned bytes, in one thread.

use std::collections::HashMap;
use std::hint::black_box;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use http_net::{
    BodyFraming, BodyPlan, ClientConn, ClientEvent, OutgoingBody, Request, Response,
    ResponseHeadRef, ServerConn, ServerEvent,
};
use net_io::{
    AdoptSpec, AllowAll, CloseReason, Completer, ConnectionId, ConnectionInfo, DriverKind, Input,
    Limits, ListenOptions, ListenerSpec, Origin, PrefixPolicy, ServerBuilder, ServerHandle,
    Session, SessionContext, Step,
};
use proxy_net::core::{
    Balancer, EndpointId, FieldList, ForwardFacts, HealthTable, RouteMatch, request_fields,
    response_fields,
};
use proxy_net::{Config, Pool, ProxyBuilder};

const PER_SOURCE: u32 = 4_000;

/// Output a connection may hold: room for the 64 KiB answer and its head
/// (net-io's default is 64 KiB).
const OUTPUT_BUDGET: u32 = 256 * 1024;

/// The most fields `lean` holds on the stack; more fall back to a `Vec`.
const STACK_FIELDS: usize = 32;

type Field<'a> = (&'a str, &'a [u8]);

/// Fields on the stack, or in a `Vec` when there are more than fit.
struct Fields<'a> {
    stack: [Field<'a>; STACK_FIELDS],
    len: usize,
    spill: Vec<Field<'a>>,
}

impl<'a> Fields<'a> {
    fn collect(it: impl Iterator<Item = Field<'a>>) -> Fields<'a> {
        let mut f = Fields {
            stack: [("", &[][..]); STACK_FIELDS],
            len: 0,
            spill: Vec::new(),
        };
        for field in it {
            if f.len < STACK_FIELDS {
                f.stack[f.len] = field;
                f.len += 1;
            } else {
                if f.spill.is_empty() {
                    f.spill.extend_from_slice(&f.stack);
                }
                f.spill.push(field);
            }
        }
        f
    }

    fn as_slice(&self) -> &[Field<'a>] {
        if self.spill.is_empty() {
            &self.stack[..self.len]
        } else {
            &self.spill
        }
    }
}

const BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// The proxy's configuration: one pool with the origin in it, and the
/// default route to it.
fn config(origin: SocketAddr) -> Config {
    ProxyBuilder::new()
        .pool("p", Pool::new([origin.to_string()]))
        .config()
        .expect("config")
}

struct Core {
    config: Config,
    balancer: Balancer,
}

impl Core {
    fn new(origin: SocketAddr) -> Core {
        let config = config(origin);
        let pool = config.pool("p").expect("pool");
        let balancer = Balancer::new(pool);
        let _ = balancer.refresh(&HealthTable::new(pool));
        Core { config, balancer }
    }
}

/// What the client side made of one request, ready for the upstream.
struct Routed {
    route: usize,
    endpoint: EndpointId,
    /// `true` when the request is not a plain GET the prototype can forward.
    refused: bool,
}

/// Steps 1 to 5 on a parsed request head: fields, route, pick, rewrite, and
/// the upstream request written into `out` by `upstream`.
#[allow(clippy::too_many_arguments)]
fn forward_head(
    core: &Core,
    head: &http_net::RequestHead<'_>,
    peer: Option<SocketAddr>,
    fields: &mut FieldList,
    target: &mut Vec<u8>,
    upstream: &mut ClientConn,
    out: &mut Vec<u8>,
    lean: Option<(&Request, &mut Vec<u8>)>,
) -> Routed {
    let refused = Routed {
        route: 0,
        endpoint: EndpointId(0),
        refused: true,
    };
    let stacked;
    let collected: Vec<Field<'_>>;
    let incoming: &[Field<'_>] = if lean.is_some() {
        stacked = Fields::collect(head.headers());
        stacked.as_slice()
    } else {
        collected = head.headers().collect();
        &collected
    };
    let host = head.host().unwrap_or("");
    let RouteMatch::Route { index, route } = core.config.routes().find(
        host.as_bytes(),
        head.path().as_bytes(),
        head.method_str().as_bytes(),
    ) else {
        return refused;
    };
    let Some(id) = core.balancer.pick(None, &[]) else {
        return refused;
    };
    let pool = core.config.pool("p").expect("pool");
    let endpoint = &pool.endpoints()[id.index()];
    let facts = ForwardFacts::new(
        head.method_str().as_bytes(),
        head.target().as_bytes(),
        host.as_bytes(),
        endpoint,
    )
    .client(peer);
    fields.clear();
    target.clear();
    if request_fields(incoming, &facts, route, &core.config, fields, target).is_err() {
        core.balancer.finished(id, 0);
        return refused;
    }
    if let Some((probe, scratch)) = lean {
        // The head written straight into the output; the kept GET tells the
        // upstream parser what was asked. Only GET is forwarded here.
        scratch.clear();
        if head.method_str() != "GET" || upstream.send_request(probe, scratch).is_err() {
            core.balancer.finished(id, 0);
            return refused;
        }
        out.clear();
        out.extend_from_slice(b"GET ");
        out.extend_from_slice(target);
        out.extend_from_slice(b" HTTP/1.1\r\n");
        for (name, value) in fields.iter() {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        return Routed {
            route: index,
            endpoint: id,
            refused: false,
        };
    }
    let Ok(target_str) = std::str::from_utf8(target) else {
        core.balancer.finished(id, 0);
        return refused;
    };
    let mut request = Request::new(head.method_str(), target_str);
    for (name, value) in fields.iter() {
        request = request.header(name, value);
    }
    out.clear();
    if upstream.send_request(&request, out).is_err() {
        core.balancer.finished(id, 0);
        return refused;
    }
    Routed {
        route: index,
        endpoint: id,
        refused: false,
    }
}

/// The answer as the upstream side collected it.
#[derive(Default)]
struct Answer {
    status: u16,
    fields: FieldList,
    body: Vec<u8>,
    chunked: bool,
    complete: bool,
    failed: bool,
}

/// Steps 6 and 7: feeds answer bytes to `upstream` and collects the answer,
/// rewriting its fields. Returns when the answer is complete or more input is
/// needed.
fn read_answer(
    core: &Core,
    route: usize,
    upstream: &mut ClientConn,
    answer: &mut Answer,
    lean: bool,
) {
    let Some(route) = core.config.routes().get(route) else {
        answer.failed = true;
        return;
    };
    loop {
        match upstream.poll() {
            Ok(ClientEvent::Response(head)) => {
                answer.status = head.status();
                answer.chunked = matches!(head.framing(), BodyFraming::Chunked);
                let stacked;
                let collected: Vec<Field<'_>>;
                let incoming: &[Field<'_>] = if lean {
                    stacked = Fields::collect(head.headers());
                    stacked.as_slice()
                } else {
                    collected = head.headers().collect();
                    &collected
                };
                answer.fields.clear();
                if response_fields(incoming, route, &core.config, &mut answer.fields).is_err() {
                    answer.failed = true;
                    return;
                }
            }
            Ok(ClientEvent::Body(b)) => answer.body.extend_from_slice(b),
            Ok(ClientEvent::ResponseEnd) => {
                answer.complete = true;
                return;
            }
            Ok(ClientEvent::NeedInput | ClientEvent::Idle) => return,
            Ok(_) => {}
            Err(_) => {
                answer.failed = true;
                return;
            }
        }
    }
}

/// Step 8: the answer written to the client by `client`, in the framing it
/// came in. Framing fields are the writer's, not copied.
fn write_answer(client: &mut ServerConn, answer: &mut Answer, out: &mut Vec<u8>) -> bool {
    let mut response = Response::new(answer.status);
    for (name, value) in answer.fields.iter() {
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        response = response.header(name, value);
    }
    out.clear();
    if answer.chunked {
        // A chunked response is streamed: the head, then the body as a
        // chunk, then the last chunk.
        response = response.chunked();
        client.respond(&response, out).is_ok()
            && client.send_body(&answer.body, out).is_ok()
            && client.end_body(out).is_ok()
            && {
                answer.body.clear();
                true
            }
    } else {
        response = response.body(std::mem::take(&mut answer.body));
        client.respond(&response, out).is_ok()
    }
}

/// Step 8 with nothing allocated: the head from borrowed fields by
/// `write_head`, then the body as the plan says.
fn write_answer_lean(client: &mut ServerConn, answer: &mut Answer, out: &mut Vec<u8>) -> bool {
    let kept = Fields::collect(answer.fields.iter().filter(|(name, _)| {
        !name.eq_ignore_ascii_case("content-length")
            && !name.eq_ignore_ascii_case("transfer-encoding")
    }));
    let body = if answer.chunked {
        OutgoingBody::Chunked
    } else {
        OutgoingBody::Full(answer.body.len() as u64)
    };
    let head = ResponseHeadRef::new(answer.status, kept.as_slice(), body);
    out.clear();
    let ok = match client.write_head(&head, None, out) {
        Ok(BodyPlan::Raw) => {
            out.extend_from_slice(&answer.body);
            true
        }
        Ok(BodyPlan::Stream) => {
            client.send_body_into(&answer.body, out).is_ok()
                && client.end_body_into(&[], out).is_ok()
        }
        Ok(BodyPlan::None) => true,
        Ok(_) | Err(_) => false,
    };
    answer.body.clear();
    ok
}

impl Answer {
    /// Ready for the next answer; `lean` keeps the buffers.
    fn reset(&mut self, lean: bool) {
        if lean {
            self.status = 0;
            self.fields.clear();
            self.body.clear();
            self.chunked = false;
            self.complete = false;
            self.failed = false;
        } else {
            *self = Answer {
                fields: std::mem::take(&mut self.fields),
                ..Answer::default()
            };
        }
    }
}

// --- The forwarder ---------------------------------------------------------

struct Pair {
    home: u16,
    state: Mutex<PairState>,
}

struct PairState {
    upstream_http: ClientConn,
    /// `lean`: the GET that tells `upstream_http` a request went out, and
    /// where its bytes go (dropped).
    probe: Request,
    scratch: Vec<u8>,
    /// The request as written for the upstream.
    request: Vec<u8>,
    answer: Answer,
    route: usize,
    endpoint: EndpointId,
    sent_at: Instant,
    client: Option<(ConnectionId, Completer)>,
    upstream: Option<(ConnectionId, Completer)>,
    dead: bool,
    abandoned: bool,
}

impl Pair {
    fn lock(&self) -> MutexGuard<'_, PairState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Proxy {
    lean: bool,
    origin: SocketAddr,
    core: Core,
    handle: OnceLock<ServerHandle>,
    pools: Vec<Mutex<Vec<Arc<Pair>>>>,
    adopting: Mutex<HashMap<u16, Arc<Pair>>>,
}

impl Proxy {
    fn pool(&self, worker: u16) -> MutexGuard<'_, Vec<Arc<Pair>>> {
        self.pools[usize::from(worker)]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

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
            state: Mutex::new(PairState {
                upstream_http: ClientConn::with_limits(http_net::Limits::new()),
                probe: Request::get("/").header("host", "origin"),
                scratch: Vec::new(),
                request: Vec::new(),
                answer: Answer::default(),
                route: 0,
                endpoint: EndpointId(0),
                sent_at: Instant::now(),
                client: None,
                upstream: None,
                dead: false,
                abandoned: false,
            }),
        });
        self.adopting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(port, pair.clone());
        let spec = AdoptSpec::new("front").worker(cx.worker());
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

enum Role {
    Client {
        http: Box<ServerConn>,
        pair: Option<Arc<Pair>>,
        fields: FieldList,
        target: Vec<u8>,
        out: Vec<u8>,
    },
    Upstream {
        pair: Option<Arc<Pair>>,
    },
}

struct Conn {
    proxy: Arc<Proxy>,
    role: Role,
}

impl Session for Conn {
    fn on_open(&mut self, cx: &mut SessionContext<'_>) -> Step {
        let Role::Upstream { pair } = &self.role else {
            return Step::Read;
        };
        let Some(pair) = pair else {
            return Step::Close;
        };
        let mut st = pair.lock();
        st.upstream = Some((cx.info().id, cx.completer()));
        if st.request.is_empty() {
            return Step::Read;
        }
        st.sent_at = Instant::now();
        let _ = cx.output().push(&st.request);
        st.request.clear();
        Step::Write
    }

    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        let proxy = &self.proxy;
        match &mut self.role {
            Role::Client {
                http,
                pair,
                fields,
                target,
                out,
            } => {
                let taken = http.feed(input.bytes());
                input.consume(taken);
                let peer = cx.info().peer.socket_addr();
                loop {
                    match http.poll() {
                        Ok(ServerEvent::Request(head)) => {
                            let Some(p) = proxy.take(cx) else {
                                let _ = cx.output().push(BAD_GATEWAY);
                                return Step::Close;
                            };
                            let mut guard = p.lock();
                            if guard.dead {
                                drop(guard);
                                let _ = cx.output().push(BAD_GATEWAY);
                                return Step::Close;
                            }
                            let st = &mut *guard;
                            let lean = proxy.lean.then_some((&st.probe, &mut st.scratch));
                            let routed = forward_head(
                                &proxy.core,
                                &head,
                                peer,
                                fields,
                                target,
                                &mut st.upstream_http,
                                out,
                                lean,
                            );
                            if routed.refused {
                                drop(guard);
                                proxy.pool(p.home).push(p);
                                let _ = cx.output().push(BAD_GATEWAY);
                                return Step::Close;
                            }
                            st.route = routed.route;
                            st.endpoint = routed.endpoint;
                            st.request.extend_from_slice(out);
                            st.client = Some((cx.info().id, cx.completer()));
                            let upstream = st.upstream.as_ref().map(|(id, c)| (*id, c.clone()));
                            drop(guard);
                            *pair = Some(p);
                            if let Some((id, c)) = upstream {
                                let _ = c.post(id, 1, 0);
                            }
                        }
                        Ok(ServerEvent::RequestEnd | ServerEvent::AwaitingResponse) => {
                            return if pair.is_some() {
                                Step::Park { until: None }
                            } else {
                                Step::Read
                            };
                        }
                        Ok(ServerEvent::NeedInput) => return Step::Read,
                        Ok(ServerEvent::Body(_)) => {}
                        Ok(_) | Err(_) => return Step::Close,
                    }
                }
            }
            Role::Upstream { pair } => {
                let Some(p) = pair else {
                    return Step::Close;
                };
                let mut guard = p.lock();
                let st = &mut *guard;
                let taken = st.upstream_http.feed(input.bytes());
                input.consume(taken);
                read_answer(
                    &proxy.core,
                    st.route,
                    &mut st.upstream_http,
                    &mut st.answer,
                    proxy.lean,
                );
                if st.answer.complete || st.answer.failed {
                    let took = st.sent_at.elapsed().as_nanos() as u64;
                    proxy.core.balancer.finished(st.endpoint, took.max(1));
                    if st.answer.failed {
                        st.dead = true;
                        if let Some((id, c)) = &st.client {
                            let _ = c.post(*id, 2, 0);
                        }
                        return Step::Close;
                    }
                    if let Some((id, c)) = &st.client {
                        let _ = c.post(*id, 2, 0);
                    } else if st.abandoned {
                        st.answer.reset(proxy.lean);
                        st.abandoned = false;
                        drop(guard);
                        proxy.pool(p.home).push(p.clone());
                    }
                }
                Step::Read
            }
        }
    }

    fn on_wake(&mut self, cx: &mut SessionContext<'_>, _token: u32, _value: u64) -> Step {
        let proxy = &self.proxy;
        match &mut self.role {
            Role::Upstream { pair: Some(p) } => {
                let mut st = p.lock();
                if st.request.is_empty() {
                    return Step::Read;
                }
                st.sent_at = Instant::now();
                let _ = cx.output().push(&st.request);
                st.request.clear();
                Step::Write
            }
            Role::Upstream { pair: None } => Step::Close,
            Role::Client {
                http, pair, out, ..
            } => {
                let Some(p) = pair.take() else {
                    return Step::Read;
                };
                let written = {
                    let mut st = p.lock();
                    if st.dead || !st.answer.complete {
                        false
                    } else {
                        let ok = if proxy.lean {
                            write_answer_lean(http, &mut st.answer, out)
                        } else {
                            write_answer(http, &mut st.answer, out)
                        };
                        st.answer.reset(proxy.lean);
                        st.client = None;
                        ok
                    }
                };
                if !written {
                    let _ = cx.output().push(BAD_GATEWAY);
                    return Step::Close;
                }
                proxy.pool(p.home).push(p);
                let _ = cx.output().push(out);
                Step::Write
            }
        }
    }

    fn on_close(&mut self, _info: &ConnectionInfo, _reason: CloseReason) {
        let proxy = &self.proxy;
        match &mut self.role {
            Role::Upstream { pair: Some(p) } => {
                let mut st = p.lock();
                st.dead = true;
                if let Some((id, c)) = &st.client {
                    let _ = c.post(*id, 2, 0);
                }
            }
            Role::Client { pair, .. } => {
                if let Some(p) = pair.take() {
                    let mut st = p.lock();
                    st.client = None;
                    if st.dead {
                        return;
                    }
                    if st.answer.complete {
                        st.answer.reset(proxy.lean);
                        drop(st);
                        proxy.pool(p.home).push(p);
                    } else {
                        st.abandoned = true;
                    }
                }
            }
            Role::Upstream { pair: None } => {}
        }
    }
}

pub fn proxy(listen: SocketAddr, origin: SocketAddr, workers: u16, lean: bool) {
    let proxy = Arc::new(Proxy {
        lean,
        origin,
        core: Core::new(origin),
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
        .listener(ListenerSpec::tcp_with(listen, ListenOptions::new()).name("front"))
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
                Role::Client {
                    http: Box::new(ServerConn::with_limits(http_net::Limits::new())),
                    pair: None,
                    fields: FieldList::new(),
                    target: Vec::new(),
                    out: Vec::new(),
                }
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

// --- Each layer alone ------------------------------------------------------

/// What wrk sends.
const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8094\r\n\r\n";
/// What the nginx origin answers, with a length.
const ANSWER_LENGTH: &[u8] = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0 (Ubuntu)\r\nDate: Fri, 01 Jan 2027 08:00:00 GMT\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
/// The same answer, chunked.
const ANSWER_CHUNKED: &[u8] = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0 (Ubuntu)\r\nDate: Fri, 01 Jan 2027 08:00:00 GMT\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n2\r\nok\r\n0\r\n\r\n";

fn median_ns(iters: u32, mut f: impl FnMut()) -> f64 {
    let mut runs: Vec<f64> = (0..15)
        .map(|_| {
            let start = Instant::now();
            for _ in 0..iters {
                f();
            }
            start.elapsed().as_nanos() as f64 / f64::from(iters)
        })
        .collect();
    runs.sort_by(f64::total_cmp);
    runs[runs.len() / 2]
}

pub fn layers(origin: SocketAddr) {
    let core = Core::new(origin);
    let peer: Option<SocketAddr> = "127.0.0.1:50000".parse().ok();
    let iters = 200_000;
    println!("| layer | ns per request |");
    println!("|---|---:|");

    // A. The client side's HTTP on one kept-alive connection: the request head
    // parsed with serve-net's default limits, and the answer written back.
    for (chunked, lean) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut conn = ServerConn::with_limits(http_net::Limits::new());
        let mut out = Vec::new();
        let mut answer = Answer::default();
        let ns = median_ns(iters, || {
            let _ = conn.feed(black_box(REQUEST));
            loop {
                match conn.poll() {
                    Ok(ServerEvent::RequestEnd | ServerEvent::AwaitingResponse) => break,
                    Ok(ServerEvent::NeedInput) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            answer.status = 200;
            answer.chunked = chunked;
            answer.body.extend_from_slice(b"ok");
            answer.fields.clear();
            answer.fields.push("server", b"nginx/1.24.0 (Ubuntu)");
            answer.fields.push("date", b"Fri, 01 Jan 2027 08:00:00 GMT");
            answer.fields.push("content-type", b"text/plain");
            answer.fields.push("via", b"1.1 proxy");
            if lean {
                let _ = write_answer_lean(&mut conn, &mut answer, &mut out);
            } else {
                let _ = write_answer(&mut conn, &mut answer, &mut out);
            }
            black_box(out.len());
        });
        let kind = if chunked { "chunked" } else { "length" };
        let how = if lean { ", lean: write_head" } else { "" };
        println!(
            "| A. client side HTTP: request head parsed, answer written ({kind}{how}) | {ns:.0} |"
        );
    }

    let mut conn = ServerConn::with_limits(http_net::Limits::new());
    let _ = conn.feed(REQUEST);
    let head = loop {
        match conn.poll() {
            Ok(ServerEvent::Request(_)) => break conn.request().expect("head"),
            Ok(_) => {}
            Err(e) => panic!("{e:?}"),
        }
    };
    let collect = median_ns(iters, || {
        let v: Vec<(&str, &[u8])> = black_box(&head).headers().collect();
        black_box(v.len());
    });
    println!("| B. request fields collected for the rewrite | {collect:.0} |");
    let collect_lean = median_ns(iters, || {
        let f = Fields::collect(black_box(&head).headers());
        black_box(f.as_slice().len());
    });
    println!("| B. request fields collected (lean: on the stack) | {collect_lean:.0} |");
    let route = median_ns(iters, || {
        let m = core.config.routes().find(
            black_box(head.host().unwrap_or("")).as_bytes(),
            head.path().as_bytes(),
            head.method_str().as_bytes(),
        );
        black_box(matches!(m, RouteMatch::Route { .. }));
    });
    println!("| C. route match (proxy-net) | {route:.0} |");
    let pick = median_ns(iters, || {
        if let Some(id) = core.balancer.pick(None, &[]) {
            core.balancer.finished(id, 1);
        }
    });
    println!("| D. endpoint pick and finish (proxy-net) | {pick:.0} |");
    let pool = core.config.pool("p").expect("pool");
    let endpoint = &pool.endpoints()[0];
    let the_route = core.config.routes().get(0).expect("route");
    let incoming: Vec<(&str, &[u8])> = head.headers().collect();
    let (mut fields, mut target) = (FieldList::new(), Vec::new());
    let rewrite = median_ns(iters, || {
        let facts = ForwardFacts::new(b"GET", b"/", b"127.0.0.1:8094", endpoint).client(peer);
        fields.clear();
        target.clear();
        let _ = request_fields(
            &incoming,
            &facts,
            the_route,
            &core.config,
            &mut fields,
            &mut target,
        );
        black_box(fields.len());
    });
    println!(
        "| E. request rewrite (proxy-net; {} fields out) | {rewrite:.0} |",
        fields.len()
    );

    // F. The upstream side's HTTP on one kept-alive connection: the request
    // built and written, the answer parsed and its fields rewritten.
    let target_str = std::str::from_utf8(&target).expect("target").to_owned();
    let probe = Request::get("/").header("host", "origin");
    for (kind, bytes, lean) in [
        ("length", ANSWER_LENGTH, false),
        ("chunked", ANSWER_CHUNKED, false),
        ("length", ANSWER_LENGTH, true),
        ("chunked", ANSWER_CHUNKED, true),
    ] {
        let mut client = ClientConn::with_limits(http_net::Limits::new());
        let (mut out, mut scratch) = (Vec::new(), Vec::new());
        let mut answer = Answer::default();
        let ns = median_ns(iters, || {
            if lean {
                scratch.clear();
                let _ = client.send_request(&probe, &mut scratch);
                out.clear();
                out.extend_from_slice(b"GET ");
                out.extend_from_slice(&target);
                out.extend_from_slice(b" HTTP/1.1\r\n");
                for (name, value) in fields.iter() {
                    out.extend_from_slice(name.as_bytes());
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(value);
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(b"\r\n");
            } else {
                let mut request = Request::new("GET", &target_str);
                for (name, value) in fields.iter() {
                    request = request.header(name, value);
                }
                out.clear();
                let _ = client.send_request(black_box(&request), &mut out);
            }
            black_box(out.len());
            let _ = client.feed(black_box(bytes));
            answer.reset(lean);
            read_answer(&core, 0, &mut client, &mut answer, lean);
            black_box(answer.complete);
        });
        assert!(answer.complete && !answer.failed, "{kind} answer parsed");
        let how = if lean { ", lean" } else { "" };
        println!(
            "| F. upstream side HTTP: request written, answer parsed and rewritten ({kind}{how}) | {ns:.0} |"
        );
    }
}
