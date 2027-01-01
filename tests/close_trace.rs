//! Throwaway: where the time goes between a session's Close and its on_close, with
//! four clients that open a connection per request and read to the end. Never merged.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use net_io::closetrace::{self, mark, ns};
use net_io::{
    AllowAll, CloseReason, ConnectionId, ConnectionInfo, DriverKind, Event, EventSink, Input,
    ListenerSpec, ServerBuilder, Session, SessionContext, Step,
};

const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
const ID_PORT: u8 = 30;

struct Answer(u64);

impl Session for Answer {
    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        let b = input.bytes();
        if !b.windows(4).any(|w| w == b"\r\n\r\n") {
            return Step::Read;
        }
        let n = b.len();
        input.consume(n);
        let pushed = cx.output().push_partial(ANSWER);
        assert_eq!(pushed, ANSWER.len());
        mark(self.0, 21, 0);
        Step::Close
    }
    fn on_close(&mut self, _info: &ConnectionInfo, _reason: CloseReason) {
        mark(self.0, 28, 0);
    }
}

struct Ports;

impl EventSink for Ports {
    fn event(&self, event: &Event) {
        if let Event::Accepted { id, peer, .. } = *event {
            let id: ConnectionId = id;
            mark(id.get(), ID_PORT, u64::from(peer.map_or(0, |p| p.port())));
        }
    }
}

fn driver() -> (DriverKind, &'static str) {
    match std::env::var("NET_IO_CT_DRIVER").as_deref() {
        Ok("blocking") => (DriverKind::Blocking, "blocking"),
        _ => (DriverKind::Reactor, "reactor"),
    }
}

#[derive(Default, Clone, Copy)]
struct Client {
    connect: u64,
    eof: u64,
    dropped: u64,
}

fn stats(name: &str, mut v: Vec<f64>) {
    if v.is_empty() {
        println!("{name:46} (none)");
        return;
    }
    v.sort_by(f64::total_cmp);
    let mean = v.iter().sum::<f64>() / v.len() as f64;
    let q = |p: f64| v[((v.len() - 1) as f64 * p) as usize];
    println!(
        "{name:46} n {:>5}  mean {:>8.1}  p50 {:>8.1}  p90 {:>8.1}  p99 {:>8.1}  max {:>9.1}  (us)",
        v.len(),
        mean,
        q(0.5),
        q(0.9),
        q(0.99),
        v[v.len() - 1]
    );
}

#[test]
fn close_trace() {
    let _ = closetrace::epoch();
    let (kind, name) = driver();
    let per: usize = std::env::var("NET_IO_CT_PER")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2_000);
    let server = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0"))
        .driver(kind)
        .workers(1)
        .sessions(|info: &ConnectionInfo| Answer(info.id.get()))
        .gate(AllowAll)
        .events(Ports)
        .build()
        .expect("build");
    server.open_door().expect("open");
    let addr: SocketAddr = server.listeners()[0].local.socket_addr().expect("ip");
    let clients = Arc::new(Mutex::new(HashMap::<u16, Vec<Client>>::new()));
    let failed = Arc::new(Mutex::new(Vec::<String>::new()));
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let (clients, failed) = (Arc::clone(&clients), Arc::clone(&failed));
            std::thread::spawn(move || {
                let mut mine = Vec::with_capacity(per);
                for _ in 0..per {
                    let connect = ns();
                    let mut s = match TcpStream::connect(addr) {
                        Ok(s) => s,
                        Err(e) => {
                            failed.lock().unwrap().push(format!("connect: {e}"));
                            continue;
                        }
                    };
                    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                    let port = s.local_addr().unwrap().port();
                    let mut got = Vec::new();
                    if let Err(e) = s.write_all(REQUEST).and_then(|()| s.read_to_end(&mut got)) {
                        failed.lock().unwrap().push(format!("{port}: {e}"));
                        continue;
                    }
                    let eof = ns();
                    if got != ANSWER {
                        failed.lock().unwrap().push(format!("{port}: {} bytes", got.len()));
                    }
                    drop(s);
                    let dropped = ns();
                    mine.push((port, Client { connect, eof, dropped }));
                }
                let mut all = clients.lock().unwrap();
                for (p, c) in mine {
                    all.entry(p).or_default().push(c);
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    std::thread::sleep(Duration::from_millis(500));
    let report = server.shutdown(std::time::Instant::now() + Duration::from_secs(5));
    let _ = report;
    let lines = closetrace::take();
    let failed = failed.lock().unwrap();
    println!("driver {name}, {} clients x {per}, {} failed", 4, failed.len());
    for f in failed.iter().take(10) {
        println!("  failed: {f}");
    }

    // Per connection: each event's first time, and the extra of event 3.
    let mut by: HashMap<u64, HashMap<u8, (u64, u64)>> = HashMap::new();
    let mut wakes: Vec<(u64, u64)> = Vec::new();
    let mut costs: HashMap<u8, (u64, u64, u64)> = HashMap::new();
    let mut waits: Vec<(u64, u64)> = Vec::new();
    for &(id, ev, t, extra) in &lines {
        if id == u64::MAX - 1 {
            let e = costs.entry(ev).or_insert((0u64, 0u64, 0u64));
            e.0 += 1;
            e.1 += extra;
            e.2 = e.2.max(extra);
            continue;
        }
        if id == u64::MAX {
            if ev == 11 {
                wakes.push((t, extra));
            } else if ev == 10 {
                waits.push((t, extra));
            }
            continue;
        }
        by.entry(id).or_default().entry(ev).or_insert((t, extra));
    }
    // Clients by port, in time order; a server connection takes the client on its
    // port whose connect is the latest before the accept.
    let clients = clients.lock().unwrap();
    let client_of = |port: u16, accepted: u64| -> Option<Client> {
        clients
            .get(&port)?
            .iter()
            .filter(|c| c.connect <= accepted)
            .max_by_key(|c| c.connect)
            .copied()
    };
    let us = |a: u64, b: u64| (b as f64 - a as f64) / 1e3;
    let mut d: HashMap<&'static str, Vec<f64>> = HashMap::new();
    let mut recv_out: HashMap<u64, usize> = HashMap::new();
    let mut batch_sizes: Vec<f64> = Vec::new();
    for ev in by.values() {
        let g = |e: u8| ev.get(&e).map(|x| x.0);
        let (Some(close), Some(done)) = (g(21), g(28)) else { continue };
        d.entry("total: Close to on_close").or_default().push(us(close, done));
        let client = ev
            .get(&ID_PORT)
            .and_then(|&(t, port)| client_of(port as u16, t));
        if let (Some(c), Some(shut)) = (client, g(3).or(Some(close))) {
            d.entry("server FIN sent (or Close) to client's EOF").or_default().push(us(shut, c.eof));
            d.entry("client EOF to client dropped").or_default().push(us(c.eof, c.dropped));
            d.entry("client dropped to on_close").or_default().push(us(c.dropped, done));
            if let Some(r) = g(5) {
                d.entry("client dropped to receive taken").or_default().push(us(c.dropped, r));
                // The wake that brought this completion: the last before it.
                let i = wakes.partition_point(|w| w.0 <= r);
                if i > 0 {
                    let (wake, n) = wakes[i - 1];
                    d.entry("  client dropped to worker's wake").or_default().push(us(c.dropped, wake));
                    d.entry("  worker's wake to receive taken").or_default().push(us(wake, r));
                    batch_sizes.push(n as f64);
                    // The wait before that wake: when the worker went to sleep.
                    let j = waits.partition_point(|w| w.0 <= wake);
                    if j > 0 {
                        d.entry("  worker asleep since (before client dropped)")
                            .or_default()
                            .push(us(waits[j - 1].0, c.dropped));
                    }
                }
            }
        }
        if let (Some(a), Some(b)) = (g(21), g(9)) {
            d.entry("Close to send completion").or_default().push(us(a, b));
        }
        if let (Some(a), Some(b)) = (g(21), g(2)) {
            d.entry("Close to flush done").or_default().push(us(a, b));
        }
        if let (Some(a), Some(b)) = (g(2), g(3)) {
            d.entry("flush done to shutdown").or_default().push(us(a, b));
        }
        if let Some(&(_, x)) = ev.get(&3) {
            *recv_out.entry(x).or_default() += 1;
        }
        if let (Some(a), Some(b)) = (g(3), g(4)) {
            d.entry("shutdown to discard receive posted").or_default().push(us(a, b));
        }
        if let (Some(a), Some(b)) = (g(5), g(6)) {
            d.entry("receive taken to finish").or_default().push(us(a, b));
        }
        if let (Some(a), Some(b)) = (g(6), g(7)) {
            d.entry("finish to socket closed").or_default().push(us(a, b));
        }
        if let (Some(a), Some(b)) = (g(7), g(28)) {
            d.entry("socket closed to on_close").or_default().push(us(a, b));
        }
    }
    let order = [
        "total: Close to on_close",
        "Close to send completion",
        "Close to flush done",
        "flush done to shutdown",
        "shutdown to discard receive posted",
        "server FIN sent (or Close) to client's EOF",
        "client EOF to client dropped",
        "client dropped to receive taken",
        "  client dropped to worker's wake",
        "  worker's wake to receive taken",
        "  worker asleep since (before client dropped)",
        "receive taken to finish",
        "finish to socket closed",
        "socket closed to on_close",
        "client dropped to on_close",
    ];
    for k in order {
        stats(k, d.remove(k).unwrap_or_default());
    }
    stats("completions per wake (for the FIN's wake)", batch_sizes);
    let mut gaps: Vec<f64> = waits
        .iter()
        .zip(wakes.iter())
        .map(|(w, k)| us(w.0, k.0))
        .collect();
    gaps.sort_by(f64::total_cmp);
    stats("every worker wait (asleep time)", gaps);
    let mut outs: Vec<_> = recv_out.into_iter().collect();
    outs.sort();
    println!("at shutdown (linger<<8 | recv kind | sending<<16): {outs:?}");
    let names: &[(u8, &str)] = &[
        (60, "turn: take_inbox"), (61, "turn: poll_listeners"), (62, "turn: commands, kills, posts"),
        (63, "turn: timers, starved"), (64, "turn: completions from the wait"), (65, "turn: local rounds"),
        (40, "completion: receive"), (41, "completion: send"), (42, "completion: connect"),
        (43, "completion: accept op"), (44, "completion: other"), (45, "completion: on a listener"),
        (50, "accept: worker_accept"), (51, "accept: take_inbox after it"), (52, "start one connection"),
    ];
    let awake: u64 = wakes.iter().zip(waits.iter().skip(1)).map(|(k, w)| w.0.saturating_sub(k.0)).sum();
    println!("worker awake {:.1} ms in all (from a wake to the next wait)", awake as f64 / 1e6);
    for &(ev, n) in names {
        if let Some(&(count, total, max)) = costs.get(&ev) {
            println!(
                "{n:36} count {count:>7}  total {:>9.1} ms  mean {:>8.2} us  max {:>9.1} us",
                total as f64 / 1e6,
                total as f64 / 1e3 / count.max(1) as f64,
                max as f64 / 1e3
            );
        }
    }
    let timeouts: Vec<f64> = waits.iter().filter(|w| w.1 != u64::MAX).map(|w| w.1 as f64).collect();
    stats("wait timeouts asked (not us: us units)", timeouts);
    assert!(failed.is_empty());
}
