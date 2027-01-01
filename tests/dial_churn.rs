//! The count test over dialed connections (D-256): ten thousand dials on four
//! workers, each with an ending a fixed-seed generator picks, and a drain
//! started in the last tenth. At the end nothing is left: no connection open,
//! no dialed slot held, one `on_close` per admitted dial, every session object
//! dropped, and the descriptor or handle count back where it was.
//!
//! Its own test binary: other tests' sockets would change the counts.
//! `NET_IO_DIAL_CHURN` sets the number of dials (default 10,000).

#![cfg(feature = "reactor")]

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use common::eventually;
use net_io::{
    AllowAll, CloseReason, ConnectionInfo, DialSpec, DriverKind, Input, KillReason, Limits,
    ListenerSpec, ServerBuilder, ServerHandle, Session, SessionContext, Step,
};

const WAIT: Duration = Duration::from_secs(30);
/// Dials in flight at once, at most.
const IN_FLIGHT: usize = 48;

/// How one dial ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ending {
    /// The upstream answers; the session closes.
    Answer,
    /// Nothing listens on the port.
    Refused,
    /// No answer: the 50 ms timeout ends it.
    Blackhole,
    /// Killed while queued or connecting.
    KillConnecting,
    /// Killed from `on_open`.
    KillOpen,
    /// Killed after half an answer.
    KillMid,
    PanicOpen,
    PanicData,
    PanicClose,
    /// The session that dialed dies right after the dial.
    DialerDies,
    /// The upstream says nothing; the 50 ms idle timeout ends it.
    Idle,
    /// The upstream closes gracefully.
    Fin,
    /// The upstream resets.
    Reset,
}

const ENDINGS: [Ending; 13] = [
    Ending::Answer,
    Ending::Refused,
    Ending::Blackhole,
    Ending::KillConnecting,
    Ending::KillOpen,
    Ending::KillMid,
    Ending::PanicOpen,
    Ending::PanicData,
    Ending::PanicClose,
    Ending::DialerDies,
    Ending::Idle,
    Ending::Fin,
    Ending::Reset,
];

/// What the upstream is told to do, as the first line.
fn order(e: Ending) -> &'static [u8] {
    match e {
        Ending::KillMid => b"partial\n",
        Ending::Idle => b"hold\n",
        Ending::Fin => b"fin\n",
        Ending::Reset => b"reset\n",
        _ => b"answer\n",
    }
}

#[derive(Default)]
struct Counts {
    /// Dialed session objects alive.
    live: AtomicUsize,
    /// `on_close` calls of dialed sessions.
    closes: AtomicU64,
    /// Where the client sessions dial.
    upstream: OnceLock<SocketAddr>,
}

/// A dialed session that ends as told.
struct Churner {
    ending: Ending,
    counts: Arc<Counts>,
}

impl Churner {
    fn new(ending: Ending, counts: &Arc<Counts>) -> Churner {
        counts.live.fetch_add(1, Ordering::AcqRel);
        Churner {
            ending,
            counts: counts.clone(),
        }
    }
}

impl Drop for Churner {
    fn drop(&mut self) {
        self.counts.live.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Session for Churner {
    fn on_open(&mut self, cx: &mut SessionContext<'_>) -> Step {
        match self.ending {
            Ending::PanicOpen => panic!("on_open, on purpose"),
            Ending::KillOpen => {
                let _ = cx.kill_handle().kill(KillReason(1));
            }
            _ => {}
        }
        let _ = cx.output().push(order(self.ending));
        Step::Write
    }

    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        let n = input.bytes().len();
        input.consume(n);
        match self.ending {
            Ending::PanicData => panic!("on_data, on purpose"),
            Ending::KillMid => {
                let _ = cx.kill_handle().kill(KillReason(2));
                Step::Read
            }
            Ending::Idle | Ending::Fin | Ending::Reset => Step::Read,
            _ => Step::Close,
        }
    }

    fn on_close(&mut self, _info: &ConnectionInfo, _reason: CloseReason) {
        self.counts.closes.fetch_add(1, Ordering::AcqRel);
        if self.ending == Ending::PanicClose {
            panic!("on_close, on purpose");
        }
    }
}

/// A client session on the dialing server: dials, then dies.
struct Dialer {
    counts: Arc<Counts>,
}

impl Session for Dialer {
    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        let n = input.bytes().len();
        input.consume(n);
        let Some(up) = self.counts.upstream.get() else {
            return Step::Close;
        };
        let spec = DialSpec::tcp(*up).idle(Duration::from_millis(50));
        let _ = cx.dial(spec, Churner::new(Ending::Answer, &self.counts));
        panic!("the dialer dies, on purpose");
    }
}

/// The upstream: acts on the first line.
struct Upstream {
    line: Vec<u8>,
}

impl Session for Upstream {
    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
        self.line.extend_from_slice(input.bytes());
        let n = input.bytes().len();
        input.consume(n);
        if !self.line.contains(&b'\n') {
            return Step::Read;
        }
        match self.line.as_slice() {
            b"answer\n" => {
                let _ = cx.output().push(b"ok\n");
                Step::Write
            }
            b"partial\n" => {
                let _ = cx.output().push(b"par");
                Step::Write
            }
            b"fin\n" => Step::Close,
            b"reset\n" => Step::Abort,
            _ => Step::Read,
        }
    }
}

/// A small generator with a fixed seed: the same endings every run.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
}

fn closed_port() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().expect("addr")
}

/// One churn of `dials` against fresh servers; returns when both have stopped.
fn churn(dials: u64) {
    let counts = Arc::new(Counts::default());
    let upstream = ServerBuilder::new()
        .listener(ListenerSpec::tcp("127.0.0.1:0"))
        .driver(DriverKind::Reactor)
        .workers(2)
        .sessions(|_info: &ConnectionInfo| Upstream { line: Vec::new() })
        .gate(AllowAll)
        .build()
        .expect("upstream");
    upstream.open_door().expect("open");
    let up = upstream.listeners()[0].local.socket_addr().expect("ip");
    let _ = counts.upstream.set(up);
    let c = counts.clone();
    let server = Arc::new(
        ServerBuilder::new()
            .listener(ListenerSpec::tcp("127.0.0.1:0"))
            .driver(DriverKind::Reactor)
            .workers(4)
            .limits(
                Limits::builder()
                    .max_dialed(IN_FLIGHT as u32 * 2)
                    .build()
                    .expect("limits"),
            )
            .sessions(move |_info: &ConnectionInfo| Dialer { counts: c.clone() })
            .gate(AllowAll)
            .build()
            .expect("server"),
    );
    server.open_door().expect("open");
    let front = server.listeners()[0].local.socket_addr().expect("ip");
    let handle: ServerHandle = server.handle();
    let refused = closed_port();
    let blackhole: SocketAddr = "192.0.2.1:9".parse().expect("addr");
    let mut rng = Lcg(0x5EED_D1A1);
    let mut drainer = None;
    let mut admitted = 0u64;
    let mut clients = 0u64;
    for i in 0..dials {
        assert!(
            eventually(WAIT, || counts.live.load(Ordering::Acquire) < IN_FLIGHT),
            "dials stuck at {i}"
        );
        if i == dials - dials / 10 {
            let s = server.clone();
            drainer = Some(std::thread::spawn(move || {
                s.drain(Instant::now() + Duration::from_millis(500))
            }));
        }
        let draining = drainer.is_some();
        let mut ending = ENDINGS[(rng.next() % ENDINGS.len() as u64) as usize];
        if ending == Ending::DialerDies && draining {
            // The door is closed during a drain: no new client to die.
            ending = Ending::Answer;
        }
        let idle = Duration::from_millis(50);
        let spec = match ending {
            Ending::Refused => DialSpec::tcp(refused),
            Ending::Blackhole => DialSpec::tcp(blackhole).timeout(Duration::from_millis(50)),
            Ending::KillConnecting => DialSpec::tcp(blackhole),
            _ => DialSpec::tcp(up),
        }
        .idle(idle);
        if ending == Ending::DialerDies {
            let mut s = TcpStream::connect(front).expect("client");
            s.set_read_timeout(Some(WAIT)).expect("timeout");
            s.write_all(b"dial\n").expect("write");
            let mut b = [0u8; 8];
            // The client's session panicked: its connection ends.
            let _ = s.read(&mut b);
            clients += 1;
            continue;
        }
        match handle.dial(spec, Churner::new(ending, &counts)) {
            Ok(id) => {
                admitted += 1;
                if ending == Ending::KillConnecting {
                    assert!(handle.kill(id, KillReason(3)), "dial {i} found");
                }
            }
            Err(e) => panic!("dial {i} ({ending:?}): {e}"),
        }
    }
    if let Some(d) = drainer {
        let _ = d.join().expect("drain");
    }
    let settled = eventually(WAIT, || {
        counts.live.load(Ordering::Acquire) == 0 && server.stats().open == 0
    });
    let stats = server.stats();
    assert!(
        settled,
        "left: {} sessions, {} open",
        counts.live.load(Ordering::Acquire),
        stats.open
    );
    // Every dial the server admitted closed once, the client ones included.
    assert_eq!(stats.dialed, admitted + clients, "{stats:?}");
    assert_eq!(counts.closes.load(Ordering::Acquire), stats.dialed);
    let _ = handle;
    let server = Arc::try_unwrap(server).unwrap_or_else(|_| panic!("server still shared"));
    let _ = server.shutdown(Instant::now() + WAIT);
    let _ = upstream.shutdown(Instant::now() + WAIT);
}

#[test]
fn test_ten_thousand_dials_leave_nothing_behind() {
    let dials = std::env::var("NET_IO_DIAL_CHURN")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000u64);
    // A first run warms every pool and table the process keeps, so the
    // baseline is what a second run should come back to (the soak's method,
    // D-252).
    churn(dials / 10);
    let baseline = lowest_descriptors(Duration::from_secs(2));
    churn(dials);
    // Unix counts descriptors, exactly. Windows counts every kernel handle.
    let slack = if cfg!(windows) { 32 } else { 8 };
    let back = eventually(Duration::from_secs(10), || {
        descriptors() <= baseline + slack
    });
    assert!(
        back,
        "descriptors or handles: {baseline} before, {} after",
        descriptors()
    );
}

/// The lowest descriptor or handle count seen over `span`.
fn lowest_descriptors(span: Duration) -> u64 {
    let until = Instant::now() + span;
    let mut low = descriptors();
    while Instant::now() < until {
        std::thread::sleep(Duration::from_millis(250));
        low = low.min(descriptors());
    }
    low
}

#[cfg(unix)]
fn descriptors() -> u64 {
    let dir = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    std::fs::read_dir(dir).map_or(0, |d| d.count() as u64)
}

#[cfg(windows)]
fn descriptors() -> u64 {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};
    let mut n = 0u32;
    // SAFETY: the pseudo-handle of this process and a live u32.
    let ok = unsafe { GetProcessHandleCount(GetCurrentProcess(), &raw mut n) };
    if ok == 0 { 0 } else { u64::from(n) }
}
