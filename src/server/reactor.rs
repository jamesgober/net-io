//! The reactor: one event loop per worker, thousands of connections each.
//!
//! The accept threads and admission are the blocking driver's: a socket reaches
//! a worker through its bounded inbox, already admitted. A per-worker group is the
//! exception: each worker accepts on its own socket in its own loop, admits there,
//! and takes the connection from its own inbox in the same turn (D-197). From there each
//! connection is a state machine driven by driver completions, a timing wheel,
//! and a few commands. The rules are the blocking driver's (`engine::drive`), in
//! resumable form: whatever a blocking worker would wait for here is an operation
//! in flight and a state to come back to.
//!
//! ```text
//!  inbox ─► start ─► [PROXY] ─► [TLS] ─► open session ─► run(step)
//!                                                         │
//!        Read  : ReceiveZero (no buffer while idle) ─► Receive ─► on_data
//!        Write : gate check ─► Send ─► ... ─► on_writable
//!        Park  : no reads, the completer or the deadline ─► on_wake / on_timeout
//!        Close : flush, FIN, linger while input may still arrive, close
//! ```
//!
//! An idle connection holds no read buffer and no output queue, only its state.
//! Neither does a TLS connection before its first byte: its handshake takes its
//! buffers when bytes arrive, and a worker's unfinished handshakes may hold at
//! most a quarter of its share of the buffer budget.

use std::collections::VecDeque;
use std::io::IoSlice;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::Sessions;
use super::engine::{
    AcceptState, CAUSE_DRAIN, CAUSE_STOP, CMD_KILL_ALL, CMD_LISTENER_KILL, CMD_LISTENER_SWEEP,
    CMD_PRESSURE, CMD_SHED, CMD_SWEEP, Engine, Job, ListenerConf, ListenerRuntime, QUEUED,
    RegisteredConn, Shared, WorkerAccept, announce, count_drained, record_close,
};
use crate::addr::PrefixKey;
use crate::buf::{Buffer, BufferPool};
use crate::completer::Completer;
use crate::control::{ControlState, ControlView};
use crate::driver::{Completion, Completions, Driver, DriverWaker, Operation, OperationKind};
use crate::driver::{SendChunks, Token};
use crate::error::{CloseReason, LimitKind, NetError, OsErrorClass, TimeoutKind};
use crate::events::Event;
use crate::gate::{ErasedGate, Gate, GateCell, guarded};
use crate::id::WorkerId;
use crate::info::{ConnectionInfo, Lane};
use crate::limits::SizeClass;
use crate::link::{ClockRef, Link, ParkSaw, TlsNext, WakeSource, begin_turn};
use crate::proxy::ProxyFacts;
use crate::session::{
    Input, Output, ParkedFin, Phase, Session, SessionContext, SessionFactory, Step,
};
use crate::sys::{self, AsSock, KillSink, KillSlot};
use crate::wheel::{Ticks, TimerId, Wheel};

use super::dial::Held;

/// The driver this build's reactor runs on.
#[cfg(unix)]
pub(crate) type Backend = crate::driver::ready::ReadyDriver;
#[cfg(windows)]
pub(crate) type Backend = crate::driver::iocp::IocpDriver;

/// How much of a file one operation, and one gate check, covers: one
/// [`BULK_TURN`], so a worker never copies more than that between looks at the OS.
const FILE_CHUNK: u64 = BULK_TURN as u64;

/// How many file bytes a worker sends between two looks at the OS. A `sendfile`
/// copies in the calling thread, so a fast reader would otherwise hold the worker
/// for as long as its stream lasts (D-141).
const BULK_TURN: usize = 256 << 10;

/// How many rounds of finished-at-once completions run between looks at the OS.
const LOCAL_ROUNDS: usize = 16;

/// How often a worker with paused connections looks for a free buffer.
const STARVED_RETRY: Duration = Duration::from_millis(10);

/// How many expired timers one loop iteration handles, so IO keeps moving after
/// a clock jump.
const TIMERS_PER_TURN: usize = 1_024;

/// Kills reach the worker here: the index goes on the list, the loop wakes.
#[derive(Debug)]
pub(crate) struct KillNotes {
    killed: Mutex<Vec<u32>>,
    waker: DriverWaker,
}

impl KillSink for KillNotes {
    fn killed(&self, index: u32) {
        self.killed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(index);
        self.waker.wake();
    }
}

/// What a connection is waiting for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    /// A handshake's next bytes (PROXY) or the TLS machine.
    Handshake,
    /// Input for the session.
    Read,
    /// A flush, then `on_writable`.
    Flush,
    /// A flush, then the close.
    FlushClose,
    /// `Step::Yield`: on the worker's queue of connections to resume, for
    /// `on_writable` at the next pass. Only that resume or a close ends this wait,
    /// so a connection in it is on the queue exactly once.
    Yield,
    /// A completion or the deadline.
    Park(Instant),
    /// FIN sent: reading and discarding until the peer closes.
    Linger(Instant),
    /// Closing: waiting for operations in flight to come back.
    Closing,
    /// A dial's connect, until its deadline (D-256).
    Connect(Instant),
}

/// The receive in flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Recv {
    None,
    /// Readiness only: no buffer.
    Zero,
    /// A parked connection's watch for its peer's FIN or a failure, never bytes
    /// (`ReadyDriver::watch_hangup`, D-250).
    #[cfg(unix)]
    Hangup,
    /// Into the session's input.
    Input,
    /// Into the TLS machine's input.
    Cipher,
    /// Into the PROXY handshake's buffer.
    #[cfg(feature = "proxy")]
    Proxy,
    /// Into a buffer whose bytes are thrown away.
    Discard,
}

/// The send in flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sending {
    None,
    /// A dial's connect (it holds the socket's sending side on every driver).
    Connect,
    /// Output chunks: `total` bytes offered.
    Plain {
        total: usize,
    },
    /// A piece of the file at the output's front.
    File {
        total: usize,
    },
    /// Sealed records of `taken` plaintext bytes.
    Sealed {
        taken: usize,
    },
    /// Records the TLS machine wrote.
    Machine,
}

/// The PROXY handshake in progress.
struct ProxyWait {
    #[cfg(feature = "proxy")]
    parser: crate::proxy_parse::ProxyParser,
    buffer: Option<Buffer>,
}

/// The state of one connection.
struct Conn<S> {
    link: Link,
    /// The factory's session once opened; a dialed connection's from the dial on.
    session: Option<Held<S>>,
    input: Option<Input>,
    output: Option<Box<Output>>,
    listener: Arc<ListenerConf>,
    source: Option<PrefixKey>,
    token: Token,
    wait: Wait,
    recv: Recv,
    sending: Sending,
    timer: Option<TimerId>,
    /// A deadline found this connection with its operation still out, whose result
    /// the worker has not seen: it got one more turn (D-260). Cleared by the next
    /// completion.
    reprieved: bool,
    /// A zero-byte receive fired and nobody has read yet.
    readable: bool,
    /// The close reason, once closing started.
    closing: Option<CloseReason>,
    /// A completion that arrived before the session parked.
    posted: Option<(u32, u64)>,
    proxy: Option<Box<ProxyWait>>,
    /// Bytes the linger may still discard.
    linger_left: u32,
    /// The session runs; before that a handshake does.
    opened: bool,
    /// The session kept it through a drain (`Session::on_drain` returned other than `Close`).
    drain_kept: bool,
    /// Reading waits for the buffer budget (edge case 11).
    paused: bool,
    /// The last send moved nothing: once is retried, twice is an error.
    zero_send: bool,
    /// Bytes of TLS buffers this connection holds for a handshake that has not
    /// finished, counted in the worker's handshake total; 0 when none. Cleared,
    /// and the total lowered, exactly once: when the handshake ends or the
    /// connection does.
    handshake_held: u32,
    /// The session is being handed input or the peer's close further up this
    /// worker's stack (`hand_off`).
    handing: bool,
    /// A hand-off asked for while one was running: the running one does it next,
    /// in its loop, instead of the stack growing a level per record.
    queued: Option<Handoff>,
}

/// What `Reactor::hand_off` gives the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Handoff {
    /// New bytes in the input.
    Data,
    /// The peer ended its side.
    PeerClosed,
}

struct Slot<S> {
    generation: u32,
    conn: Option<Conn<S>>,
}

/// A listener this worker accepts on itself (D-197). It holds a slot index, with no
/// connection in it, for its token.
struct OwnListener {
    conf: Arc<ListenerConf>,
    runtime: Arc<ListenerRuntime>,
    index: u32,
    token: Token,
    state: Accepting,
    st: AcceptState,
}

/// Where a worker's own listener stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Accepting {
    /// `Operation::Accept` is in flight: the next connection completes it.
    Armed,
    /// A `Nop` is in flight: the next batch runs after this turn's other work.
    Kicked,
    /// The door is closed or a drain runs; looked at each turn.
    Parked,
    /// Out of descriptors until then.
    Paused(Instant),
    /// Failed, or the server stops: deregistered, kept so a rescan does not add it
    /// again.
    Gone,
}

/// One worker.
// Borrowed, not `Arc`: every worker would write the same reference count on every
// clone, and that line would cross the cores with each event.
struct Reactor<'a, F: SessionFactory, G: Gate> {
    engine: &'a Engine<Sessions<F>, G>,
    shared: &'a Shared,
    idx: usize,
    driver: Backend,
    slots: Vec<Slot<F::Session>>,
    free: Vec<u32>,
    open: usize,
    wheel: Wheel,
    ticks: Ticks,
    pool: BufferPool,
    // Boxed so that a connection holds one pointer, and it travels without a copy.
    #[allow(clippy::vec_box)]
    outputs: Vec<Box<Output>>,
    completer: Completer,
    /// Connections waiting for a buffer, oldest first.
    starved: VecDeque<(u32, Token)>,
    /// File bytes sent since the last look at the OS.
    bulk_sent: usize,
    /// Connections whose next file piece waits for the next look at the OS.
    yielded: VecDeque<(u32, Token)>,
    view: ControlView,
    clock: ClockRef,
    notes: Arc<KillNotes>,
    slot_pool: Vec<Arc<KillSlot>>,
    cells: Vec<Box<GateCell<G>>>,
    facts_pool: Vec<Arc<ProxyFacts>>,
    done: Option<Completions>,
    /// The listeners this worker accepts on (D-197), and the epoch they match.
    listeners: Vec<OwnListener>,
    listener_epoch: u64,
    /// Connections whose unfinished TLS handshake holds buffers, and the bytes
    /// they hold (`Conn::handshake_held`).
    handshakes: usize,
    handshake_bytes: u64,
    /// The most bytes this worker's unfinished handshakes may hold: a quarter of
    /// the buffer budget, divided by the workers. One handshake is always allowed.
    handshake_cap: u64,
}

/// Runs one worker until the server stops.
pub(crate) fn run<F: SessionFactory, G: Gate>(engine: &Arc<Engine<Sessions<F>, G>>, idx: usize) {
    let Some(driver) = engine.take_driver(idx) else {
        return;
    };
    let shared: &Shared = &engine.shared;
    let ws = &shared.workers[idx];
    let start = engine.clock.now();
    let notes = Arc::new(KillNotes {
        killed: Mutex::new(Vec::new()),
        waker: driver.waker(),
    });
    let workers = (shared.workers.len() as u64).max(1);
    let mut r = Reactor {
        engine,
        shared,
        idx,
        driver,
        slots: Vec::new(),
        free: Vec::new(),
        open: 0,
        wheel: Wheel::with_capacity(1024),
        ticks: Ticks::new(start, engine.limits.tick),
        pool: BufferPool::new(engine.budget.clone(), engine.wipe, engine.pool_keep),
        outputs: Vec::new(),
        starved: VecDeque::new(),
        bulk_sent: 0,
        yielded: VecDeque::new(),
        completer: Completer {
            shared: ws.completer.clone(),
        },
        view: ControlView::new(),
        clock: match engine.clock {
            ClockRef::Monotonic => ClockRef::Turn,
            ref other => other.clone(),
        },
        notes,
        slot_pool: Vec::new(),
        cells: Vec::new(),
        facts_pool: Vec::new(),
        done: Some(Completions::new()),
        listeners: Vec::new(),
        // Not an epoch the server has had: the first turn scans.
        listener_epoch: u64::MAX,
        handshakes: 0,
        handshake_bytes: 0,
        handshake_cap: engine.limits.buffer_budget / 4 / workers,
    };
    // Posts and adopts this thread aims at its own worker wake nothing (D-254).
    let _mark = crate::completer::enter_worker(&ws.completer);
    let reason = match guarded(|| r.main()) {
        Some(Ended::Stopped) => return,
        // The wait itself failed: no completion will be read again, so a close that
        // waits for one would never finish.
        Some(Ended::WaitFailed) => CloseReason::Shutdown,
        // A panic got past every inner boundary: nothing on this worker can be
        // trusted to finish.
        None => CloseReason::SessionPanicked,
    };
    // Each connection closes now and gives back what it held. A panic in that
    // leaves some uncounted, and a drain's bound (`DRAIN_GRACE`) still ends it.
    let _ = guarded(|| r.abandon_all(reason));
    r.retire(reason);
}

/// How a worker's loop ended.
enum Ended {
    /// The server stopped and this worker's connections are closed.
    Stopped,
    /// The driver's wait failed.
    WaitFailed,
}

impl<F: SessionFactory, G: Gate> Reactor<'_, F, G> {
    fn main(&mut self) -> Ended {
        loop {
            begin_turn();
            // Cleared before the inbox and the queue are read: anything this thread
            // hands its worker from here on is seen by `wait_timeout`.
            crate::completer::clear_local_work();
            // Before the inbox: a wake this takes from the OS queue is for work the
            // inbox read below then finds.
            self.take_ready();
            self.take_inbox();
            self.poll_listeners();
            self.run_commands();
            self.take_kills();
            self.take_posted();
            self.fire_timers();
            self.resume_starved();
            if self.shared.is_stopping() {
                self.close_all(CloseReason::Shutdown);
                if self.open == 0 && self.engine.inbox_empty(self.idx) {
                    return Ended::Stopped;
                }
            }
            let timeout = self.wait_timeout();
            let Some(mut done) = self.done.take() else {
                return Ended::WaitFailed;
            };
            if self.driver.wait(&mut done, timeout).is_err() {
                return Ended::WaitFailed;
            }
            begin_turn();
            self.bulk_sent = 0;
            self.resume_yielded();
            for c in done.drain() {
                self.on_completion(c);
            }
            // What those finished at once needs no trip through the OS or the checks
            // above; bounded, so a chatty connection cannot hold them off.
            let mut rounds = 0;
            while rounds < LOCAL_ROUNDS {
                if self.driver.take_local(&mut done) == 0 {
                    break;
                }
                for c in done.drain() {
                    self.on_completion(c);
                }
                rounds += 1;
            }
            if rounds == LOCAL_ROUNDS {
                // The rounds ran out with work still local: look at the OS next, so
                // the bound is these rounds, not these rounds times the driver's own.
                self.driver.poll_next();
            }
            self.done = Some(done);
            if !self.yielded.is_empty() {
                self.driver.poll_next();
            }
        }
    }

    /// When a timer is due, what the OS already has ready is taken first: bytes, a
    /// peer's FIN, room to send. A worker that was held up (a session that blocked
    /// it, a starved host) then judges a connection by what it sent, not by how long
    /// the worker was away; without this, every connection whose input arrived
    /// during the stall was cut at the worker's first turn (D-260).
    ///
    /// Bounded by what can be in flight: a connection has at most a receive, a send
    /// and a close out, a listener one accept, and wakes are few, so
    /// `3 x open + listeners + 16` completions cover everything that was ready when
    /// the turn began, however many connections the worker holds, while a peer that
    /// floods cannot keep the worker here: each completion it causes counts against
    /// the same bound, and the timers are judged after it. A connection whose
    /// result lands in this turn after the drain (one started from the inbox, a
    /// receive posted now) gets one more turn instead (`reprieve`).
    fn take_ready(&mut self) {
        let now_tick = self.ticks.now(self.clock.now());
        if self.wheel.next_expiry().is_none_or(|t| t > now_tick) {
            return;
        }
        let Some(mut done) = self.done.take() else {
            return;
        };
        let bound = 3 * self.open + self.listeners.len() + 16;
        let mut taken = 0;
        while taken < bound {
            let before = taken;
            // What finished at once (a receive on a socket that already held bytes)
            // is queued here, not in the OS: it counts as ready too.
            while taken < bound && self.driver.take_local(&mut done) > 0 {
                taken += done.len();
                for c in done.drain() {
                    self.on_completion(c);
                }
            }
            if taken < bound
                && self.driver.wait(&mut done, Some(Duration::ZERO)).is_ok()
                && !done.is_empty()
            {
                taken += done.len();
                for c in done.drain() {
                    self.on_completion(c);
                }
            }
            if taken == before {
                break;
            }
        }
        self.done = Some(done);
    }

    /// Until the next occupied timer slot. A worker with an injected clock also
    /// looks up regularly, since that clock moves without waking anyone.
    fn wait_timeout(&self) -> Option<Duration> {
        let now = self.clock.now();
        let timer = self
            .wheel
            .next_expiry()
            .map(|t| self.ticks.until(t, now).max(Duration::from_micros(100)));
        let paused = self
            .listeners
            .iter()
            .filter_map(|l| match l.state {
                Accepting::Paused(until) => Some(until.saturating_duration_since(now)),
                _ => None,
            })
            .min();
        let timer = match (timer, paused) {
            (Some(t), Some(p)) => Some(t.min(p)),
            (t, p) => t.or(p),
        };
        if !self.yielded.is_empty() || crate::completer::local_work() {
            return Some(Duration::ZERO);
        }
        // Buffers free on any worker, and nothing wakes this one for them.
        let starved = !self.starved.is_empty();
        match self.clock {
            ClockRef::Monotonic | ClockRef::Turn if !starved => timer,
            ClockRef::Monotonic | ClockRef::Turn => {
                let cap = STARVED_RETRY;
                Some(timer.map_or(cap, |t| t.min(cap)))
            }
            ClockRef::Custom(_) => {
                let cap = Duration::from_millis(5);
                Some(timer.map_or(cap, |t| t.min(cap)))
            }
        }
    }

    /// File sends that gave way, and sessions that yielded, go on, oldest first.
    /// One pass: what yields again (or gives way again) waits for the next one, after
    /// the worker has looked at the OS, its timers, kills, and posts.
    fn resume_yielded(&mut self) {
        for _ in 0..self.yielded.len() {
            let Some((index, token)) = self.yielded.pop_front() else {
                return;
            };
            let wait = match self.conn(index) {
                Some(c)
                    if c.token == token && c.sending == Sending::None && c.closing.is_none() =>
                {
                    c.wait
                }
                _ => continue,
            };
            if wait == Wait::Yield {
                self.resume_yield(index);
            } else {
                self.flush_and_continue(index, wait);
            }
        }
    }

    /// `Step::Yield` with everything sent: the connection waits for the next pass.
    fn queue_yield(&mut self, index: u32) {
        let Some(c) = self.conn(index) else { return };
        c.wait = Wait::Yield;
        let token = c.token;
        self.yielded.push_back((index, token));
        // Only the exchange deadline runs: no peer is being waited for.
        self.arm_timer(index);
    }

    fn resume_yield(&mut self, index: u32) {
        let Some(c) = self.conn(index) else { return };
        let now = c.link.now();
        if c.link.yield_turn(now).is_err() {
            let reason = c.link.reason_or(CloseReason::Io(OsErrorClass::Other(0)));
            return self.close(index, reason);
        }
        // Off the queue: a `Yield` from this call queues it again.
        c.wait = Wait::Flush;
        match self.call(index, |s, cx| s.on_writable(cx)) {
            Some(next) => self.run(index, next),
            None => self.close(index, CloseReason::SessionPanicked),
        }
    }

    /// Reading resumes, oldest connection first, as buffers free up.
    fn resume_starved(&mut self) {
        while let Some(&(index, token)) = self.starved.front() {
            if self
                .conn(index)
                .is_some_and(|c| c.token == token && c.paused && c.link.tls_released())
            {
                if !self.tls_retake(index) {
                    return;
                }
                self.starved.pop_front();
                if let Some(c) = self.conn(index) {
                    c.paused = false;
                }
                self.read(index);
                continue;
            }
            let class = match self.conn(index) {
                Some(c)
                    if c.token == token
                        && c.paused
                        && c.wait == Wait::Read
                        && c.input.is_none() =>
                {
                    c.link.limits.read_class
                }
                Some(c) if c.token == token => {
                    // Its wait moved on (a timeout the session survived), or it found
                    // a buffer another way: it asks again at its next read.
                    c.paused = false;
                    self.starved.pop_front();
                    continue;
                }
                _ => {
                    self.starved.pop_front();
                    continue;
                }
            };
            let Some(buffer) = self.pool.take(class) else {
                return;
            };
            self.starved.pop_front();
            if let Some(c) = self.conn(index) {
                c.paused = false;
                c.input = Some(Input::new(buffer));
            }
            self.read(index);
        }
    }

    fn token_of(&self, index: u32) -> Token {
        let generation = self.slots[index as usize].generation;
        Token((u64::from(generation) << 32) | u64::from(index))
    }

    fn conn(&mut self, index: u32) -> Option<&mut Conn<F::Session>> {
        self.slots
            .get_mut(index as usize)
            .and_then(|s| s.conn.as_mut())
    }

    // ---- a connection arrives ---------------------------------------------------

    fn take_inbox(&mut self) {
        while let Some(job) = self.engine.next_inbox(self.idx) {
            self.start(job);
        }
    }

    // ---- listeners this worker accepts on (D-197) ---------------------------------

    /// Rescans when the server's listeners changed, and wakes listeners whose door
    /// opened or whose pause ended. A few loads a turn for each listener.
    fn poll_listeners(&mut self) {
        let epoch = self.shared.listener_epoch.load(Ordering::Acquire);
        if epoch != self.listener_epoch {
            self.listener_epoch = epoch;
            self.rescan_listeners();
        }
        let now = self.clock.now();
        for i in 0..self.listeners.len() {
            let l = &self.listeners[i];
            let kick = match l.state {
                Accepting::Parked => self.engine.accepting(&l.conf) || self.shared.is_stopping(),
                Accepting::Paused(until) => now >= until,
                _ => false,
            };
            if kick {
                self.kick(i);
            }
        }
    }

    /// Takes up the listeners the server added for this worker and lets go of those
    /// it removed: their sockets close once every worker has dropped them.
    /// Sockets are told apart by their runtime: an heir to a dead worker holds two
    /// sockets of one listener (`Shared::worker_listeners`).
    fn rescan_listeners(&mut self) {
        let fresh = self.shared.worker_listeners(self.idx);
        let mut i = 0;
        while i < self.listeners.len() {
            if fresh
                .iter()
                .any(|(_, rt)| Arc::ptr_eq(rt, &self.listeners[i].runtime))
            {
                i += 1;
                continue;
            }
            let l = self.listeners.swap_remove(i);
            if l.state != Accepting::Gone {
                let _ = self.driver.deregister(l.token);
            }
            self.free.push(l.index);
        }
        for (conf, runtime) in fresh {
            if self
                .listeners
                .iter()
                .any(|l| Arc::ptr_eq(&l.runtime, &runtime))
            {
                continue;
            }
            let index = match self.free.pop() {
                Some(i) => i,
                None => {
                    self.slots.push(Slot {
                        generation: 0,
                        conn: None,
                    });
                    (self.slots.len() - 1) as u32
                }
            };
            self.slots[index as usize].generation =
                self.slots[index as usize].generation.wrapping_add(1);
            let token = self.token_of(index);
            let registered = match runtime.tcp_sock() {
                Some(sock) => self
                    .driver
                    .register(sock, token)
                    .map_err(std::io::Error::from),
                None => Err(std::io::Error::from(std::io::ErrorKind::Unsupported)),
            };
            let failed = registered.is_err();
            if let Err(e) = registered {
                self.shared.event(Event::ListenerFailed {
                    listener: conf.id,
                    class: OsErrorClass::from_io(&e),
                });
            }
            self.listeners.push(OwnListener {
                conf,
                runtime,
                index,
                token,
                state: if failed {
                    Accepting::Gone
                } else {
                    Accepting::Parked
                },
                st: AcceptState::new(),
            });
            if !failed {
                // Connections may already wait: the first batch runs this turn.
                self.kick(self.listeners.len() - 1);
            }
        }
    }

    /// The next batch runs after this turn's other completions.
    fn kick(&mut self, i: usize) {
        let token = self.listeners[i].token;
        self.listeners[i].state = Accepting::Kicked;
        let _ = self.driver.submit(Operation::Nop { token });
    }

    /// A connection waits on one of this worker's listeners, or a kick came back.
    fn on_accept(&mut self, i: usize) {
        let engine = self.engine;
        let idx = self.idx;
        let l = &mut self.listeners[i];
        if !matches!(l.state, Accepting::Armed | Accepting::Kicked) {
            return;
        }
        let next = engine.worker_accept(&l.conf, &l.runtime, idx, &mut l.st);
        // What the batch admitted starts now, in this turn.
        self.take_inbox();
        match next {
            WorkerAccept::Armed => {
                let token = self.listeners[i].token;
                self.listeners[i].state = Accepting::Armed;
                if self
                    .driver
                    .submit(Operation::Accept { listener: token })
                    .is_err()
                {
                    self.listener_gone(i);
                }
            }
            WorkerAccept::Kick => self.kick(i),
            WorkerAccept::Park => self.listeners[i].state = Accepting::Parked,
            WorkerAccept::Paused(until) => self.listeners[i].state = Accepting::Paused(until),
            WorkerAccept::Gone => self.listener_gone(i),
        }
    }

    fn listener_gone(&mut self, i: usize) {
        let l = &mut self.listeners[i];
        if l.state != Accepting::Gone {
            l.state = Accepting::Gone;
            let token = l.token;
            let _ = self.driver.deregister(token);
        }
    }

    fn start(&mut self, job: Job<G::Ticket>) {
        let (stream, mut info, ticket, listener, source, dial) = job.into_parts();
        let plan = dial.as_ref().map(|d| (d.addr, d.timeout, d.idle));
        let shared = self.shared;
        info.worker = WorkerId(self.idx as u16);
        announce(shared, &info, &listener);
        let index = match self.free.pop() {
            Some(i) => i,
            None => {
                self.slots.push(Slot {
                    generation: 0,
                    conn: None,
                });
                (self.slots.len() - 1) as u32
            }
        };
        self.slots[index as usize].generation =
            self.slots[index as usize].generation.wrapping_add(1);
        let token = self.token_of(index);
        let slot = self
            .slot_pool
            .pop()
            .unwrap_or_else(|| Arc::new(KillSlot::new()));
        let limits = listener.limits.clone();
        let mut link = Link::new(
            stream,
            info,
            limits,
            self.clock.clone(),
            slot.clone(),
            WakeSource::Reactor,
            Phase::Idle,
        );
        link.set_soft_closes(&shared.soft_closes);
        slot.set_sink(self.notes.clone(), index);
        let mut cell = self.cells.pop().unwrap_or_else(|| {
            Box::new(GateCell {
                gate: self.engine.gate.clone(),
                ticket: None,
            })
        });
        cell.ticket = Some(ticket);
        if self.engine.gated {
            link.gate = Some(cell as Box<dyn ErasedGate>);
        } else {
            self.cells.push(cell);
        }
        let pending = shared.register_conn(
            link.info.id,
            RegisteredConn {
                slot,
                generation: link.generation(),
                worker: self.idx as u32,
                index,
                pending: None,
            },
        );
        self.open += 1;
        let conn = Conn {
            link,
            session: dial.map(Held::Dialed),
            input: None,
            output: None,
            listener,
            source,
            token,
            wait: Wait::Handshake,
            recv: Recv::None,
            sending: Sending::None,
            handing: false,
            queued: None,
            timer: None,
            reprieved: false,
            readable: false,
            closing: None,
            posted: None,
            proxy: None,
            linger_left: 0,
            opened: false,
            drain_kept: false,
            paused: false,
            zero_send: false,
            handshake_held: 0,
        };
        self.slots[index as usize].conn = Some(conn);
        let setup = {
            let Some(c) = self.conn(index) else { return };
            c.link.set_nonblocking()
        };
        let registered = setup.and_then(|()| {
            let Some(c) = self.slots[index as usize].conn.as_ref() else {
                return Ok(());
            };
            #[cfg(all(windows, feature = "local"))]
            if let Some(handle) = c.link.stream.pipe_handle() {
                return self
                    .driver
                    .register_pipe(handle, token)
                    .map_err(std::io::Error::from);
            }
            self.driver
                .register(c.link.stream.sock(), token)
                .map_err(std::io::Error::from)
        });
        if let Err(e) = registered {
            let class = OsErrorClass::from_io(&e);
            if plan.is_some() {
                self.note_dial_failed(index, class, e.raw_os_error().unwrap_or(0));
                return self.finish(index, CloseReason::DialFailed(class), false);
            }
            self.finish(index, CloseReason::Io(class), false);
            return;
        }
        if let Some((addr, timeout, idle)) = plan {
            // Killed while it waited in the inbox: closed before any packet.
            if let Some(reason) = pending {
                return self.close(index, CloseReason::Killed(reason));
            }
            return self.begin_dial(index, addr, timeout, idle);
        }
        // Queued before its listener was removed: close it unread.
        if self
            .conn(index)
            .is_some_and(|c| c.listener.removed.load(Ordering::Acquire))
        {
            return self.close(index, CloseReason::Drained);
        }
        self.handshake(index);
    }

    // ---- dials (D-256) -------------------------------------------------------------

    /// Starts a dial's connect, bounded by its deadline on the timer wheel.
    fn begin_dial(
        &mut self,
        index: u32,
        addr: std::net::SocketAddr,
        timeout: Duration,
        idle: Option<Duration>,
    ) {
        let now = self.clock.now();
        let Some(c) = self.conn(index) else { return };
        if idle.is_some() {
            c.link.set_idle_timeout(idle);
        }
        let deadline = now
            .checked_add(crate::time::bounded(timeout))
            .unwrap_or(now + Duration::from_secs(86_400));
        c.wait = Wait::Connect(deadline);
        c.sending = Sending::Connect;
        let token = c.token;
        if self
            .driver
            .submit(Operation::Connect { token, addr })
            .is_err()
        {
            if let Some(c) = self.conn(index) {
                c.sending = Sending::None;
            }
            return self.dial_failed(index, OsErrorClass::Other(0), 0);
        }
        self.arm_timer(index);
    }

    /// The connect finished, failed, or came back cancelled.
    fn on_connect(&mut self, index: u32, done: Completion) {
        let Some(c) = self.conn(index) else { return };
        if c.sending == Sending::Connect {
            c.sending = Sending::None;
        }
        if c.closing.is_some() || !matches!(c.wait, Wait::Connect(_)) {
            return self.settle(index);
        }
        match done.result {
            Ok(_) => self.dial_opened(index),
            Err(class) => self.dial_failed(index, class, done.code),
        }
    }

    /// Connected: the session opens, as an accepted one does after its handshake.
    fn dial_opened(&mut self, index: u32) {
        let scale = self.shared.deadline_scale();
        let Some(c) = self.conn(index) else { return };
        if let Some(Ok(local)) = c.link.stream.tcp().map(std::net::TcpStream::local_addr) {
            c.link.info.local = crate::info::Endpoint::Ip(crate::addr::normalize_socket(local));
        }
        c.link.set_deadline_scale(scale);
        c.link.connected();
        c.wait = Wait::Read;
        c.opened = true;
        match self.call(index, |s, cx| s.on_open(cx)) {
            Some(step) => self.run(index, step),
            None => self.close(index, CloseReason::SessionPanicked),
        }
    }

    /// The connect failed or its deadline passed: `DialFailed`, once, with the raw
    /// error to the event sink. A kill that came first wins (`close`).
    fn dial_failed(&mut self, index: u32, class: OsErrorClass, code: i32) {
        let Some(c) = self.conn(index) else { return };
        if c.closing.is_some() {
            return;
        }
        if c.link.killed().is_none() {
            self.note_dial_failed(index, class, code);
        }
        self.close(index, CloseReason::DialFailed(class));
    }

    fn note_dial_failed(&mut self, index: u32, class: OsErrorClass, code: i32) {
        let shared = self.shared;
        let Some(c) = self.conn(index) else { return };
        let id = c.link.info.id;
        shared.dial_failed.fetch_add(1, Ordering::Relaxed);
        shared.event(Event::DialFailed { id, class, code });
    }

    /// PROXY first, then TLS, then the session.
    fn handshake(&mut self, index: u32) {
        #[cfg(feature = "tls")]
        let acceptor = self.shared.tls.clone();
        let scale = self.shared.deadline_scale();
        let Some(c) = self.conn(index) else { return };
        #[cfg(any(feature = "proxy", feature = "tls"))]
        let accepted = c.link.info.accepted_at;
        c.link.set_deadline_scale(scale);
        #[cfg(any(feature = "proxy", feature = "tls"))]
        let timeout = c.link.scaled(c.link.limits.handshake_timeout);
        #[cfg(feature = "proxy")]
        if let Some(settings) = c.listener.proxy.clone() {
            if c.proxy.is_none() && !c.link.proxy_done() {
                if !settings.is_trusted(&c.link.info) {
                    return self.close(index, CloseReason::ProxyUntrusted);
                }
                c.link.begin_handshake(accepted + timeout);
                let limits = *c.link.limits;
                let need = 16 + u32::from(limits.proxy_header_max);
                let class = if need <= SizeClass::SMALL.bytes() {
                    SizeClass::SMALL
                } else if need <= SizeClass::MEDIUM.bytes() {
                    SizeClass::MEDIUM
                } else {
                    SizeClass::LARGE
                };
                let Some(buffer) = self.pool.take(class) else {
                    return self.close(index, CloseReason::Limit(LimitKind::BufferBudget));
                };
                let body_max = u16::try_from(buffer.capacity().saturating_sub(16))
                    .unwrap_or(u16::MAX)
                    .min(limits.proxy_header_max);
                let parser = crate::proxy_parse::ProxyParser::new(settings.versions, body_max);
                let Some(c) = self.conn(index) else { return };
                c.proxy = Some(Box::new(ProxyWait {
                    parser,
                    buffer: Some(buffer),
                }));
                return self.proxy_read(index);
            }
        }
        #[cfg(feature = "tls")]
        if c.listener.tls && !c.link.has_tls() {
            let Some(acceptor) = acceptor else {
                return self.close(index, CloseReason::TlsFailed);
            };
            let session = match acceptor.session_boxed(&c.link.info) {
                Ok(s) => s,
                Err(e) if e.kind == crate::tls::TlsFailure::HelloRefused => {
                    return self.close(index, CloseReason::HelloRefused);
                }
                Err(_) => return self.close(index, CloseReason::TlsFailed),
            };
            if !c.link.has_read_ahead() {
                // Nothing read yet: the connection waits for its first bytes without
                // buffers, as an idle one does, so a client that connects and says
                // nothing holds none of the budget. They come with the bytes
                // (`tls_first_bytes`); the handshake deadline runs from accept.
                c.link.attach_tls_released(session);
                c.link.begin_handshake(accepted + timeout);
                c.wait = Wait::Handshake;
                return self.receive_zero(index);
            }
            // Bytes read past a PROXY header are ciphertext for the engine now.
            let Some((cin, cout)) = self.take_handshake_buffers(index) else {
                return self.close(index, CloseReason::Limit(LimitKind::BufferBudget));
            };
            let Some(c) = self.conn(index) else {
                self.pool.put(cin);
                self.pool.put(cout);
                return;
            };
            let ahead = c.link.attach_tls(session, cin, cout);
            c.link.begin_handshake(accepted + timeout);
            if let Some(ahead) = ahead {
                self.pool.put(ahead);
            }
            let Some(c) = self.conn(index) else { return };
            c.wait = Wait::Handshake;
            return self.tls_turn(index);
        }
        self.open_session(index);
    }

    fn open_session(&mut self, index: u32) {
        let engine = self.engine;
        let factory = engine.work.factory();
        let Some(c) = self.conn(index) else { return };
        match guarded(|| factory.open(&c.link.info)) {
            Some(Ok(s)) => c.session = Some(Held::Own(s)),
            Some(Err(cause)) => return self.close(index, CloseReason::Refused(cause)),
            None => return self.close(index, CloseReason::SessionPanicked),
        }
        c.opened = true;
        match self.call(index, |s, cx| s.on_open(cx)) {
            Some(step) => self.run(index, step),
            None => self.close(index, CloseReason::SessionPanicked),
        }
    }

    // ---- the PROXY handshake ------------------------------------------------------

    #[cfg(feature = "proxy")]
    fn proxy_read(&mut self, index: u32) {
        let Some(c) = self.conn(index) else { return };
        c.wait = Wait::Handshake;
        let Some(buffer) = c.proxy.as_mut().and_then(|p| p.buffer.take()) else {
            return;
        };
        c.recv = Recv::Proxy;
        let token = c.token;
        self.submit_receive(index, token, buffer);
        self.arm_timer(index);
    }

    #[cfg(feature = "proxy")]
    fn proxy_data(&mut self, index: u32, mut buffer: Buffer, n: usize) {
        use crate::proxy_parse::{ProxyAddress, ProxyCommand, ProxyProgress};
        let shared = self.shared;
        let Some(c) = self.slots[index as usize].conn.as_mut() else {
            return;
        };
        if c.proxy.is_none() {
            return;
        }
        if n == 0 {
            self.pool.put(buffer);
            return self.close(index, CloseReason::ProxyMissing);
        }
        if c.link.note_cipher(n).is_err() {
            self.pool.put(buffer);
            let reason = c.link.reason_or(CloseReason::Io(OsErrorClass::Other(0)));
            return self.close(index, reason);
        }
        let Some(wait) = c.proxy.as_mut() else { return };
        let verdict = match wait.parser.feed(buffer.as_slice()) {
            Ok(ProxyProgress::Done { header, consumed }) => {
                let real = match (header.command, header.source) {
                    (ProxyCommand::Proxy, Some(ProxyAddress::Ip(a))) => {
                        Some(crate::addr::normalize_socket(a))
                    }
                    _ => None,
                };
                Ok(Some((header.to_facts(), real, consumed)))
            }
            Ok(ProxyProgress::NeedMore { .. }) => {
                if buffer.spare().is_empty() {
                    Err(CloseReason::ProxyInvalid)
                } else {
                    Ok(None)
                }
            }
            Err(crate::proxy::ProxyError::NotProxy) => Err(CloseReason::ProxyMissing),
            Err(_) => Err(CloseReason::ProxyInvalid),
        };
        match verdict {
            Err(reason) => {
                self.pool.put(buffer);
                self.close(index, reason);
            }
            Ok(None) => {
                wait.buffer = Some(buffer);
                self.proxy_read(index);
            }
            Ok(Some((facts, real, consumed))) => {
                c.proxy = None;
                if let Some(b) = c.link.end_handshake(Some((buffer, consumed))) {
                    self.pool.put(b);
                }
                // The slot directly, so the facts pool stays borrowable.
                let Some(c) = self
                    .slots
                    .get_mut(index as usize)
                    .and_then(|s| s.conn.as_mut())
                else {
                    return;
                };
                let result = super::engine::proxy_resolved(
                    shared,
                    &mut c.link,
                    &c.listener,
                    &mut c.source,
                    facts,
                    real,
                    &mut self.facts_pool,
                );
                match result {
                    Ok(()) => self.handshake(index),
                    Err(reason) => self.close(index, reason),
                }
            }
        }
    }

    // ---- the TLS machine ----------------------------------------------------------

    /// A handshake's TLS buffers, under this worker's cap on what unfinished
    /// handshakes hold; `None`, with nothing taken, when the cap or the budget
    /// refuses (the caller closes with `Limit(BufferBudget)`, as a TLS start always
    /// has). The connection counts against the cap until `handshake_done`.
    fn take_handshake_buffers(&mut self, index: u32) -> Option<(Buffer, Buffer)> {
        let c = self.conn(index)?;
        debug_assert_eq!(c.handshake_held, 0, "a handshake takes its buffers once");
        let class = c.link.limits.read_class_max;
        let need = class.bytes() + SizeClass::LARGE.bytes();
        let held = self.handshake_bytes;
        if held > 0 && held + u64::from(need) > self.handshake_cap {
            return None;
        }
        let cin = self.pool.take(class)?;
        let Some(cout) = self.pool.take(SizeClass::LARGE) else {
            self.pool.put(cin);
            return None;
        };
        let Some(c) = self.conn(index) else {
            self.pool.put(cin);
            self.pool.put(cout);
            return None;
        };
        c.handshake_held = need;
        self.handshakes += 1;
        self.handshake_bytes += u64::from(need);
        Some((cin, cout))
    }

    /// The connection's handshake stops counting against the cap: it finished (its
    /// buffers belong to the session now, which gives them back while it idles,
    /// D-181) or the connection is closing.
    fn handshake_done(&mut self, index: u32) {
        let held = self
            .conn(index)
            .map_or(0, |c| std::mem::take(&mut c.handshake_held));
        self.uncount_handshake(held);
    }

    fn uncount_handshake(&mut self, held: u32) {
        if held != 0 {
            self.handshakes -= 1;
            self.handshake_bytes -= u64::from(held);
        }
    }

    /// The first bytes arrived for a TLS handshake that waited without buffers:
    /// they are worth taking now. Closes with `Limit(BufferBudget)` when the cap or
    /// the budget refuses.
    fn tls_first_bytes(&mut self, index: u32) {
        let Some((cin, cout)) = self.take_handshake_buffers(index) else {
            return self.close(index, CloseReason::Limit(LimitKind::BufferBudget));
        };
        let refused = match self.conn(index) {
            Some(c) => c.link.tls_restore(cin, cout).err(),
            None => Some((cin, cout)),
        };
        if let Some((cin, cout)) = refused {
            // Not a connection waiting without buffers after all: fail closed.
            self.pool.put(cin);
            self.pool.put(cout);
            self.handshake_done(index);
            return self.close(index, CloseReason::TlsFailed);
        }
        self.tls_turn(index);
    }

    /// Waits for bytes without holding a buffer (a zero-byte receive), under the
    /// deadline of the connection's wait.
    #[cfg(feature = "tls")]
    fn receive_zero(&mut self, index: u32) {
        let Some(c) = self.conn(index) else { return };
        let token = c.token;
        c.recv = Recv::Zero;
        if self
            .driver
            .submit(Operation::ReceiveZero { token })
            .is_err()
        {
            if let Some(c) = self.conn(index) {
                c.recv = Recv::None;
            }
            return self.close(index, CloseReason::Io(OsErrorClass::Other(0)));
        }
        self.arm_timer(index);
    }

    /// Takes the TLS buffers back for a connection that released them while idle
    /// (D-181); `false`, with nothing taken, when the budget is spent.
    fn tls_retake(&mut self, index: u32) -> bool {
        let Some(c) = self.conn(index) else {
            return false;
        };
        if !c.link.tls_released() {
            return true;
        }
        let class = c.link.limits.read_class_max;
        let Some(cin) = self.pool.take(class) else {
            return false;
        };
        let Some(cout) = self.pool.take(SizeClass::LARGE) else {
            self.pool.put(cin);
            return false;
        };
        let refused = match self.conn(index) {
            Some(c) => c.link.tls_restore(cin, cout).err(),
            None => Some((cin, cout)),
        };
        if let Some((cin, cout)) = refused {
            self.pool.put(cin);
            self.pool.put(cout);
        }
        true
    }

    /// Turns the machine until it waits for something. Plaintext goes to the
    /// session's input; the handshake's end starts the session.
    fn tls_turn(&mut self, index: u32) {
        loop {
            let Some(c) = self.conn(index) else { return };
            if c.closing.is_some() {
                return;
            }
            let next = match c.link.tls_next() {
                Ok(n) => n,
                Err(_) => {
                    let reason = c.link.reason_or(CloseReason::TlsFailed);
                    return self.close(index, reason);
                }
            };
            match next {
                TlsNext::Transmit => {
                    if c.link.tls_hold() {
                        // The tickets wait for the reply to the request already read.
                        continue;
                    }
                    let token = c.token;
                    let Some(cout) = c.link.tls_take_cout() else {
                        return self.close(index, CloseReason::TlsFailed);
                    };
                    c.sending = Sending::Machine;
                    self.submit_send(index, token, SendChunks::from_buffer(cout));
                    return;
                }
                TlsNext::NeedInput => {
                    if c.recv != Recv::None {
                        return;
                    }
                    let token = c.token;
                    let cin = match c.link.tls_take_cin() {
                        Ok(Some(b)) => b,
                        Ok(None) => return self.close(index, CloseReason::TlsFailed),
                        Err(_) => {
                            let reason = c.link.reason_or(CloseReason::TlsFailed);
                            return self.close(index, reason);
                        }
                    };
                    c.recv = Recv::Cipher;
                    c.readable = false;
                    self.submit_receive(index, token, cin);
                    self.arm_timer(index);
                    return;
                }
                TlsNext::Handshaken => {
                    let _ = c.link.end_handshake(None);
                    self.handshake_done(index);
                    if self.conn(index).is_some_and(|c| !c.opened) {
                        return self.open_session(index);
                    }
                }
                TlsNext::Plain => {
                    if c.wait != Wait::Read {
                        // The session is not reading: the plaintext waits in the machine.
                        return;
                    }
                    if !self.ensure_input(index) {
                        return;
                    }
                    let Some(c) = self.conn(index) else { return };
                    let Some(input) = c.input.as_mut() else {
                        return;
                    };
                    let n = c.link.tls_deliver(input.spare_for_read());
                    input.filled(n);
                    return self.input_arrived(index);
                }
                TlsNext::Eof => {
                    c.link.peer_closed = true;
                    if !c.opened {
                        return self.close(index, CloseReason::TlsFailed);
                    }
                    if c.wait == Wait::Read {
                        return self.peer_closed(index);
                    }
                    if matches!(c.wait, Wait::Park(_)) {
                        // A receive that was out when the park began read the end.
                        return self.parked_fin(index);
                    }
                    return;
                }
                TlsNext::OutputBusy => {
                    // The records buffer is out with a send: the ciphertext waits in
                    // `cin` and the machine turns again when the send completes
                    // (`on_send`) or the session next reads. A full-duplex stream
                    // closed here as `TlsFailed` before.
                    return;
                }
            }
        }
    }

    // ---- sessions ---------------------------------------------------------------

    fn call<R>(
        &mut self,
        index: u32,
        f: impl FnOnce(&mut Held<F::Session>, &mut SessionContext<'_>) -> R,
    ) -> Option<R> {
        self.ensure_output(index);
        let draining = self.shared.is_draining();
        let pressure = self.pressure();
        let worker = WorkerId(self.idx as u16);
        let slot = self.slots.get_mut(index as usize)?;
        let c = slot.conn.as_mut()?;
        let session = c.session.as_mut()?;
        let output = c.output.as_mut()?;
        let mut cx = SessionContext {
            link: &mut c.link,
            output,
            pool: &mut self.pool,
            completer: &self.completer,
            draining,
            pressure,
            worker,
            grow_to: None,
            dialer: Some(self.shared),
        };
        guarded(|| f(session, &mut cx))
    }

    fn call_on_data(&mut self, index: u32) -> Option<Step> {
        self.ensure_output(index);
        let draining = self.shared.is_draining();
        let pressure = self.pressure();
        let worker = WorkerId(self.idx as u16);
        let slot = self.slots.get_mut(index as usize)?;
        let c = slot.conn.as_mut()?;
        let session = c.session.as_mut()?;
        let output = c.output.as_mut()?;
        let input = c.input.as_mut()?;
        c.link.note_heard();
        let mut cx = SessionContext {
            link: &mut c.link,
            output,
            pool: &mut self.pool,
            completer: &self.completer,
            draining,
            pressure,
            worker,
            grow_to: None,
            dialer: Some(self.shared),
        };
        let step = guarded(|| session.on_data(&mut cx, input));
        let grow = cx.grow_to;
        if let Some(class) = grow {
            if class > input.buf.class() && !input.lent() {
                if let Some(mut bigger) = self.pool.take(class) {
                    let bytes = input.bytes();
                    bigger.spare()[..bytes.len()].copy_from_slice(bytes);
                    bigger.set_len(bytes.len());
                    let old = std::mem::replace(&mut input.buf, bigger);
                    input.start = 0;
                    self.pool.put(old);
                }
            }
        }
        step
    }

    fn pressure(&self) -> f32 {
        if matches!(self.view.state(), ControlState::Shed { .. }) {
            return 1.0;
        }
        self.shared.occupancy()
    }

    fn ensure_output(&mut self, index: u32) {
        let need = self.conn(index).is_some_and(|c| c.output.is_none());
        if need {
            let limit = self.engine.limits.output_budget;
            let output = self.outputs.pop().unwrap_or_else(|| {
                Box::new(Output::new(
                    self.engine.budget.clone(),
                    limit,
                    self.engine.wipe,
                ))
            });
            if let Some(c) = self.conn(index) {
                c.output = Some(output);
            }
        }
    }

    /// The input buffer, taken from the pool if the connection has none.
    fn ensure_input(&mut self, index: u32) -> bool {
        let Some(c) = self.conn(index) else {
            return false;
        };
        if c.input.is_some() {
            return true;
        }
        let class = c.link.limits.read_class;
        match self.pool.take(class) {
            Some(b) => {
                if let Some(c) = self.conn(index) {
                    c.input = Some(Input::new(b));
                    // Its place on the starved list, if any, lapses.
                    c.paused = false;
                }
                true
            }
            None => {
                // Reading pauses (edge case 11): the peer's bytes wait in the kernel,
                // TCP pushes back, and the connection's read deadline keeps running.
                if let Some(c) = self.conn(index) {
                    if !c.paused {
                        c.paused = true;
                        let token = c.token;
                        self.starved.push_back((index, token));
                    }
                }
                self.arm_timer(index);
                false
            }
        }
    }

    /// Gives back what an idle connection does not need.
    fn release_idle(&mut self, index: u32) {
        let Some(c) = self.conn(index) else { return };
        if c.input
            .as_ref()
            .is_some_and(|i| !i.lent() && i.bytes().is_empty())
        {
            if let Some(input) = c.input.take() {
                self.pool.put(input.buf);
            }
        }
        let Some(c) = self.conn(index) else { return };
        // A send in flight holds the output's chunks, so it looks empty: leave it.
        if c.sending == Sending::None && c.output.as_ref().is_some_and(|o| o.is_empty()) {
            if let Some(mut output) = c.output.take() {
                output.reset();
                // Its spare buffers wait in the pool, not in an output set aside.
                output.return_all_spares(&mut self.pool);
                self.outputs.push(output);
            }
        }
    }

    /// What `engine::drive` does between steps, until the step needs to wait.
    fn run(&mut self, index: u32, mut step: Step) {
        loop {
            if let Some(reason) = self.control() {
                return self.close(index, reason);
            }
            if !matches!(step, Step::Park { .. }) {
                self.end_watch(index);
            }
            let Some(c) = self.conn(index) else { return };
            if c.closing.is_some() {
                return;
            }
            if step == Step::Read {
                if let Some((token, value)) = c.posted.take() {
                    // A post that arrived while the session was busy.
                    match self.call(index, |s, cx| s.on_wake(cx, token, value)) {
                        Some(next) => step = next,
                        None => return self.close(index, CloseReason::SessionPanicked),
                    }
                    continue;
                }
            }
            match step {
                Step::Read if c.input.as_ref().is_some_and(Input::lent) => {
                    // The receive that holds the input is still out (the session
                    // survived a timeout, or wrote and read again): wait for it.
                    c.wait = Wait::Read;
                    return self.read(index);
                }
                Step::Read => {
                    if let Some(input) = c.input.as_mut() {
                        if input.changed && !input.bytes().is_empty() {
                            input.changed = false;
                            match self.call_on_data(index) {
                                Some(next) => step = next,
                                None => return self.close(index, CloseReason::SessionPanicked),
                            }
                            continue;
                        }
                        input.changed = false;
                    }
                    let empty = c.input.as_ref().is_none_or(|i| i.bytes().is_empty());
                    c.link.settle_phase(empty);
                    let idle = c.link.phase() == Phase::Idle && empty;
                    let lane = c.link.info.lane;
                    // A request the socket already reported is answered first.
                    let readable = c.readable;
                    let kept = c.drain_kept;
                    let fresh = c.link.awaits_first_request();
                    if idle && self.shared.is_draining() && !readable && !kept && !fresh {
                        return self.drain_reached(index, CloseReason::Drained);
                    }
                    if idle && self.shed(lane) {
                        return self.close(index, CloseReason::Shed);
                    }
                    let Some(c) = self.conn(index) else { return };
                    if c.input.as_ref().is_some_and(Input::is_full) {
                        return self.close(index, CloseReason::Limit(LimitKind::ReadBuffer));
                    }
                    c.wait = Wait::Read;
                    return self.read(index);
                }
                Step::Write => match self.flush(index, Wait::Flush) {
                    Flushed::Done => match self.call(index, |s, cx| s.on_writable(cx)) {
                        Some(next) => step = next,
                        None => return self.close(index, CloseReason::SessionPanicked),
                    },
                    Flushed::Waiting => return,
                },
                // A send that has to wait already gives the worker back: its
                // completion calls `on_writable`, as for `Write`.
                Step::Yield => match self.flush(index, Wait::Flush) {
                    Flushed::Done => return self.queue_yield(index),
                    Flushed::Waiting => return,
                },
                Step::Park { until } => {
                    let deadline =
                        until.unwrap_or_else(|| c.link.now() + c.link.limits.park_timeout);
                    c.wait = Wait::Park(deadline);
                    if let Some((token, value)) = c.posted.take() {
                        match self.call(index, |s, cx| s.on_wake(cx, token, value)) {
                            Some(next) => step = next,
                            None => return self.close(index, CloseReason::SessionPanicked),
                        }
                        continue;
                    }
                    self.release_idle(index);
                    self.watch_park(index);
                    return self.arm_timer(index);
                }
                Step::Close => match self.flush(index, Wait::FlushClose) {
                    Flushed::Done => return self.session_closed(index),
                    Flushed::Waiting => return,
                },
                _ => {
                    let reason = c.link.reason_or(CloseReason::SessionError);
                    return self.close(index, reason);
                }
            }
        }
    }

    fn session_closed(&mut self, index: u32) {
        let draining = self.shared.is_draining();
        let Some(c) = self.conn(index) else { return };
        let reason = if draining {
            CloseReason::Drained
        } else if c.link.peer_closed {
            CloseReason::PeerClosed
        } else {
            CloseReason::SessionClosed
        };
        self.close(index, reason);
    }

    fn shed(&self, lane: Lane) -> bool {
        matches!(self.view.state(), ControlState::Shed { from_lane } if lane >= from_lane)
    }

    fn control(&mut self) -> Option<CloseReason> {
        if self.shared.is_stopping() {
            return Some(CloseReason::Shutdown);
        }
        if self.view.refresh(self.shared.control_line()) {
            self.shared.event(Event::ControlReacted {
                state: self.view.state(),
            });
        }
        match self.view.state() {
            ControlState::Stopping => Some(CloseReason::Shutdown),
            _ => None,
        }
    }

    /// Input for the session: bytes read past a handshake first, then the socket.
    /// A parked connection watches its socket for the peer's FIN or a reset and reads
    /// nothing (D-250). On epoll and kqueue the watch completes on a hangup only, so
    /// bytes the peer sends during the park never wake the worker. On IOCP a
    /// zero-byte receive completes on bytes too: the peek after it decides, and the
    /// park stops watching once bytes are known to be there.
    fn watch_park(&mut self, index: u32) {
        let Some(c) = self.conn(index) else { return };
        if c.recv != Recv::None || c.closing.is_some() || !c.link.park_watches() {
            // A receive that is already out reports through `on_receive`.
            return;
        }
        let token = c.token;
        #[cfg(unix)]
        if self.driver.watch_hangup(token) {
            if let Some(c) = self.conn(index) {
                c.recv = Recv::Hangup;
            }
        }
        #[cfg(windows)]
        {
            if c.readable {
                // Bytes are known to be there: a zero-byte receive would complete at
                // once, and a FIN behind them cannot be seen until the next read.
                return;
            }
            c.recv = Recv::Zero;
            if self
                .driver
                .submit(Operation::ReceiveZero { token })
                .is_err()
            {
                if let Some(c) = self.conn(index) {
                    c.recv = Recv::None;
                }
            }
        }
    }

    /// The park ended: its hangup watch is cancelled, so the next wait can receive.
    /// The cancel completes as `Aborted`, which `on_receive` takes as nothing.
    fn end_watch(&mut self, index: u32) {
        #[cfg(unix)]
        {
            let Some(c) = self.conn(index) else { return };
            if c.recv == Recv::Hangup && c.closing.is_none() {
                let token = c.token;
                let _ = self.driver.cancel(token, OperationKind::Receive);
            }
        }
        #[cfg(windows)]
        let _ = index;
    }

    /// The parked connection's socket reported readiness: `hangup` when the
    /// readiness itself said the peer sent FIN or the connection failed.
    fn parked_peer(&mut self, index: u32, hangup: bool) {
        let Some(c) = self.conn(index) else { return };
        let mut watch = true;
        match c.link.park_look(hangup, &mut watch) {
            ParkSaw::Nothing => {
                // A zero-byte receive from before the park found bytes: from now on
                // only a hangup wakes it.
                #[cfg(unix)]
                if !hangup {
                    self.watch_park(index);
                }
            }
            ParkSaw::Fin => self.parked_fin(index),
            ParkSaw::Failed(reason) => self.close(index, reason),
        }
    }

    /// The peer's FIN reached a parked session: `on_peer_closed_while_parked`, once.
    fn parked_fin(&mut self, index: u32) {
        let Some(c) = self.conn(index) else { return };
        if c.link.park_fin {
            return;
        }
        c.link.park_fin = true;
        match self.call(index, |s, cx| s.on_peer_closed_while_parked(cx)) {
            Some(ParkedFin::Next(step)) => self.run(index, step),
            // Keep parking: the wait and its timer are unchanged.
            Some(_) => {}
            None => self.close(index, CloseReason::SessionPanicked),
        }
    }

    fn read(&mut self, index: u32) {
        let Some(c) = self.conn(index) else { return };
        // Under TLS the read-ahead went to the engine at attach (`Link::attach_tls`).
        if c.link.has_read_ahead() && !c.link.has_tls() {
            if !self.ensure_input(index) {
                return;
            }
            let Some(c) = self.conn(index) else { return };
            let Some(input) = c.input.as_mut() else {
                return;
            };
            let n = c.link.take_read_ahead(input.spare_for_read());
            input.filled(n);
            if !c.link.has_read_ahead() {
                if let Some(b) = c.link.take_pending() {
                    self.pool.put(b);
                }
            }
            return self.input_arrived(index);
        }
        if c.link.has_tls() {
            // The session's own input and output go back as a plaintext connection's
            // do, in any phase: an output keeps up to four spare buffers after a
            // large reply, 64 KiB an idle connection held (tls-net, D-200).
            self.release_idle(index);
            let Some(c) = self.conn(index) else { return };
            if c.recv != Recv::None || c.paused {
                return self.arm_timer(index);
            }
            if c.link.phase() == Phase::Idle && !c.readable {
                // Between exchanges with nothing held: the buffers go back to the
                // pool and the wait takes none, as a plaintext connection's does, so
                // idle TLS connections do not hold the budget (D-181).
                if let Some((cin, cout)) = c.link.tls_release() {
                    self.pool.put(cin);
                    self.pool.put(cout);
                }
            }
            let Some(c) = self.conn(index) else { return };
            if c.link.tls_released() {
                if !c.readable {
                    let token = c.token;
                    c.recv = Recv::Zero;
                    if self
                        .driver
                        .submit(Operation::ReceiveZero { token })
                        .is_err()
                    {
                        if let Some(c) = self.conn(index) {
                            c.recv = Recv::None;
                        }
                        return self.close(index, CloseReason::Io(OsErrorClass::Other(0)));
                    }
                    return self.arm_timer(index);
                }
                if !self.tls_retake(index) {
                    // Reading pauses until a buffer comes back (edge case 11).
                    if let Some(c) = self.conn(index) {
                        if !c.paused {
                            c.paused = true;
                            let token = c.token;
                            self.starved.push_back((index, token));
                        }
                    }
                    return self.arm_timer(index);
                }
            }
            self.arm_timer(index);
            return self.tls_turn(index);
        }
        if c.recv != Recv::None || c.paused {
            // A receive is already out (a session step that ended in `Read` while
            // idle: a timeout, a wake): give back what the connection does not need
            // while it waits, as a new wait would (serve-net request 4).
            self.release_idle(index);
            return self.arm_timer(index);
        }
        let token = c.token;
        let holding = c.input.as_ref().is_some_and(|i| !i.bytes().is_empty());
        if holding || c.readable {
            // A partial message, or the socket already reported bytes: read now.
            if !self.ensure_input(index) {
                return;
            }
            let Some(c) = self.conn(index) else { return };
            c.readable = false;
            let Some(input) = c.input.as_mut() else {
                return;
            };
            let buffer = input.lend();
            c.recv = Recv::Input;
            self.submit_receive(index, token, buffer);
        } else {
            // Nothing to keep: a silent peer pins no buffer, in any phase.
            self.release_idle(index);
            let Some(c) = self.conn(index) else { return };
            c.recv = Recv::Zero;
            if self
                .driver
                .submit(Operation::ReceiveZero { token })
                .is_err()
            {
                if let Some(c) = self.conn(index) {
                    c.recv = Recv::None;
                }
                return self.close(index, CloseReason::Io(OsErrorClass::Other(0)));
            }
        }
        self.arm_timer(index);
    }

    fn submit_receive(&mut self, index: u32, token: Token, buffer: Buffer) {
        if let Err(rejected) = self.driver.submit(Operation::Receive { token, buffer }) {
            if let Operation::Receive { buffer, .. } = rejected.operation {
                self.pool.put(buffer);
            }
            if let Some(c) = self.conn(index) {
                c.recv = Recv::None;
            }
            self.close(index, CloseReason::Io(OsErrorClass::Other(0)));
        }
    }

    fn submit_send(&mut self, index: u32, token: Token, chunks: SendChunks) {
        if let Err(rejected) = self.driver.submit(Operation::Send { token, chunks }) {
            if let Operation::Send { chunks, .. } = rejected.operation {
                if let Some(c) = self.conn(index) {
                    c.sending = Sending::None;
                    if let Some(output) = c.output.as_mut() {
                        chunks.restore(output);
                    }
                }
            }
            self.close(index, CloseReason::Io(OsErrorClass::Other(0)));
        }
    }

    fn input_arrived(&mut self, index: u32) {
        self.hand_off(index, Handoff::Data);
    }

    fn peer_closed(&mut self, index: u32) {
        self.hand_off(index, Handoff::PeerClosed);
    }

    /// Gives the session its input or the peer's close, then runs the step it
    /// returns. A step that reads again can lead straight back here: under TLS
    /// when the next record is already decrypted, with read-ahead when more of it
    /// waits. That nested hand-off is queued and done by the loop below, so the
    /// stack stays one level deep however many records one read brings (before,
    /// each record took another level of the worker's stack).
    fn hand_off(&mut self, index: u32, mut what: Handoff) {
        let Some(c) = self.conn(index) else { return };
        if c.handing {
            c.queued = Some(what);
            return;
        }
        c.handing = true;
        let token = c.token;
        loop {
            let step = match what {
                Handoff::Data => {
                    if let Some(input) = self.conn(index).and_then(|c| c.input.as_mut()) {
                        input.changed = false;
                    }
                    self.call_on_data(index)
                }
                Handoff::PeerClosed => self.call(index, |s, cx| s.on_peer_closed(cx)),
            };
            match step {
                Some(step) => self.run(index, step),
                None => self.close(index, CloseReason::SessionPanicked),
            }
            let Some(c) = self.conn(index) else { return };
            if c.token != token {
                return;
            }
            match c.queued.take() {
                Some(next) if c.closing.is_none() => what = next,
                _ => {
                    c.handing = false;
                    return;
                }
            }
        }
    }

    /// Starts sending what is queued: the gate first, one operation at a time.
    fn flush(&mut self, index: u32, after: Wait) -> Flushed {
        let bulk_room = self.bulk_sent < BULK_TURN;
        let Some(c) = self.conn(index) else {
            return Flushed::Waiting;
        };
        let Some(output) = c.output.as_mut() else {
            return Flushed::Done;
        };
        if c.sending != Sending::None {
            c.wait = after;
            // The timer `fire_timers` just cleared must run again for this wait.
            self.arm_timer(index);
            return Flushed::Waiting;
        }
        // Read and cleared on every flush: only a step that queued nothing because the
        // budget refused it closes here.
        let refused = output.take_refused();
        if output.is_empty() {
            if refused {
                // Nothing to send because the buffer budget is spent: calling the
                // session back now would spin the worker. It closes instead.
                self.close(index, CloseReason::Limit(LimitKind::BufferBudget));
                return Flushed::Waiting;
            }
            c.link.output_done();
            return Flushed::Done;
        }
        c.link.response_started = if output.response_open {
            output.bytes_since_begin > 0
        } else {
            c.link.bytes_out > 0
        };
        c.link.response_tag = output.response_tag;
        if output.front_file().is_some() && !c.link.sends_files_directly() {
            // TLS and pipes take bytes: this piece becomes a chunk like any other.
            if let Err(reason) = output.pull_file() {
                self.close(index, reason);
                return Flushed::Waiting;
            }
        }
        if let Some((file, offset, left)) = output.front_file() {
            let len = left.min(FILE_CHUNK) as usize;
            let token = c.token;
            if !bulk_room {
                c.wait = after;
                self.yielded.push_back((index, token));
                return Flushed::Waiting;
            }
            return match c.link.check_send(len) {
                Ok(()) => {
                    c.sending = Sending::File { total: len };
                    c.wait = after;
                    let op = Operation::SendFile {
                        token,
                        file,
                        offset,
                        len: len as u32,
                    };
                    self.bulk_sent += len;
                    if self.driver.submit(op).is_err() {
                        if let Some(c) = self.conn(index) {
                            c.sending = Sending::None;
                        }
                        self.close(index, CloseReason::Io(OsErrorClass::Other(0)));
                    } else {
                        self.arm_timer(index);
                    }
                    Flushed::Waiting
                }
                Err(NetError::EgressDenied { code }) => {
                    self.denied(index, code);
                    Flushed::Waiting
                }
                Err(_) => {
                    let reason = c.link.reason_or(CloseReason::Io(OsErrorClass::Other(0)));
                    self.close(index, reason);
                    Flushed::Waiting
                }
            };
        }
        let total = output.pending_in_send();
        let tls = c.link.has_tls();
        if tls && c.link.tls_released() {
            // Records need the output buffer back first; with the budget spent the
            // connection closes, as an output with nothing queued does (D-169).
            if !self.tls_retake(index) {
                self.close(index, CloseReason::Limit(LimitKind::BufferBudget));
                return Flushed::Waiting;
            }
            return self.flush(index, after);
        }
        let token = c.token;
        let checked = if tls {
            let take = total.min(c.link.tls_write_budget());
            c.link.check_seal(take).map(|()| take)
        } else {
            c.link.check_send(total).map(|()| total)
        };
        match checked {
            Ok(take) if tls => {
                let sealed = {
                    let mut slices = [IoSlice::new(&[]); sys::MAX_SLICES];
                    let n = output.fill_slices(&mut slices);
                    c.link.tls_seal(&slices[..n], take)
                };
                match sealed {
                    Ok(taken) => {
                        let last = after == Wait::FlushClose
                            && taken == total
                            && output.chunks.len() <= sys::MAX_SLICES
                            && !output.chunks.iter().any(|ch| ch.is_file());
                        if last {
                            // The reply's last records and `close_notify` leave together.
                            c.link.tls_seal_close_notify();
                        }
                        let Some(cout) = c.link.tls_take_cout() else {
                            self.close(index, CloseReason::TlsFailed);
                            return Flushed::Waiting;
                        };
                        c.sending = Sending::Sealed { taken };
                        c.wait = after;
                        self.submit_send(index, token, SendChunks::from_buffer(cout));
                        self.arm_timer(index);
                        Flushed::Waiting
                    }
                    Err(_) => {
                        let reason = c.link.reason_or(CloseReason::TlsFailed);
                        self.close(index, reason);
                        Flushed::Waiting
                    }
                }
            }
            Ok(_) => {
                let chunks = SendChunks::take(output);
                c.sending = Sending::Plain { total };
                c.wait = after;
                self.submit_send(index, token, chunks);
                self.arm_timer(index);
                Flushed::Waiting
            }
            Err(NetError::EgressDenied { code }) => {
                self.denied(index, code);
                Flushed::Waiting
            }
            Err(_) => {
                let reason = c.link.reason_or(CloseReason::Io(OsErrorClass::Other(0)));
                self.close(index, reason);
                Flushed::Waiting
            }
        }
    }

    /// The gate denied a write: the refusal if no byte of the response left, then close.
    fn denied(&mut self, index: u32, code: u16) {
        let Some(c) = self.conn(index) else { return };
        let started = c.link.response_started;
        if let (Some(output), Some(session)) = (c.output.as_mut(), c.session.as_mut()) {
            output.wipe_all();
            if !started {
                let out = &mut **output;
                if guarded(|| session.on_denied(code, out)).is_some() {
                    // One bounded attempt, not checked again (it is the denial).
                    let mut budget = usize::from(c.link.limits.refusal_bytes_max);
                    for chunk in &output.chunks {
                        let bytes = chunk.remaining();
                        let take = bytes.len().min(budget);
                        if take == 0 {
                            break;
                        }
                        c.link.send_denial_once(&bytes[..take]);
                        budget -= take;
                    }
                }
                output.wipe_all();
            }
        }
        self.close(index, CloseReason::EgressDenied(code));
    }

    // ---- completions ------------------------------------------------------------

    fn on_completion(&mut self, done: Completion) {
        let index = (done.token.0 & 0xFFFF_FFFF) as u32;
        let current = self
            .slots
            .get(index as usize)
            .is_some_and(|s| u64::from(s.generation) == done.token.0 >> 32 && s.conn.is_some());
        if !current {
            if let Some(i) = self.listeners.iter().position(|l| l.token == done.token) {
                return self.on_accept(i);
            }
            if let Some(b) = done.buffer {
                self.pool.put(b);
            }
            return;
        }
        if let Some(c) = self.conn(index) {
            c.reprieved = false;
        }
        match done.kind {
            OperationKind::Receive => self.on_receive(index, done),
            OperationKind::Send | OperationKind::SendFile => self.on_send(index, done),
            OperationKind::Connect => self.on_connect(index, done),
            _ => {}
        }
    }

    fn on_receive(&mut self, index: u32, done: Completion) {
        let Some(c) = self.conn(index) else { return };
        let kind = std::mem::replace(&mut c.recv, Recv::None);
        let wait = c.wait;
        let closing = c.closing.is_some();
        let n = match done.result {
            Ok(n) => n,
            #[cfg(unix)]
            Err(OsErrorClass::Aborted) if kind == Recv::Hangup => {
                // The park's watch, cancelled when the park ended.
                if closing || wait == Wait::Closing || matches!(wait, Wait::Linger(_)) {
                    return self.settle(index);
                }
                match wait {
                    Wait::Read => self.read(index),
                    // A new park began before the cancel came back: it watches now.
                    Wait::Park(_) => self.watch_park(index),
                    _ => {}
                }
                return;
            }
            Err(class) => {
                if let Some(b) = done.buffer {
                    self.give_back(index, kind, b);
                }
                if matches!(wait, Wait::Linger(_)) {
                    // The peer reset it: nothing more can arrive, so the linger is
                    // over. Reading again kept it to its deadline on Windows, where
                    // the receive after a reset does not complete (D-177).
                    return self.finish_closing(index);
                }
                if closing || wait == Wait::Closing {
                    return self.settle(index);
                }
                if let Some(c) = self.conn(index) {
                    c.link.note_failure(class);
                    let reason = c.link.reason_or(CloseReason::Io(class));
                    self.close(index, reason);
                }
                return;
            }
        };
        match kind {
            Recv::None => {
                if let Some(b) = done.buffer {
                    self.pool.put(b);
                }
            }
            #[cfg(unix)]
            Recv::Hangup => {
                if closing || wait == Wait::Closing || matches!(wait, Wait::Linger(_)) {
                    return self.settle(index);
                }
                // The end of stream, at least, is there to read.
                c.readable = true;
                match wait {
                    Wait::Park(_) => self.parked_peer(index, true),
                    Wait::Read => self.read(index),
                    _ => {}
                }
            }
            Recv::Zero => {
                if closing {
                    return self.settle(index);
                }
                c.readable = true;
                if matches!(wait, Wait::Park(_)) {
                    return self.parked_peer(index, false);
                }
                if matches!(wait, Wait::Read) {
                    // Bytes are there: now a buffer is worth taking.
                    self.read(index);
                } else if wait == Wait::Handshake && !c.opened && c.link.tls_released() {
                    // The same for a TLS handshake's first bytes (or the peer's
                    // close, which the engine then reads as the end).
                    self.tls_first_bytes(index);
                }
            }
            Recv::Input => {
                let Some(buffer) = done.buffer else { return };
                let Some(input) = c.input.as_mut() else {
                    self.pool.put(buffer);
                    return;
                };
                input.give_back(buffer);
                if closing {
                    return self.settle(index);
                }
                if n == 0 {
                    c.link.peer_closed = true;
                    if wait == Wait::Read {
                        return self.peer_closed(index);
                    }
                    if matches!(wait, Wait::Park(_)) {
                        // A receive that was out when the park began read the end.
                        return self.parked_fin(index);
                    }
                    return;
                }
                input.changed = true;
                if c.link.note_received(n).is_err() {
                    let reason = c.link.reason_or(CloseReason::Io(OsErrorClass::Other(0)));
                    return self.close(index, reason);
                }
                if wait == Wait::Read {
                    self.input_arrived(index);
                }
            }
            Recv::Cipher => {
                let Some(buffer) = done.buffer else { return };
                c.link.tls_put_cin(buffer);
                if closing {
                    return self.settle(index);
                }
                if n == 0 {
                    c.link.tls_transport_closed();
                } else if c.link.note_cipher(n).is_err() {
                    let reason = c.link.reason_or(CloseReason::Io(OsErrorClass::Other(0)));
                    return self.close(index, reason);
                }
                self.tls_turn(index);
            }
            #[cfg(feature = "proxy")]
            Recv::Proxy => {
                let Some(buffer) = done.buffer else { return };
                if closing {
                    self.pool.put(buffer);
                    return self.settle(index);
                }
                self.proxy_data(index, buffer, n);
            }
            Recv::Discard => {
                let Some(mut buffer) = done.buffer else {
                    return;
                };
                buffer.clear();
                let Wait::Linger(until) = wait else {
                    self.pool.put(buffer);
                    return self.settle(index);
                };
                c.linger_left = c
                    .linger_left
                    .saturating_sub(u32::try_from(n).unwrap_or(u32::MAX));
                if n == 0 || c.linger_left == 0 {
                    self.pool.put(buffer);
                    return self.finish_closing(index);
                }
                c.recv = Recv::Discard;
                let token = c.token;
                let _ = until;
                self.submit_receive(index, token, buffer);
            }
        }
    }

    /// A failed receive's buffer goes back where it came from.
    fn give_back(&mut self, index: u32, kind: Recv, buffer: Buffer) {
        let Some(c) = self.conn(index) else {
            return self.pool.put(buffer);
        };
        match kind {
            Recv::Input => match c.input.as_mut() {
                Some(input) => input.give_back(buffer),
                None => self.pool.put(buffer),
            },
            Recv::Cipher => c.link.tls_put_cin(buffer),
            _ => self.pool.put(buffer),
        }
    }

    fn on_send(&mut self, index: u32, mut done: Completion) {
        let Some(c) = self.conn(index) else { return };
        let moved_nothing =
            done.result == Ok(0) && done.chunks.as_ref().is_some_and(|ch| ch.pending() > 0);
        if !moved_nothing {
            c.zero_send = false;
        } else if c.zero_send {
            done.result = Err(OsErrorClass::Other(0));
        } else if let Some(chunks) = done.chunks.take() {
            c.zero_send = true;
            let token = c.token;
            return self.submit_send(index, token, chunks);
        }
        let sending = std::mem::replace(&mut c.sending, Sending::None);
        let sealed = matches!(sending, Sending::Sealed { .. });
        let wait = c.wait;
        let chunks = done.chunks;
        let closing = c.closing.is_some();
        match sending {
            Sending::Plain { total } => {
                if let (Some(chunks), Some(output)) = (chunks, c.output.as_mut()) {
                    chunks.restore(output);
                }
                match done.result {
                    Ok(n) => {
                        let rate = c.link.note_sent(n);
                        c.link.sent_of(total, n);
                        if let Some(output) = c.output.as_mut() {
                            output.advance(n);
                            output.bytes_since_begin += n as u64;
                        }
                        if rate.is_err() && !closing {
                            let reason = c.link.reason_or(CloseReason::Io(OsErrorClass::Other(0)));
                            return self.close(index, reason);
                        }
                    }
                    Err(class) => {
                        if closing {
                            return self.settle(index);
                        }
                        c.link.note_failure(class);
                        let reason = c.link.reason_or(CloseReason::Io(class));
                        return self.close(index, reason);
                    }
                }
            }
            Sending::File { total } => match done.result {
                Ok(0) => {
                    if closing {
                        return self.settle(index);
                    }
                    return self.close(index, CloseReason::Io(OsErrorClass::FileTruncated));
                }
                Ok(n) => {
                    let rate = c.link.note_sent(n);
                    c.link.sent_of(total, n);
                    if let Some(output) = c.output.as_mut() {
                        output.advance(n);
                        output.bytes_since_begin += n as u64;
                    }
                    if rate.is_err() && !closing {
                        let reason = c.link.reason_or(CloseReason::Io(OsErrorClass::Other(0)));
                        return self.close(index, reason);
                    }
                }
                Err(class) => {
                    if closing {
                        return self.settle(index);
                    }
                    c.link.note_failure(class);
                    let reason = c.link.reason_or(CloseReason::Io(class));
                    return self.close(index, reason);
                }
            },
            Sending::Sealed { taken } => {
                let Some(mut chunks) = chunks else { return };
                match done.result {
                    Ok(n) => {
                        if c.link.note_sent(n).is_err() && !closing {
                            if let Some(cout) = chunks.into_buffer() {
                                c.link.tls_put_cout(cout);
                            }
                            let reason = c.link.reason_or(CloseReason::Io(OsErrorClass::Other(0)));
                            return self.close(index, reason);
                        }
                        if chunks.advance(n) {
                            // A partial send of the records: the rest goes first.
                            c.sending = Sending::Sealed { taken };
                            let token = c.token;
                            self.submit_send(index, token, chunks);
                            return;
                        }
                        if let Some(cout) = chunks.into_buffer() {
                            c.link.tls_put_cout(cout);
                        }
                        if let Some(output) = c.output.as_mut() {
                            output.advance(taken);
                            output.bytes_since_begin += taken as u64;
                        }
                    }
                    Err(class) => {
                        if let Some(cout) = chunks.into_buffer() {
                            c.link.tls_put_cout(cout);
                        }
                        if closing {
                            return self.settle(index);
                        }
                        c.link.note_failure(class);
                        let reason = c.link.reason_or(CloseReason::Io(class));
                        return self.close(index, reason);
                    }
                }
            }
            Sending::Machine => {
                let Some(mut chunks) = chunks else { return };
                match done.result {
                    Ok(n) => {
                        if c.link.note_engine_sent(n).is_err() && !closing {
                            if let Some(cout) = chunks.into_buffer() {
                                c.link.tls_put_cout(cout);
                            }
                            let reason = c.link.reason_or(CloseReason::Io(OsErrorClass::Other(0)));
                            return self.close(index, reason);
                        }
                        if chunks.advance(n) {
                            c.sending = Sending::Machine;
                            let token = c.token;
                            self.submit_send(index, token, chunks);
                            return;
                        }
                        if let Some(cout) = chunks.into_buffer() {
                            c.link.tls_put_cout(cout);
                        }
                    }
                    Err(class) => {
                        if let Some(cout) = chunks.into_buffer() {
                            c.link.tls_put_cout(cout);
                        }
                        if closing {
                            return self.settle(index);
                        }
                        c.link.note_failure(class);
                        let reason = c.link.reason_or(CloseReason::TlsFailed);
                        return self.close(index, reason);
                    }
                }
                if !closing {
                    self.tls_turn(index);
                    // A step that wanted a flush while the engine's records were out.
                    let pending = self.conn(index).and_then(|c| {
                        (c.sending == Sending::None
                            && c.closing.is_none()
                            && matches!(c.wait, Wait::Flush | Wait::FlushClose))
                        .then_some(c.wait)
                    });
                    if let Some(wait) = pending {
                        self.flush_and_continue(index, wait);
                    }
                    return;
                }
            }
            Sending::None | Sending::Connect => return,
        }
        // Before anything below can park the output with the connection idle.
        let pool = &mut self.pool;
        if let Some(output) = self
            .slots
            .get_mut(index as usize)
            .and_then(|s| s.conn.as_mut())
            .and_then(|c| c.output.as_mut())
        {
            output.return_spares(pool);
        }
        if closing {
            return self.settle(index);
        }
        if sealed && wait == Wait::Read {
            // The session read again while the records were out (a timeout's step,
            // say): ciphertext that arrived meanwhile waited for this buffer.
            return self.tls_turn(index);
        }
        self.flush_and_continue(index, wait);
    }

    /// Sends the next piece and, when the output is empty, does what the wait was
    /// for.
    fn flush_and_continue(&mut self, index: u32, wait: Wait) {
        match wait {
            Wait::Flush => match self.flush(index, Wait::Flush) {
                Flushed::Done => match self.call(index, |s, cx| s.on_writable(cx)) {
                    Some(next) => self.run(index, next),
                    None => self.close(index, CloseReason::SessionPanicked),
                },
                Flushed::Waiting => {}
            },
            Wait::FlushClose => match self.flush(index, Wait::FlushClose) {
                Flushed::Done => match self.conn(index).and_then(|c| c.link.killed()) {
                    Some(k) => self.close(index, CloseReason::Killed(k)),
                    None => self.session_closed(index),
                },
                Flushed::Waiting => {}
            },
            _ => {}
        }
    }

    // ---- timers -----------------------------------------------------------------

    fn arm_timer(&mut self, index: u32) {
        let now = self.clock.now();
        let ticks = self.ticks;
        let Some(c) = self
            .slots
            .get_mut(index as usize)
            .and_then(|s| s.conn.as_mut())
        else {
            return;
        };
        let at = match c.wait {
            Wait::Handshake | Wait::Read => c.link.read_timer(now),
            Wait::Flush | Wait::FlushClose => c.link.write_timer(now),
            Wait::Yield => match c.link.yield_timer() {
                Some(at) => at,
                None => return,
            },
            Wait::Park(until) | Wait::Linger(until) | Wait::Connect(until) => until,
            Wait::Closing => return,
        };
        let tick = ticks.deadline(at);
        let token = c.token;
        match c.timer {
            Some(id) if self.wheel.reschedule(id, tick) => {}
            _ => c.timer = Some(self.wheel.insert(tick, token.0)),
        }
    }

    /// One more turn for a connection whose deadline passed while its receive or
    /// send is out: the OS may hold its result (bytes, a FIN, room to send) that this
    /// worker has not taken yet, for instance a connection started from the inbox
    /// in this turn after a stall. The next turn takes what is ready before it
    /// judges again; a second miss ends it. The cost for one that really timed out:
    /// one tick (D-260).
    fn reprieve(&mut self, index: u32) {
        let now_tick = self.ticks.now(self.clock.now());
        let Some(c) = self.conn(index) else { return };
        c.reprieved = true;
        let token = c.token;
        let id = c.timer;
        let next = now_tick + 1;
        let id = match id {
            Some(id) if self.wheel.reschedule(id, next) => id,
            _ => self.wheel.insert(next, token.0),
        };
        if let Some(c) = self.conn(index) {
            c.timer = Some(id);
        }
    }

    fn fire_timers(&mut self) {
        let now_tick = self.ticks.now(self.clock.now());
        for _ in 0..TIMERS_PER_TURN {
            let Some(fired) = self.wheel.pop_expired(now_tick) else {
                return;
            };
            let index = (fired.payload & 0xFFFF_FFFF) as u32;
            let current = self.slots.get(index as usize).is_some_and(|s| {
                u64::from(s.generation) == fired.payload >> 32 && s.conn.is_some()
            });
            if !current {
                continue;
            }
            if let Some(c) = self.conn(index) {
                c.timer = None;
            }
            self.on_timer(index);
        }
    }

    fn on_timer(&mut self, index: u32) {
        let now = self.clock.now();
        let Some(c) = self.conn(index) else { return };
        match c.wait {
            Wait::Handshake | Wait::Read
                if c.recv != Recv::None && !c.reprieved && c.link.read_lapsing(now) =>
            {
                self.reprieve(index);
            }
            Wait::Flush | Wait::FlushClose
                if c.sending != Sending::None && !c.reprieved && c.link.write_lapsing(now) =>
            {
                self.reprieve(index);
            }
            Wait::Handshake | Wait::Read => match c.link.read_check(now) {
                Ok(()) => self.arm_timer(index),
                Err(NetError::TimedOut { kind }) if c.opened => self.timed_out(index, kind),
                Err(_) => {
                    let reason = c.link.reason_or(CloseReason::Io(OsErrorClass::Other(0)));
                    self.close(index, reason);
                }
            },
            Wait::Flush | Wait::FlushClose => match c.link.write_check(now) {
                Ok(()) => self.arm_timer(index),
                Err(_) => {
                    let reason = c.link.reason_or(CloseReason::Io(OsErrorClass::Other(0)));
                    self.close(index, reason);
                }
            },
            Wait::Yield => match c.link.yield_check(now) {
                Ok(()) => self.arm_timer(index),
                Err(_) => {
                    let reason = c.link.reason_or(CloseReason::Io(OsErrorClass::Other(0)));
                    self.close(index, reason);
                }
            },
            Wait::Park(until) => {
                if now >= until {
                    self.timed_out(index, TimeoutKind::Park);
                } else {
                    self.arm_timer(index);
                }
            }
            Wait::Linger(until) => {
                if now >= until {
                    self.finish_closing(index);
                } else {
                    self.arm_timer(index);
                }
            }
            Wait::Connect(until) => {
                if now >= until {
                    // net-io's own timer ended it: no OS error to report.
                    self.dial_failed(index, OsErrorClass::TimedOut, 0);
                } else {
                    self.arm_timer(index);
                }
            }
            Wait::Closing => {}
        }
    }

    fn timed_out(&mut self, index: u32, kind: TimeoutKind) {
        match self.call(index, |s, cx| s.on_timeout(cx, kind)) {
            None => self.close(index, CloseReason::SessionPanicked),
            Some(Step::Close | Step::Abort) => self.close(index, CloseReason::for_timeout(kind)),
            Some(next) => {
                if let Some(c) = self.conn(index) {
                    c.link.rearm();
                }
                self.run(index, next);
            }
        }
    }

    // ---- other threads ------------------------------------------------------------

    fn take_kills(&mut self) {
        let list = std::mem::take(
            &mut *self
                .notes
                .killed
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        if list.is_empty() {
            return;
        }
        for index in &list {
            let index = *index;
            let Some(c) = self.conn(index) else { continue };
            let Some(k) = c.link.killed() else { continue };
            let soft = c.link.soft_kill_left().is_some();
            if c.closing.is_none() {
                if soft && c.wait != Wait::FlushClose {
                    // `close_after_flush`: no more input or session calls; what is
                    // queued goes out (the write timer now ends at the kill's bound),
                    // then the graceful close.
                    match self.flush(index, Wait::FlushClose) {
                        Flushed::Done => self.close(index, CloseReason::Killed(k)),
                        Flushed::Waiting => self.arm_timer(index),
                    }
                } else if !soft {
                    self.close(index, CloseReason::Killed(k));
                }
            } else if !soft {
                // A kill during the linger ends it at once, abortively.
                c.closing = Some(CloseReason::Killed(k));
                if matches!(c.wait, Wait::Linger(_)) {
                    self.finish_closing(index);
                }
            }
        }
        let mut list = list;
        list.clear();
        let mut guard = self
            .notes
            .killed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.is_empty() {
            *guard = list;
        }
    }

    fn take_posted(&mut self) {
        let shared = self.shared;
        let ws = &shared.workers[self.idx];
        // Read first: this runs on every turn, and a write would own the line.
        // A swap, not a store: a producer that saw the flag still set must not be able
        // to push after the ring was found empty (store-buffer reordering).
        if ws.completer.wake_pending.load(Ordering::Acquire) {
            ws.completer.wake_pending.swap(false, Ordering::AcqRel);
        }
        while let Some(p) = ws.completer.ring.pop() {
            let mut found = shared.conn_index(p.connection, self.idx as u32);
            if found == Some(QUEUED) {
                // A dial handed over after this turn's inbox was taken: start it.
                self.take_inbox();
                found = shared.conn_index(p.connection, self.idx as u32);
            }
            match found.filter(|&i| i != QUEUED) {
                Some(index) => self.posted(index, p.token, p.value),
                None => {
                    ws.stats.count_stale();
                    shared.event(Event::StaleCompletion {
                        worker: WorkerId(self.idx as u16),
                    });
                }
            }
        }
    }

    /// A post reaches the session at once when it is parked or waiting for input
    /// (serve-net request 7: a WebSocket waits for input and is written to from
    /// other threads); otherwise it waits until the connection's next wait.
    fn posted(&mut self, index: u32, token: u32, value: u64) {
        let Some(c) = self.conn(index) else { return };
        if c.closing.is_none() && matches!(c.wait, Wait::Park(_) | Wait::Read) {
            match self.call(index, |s, cx| s.on_wake(cx, token, value)) {
                Some(step) => self.run(index, step),
                None => self.close(index, CloseReason::SessionPanicked),
            }
        } else {
            c.posted = Some((token, value));
        }
    }

    fn run_commands(&mut self) {
        let shared = self.shared;
        let ws = &shared.workers[self.idx];
        if ws.cmd.load(Ordering::Acquire) == 0 {
            return;
        }
        let cmd = ws.cmd.swap(0, Ordering::AcqRel);
        if cmd & CMD_SWEEP != 0 {
            self.sweep(|_| true, CloseReason::Drained);
        }
        if cmd & CMD_PRESSURE != 0 {
            let scale = shared.deadline_scale();
            for i in 0..self.slots.len() as u32 {
                if let Some(c) = self.conn(i) {
                    c.link.set_deadline_scale(scale);
                    self.arm_timer(i);
                }
            }
        }
        if cmd & CMD_SHED != 0 {
            let lane = Lane(ws.lane.load(Ordering::Acquire));
            self.sweep(move |info| info.lane >= lane, CloseReason::Shed);
        }
        if cmd & CMD_KILL_ALL != 0 {
            let reason = match ws.kill_cause.load(Ordering::Acquire) {
                CAUSE_DRAIN => CloseReason::DrainDeadline,
                CAUSE_STOP => CloseReason::Shutdown,
                _ => CloseReason::Shutdown,
            };
            self.close_all(reason);
        }
        let listener = ws.listener.load(Ordering::Acquire);
        if cmd & CMD_LISTENER_SWEEP != 0 {
            self.sweep(
                move |info| {
                    info.listener
                        .is_some_and(|l| u32::from(l.get()) == listener)
                },
                CloseReason::Drained,
            );
        }
        if cmd & CMD_LISTENER_KILL != 0 {
            for i in 0..self.slots.len() as u32 {
                let hit = self.conn(i).is_some_and(|c| {
                    c.closing.is_none()
                        && c.link
                            .info
                            .listener
                            .is_some_and(|l| u32::from(l.get()) == listener)
                });
                if hit {
                    if let Some(c) = self.conn(i) {
                        c.listener.note_killed();
                    }
                    self.close(i, CloseReason::DrainDeadline);
                }
            }
        }
    }

    /// Closes the connections that wait for their next exchange, among those
    /// `pick` chooses.
    fn sweep(&mut self, pick: impl Fn(&ConnectionInfo) -> bool, reason: CloseReason) {
        for i in 0..self.slots.len() as u32 {
            let idle = self.conn(i).is_some_and(|c| {
                c.wait == Wait::Read
                    && c.closing.is_none()
                    && !c.drain_kept
                    && !c.readable
                    && c.link.phase() == Phase::Idle
                    && (reason != CloseReason::Drained || !c.link.awaits_first_request())
                    && c.input
                        .as_ref()
                        .is_none_or(|n| !n.lent() && n.bytes().is_empty())
                    && pick(&c.link.info)
            });
            if idle {
                if reason == CloseReason::Drained {
                    self.drain_reached(i, reason);
                } else {
                    self.close(i, reason);
                }
            }
        }
    }

    /// A drain reached an idle connection: its session's `on_drain` decides, once.
    /// `Close` flushes what it queued and closes; any other step keeps the connection
    /// through the drain (the drain deadline still bounds it).
    fn drain_reached(&mut self, index: u32, reason: CloseReason) {
        let Some(c) = self.conn(index) else { return };
        if c.drain_kept {
            return;
        }
        match self.call(index, |s, cx| s.on_drain(cx)) {
            None => self.close(index, CloseReason::SessionPanicked),
            Some(Step::Close) => match self.flush(index, Wait::FlushClose) {
                Flushed::Done => self.close(index, reason),
                Flushed::Waiting => {}
            },
            Some(next) => {
                if let Some(c) = self.conn(index) {
                    c.drain_kept = true;
                }
                self.run(index, next);
            }
        }
    }

    /// Closes every connection; one already lingering after a graceful close stops
    /// lingering, as a kill would make it (a linger on an injected clock that does not
    /// move would otherwise hold a stop for ever: serve-net 0.5 item 2).
    fn close_all(&mut self, reason: CloseReason) {
        for i in 0..self.slots.len() as u32 {
            let (open, lingering) = match self.conn(i) {
                Some(c) => (c.closing.is_none(), matches!(c.wait, Wait::Linger(_))),
                None => continue,
            };
            if open {
                self.close(i, reason);
            } else if lingering {
                self.finish_closing(i);
            }
        }
    }

    // ---- closing ------------------------------------------------------------------

    /// Starts the close. Graceful closes flush nothing here (the session's `Close`
    /// already did): FIN, then a bounded linger while input may still arrive.
    fn close(&mut self, index: u32, reason: CloseReason) {
        let Some(c) = self.conn(index) else { return };
        if c.closing.is_some() {
            return;
        }
        // A kill wins over whatever was about to happen.
        let reason = c.link.killed().map_or(reason, CloseReason::Killed);
        if matches!(c.wait, Wait::Connect(_)) {
            // Nothing was sent: no FIN, no linger. The connect is cancelled and its
            // completion finishes the close.
            c.closing = Some(reason);
            return self.finish_closing(index);
        }
        #[cfg(unix)]
        if c.recv == Recv::Hangup {
            // A linger reads what the peer still sends: the park's watch makes way.
            let token = c.token;
            let _ = self.driver.cancel(token, OperationKind::Receive);
        }
        let Some(c) = self.conn(index) else { return };
        c.closing = Some(reason);
        // After a denial or during a soft kill an abortive reason still closes
        // gracefully, with the shorter linger, so the peer reads what was sent.
        let soft = if reason.is_abortive() {
            c.link.soft_close()
        } else {
            None
        };
        if !reason.is_abortive() || soft.is_some() {
            if c.opened && c.link.tls_released() {
                // `close_notify` needs the output buffer; without one the close is a
                // plain FIN.
                let _ = self.tls_retake(index);
            }
            let Some(c) = self.conn(index) else { return };
            // A flush then close lingers in any phase: the peer's request may be
            // crossing it, seen or not (D-182, D-202).
            let linger = c.link.begin_graceful_close(c.readable || soft.is_some());
            if linger && c.sending == Sending::None {
                let until = c.link.now() + soft.unwrap_or(c.link.limits.graceful_linger);
                c.linger_left = c.link.limits.graceful_linger_bytes;
                c.wait = Wait::Linger(until);
                self.arm_timer(index);
                if self.conn(index).is_some_and(|c| c.recv == Recv::None) {
                    self.linger_read(index);
                }
                return;
            }
        }
        self.finish_closing(index);
    }

    fn linger_read(&mut self, index: u32) {
        let Some(buffer) = self.pool.take(SizeClass::SMALL) else {
            return self.finish_closing(index);
        };
        let Some(c) = self.conn(index) else { return };
        c.recv = Recv::Discard;
        let token = c.token;
        self.submit_receive(index, token, buffer);
    }

    /// No more linger: cancels what is in flight; the last completion finishes it.
    fn finish_closing(&mut self, index: u32) {
        let Some(c) = self.conn(index) else { return };
        c.wait = Wait::Closing;
        if let Some(id) = c.timer.take() {
            self.wheel.cancel(id);
        }
        let Some(c) = self.conn(index) else { return };
        let (recv, sending, token) = (c.recv, c.sending, c.token);
        if recv != Recv::None {
            let _ = self.driver.cancel(token, OperationKind::Receive);
        }
        if sending != Sending::None {
            let _ = self.driver.cancel(token, OperationKind::Send);
        }
        self.settle(index);
    }

    /// Finishes the close once nothing is in flight.
    fn settle(&mut self, index: u32) {
        let Some(c) = self.conn(index) else { return };
        if matches!(c.wait, Wait::Linger(_)) && c.recv == Recv::None && c.sending == Sending::None {
            // The receive that was out when the linger began is back: the linger's
            // own read starts now, so it sees the peer's FIN and drains what is unread.
            return self.linger_read(index);
        }
        if c.wait == Wait::Closing && c.recv == Recv::None && c.sending == Sending::None {
            // A kill also ends the linger's read: it may arrive here first.
            let reason = match c.link.killed() {
                Some(k) => CloseReason::Killed(k),
                None => c.closing.unwrap_or(CloseReason::SessionClosed),
            };
            self.finish(index, reason, true);
        }
    }

    /// Closes the socket, frees the slot, tells everyone. Exactly once per connection.
    fn finish(&mut self, index: u32, reason: CloseReason, registered: bool) {
        let shared = self.shared;
        let ws = &shared.workers[self.idx];
        let Some(mut c) = self.slots[index as usize].conn.take() else {
            return;
        };
        if let Some(id) = c.timer.take() {
            self.wheel.cancel(id);
        }
        if c.posted.take().is_some() {
            // Held while the connection was busy or closing, never delivered: a
            // post to a connection that closed, as `Completer::post` counts it.
            ws.stats.count_stale();
        }
        if registered {
            let _ = self.driver.deregister(c.token);
        }
        if let Some(input) = c.input.take() {
            self.pool.put(input.buf);
        }
        if let Some(mut output) = c.output.take() {
            output.reset();
            output.return_all_spares(&mut self.pool);
            self.outputs.push(output);
        }
        self.uncount_handshake(c.handshake_held);
        if let Some(mut p) = c.proxy.take() {
            if let Some(b) = p.buffer.take() {
                self.pool.put(b);
            }
        }
        let mut link = c.link;
        if let Some(b) = link.take_pending() {
            self.pool.put(b);
        }
        if let Some((cin, cout)) = link.take_tls_buffers() {
            self.pool.put(cin);
            self.pool.put(cout);
        }
        // A drain turns a graceful close into `Drained`, as on the blocking driver.
        let reason = if shared.is_draining() && !reason.is_abortive() {
            CloseReason::Drained
        } else {
            reason
        };
        let info = link.info.clone();
        let (bytes_in, bytes_out) = (link.bytes_in, link.bytes_out);
        let lifetime = self.clock.now().saturating_duration_since(info.accepted_at);
        let slot = link.slot.clone();
        // The ticket comes back with the gate's `closed`; keep the cell.
        let erased = link.gate.take();
        let reason = link.finish_reactor(reason);
        if let Some(mut g) = erased {
            g.close(&info, reason);
            if let Ok(cell) = g.into_any().downcast::<GateCell<G>>() {
                self.cells.push(cell);
            }
        }
        shared.unregister_conn(info.id);
        self.slot_pool.push(slot);
        self.free.push(index);
        self.open -= 1;
        debug_assert!(
            self.open > 0 || (self.handshakes == 0 && self.handshake_bytes == 0),
            "handshake count left over: {} ({} bytes)",
            self.handshakes,
            self.handshake_bytes
        );
        ws.load.fetch_sub(1, Ordering::Relaxed);
        count_drained(shared, reason);
        shared.release(&c.listener, c.source);
        record_close(shared, ws, &info, reason, bytes_in, bytes_out, lifetime);
        if let Some(mut session) = c.session.take() {
            let _ = guarded(|| session.on_close(&info, reason));
        }
        if let Some(mut facts) = info.proxy {
            if Arc::get_mut(&mut facts).is_some() && self.facts_pool.len() < 4 {
                self.facts_pool.push(facts);
            }
        }
        shared.notify_progress();
    }
}

impl<F: SessionFactory, G: Gate> Reactor<'_, F, G> {
    /// After a panic in the loop, or a wait that failed: every connection is reset,
    /// its gate ticket and caps returned, and its close counted, so `stats`, drains,
    /// and admission stay right.
    fn abandon_all(&mut self, reason: CloseReason) {
        let shared = self.shared;
        let ws = &shared.workers[self.idx];
        for i in 0..self.slots.len() {
            let Some(c) = self.slots[i].conn.take() else {
                continue;
            };
            let _ = self.driver.deregister(c.token);
            let mut link = c.link;
            let info = link.info.clone();
            let (bytes_in, bytes_out) = (link.bytes_in, link.bytes_out);
            let lifetime = self.clock.now().saturating_duration_since(info.accepted_at);
            let erased = link.gate.take();
            let reason = link.finish_reactor(reason);
            if let Some(mut g) = erased {
                g.close(&info, reason);
            }
            shared.unregister_conn(info.id);
            ws.load.fetch_sub(1, Ordering::Relaxed);
            count_drained(shared, reason);
            shared.release(&c.listener, c.source);
            record_close(shared, ws, &info, reason, bytes_in, bytes_out, lifetime);
        }
        self.open = 0;
        self.handshakes = 0;
        self.handshake_bytes = 0;
        shared.notify_progress();
    }

    /// After `abandon_all`: this worker takes no more connections. Those already
    /// handed to it close at once with `reason` (a reset, the gate's ticket and the
    /// caps given back, the close counted), and its own listening sockets go to an
    /// heir, so nothing is left waiting for a loop that will not run again and a
    /// drain can end.
    fn retire(&mut self, reason: CloseReason) {
        let shared = self.shared;
        let ws = &shared.workers[self.idx];
        for job in self.engine.retire(self.idx) {
            let (stream, mut info, ticket, listener, source, dial) = job.into_parts();
            info.worker = WorkerId(self.idx as u16);
            if dial.is_some() {
                shared.unregister_conn(info.id);
            }
            announce(shared, &info, &listener);
            let _ = sys::set_linger(stream.sock(), Some(Duration::ZERO));
            drop(stream);
            let gate = &self.engine.gate;
            let _ = guarded(|| gate.closed(ticket, &info, reason));
            ws.load.fetch_sub(1, Ordering::Relaxed);
            count_drained(shared, reason);
            shared.release(&listener, source);
            record_close(shared, ws, &info, reason, 0, 0, Duration::ZERO);
            if let Some(mut d) = dial {
                let _ = guarded(|| d.session.on_close(&info, reason));
            }
        }
        shared.worker_lost();
    }
}

/// Where `flush` left things.
enum Flushed {
    Done,
    Waiting,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An idle connection's state: the 512-byte target (`docs/API.md`).
    #[test]
    fn test_idle_connection_state_size() {
        let size = size_of::<Conn<()>>();
        eprintln!(
            "Conn {size}, Link {}, ConnectionInfo {}",
            size_of::<Link>(),
            size_of::<ConnectionInfo>()
        );
        let with_session = size_of::<Conn<[u64; 4]>>();
        eprintln!("Conn with a 32-byte session {with_session}");
        // 512 is the goal (register R-18); this keeps it from growing meanwhile.
        // 904: D-182's soft close added one pointer (896 before). 912: the kill
        // slot's lease keeps the generation beside the slot, so a link dropped
        // without its close ends only its own connection's slot. 952 (D-256):
        // the session holder is 16 bytes even for this `()` stand-in (a dialed
        // session's box), and `CloseReason` is 12 bytes, held twice. 944 (D-261):
        // the idle timeout override moved into a box with the read and write
        // overrides and the reply wait, made only when a session sets one.
        assert!(size <= 944, "{size} bytes per idle connection");
    }
}
