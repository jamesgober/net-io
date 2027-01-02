//! Sans-IO sessions: a protocol engine reacts to bytes and returns what to do next.

use std::collections::VecDeque;
use std::fmt;
use std::fs::File;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::buf::{Buffer, BufferPool};
use crate::completer::Completer;
use crate::error::{CloseReason, LimitKind, NetError, RefusalCause, TimeoutKind};
use crate::gate::KillHandle;
use crate::id::WorkerId;
use crate::info::{ConnectionInfo, GateTag};
use crate::limits::SizeClass;
use crate::link::Link;

/// A sans-IO protocol engine bound to one connection.
///
/// net-io reads, calls the session with the bytes, and does what the returned
/// [`Step`] says. Sessions are called only on the worker that owns the
/// connection, never concurrently.
///
/// # Examples
///
/// ```no_run
/// use net_io::{Input, Session, SessionContext, Step};
///
/// struct Echo;
/// impl Session for Echo {
///     fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
///         // Copy as much as the output budget takes; the rest stays in `input`,
///         // and net-io calls on_data again after the flush because the input changed.
///         let taken = cx.output().push_partial(input.bytes());
///         input.consume(taken);
///         Step::Write
///     }
/// }
///
/// let server = net_io::serve_sessions("127.0.0.1:7002", |_info: &net_io::ConnectionInfo| Echo)?;
/// server.wait_for_stop();
/// # Ok::<(), net_io::NetError>(())
/// ```
pub trait Session: Send + 'static {
    /// Once, after admission and the handshake.
    fn on_open(&mut self, cx: &mut SessionContext<'_>) -> Step {
        let _ = cx;
        Step::Read
    }

    /// Bytes arrived; `input` holds everything not yet consumed.
    fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step;

    /// After a `Step::Write` flushed all pending output.
    fn on_writable(&mut self, cx: &mut SessionContext<'_>) -> Step {
        let _ = cx;
        Step::Read
    }

    /// Another thread posted a completion through this connection's [`Completer`].
    fn on_wake(&mut self, cx: &mut SessionContext<'_>, token: u32, value: u64) -> Step {
        let _ = (cx, token, value);
        Step::Abort
    }

    /// A deadline passed. `Close` or `Abort` closes with the timeout's own reason
    /// and close style; anything else re-arms with the same limits.
    fn on_timeout(&mut self, cx: &mut SessionContext<'_>, which: TimeoutKind) -> Step {
        let _ = (cx, which);
        Step::Close
    }

    /// A drain reached the connection between exchanges (idle, nothing unread), once.
    /// `Close` (the default) closes it with `Drained` after flushing what this queued,
    /// as before `0.8.0`. Any other step keeps it: the drain no longer closes it
    /// between exchanges, and the session closes it itself (a WebSocket sends its
    /// 1001 Close and reads the peer's), or the drain deadline does.
    fn on_drain(&mut self, cx: &mut SessionContext<'_>) -> Step {
        let _ = cx;
        Step::Close
    }

    /// The peer sent FIN; the session may keep writing (half-close).
    fn on_peer_closed(&mut self, cx: &mut SessionContext<'_>) -> Step {
        let _ = cx;
        Step::Close
    }

    /// The peer sent FIN while the connection was parked ([`Step::Park`]), once per
    /// connection. Nothing was read: bytes the peer sent before its FIN are still
    /// unread, and the next `Read` delivers them first, then the end of stream and
    /// [`Session::on_peer_closed`].
    ///
    /// [`ParkedFin::KeepParking`] (the default) goes on with the park and its
    /// deadline, as before `0.8.14`: a half-closed peer may still wait for its
    /// answer. [`ParkedFin::Next`] runs that step instead; `Park { until: None }`
    /// there means the park timeout from now, as everywhere else.
    ///
    /// A reset during a park is not reported here: the connection closes with
    /// [`CloseReason::PeerReset`](crate::CloseReason::PeerReset). Where a FIN is
    /// not seen until the park ends, see [`ParkedFin`].
    fn on_peer_closed_while_parked(&mut self, cx: &mut SessionContext<'_>) -> ParkedFin {
        let _ = cx;
        ParkedFin::KeepParking
    }

    /// The gate denied a write and no byte of the current response has left:
    /// write the protocol's refusal for `code` into `output`.
    fn on_denied(&mut self, code: u16, output: &mut Output) {
        let _ = (code, output);
    }

    /// Exactly once, with the one close reason.
    fn on_close(&mut self, info: &ConnectionInfo, reason: CloseReason) {
        let _ = (info, reason);
    }
}

/// Creates one session per admitted connection. Any `Fn(&ConnectionInfo) -> S` is one.
///
/// # Examples
///
/// ```
/// use net_io::{ConnectionInfo, Input, RefusalCause, Session, SessionContext, SessionFactory, Step};
///
/// struct Discard;
/// impl Session for Discard {
///     fn on_data(&mut self, _cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
///         let n = input.bytes().len();
///         input.consume(n);
///         Step::Read
///     }
/// }
///
/// struct OnlyLoopback;
/// impl SessionFactory for OnlyLoopback {
///     type Session = Discard;
///     fn open(&self, info: &ConnectionInfo) -> Result<Discard, RefusalCause> {
///         match info.client_addr() {
///             Some(addr) if addr.ip().is_loopback() => Ok(Discard),
///             _ => Err(RefusalCause::Session),
///         }
///     }
/// }
///
/// let info = ConnectionInfo::for_testing("10.0.0.1:1".parse().unwrap());
/// assert!(OnlyLoopback.open(&info).is_err());
/// ```
pub trait SessionFactory: Send + Sync + 'static {
    /// The session type.
    type Session: Session;

    /// A session for this connection.
    ///
    /// # Errors
    ///
    /// Refusing closes the connection with `CloseReason::Refused(cause)`.
    fn open(&self, info: &ConnectionInfo) -> Result<Self::Session, RefusalCause>;
}

impl<F, S> SessionFactory for F
where
    F: Fn(&ConnectionInfo) -> S + Send + Sync + 'static,
    S: Session,
{
    type Session = S;
    fn open(&self, info: &ConnectionInfo) -> Result<S, RefusalCause> {
        Ok(self(info))
    }
}

/// What the session wants next.
///
/// ```
/// assert_ne!(net_io::Step::Close, net_io::Step::Abort);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Wait for more input. Output pushed in this call is not sent: return
    /// `Write` (or `Close`) to flush it first.
    Read,
    /// Flush pending output, then `on_writable`.
    Write,
    /// Flush pending output, then give the worker back: `on_writable` runs at the
    /// worker's next pass, after it has looked at the OS, its timers, kills, and
    /// posts, and resumed every other connection that yielded before (each at most
    /// once a pass). For a session that has more to send than it should produce in
    /// one call, such as a streamed body in many small chunks, so one connection
    /// does not hold a reactor worker for the whole body. A send that has to wait
    /// for the peer gives the worker back already: its completion calls
    /// `on_writable`, as for `Write`.
    ///
    /// On the blocking driver the connection has its thread to itself, so
    /// `on_writable` runs at once, after the same checks.
    ///
    /// The write timeout measures how long the peer takes to accept bytes: each
    /// turn of a yield chain counts as progress, so a chain that keeps the peer fed
    /// is never closed by it, however long it runs. The exchange deadline, if the
    /// session set one, still ends it, as do a kill and a drain's deadline. A session
    /// that yields with nothing to send is called again at once (at the next pass),
    /// keeps the worker busy, and no timeout ends it unless an exchange deadline is
    /// set: waiting for something is what `Park` is for. A post that arrives during
    /// a yield waits for the connection's next `Park` or `Read`, as during a
    /// `Write`. Added in 0.8.15: a session that returns it needs net-io 0.8.15 or
    /// later.
    Yield,
    /// No reads, no idle timer, until a completion or the park deadline.
    Park {
        /// The deadline; `None` uses the park timeout.
        until: Option<Instant>,
    },
    /// Graceful: flush, FIN, bounded linger.
    Close,
    /// RST now.
    Abort,
}

/// What a parked connection does when its peer sends FIN
/// ([`Session::on_peer_closed_while_parked`]).
///
/// A FIN is seen during a park on Linux (both drivers) and on the macOS and
/// FreeBSD reactor, also when it comes behind bytes the peer sent during the park.
/// On the Windows reactor and on the blocking driver off Linux, a FIN (or reset)
/// that comes with or after bytes sent during the park is seen only when the
/// connection reads again; the bytes and the close are still delivered in order.
///
/// ```
/// assert_eq!(net_io::ParkedFin::default(), net_io::ParkedFin::KeepParking);
/// let next = net_io::ParkedFin::Next(net_io::Step::Close);
/// assert_ne!(next, net_io::ParkedFin::KeepParking);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ParkedFin {
    /// Go on with the park, deadline unchanged.
    #[default]
    KeepParking,
    /// End the park and run this step.
    Next(Step),
}

/// Which deadlines run.
///
/// ```
/// assert_eq!(net_io::Phase::default(), net_io::Phase::Idle);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Phase {
    /// Between exchanges: the idle timeout.
    #[default]
    Idle,
    /// Receiving an exchange: the read timeout, the inbound rate, the exchange deadline.
    Receiving,
    /// Sending: the write timeout, the outbound rate, the exchange deadline.
    Sending,
}

/// Why a swap was refused.
///
/// ```
/// assert_ne!(net_io::SwapError::NotEmpty, net_io::SwapError::Busy);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapError {
    /// The buffers are of different size classes.
    ClassMismatch,
    /// The incoming buffer has data.
    NotEmpty,
    /// A driver operation holds the buffer.
    Busy,
}

impl fmt::Display for SwapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SwapError::ClassMismatch => "the buffers are of different size classes",
            SwapError::NotEmpty => "the incoming buffer is not empty",
            SwapError::Busy => "a driver operation holds the buffer",
        })
    }
}

impl std::error::Error for SwapError {}

/// The connection's read buffer: a zero-copy view of what was read and not yet consumed.
///
/// ```
/// let mut input = net_io::Input::from_bytes(b"GET / HTTP/1.1\r\n");
/// assert_eq!(input.bytes(), b"GET / HTTP/1.1\r\n");
/// input.consume(4);
/// assert_eq!(input.bytes(), b"/ HTTP/1.1\r\n");
/// ```
#[derive(Debug)]
pub struct Input {
    pub(crate) buf: Buffer,
    pub(crate) start: usize,
    pub(crate) changed: bool,
    /// The buffer travels with a receive on the reactor: `buf` is a stand-in, and
    /// the unconsumed bytes are in the lent buffer until it comes back.
    lent: bool,
}

impl Input {
    pub(crate) fn new(buf: Buffer) -> Input {
        Input {
            buf,
            lent: false,
            start: 0,
            changed: false,
        }
    }

    /// An input holding `bytes`, for tests of sessions (allocates).
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Input {
        let class = (bytes.len() as u32)
            .max(1024)
            .next_power_of_two()
            .max(SizeClass::SMALL.bytes());
        let class = SizeClass::new(class.min(1 << 20)).unwrap_or(SizeClass::LARGE);
        let mut pool = BufferPool::standalone(u64::from(class.bytes()));
        let mut input = Input::new(match pool.take(class) {
            Some(b) => b,
            None => return Input::new(Buffer::detached(class)),
        });
        let n = bytes.len().min(input.buf.capacity());
        input.buf.spare()[..n].copy_from_slice(&bytes[..n]);
        input.buf.set_len(n);
        input
    }

    /// The unconsumed bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.buf.as_slice().get(self.start..).unwrap_or(&[])
    }

    /// Consumes `n` bytes (saturating at the length).
    pub fn consume(&mut self, n: usize) {
        let n = n.min(self.buf.len() - self.start);
        self.start += n;
        if n > 0 {
            self.changed = true;
        }
        if self.start == self.buf.len() {
            self.buf.clear();
            self.start = 0;
        }
    }

    /// Whether the buffer is full: the session must consume or grow it.
    #[must_use]
    pub fn is_full(&self) -> bool {
        !self.lent && self.buf.len() == self.buf.capacity() && self.start == 0
    }

    /// The buffer's size class.
    #[must_use]
    pub fn class(&self) -> SizeClass {
        self.buf.class()
    }

    /// Exchanges the read buffer with an empty `other` of the same class in O(1):
    /// `other` now holds the unconsumed bytes, and the connection reads into the
    /// buffer it was given.
    ///
    /// # Errors
    ///
    /// [`SwapError::ClassMismatch`], [`SwapError::NotEmpty`].
    ///
    /// ```
    /// use net_io::{BufferPool, Input};
    /// let mut input = Input::from_bytes(b"body");
    /// let mut pool = BufferPool::standalone(1 << 20);
    /// let mut spare = pool.take(input.class()).unwrap();
    /// input.swap(&mut spare).unwrap();
    /// assert_eq!(spare.as_slice(), b"body");
    /// assert!(input.bytes().is_empty());
    /// ```
    pub fn swap(&mut self, other: &mut Buffer) -> Result<(), SwapError> {
        if other.class() != self.buf.class() {
            return Err(SwapError::ClassMismatch);
        }
        if !other.is_empty() {
            return Err(SwapError::NotEmpty);
        }
        if self.start > 0 {
            self.buf.compact(self.start);
            self.start = 0;
        }
        std::mem::swap(&mut self.buf, other);
        self.changed = true;
        Ok(())
    }

    /// Room to read into, compacting first when the free tail is under a quarter.
    pub(crate) fn spare_for_read(&mut self) -> &mut [u8] {
        let free = self.buf.capacity() - self.buf.len();
        if self.start > 0 && free < self.buf.capacity() / 4 {
            self.buf.compact(self.start);
            self.start = 0;
        }
        self.buf.spare()
    }

    /// Hands the buffer to a receive (compacted first when the free tail is small),
    /// leaving an empty stand-in until [`Input::give_back`].
    #[cfg(feature = "reactor")]
    pub(crate) fn lend(&mut self) -> Buffer {
        let _ = self.spare_for_read();
        self.lent = true;
        std::mem::replace(&mut self.buf, Buffer::placeholder())
    }

    /// The lent buffer is back, with what the receive added.
    #[cfg(feature = "reactor")]
    pub(crate) fn give_back(&mut self, buf: Buffer) {
        self.buf = buf;
        self.lent = false;
    }

    /// Whether a receive holds the buffer.
    #[cfg(feature = "reactor")]
    pub(crate) fn lent(&self) -> bool {
        self.lent
    }

    pub(crate) fn filled(&mut self, n: usize) {
        let len = self.buf.len() + n;
        self.buf.set_len(len);
        self.changed = true;
    }
}

/// The output budget was reached; return `Step::Write` and continue after the flush.
///
/// ```
/// assert_eq!(net_io::OutputFull.to_string(), "the connection's output budget is full");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputFull;

impl fmt::Display for OutputFull {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the connection's output budget is full")
    }
}

impl std::error::Error for OutputFull {}

#[derive(Debug)]
pub(crate) enum Chunk {
    Pooled(Buffer, usize),
    Static(&'static [u8], usize),
    /// `left` bytes of a file from `offset`.
    File {
        file: Arc<File>,
        offset: u64,
        left: u64,
    },
}

impl Chunk {
    /// The bytes in memory; a file has none.
    pub(crate) fn remaining(&self) -> &[u8] {
        match self {
            Chunk::Pooled(b, off) => &b.as_slice()[*off..],
            Chunk::Static(s, off) => &s[*off..],
            Chunk::File { .. } => &[],
        }
    }

    /// Bytes still to go.
    pub(crate) fn len(&self) -> usize {
        match self {
            Chunk::File { left, .. } => usize::try_from(*left).unwrap_or(usize::MAX),
            other => other.remaining().len(),
        }
    }

    pub(crate) fn is_file(&self) -> bool {
        matches!(self, Chunk::File { .. })
    }

    /// `n` bytes of this chunk went out.
    pub(crate) fn advance(&mut self, n: usize) {
        match self {
            Chunk::Pooled(_, off) | Chunk::Static(_, off) => *off += n,
            Chunk::File { offset, left, .. } => {
                *offset += n as u64;
                *left -= n as u64;
            }
        }
    }
}

/// What the session wants written: a bounded queue of chunks.
///
/// ```
/// let mut out = net_io::Output::standalone(64 * 1024);
/// out.push(b"hello ").unwrap();
/// out.push_static(b"world").unwrap();
/// assert_eq!(out.pending(), 11);
/// ```
#[derive(Debug)]
pub struct Output {
    pub(crate) chunks: VecDeque<Chunk>,
    free: Vec<Buffer>,
    budget: Arc<AtomicU64>,
    limit: u32,
    used: u32,
    wipe: bool,
    /// A push found no free buffer and the budget spent since the last flush.
    refused: bool,
    pub(crate) response_open: bool,
    pub(crate) response_tag: Option<GateTag>,
    pub(crate) bytes_since_begin: u64,
}

const OUTPUT_CLASS: SizeClass = SizeClass::MEDIUM;
const MAX_CHUNKS: usize = 64;
/// The most free buffers one output holds; the rest of a large close goes to the budget.
const FREE_MAX: usize = 4;

impl Output {
    pub(crate) fn new(budget: Arc<AtomicU64>, limit: u32, wipe: bool) -> Output {
        Output {
            chunks: VecDeque::with_capacity(MAX_CHUNKS),
            free: Vec::new(),
            budget,
            limit,
            used: 0,
            wipe,
            refused: false,
            response_open: false,
            response_tag: None,
            bytes_since_begin: 0,
        }
    }

    /// An output with its own budget, for tests of sessions (allocates).
    #[must_use]
    pub fn standalone(limit: u32) -> Output {
        Output::new(Arc::new(AtomicU64::new(u64::from(limit))), limit, true)
    }

    fn take_buffer(&mut self) -> Option<Buffer> {
        if let Some(b) = self.free.pop() {
            return Some(b);
        }
        let bytes = u64::from(OUTPUT_CLASS.bytes());
        let mut left = self.budget.load(Ordering::Relaxed);
        loop {
            if left < bytes {
                self.refused = true;
                return None;
            }
            match self.budget.compare_exchange_weak(
                left,
                left - bytes,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Buffer::detached(OUTPUT_CLASS)),
                Err(actual) => left = actual,
            }
        }
    }

    /// Takes buffers the worker's pool already holds, so the next pushes reuse them
    /// instead of charging the budget again. Before this, spares an output gave the
    /// pool after a send were never taken back, and every flush of more than one
    /// buffer charged the budget anew until it ran out (found by ws-net).
    ///
    /// With none of its class cached, the pool frees buffers it caches for other
    /// classes if the budget could not cover the next push otherwise: the push
    /// charges the budget directly and cannot reach them.
    pub(crate) fn refill(&mut self, pool: &mut BufferPool) {
        while self.free.len() < FREE_MAX {
            match pool.take_cached(OUTPUT_CLASS) {
                Some(b) => self.free.push(b),
                None => break,
            }
        }
        if self.free.is_empty() {
            pool.make_room(OUTPUT_CLASS);
        }
    }

    /// Whether a push was refused for want of budget since the last call: a flush
    /// that then finds nothing queued must not call the session back at once.
    pub(crate) fn take_refused(&mut self) -> bool {
        std::mem::take(&mut self.refused)
    }

    fn room(&self) -> usize {
        let tail = match self.chunks.back() {
            Some(Chunk::Pooled(b, _)) => b.capacity() - b.len(),
            _ => 0,
        };
        let more = (self.limit.saturating_sub(self.used) / OUTPUT_CLASS.bytes()) as usize
            * OUTPUT_CLASS.bytes() as usize;
        tail + more
    }

    /// Copies as much of `bytes` as the budget allows; returns how many were taken.
    pub fn push_partial(&mut self, mut bytes: &[u8]) -> usize {
        let mut taken = 0;
        while !bytes.is_empty() {
            if let Some(Chunk::Pooled(b, _)) = self.chunks.back_mut() {
                let spare = b.spare();
                if !spare.is_empty() {
                    let n = spare.len().min(bytes.len());
                    spare[..n].copy_from_slice(&bytes[..n]);
                    let len = b.len() + n;
                    b.set_len(len);
                    bytes = &bytes[n..];
                    taken += n;
                    continue;
                }
            }
            if self.chunks.len() >= MAX_CHUNKS
                || self.used.saturating_add(OUTPUT_CLASS.bytes()) > self.limit
            {
                break;
            }
            match self.take_buffer() {
                Some(b) => {
                    self.used += OUTPUT_CLASS.bytes();
                    self.chunks.push_back(Chunk::Pooled(b, 0));
                }
                None => break,
            }
        }
        taken
    }

    /// Copies all of `bytes`, or nothing.
    ///
    /// # Errors
    ///
    /// [`OutputFull`] when the budget cannot take all of it.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), OutputFull> {
        if bytes.len() > self.room() {
            return Err(OutputFull);
        }
        let n = self.push_partial(bytes);
        if n == bytes.len() {
            Ok(())
        } else {
            Err(OutputFull)
        }
    }

    /// Moves an owned buffer in (no copy).
    ///
    /// # Errors
    ///
    /// [`OutputFull`] when the budget or the chunk limit is reached.
    pub fn push_buffer(&mut self, buffer: Buffer) -> Result<(), OutputFull> {
        let size = u32::try_from(buffer.capacity()).unwrap_or(u32::MAX);
        if self.chunks.len() >= MAX_CHUNKS || self.used.saturating_add(size) > self.limit {
            return Err(OutputFull);
        }
        self.used += size;
        self.chunks.push_back(Chunk::Pooled(buffer, 0));
        Ok(())
    }

    /// Queues a static slice (no copy, not counted against the budget).
    ///
    /// # Errors
    ///
    /// [`OutputFull`] when the chunk limit is reached.
    pub fn push_static(&mut self, bytes: &'static [u8]) -> Result<(), OutputFull> {
        if self.chunks.len() >= MAX_CHUNKS {
            return Err(OutputFull);
        }
        if !bytes.is_empty() {
            self.chunks.push_back(Chunk::Static(bytes, 0));
        }
        Ok(())
    }

    /// Queues `len` bytes of `file` from `offset`, sent zero copy where the OS can and
    /// read in pieces otherwise (TLS, named pipes). Not counted against the budget; the
    /// file stays open until the chunk has gone. Keep it from shrinking meanwhile: the
    /// connection is reset with `Io(FileTruncated)` if it does. A read on TLS or a pipe
    /// happens on the worker's thread, so a slow disk holds that worker.
    ///
    /// On the reactor a file goes out in pieces of at most 256 KiB, each after a gate
    /// check, and a worker sends at most 256 KiB of file between two looks at the OS,
    /// so a stream to a fast reader cannot hold off the worker's other connections.
    /// To interleave small replies with a stream on one connection, push the stream a
    /// few pieces at a time from `on_writable`.
    ///
    /// # Errors
    ///
    /// [`OutputFull`] when the chunk limit is reached.
    pub fn push_file(&mut self, file: Arc<File>, offset: u64, len: u64) -> Result<(), OutputFull> {
        if self.chunks.len() >= MAX_CHUNKS {
            return Err(OutputFull);
        }
        if len > 0 {
            self.chunks.push_back(Chunk::File {
                file,
                offset,
                left: len,
            });
        }
        Ok(())
    }

    /// The file at the front of the queue, if that is what goes next.
    pub(crate) fn front_file(&self) -> Option<(Arc<File>, u64, u64)> {
        match self.chunks.front() {
            Some(Chunk::File { file, offset, left }) => Some((file.clone(), *offset, *left)),
            _ => None,
        }
    }

    /// Reads the front file's next piece into a buffer at the front of the queue, for
    /// a path that cannot send a file directly.
    #[cfg(feature = "reactor")]
    pub(crate) fn pull_file(&mut self) -> Result<(), crate::error::CloseReason> {
        use crate::error::{CloseReason, LimitKind, OsErrorClass};
        let Some((file, offset, left)) = self.front_file() else {
            return Ok(());
        };
        let Some(mut b) = self.take_buffer() else {
            return Err(CloseReason::Limit(LimitKind::BufferBudget));
        };
        let spare = b.spare();
        let take = usize::try_from(left).unwrap_or(usize::MAX).min(spare.len());
        let read = crate::sys::read_file_at(&file, &mut spare[..take], offset);
        let n = match read {
            Ok(0) => {
                self.release_chunk(b);
                return Err(CloseReason::Io(OsErrorClass::FileTruncated));
            }
            Ok(n) => n,
            Err(e) => {
                self.release_chunk(b);
                return Err(CloseReason::Io(OsErrorClass::from_io(&e)));
            }
        };
        b.set_len(n);
        self.used += OUTPUT_CLASS.bytes();
        if let Some(front) = self.chunks.front_mut() {
            front.advance(n);
            if front.len() == 0 {
                self.chunks.pop_front();
            }
        }
        self.chunks.push_front(Chunk::Pooled(b, 0));
        Ok(())
    }

    /// Marks the start of a response (for the gate's denial boundary).
    pub fn begin_response(&mut self) {
        self.response_open = true;
        self.response_tag = None;
        self.bytes_since_begin = 0;
    }

    /// Marks the start of a response and tags it for the gate (`WriteCheck::response`).
    pub fn begin_tagged_response(&mut self, tag: GateTag) {
        self.begin_response();
        self.response_tag = Some(tag);
    }

    /// Marks the end of the response; clears the tag.
    pub fn end_response(&mut self) {
        self.response_open = false;
        self.response_tag = None;
    }

    /// Bytes queued and not yet sent.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.chunks.iter().map(Chunk::len).sum()
    }

    /// Whether nothing is queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    /// Overwrites every pending chunk net-io owns with zeroes and drops it.
    pub fn wipe_all(&mut self) {
        while let Some(chunk) = self.chunks.pop_front() {
            if let Chunk::Pooled(mut b, _) = chunk {
                b.wipe();
                self.release_chunk(b);
            }
        }
        self.used = 0;
    }

    fn release_chunk(&mut self, mut b: Buffer) {
        self.used = self
            .used
            .saturating_sub(u32::try_from(b.capacity()).unwrap_or(u32::MAX));
        if self.wipe {
            b.wipe();
        } else {
            b.clear();
        }
        if b.class() == OUTPUT_CLASS && self.free.len() < FREE_MAX {
            self.free.push(b);
        } else {
            // A buffer moved in with push_buffer goes back to the shared budget.
            self.budget
                .fetch_add(b.capacity() as u64, Ordering::Release);
        }
    }

    /// Keeps one free buffer and gives the rest to `pool`. A buffer moved in with
    /// `push_buffer` came from that pool, and kept here it would be allocated again
    /// for the next one.
    pub(crate) fn return_spares(&mut self, pool: &mut BufferPool) {
        while self.free.len() > 1 {
            if let Some(b) = self.free.pop() {
                pool.put(b);
            }
        }
    }

    /// Gives every free buffer to `pool`, for an output set aside while its
    /// connection waits: there the pool's keep limit applies and other classes can
    /// reach them, and the next session to take an output gets them back through
    /// `refill`.
    #[cfg(feature = "reactor")]
    pub(crate) fn return_all_spares(&mut self, pool: &mut BufferPool) {
        while let Some(b) = self.free.pop() {
            pool.put(b);
        }
    }

    /// The bytes one send offers: at most the chunks one vectored call takes.
    #[cfg(feature = "reactor")]
    pub(crate) fn pending_in_send(&self) -> usize {
        self.chunks
            .iter()
            .take(crate::sys::MAX_SLICES)
            .take_while(|c| !c.is_file())
            .map(Chunk::len)
            .sum()
    }

    /// The chunks as slices for one send; returns how many.
    #[cfg(feature = "reactor")]
    pub(crate) fn fill_slices<'a>(&'a self, out: &mut [std::io::IoSlice<'a>]) -> usize {
        let mut n = 0;
        for chunk in self
            .chunks
            .iter()
            .take(out.len())
            .take_while(|c| !c.is_file())
        {
            out[n] = std::io::IoSlice::new(chunk.remaining());
            n += 1;
        }
        n
    }

    /// Marks `n` bytes as sent, releasing finished chunks.
    pub(crate) fn advance(&mut self, mut n: usize) {
        while let Some(front) = self.chunks.front_mut() {
            let rem = front.len();
            if n < rem {
                front.advance(n);
                return;
            }
            n -= rem;
            if let Some(Chunk::Pooled(b, _)) = self.chunks.pop_front() {
                self.release_chunk(b);
            }
        }
    }

    /// Resets for the next connection.
    pub(crate) fn reset(&mut self) {
        self.wipe_all();
        self.response_open = false;
        self.response_tag = None;
        self.bytes_since_begin = 0;
        self.refused = false;
    }
}

/// Everything a session may touch, for one call.
pub struct SessionContext<'a> {
    pub(crate) link: &'a mut Link,
    pub(crate) output: &'a mut Output,
    pub(crate) pool: &'a mut BufferPool,
    pub(crate) completer: &'a Completer,
    pub(crate) draining: bool,
    pub(crate) pressure: f32,
    pub(crate) worker: WorkerId,
    pub(crate) grow_to: Option<SizeClass>,
    /// Starts dials for `dial`: the reactor's engine; `None` on the blocking driver.
    pub(crate) dialer: Option<&'a dyn crate::server::Dialer>,
}

impl SessionContext<'_> {
    /// The connection's facts.
    #[must_use]
    pub fn info(&self) -> &ConnectionInfo {
        &self.link.info
    }

    /// The output queue.
    pub fn output(&mut self) -> &mut Output {
        // Spares the output gave the pool after its last send come back first, up to
        // what one output may hold: a few pops, no allocation.
        if self.output.free.len() < FREE_MAX {
            self.output.refill(self.pool);
        }
        self.output
    }

    /// The worker's clock.
    #[must_use]
    pub fn now(&self) -> Instant {
        self.link.now()
    }

    /// Chooses which deadlines run.
    pub fn set_phase(&mut self, phase: crate::session::Phase) {
        self.link.set_phase(phase);
    }

    /// The deadline for the current exchange (`None` clears it).
    pub fn set_exchange_deadline(&mut self, at: Option<Instant>) {
        self.link.set_exchange_deadline(at);
    }

    /// Overrides this connection's idle timeout from its next wait for an
    /// exchange on; `None` restores the listener's limit. For example, a
    /// protocol shortens keep-alive while the worker pool is nearly full.
    /// Values below the timer tick are raised to one tick.
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use net_io::{Input, Session, SessionContext, Step};
    ///
    /// struct KeepAlive;
    /// impl Session for KeepAlive {
    ///     fn on_data(&mut self, cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
    ///         let n = input.bytes().len();
    ///         input.consume(n);
    ///         let short = (cx.pressure() > 0.75).then_some(Duration::from_secs(2));
    ///         cx.set_idle_timeout(short);
    ///         Step::Write
    ///     }
    /// }
    /// ```
    pub fn set_idle_timeout(&mut self, timeout: Option<Duration>) {
        self.link.set_idle_timeout(timeout);
    }

    /// Overrides this connection's read timeout (no progress while bytes are
    /// expected) from now on; `None` restores the listener's limit. A proxy sets
    /// its upstream's gaps this way without loosening its clients'. Values below
    /// the timer tick are raised to one tick (`0.8.21`, D-261).
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.link.set_read_timeout(timeout);
    }

    /// Overrides this connection's write timeout (no progress while the peer
    /// should take bytes) from now on; `None` restores the listener's limit.
    /// Values below the timer tick are raised to one tick (`0.8.21`, D-261).
    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) {
        self.link.set_write_timeout(timeout);
    }

    /// After writing a request: waits for the peer's reply to begin under `within`
    /// alone (`0.8.21`, D-261). Until the first byte there is no idle timeout, no
    /// read timeout and no inbound minimum rate, since nothing is expected yet; a
    /// drain does not count the connection as idle. When `within` passes, the
    /// session hears `on_timeout(TimeoutKind::Reply)`, and the connection closes
    /// with `CloseReason::ReplyTimeout` unless the session keeps it.
    ///
    /// - The exchange deadline keeps running and is not cleared: whichever of it
    ///   and `within` comes first ends the wait, and after the first byte it still
    ///   bounds the reply beside the read timeout.
    /// - The first byte ends the wait: the read timeout and the minimum rate (its
    ///   grace included) run from that byte. Under TLS, the first plaintext byte.
    /// - Calling it again starts a new wait of `within` from the call, in any phase:
    ///   after an interim answer (a 100 or 103), wait again with the time left.
    ///   Whoever calls it again after every byte gives up its limit, and only the
    ///   exchange deadline still holds then, so set one.
    /// - Output still queued keeps its write timeout and minimum rate until it is
    ///   out; `within` counts from the call. Input is read once the output is out,
    ///   so a reply that came meanwhile is delivered then.
    /// - A FIN or a reset during the wait reaches the session at once, as while
    ///   receiving.
    /// - `set_phase`, or a timeout the session survives, ends the wait.
    /// - A session that sends more after the reply has begun (a body still being
    ///   uploaded) sets the phase itself: while net-io chooses it, output followed
    ///   by all input consumed counts as a finished exchange, and the connection
    ///   goes back to `Idle`.
    ///
    /// Values below the timer tick are raised to one tick.
    ///
    /// ```no_run
    /// use std::time::{Duration, Instant};
    /// use net_io::{Input, Session, SessionContext, Step};
    ///
    /// struct Upstream;
    /// impl Session for Upstream {
    ///     fn on_open(&mut self, cx: &mut SessionContext<'_>) -> Step {
    ///         let _ = cx.output().push(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n");
    ///         cx.set_exchange_deadline(Some(Instant::now() + Duration::from_secs(120)));
    ///         cx.await_reply(Duration::from_secs(60));
    ///         cx.set_read_timeout(Some(Duration::from_secs(30)));
    ///         Step::Write
    ///     }
    ///     fn on_data(&mut self, _cx: &mut SessionContext<'_>, input: &mut Input) -> Step {
    ///         let n = input.bytes().len();
    ///         input.consume(n);
    ///         Step::Read
    ///     }
    /// }
    /// ```
    pub fn await_reply(&mut self, within: Duration) {
        self.link.await_reply(within);
    }

    /// Whether drain started: finish the current exchange, then close.
    #[must_use]
    pub fn draining(&self) -> bool {
        self.draining
    }

    /// 0.0 to 1.0: busy workers (blocking driver); 1.0 while the control line sheds.
    #[must_use]
    pub fn pressure(&self) -> f32 {
        self.pressure
    }

    /// A handle other threads can use to abort this connection.
    #[must_use]
    pub fn kill_handle(&self) -> KillHandle {
        KillHandle {
            slot: self.link.slot.clone(),
            generation: self.link.generation(),
            id: self.link.info.id,
        }
    }

    /// This worker's completion queue. A connection whose session takes it is
    /// woken for posts while it waits for input too; on the blocking driver on
    /// Linux that wait then costs one `poll` before each receive.
    #[must_use]
    pub fn completer(&self) -> Completer {
        self.link.wakeable.set(true);
        self.completer.clone()
    }

    /// The worker that runs this connection.
    #[must_use]
    pub fn worker(&self) -> WorkerId {
        self.worker
    }

    /// Opens an outgoing connection that `session` runs: on this worker unless
    /// `spec` names another ([`DialSpec::worker`](crate::DialSpec::worker)).
    /// Returns its id at once; the connect runs on that worker, bounded by
    /// [`DialSpec::timeout`](crate::DialSpec::timeout).
    ///
    /// The dialed connection is a connection of the server like any other: its
    /// limits, gate (`admit` with `AdmitStage::Dialed` before the socket, and
    /// `check` on every write), timers, drain, kill, events and counters. It has
    /// a cap of its own, [`Limits::max_dialed`](crate::LimitsBuilder::max_dialed),
    /// which is 0 until set. Per-source caps do not apply.
    ///
    /// No hook of `session` runs until the connect finishes. On success its
    /// `on_open` runs, where it writes its request. On failure, or when the
    /// timeout passes, only its `on_close` runs, with
    /// `CloseReason::DialFailed(class)`, and the raw OS error goes to the event
    /// sink as `Event::DialFailed`. A kill on the returned id closes a connecting
    /// dial with `Killed`.
    ///
    /// # The pattern
    ///
    /// A client session that needs an answer from an upstream shares one state
    /// with the dialed session and parks; the dialed session posts to the client
    /// through the client's [`Completer`]. On one worker that post wakes nothing.
    ///
    /// ```text
    /// client session                         dialed session (Upstream)
    /// request parsed
    ///   pair = shared state (cx.completer(), cx.info().id)
    ///   cx.dial(DialSpec::tcp(addr), Upstream { pair })?
    ///   Step::Park { until: deadline }       on_open: write the request
    ///                                        on_data: answer complete
    ///                                          -> store it in pair, post(client id)
    /// on_wake: answer in pair -> write it    on_close(reason):
    /// on_close (client left, or deadline):     no answer yet -> store the failure,
    ///   pair.gone = true                         post(client id)
    ///                                        a post to a client that is gone
    ///                                        reaches no one: refused (WrongWorker),
    ///                                        or counted stale if it closed after
    /// dialed session, finding pair.gone:
    ///   on_open or on_data -> Step::Close
    /// ```
    ///
    /// The client may also stop the dial at once with
    /// [`ServerHandle::kill`](crate::ServerHandle::kill) on the returned id.
    /// `tests/dial_pattern.rs` in the repository runs this pattern whole: the
    /// answer, a refused upstream, a client that leaves while the dial connects,
    /// and one that leaves in the middle of the answer.
    ///
    /// # Errors
    ///
    /// Refused synchronously, with `session` dropped and no hook run:
    /// `Refused { cause: DialCap(max) }` at `max_dialed`;
    /// `Refused { cause: Gate(code) }` when the gate refuses the target;
    /// `Refused { cause: Busy }` when the worker's inbox is full;
    /// `InvalidConfig` for a zero timeout or idle timeout, a worker the server
    /// lacks, or the blocking driver (`field: "driver"`); `ShuttingDown` once the
    /// server stops (a drain still allows dials: a request in flight may need
    /// its upstream); `Os` when no socket can be made; `ForkedChild`.
    pub fn dial(
        &mut self,
        spec: crate::DialSpec,
        session: impl Session,
    ) -> Result<crate::id::ConnectionId, NetError> {
        let Some(dialer) = self.dialer else {
            return Err(NetError::InvalidConfig {
                field: "driver",
                reason: crate::error::ConfigReason::Inconsistent,
            });
        };
        let spec = match spec.worker {
            Some(_) => spec,
            None => spec.worker(self.worker),
        };
        dialer.dial(&spec, crate::server::dial_box(&spec, session))
    }

    /// This worker's buffer pool.
    pub fn buffers(&mut self) -> &mut BufferPool {
        self.pool
    }

    /// Returns a buffer (for example one taken by `Input::swap`); it is wiped.
    pub fn release(&mut self, buffer: Buffer) {
        self.pool.put(buffer);
    }

    /// Moves the unconsumed input into a buffer of `class` after this call returns.
    ///
    /// # Errors
    ///
    /// `Limit { which: ReadBuffer }` above the maximum read class.
    pub fn grow_input(&mut self, class: SizeClass) -> Result<(), NetError> {
        if class > self.link.limits.read_class_max {
            return Err(NetError::Limit {
                which: LimitKind::ReadBuffer,
            });
        }
        self.grow_to = Some(class);
        Ok(())
    }
}

impl fmt::Debug for SessionContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionContext")
            .field("id", &self.link.info.id)
            .field("draining", &self.draining)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_input_consume_saturates_and_resets() {
        let mut i = Input::from_bytes(b"abc");
        i.consume(10);
        assert!(i.bytes().is_empty());
        assert_eq!(i.start, 0);
    }

    #[test]
    fn test_input_swap_rules() {
        let mut i = Input::from_bytes(b"xyz");
        let mut pool = BufferPool::standalone(1 << 22);
        let mut wrong = pool.take(SizeClass::LARGE).unwrap();
        assert_eq!(i.swap(&mut wrong), Err(SwapError::ClassMismatch));
        let mut full = pool.take(i.class()).unwrap();
        full.set_len(1);
        assert_eq!(i.swap(&mut full), Err(SwapError::NotEmpty));
        let mut empty = pool.take(i.class()).unwrap();
        i.consume(1);
        i.swap(&mut empty).unwrap();
        assert_eq!(empty.as_slice(), b"yz");
    }

    #[test]
    fn test_output_push_all_or_nothing_and_partial() {
        let mut o = Output::standalone(OUTPUT_CLASS.bytes());
        let big = vec![7u8; OUTPUT_CLASS.bytes() as usize + 1];
        assert_eq!(o.push(&big), Err(OutputFull));
        assert!(o.is_empty());
        assert_eq!(o.push_partial(&big), OUTPUT_CLASS.bytes() as usize);
        assert_eq!(o.pending(), OUTPUT_CLASS.bytes() as usize);
    }

    #[test]
    fn test_output_advance_releases_chunks() {
        let mut o = Output::standalone(1 << 20);
        o.push(b"hello").unwrap();
        o.push_static(b" world").unwrap();
        o.advance(7);
        assert_eq!(o.pending(), 4);
        assert_eq!(o.chunks.len(), 1);
        assert_eq!(o.used, 0);
        o.advance(4);
        assert!(o.is_empty());
    }

    #[test]
    fn test_output_response_markers() {
        let mut o = Output::standalone(1 << 20);
        o.begin_tagged_response(GateTag(3));
        assert_eq!(o.response_tag, Some(GateTag(3)));
        o.end_response();
        assert_eq!(o.response_tag, None);
    }

    /// Property: whatever mix of pushes is accepted and however the sends split,
    /// the bytes that leave are the accepted bytes in order, and the budget returns.
    #[test]
    fn prop_output_stream_matches_accepted_pushes() {
        use crate::testing::Gen;
        static TEXT: [u8; 4096] = {
            let mut t = [0u8; 4096];
            let mut i = 0;
            while i < t.len() {
                t[i] = (i % 251) as u8;
                i += 1;
            }
            t
        };
        let mut g = Gen::new(0x0047_0041);
        for round in 0..if cfg!(miri) { 3 } else { 300 } {
            let mut o = Output::standalone(64 * 1024);
            let mut expected = Vec::new();
            let mut sent = Vec::new();
            for _ in 0..200 {
                match g.below(4) {
                    0 => {
                        let n = g.below(40_000) as usize;
                        let data: Vec<u8> = (0..n).map(|_| g.next_u64() as u8).collect();
                        let took = o.push_partial(&data);
                        expected.extend_from_slice(&data[..took]);
                    }
                    1 => {
                        let n = g.below(3000) as usize;
                        let data: Vec<u8> = (0..n).map(|_| g.next_u64() as u8).collect();
                        if o.push(&data).is_ok() {
                            expected.extend_from_slice(&data);
                        }
                    }
                    2 => {
                        let start = g.below(TEXT.len() as u64) as usize;
                        let piece = &TEXT[start..];
                        if o.push_static(piece).is_ok() {
                            expected.extend_from_slice(piece);
                        }
                    }
                    _ => {
                        // A send of a random size, taken from the front chunks as a vectored write would.
                        let mut want = g.below(70_000) as usize;
                        let mut taken = 0;
                        for chunk in o.chunks.iter() {
                            if want == 0 {
                                break;
                            }
                            let r = chunk.remaining();
                            let n = r.len().min(want);
                            sent.extend_from_slice(&r[..n]);
                            want -= n;
                            taken += n;
                        }
                        o.advance(taken);
                    }
                }
            }
            while !o.is_empty() {
                let n = o.chunks.front().map_or(0, |c| c.remaining().len());
                if let Some(c) = o.chunks.front() {
                    sent.extend_from_slice(c.remaining());
                }
                o.advance(n);
            }
            assert!(sent == expected, "round {round}: stream differs");
            assert_eq!(o.used, 0, "round {round}: budget not returned");
            assert_eq!(o.pending(), 0);
        }
    }
}
