//! Waking a blocking worker out of its receive with a signal (decision D-248).
//!
//! On Linux a blocking worker receives under `SO_RCVTIMEO`. Between requests, and
//! whenever another thread may post to the connection, it used to `poll` the socket
//! and its wake channel first, so a wake could end the wait (D-178). That `poll` cost
//! more than the rest of net-io's work on a request (serve-net measured 2.3 us of a
//! 17 us request). With a kick the worker receives at once, and a wake that finds it
//! inside the receive ends it with a signal instead.
//!
//! The protocol, per worker:
//!
//! - One atomic word holds the flags and, above them, the count of wakes sent.
//! - The waiter stores the socket, then sets `ARMED` with a `fetch_or`, which also
//!   returns the count. A count other than the last one it handled is a wake: it
//!   disarms and reports it. Otherwise it receives.
//! - A waker adds one to the count with a `fetch_add`, which also returns the flags.
//!   If it finds `ARMED` and no kick yet this arming, it takes `KICKING | KICKED`,
//!   sets the socket non-blocking (`FIONBIO`), signals the worker, and clears
//!   `KICKING`.
//! - After the receive the waiter waits out `KICKING`, clears `ARMED | KICKED`, and
//!   if it was kicked makes the socket blocking again.
//!
//! Both steps are read-modify-writes of the one word, so one comes first in its
//! modification order: either the arming returns the new count or the wake returns
//! `ARMED`. No ordering between two locations is needed. The
//! non-blocking mode closes the window between the waiter's check and the system call:
//! a signal that lands there finds nothing to interrupt, but the receive that follows
//! returns `EAGAIN` at once. A receive already blocked returns `EINTR` (a socket with
//! `SO_RCVTIMEO` is never restarted, `signal(7)`), and its retry returns `EAGAIN`.
//! The `ioctl` that restores blocking mode is a system call, so the kick's signal,
//! pending on the waiter by then (`pthread_kill` marks it before it returns, and the
//! waiter waits for `KICKING` to clear), is taken on its return and never interrupts
//! a later call of the session's.
//!
//! The handler does nothing, so it is async-signal-safe and leaves `errno` alone.
//! The signal is a realtime one that no one else has a handler for (or the one the
//! owner names); without one, or on other systems, workers `poll` as before.

// Windows waits before every receive and holds no kick.
#![cfg_attr(windows, allow(dead_code))]

#[cfg(not(net_io_loom))]
use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};

#[cfg(net_io_loom)]
use loom::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};

const ARMED: u64 = 1;
const KICKING: u64 = 2;
const KICKED: u64 = 4;
/// One wake, in the count above the flags.
const WAKE: u64 = 8;

/// What a kick does to the system; the real one makes system calls, a model test
/// records them.
pub(crate) trait KickOs {
    /// Sets or clears the socket's non-blocking mode.
    fn set_nonblocking(&self, fd: i32, on: bool);
    /// Sends `signo` to `thread`.
    fn signal(&self, thread: usize, signo: i32);
}

/// One blocking worker's kick state. Only the worker arms it; any thread wakes it.
#[derive(Debug)]
pub(crate) struct Kick {
    /// The flags, and the count of wakes sent above them (in units of `WAKE`).
    state: AtomicU64,
    /// The socket of the current arming (stored before `ARMED`).
    fd: AtomicI32,
    /// The arming thread (`pthread_t`), stored before `ARMED`.
    thread: AtomicUsize,
    /// The count the worker has handled, flags masked off (the worker's alone).
    seen: AtomicU64,
    /// The signal, or 0 when kicks are off for this worker.
    signo: AtomicI32,
}

impl Kick {
    pub(crate) fn new() -> Kick {
        Kick {
            state: AtomicU64::new(0),
            fd: AtomicI32::new(-1),
            thread: AtomicUsize::new(0),
            seen: AtomicU64::new(0),
            signo: AtomicI32::new(0),
        }
    }

    /// Turns kicks on with `signo` (before the worker starts).
    pub(crate) fn enable(&self, signo: i32) {
        self.signo.store(signo, Ordering::Release);
    }

    /// The signal, when kicks are on.
    pub(crate) fn signo(&self) -> Option<i32> {
        let s = self.signo.load(Ordering::Acquire);
        (s != 0).then_some(s)
    }

    /// Records the arming thread, before each arming: a wake channel outlives no
    /// worker today, but a stale thread here would signal a thread that is gone.
    pub(crate) fn set_thread(&self, thread: usize) {
        self.thread.store(thread, Ordering::Relaxed);
    }

    /// Before a receive on `fd`: `true` when armed (receive now), `false` when a
    /// wake came since the last one was handled (nothing is armed; report it).
    pub(crate) fn arm(&self, fd: i32, os: &impl KickOs) -> bool {
        self.fd.store(fd, Ordering::Relaxed);
        // Release: a waker that reads `ARMED` sees `fd` and `thread`. Acquire: a
        // wake counted here comes with what its sender wrote before it.
        let count = self.state.fetch_or(ARMED, Ordering::AcqRel) & !(WAKE - 1);
        if count != self.seen.load(Ordering::Relaxed) {
            self.seen.store(count, Ordering::Relaxed);
            self.disarm(os);
            return false;
        }
        true
    }

    /// After the receive: `true` when a kick came during the arming (the receive
    /// may have ended early; the wake is reported at the next arming if not now).
    pub(crate) fn disarm(&self, os: &impl KickOs) -> bool {
        let mut s = self.state.load(Ordering::Acquire);
        let mut spins = 0u32;
        loop {
            if s & KICKING != 0 {
                // A waker is between its two system calls on this socket: two
                // syscalls long, unless it was preempted there.
                spins += 1;
                if spins < 64 {
                    std::hint::spin_loop();
                } else {
                    std::thread::yield_now();
                }
                #[cfg(net_io_loom)]
                loom::thread::yield_now();
                s = self.state.load(Ordering::Acquire);
                continue;
            }
            match self.state.compare_exchange_weak(
                s,
                s & !(ARMED | KICKED),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => s = actual,
            }
        }
        if s & KICKED != 0 {
            os.set_nonblocking(self.fd.load(Ordering::Relaxed), false);
            return true;
        }
        false
    }

    /// Marks that the wake was handled (after a kick ended the receive), so the next
    /// arming does not report it again.
    pub(crate) fn handled(&self) {
        // Acquire: wakes counted by now are handled by what the worker does next,
        // which sees what their senders wrote before them.
        let count = self.state.load(Ordering::Acquire) & !(WAKE - 1);
        self.seen.store(count, Ordering::Relaxed);
    }

    /// A wake: counted, and the worker kicked out of its receive if it is in one.
    pub(crate) fn wake(&self, os: &impl KickOs) {
        // Release: what the sender wrote (a post, a drain mark) comes with the count.
        let mut s = self
            .state
            .fetch_add(WAKE, Ordering::AcqRel)
            .wrapping_add(WAKE);
        loop {
            if s & ARMED == 0 || s & KICKED != 0 {
                return;
            }
            match self.state.compare_exchange_weak(
                s,
                s | KICKING | KICKED,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => s = actual,
            }
        }
        let signo = self.signo.load(Ordering::Relaxed);
        // `fd` and `thread` were stored before `ARMED`, which the exchange read.
        os.set_nonblocking(self.fd.load(Ordering::Relaxed), true);
        os.signal(self.thread.load(Ordering::Relaxed), signo);
        self.state.fetch_and(!KICKING, Ordering::Release);
    }
}

/// Why a named signal cannot be claimed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// Below `SIGRTMIN`, which is this.
    #[cfg_attr(any(not(target_os = "linux"), net_io_loom), allow(dead_code))]
    TooSmall(i32),
    /// Above `SIGRTMAX`, which is this.
    #[cfg_attr(any(not(target_os = "linux"), net_io_loom), allow(dead_code))]
    TooLarge(i32),
    /// Another handler holds it.
    #[cfg_attr(any(not(target_os = "linux"), net_io_loom), allow(dead_code))]
    InUse,
}

/// The system calls, on the systems kicks run on.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    not(net_io_loom)
))]
pub(crate) mod os {
    use std::ffi::{c_int, c_ulong};
    use std::sync::Mutex;

    /// `FIONBIO` (`asm-generic/ioctls.h`; the same on x86_64 and aarch64).
    const FIONBIO: c_ulong = 0x5421;
    /// `SA_RESTART` (the generic value, as on x86_64 and aarch64).
    const SA_RESTART: c_int = 0x1000_0000;
    const SA_SIGINFO: c_int = 4;
    const SIG_DFL: usize = 0;

    /// `struct sigaction` as glibc and musl lay it out on x86_64 and aarch64.
    #[repr(C)]
    struct SigAction {
        handler: usize,
        mask: [u64; 16],
        flags: c_int,
        restorer: usize,
    }

    unsafe extern "C" {
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
        fn sigaction(sig: c_int, act: *const SigAction, old: *mut SigAction) -> c_int;
        fn pthread_self() -> usize;
        fn pthread_kill(thread: usize, sig: c_int) -> c_int;
        fn __libc_current_sigrtmin() -> c_int;
        fn __libc_current_sigrtmax() -> c_int;
    }

    /// The handler: the signal's only job is to end a blocking receive.
    extern "C" fn on_kick(_: c_int) {}

    /// The real system calls.
    pub(crate) struct Os;

    impl super::KickOs for Os {
        fn set_nonblocking(&self, fd: i32, on: bool) {
            let mut v: c_int = c_int::from(on);
            // SAFETY: `fd` is the armed socket, open for the call (the kick protocol
            // keeps the owner in its receive, or waiting for `KICKING` to clear, until
            // this returns); `v` is a live int, as FIONBIO reads.
            let _ = unsafe { ioctl(fd, FIONBIO, &raw mut v) };
        }
        fn signal(&self, thread: usize, signo: i32) {
            // SAFETY: `thread` is a worker thread that is armed, so alive (a worker
            // ends only outside a receive); the signal has our handler installed.
            let _ = unsafe { pthread_kill(thread, signo) };
        }
    }

    /// The descriptor a kick acts on.
    pub(crate) fn fd_of(sock: super::super::Sock<'_>) -> i32 {
        std::os::fd::AsRawFd::as_raw_fd(&sock)
    }

    /// The calling thread, for `Kick::set_thread`.
    pub(crate) fn this_thread() -> usize {
        // SAFETY: no arguments; always succeeds.
        unsafe { pthread_self() }
    }

    /// Unblocks `signo` on the calling thread (a worker inherits its creator's mask).
    /// Unblocks `signo` on the calling thread, once per thread and signal.
    pub(crate) fn unblock(signo: i32) {
        thread_local! {
            static UNBLOCKED: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };
        }
        UNBLOCKED.with(|u| {
            if u.get() != signo {
                super::super::unblock_signal(signo);
                u.set(signo);
            }
        });
    }

    fn handler_of(signo: c_int) -> Option<(usize, c_int)> {
        let mut old = SigAction {
            handler: 0,
            mask: [0; 16],
            flags: 0,
            restorer: 0,
        };
        // SAFETY: a null `act` only reads the disposition into the live `old`.
        let r = unsafe { sigaction(signo, std::ptr::null(), &raw mut old) };
        (r == 0).then_some((old.handler, old.flags))
    }

    fn ours() -> usize {
        on_kick as extern "C" fn(c_int) as usize
    }

    fn install(signo: c_int) -> bool {
        let act = SigAction {
            handler: ours(),
            mask: [0; 16],
            flags: SA_RESTART,
            restorer: 0,
        };
        // SAFETY: `act` is live and laid out as the C library's `struct sigaction`;
        // the handler is an `extern "C"` function that touches nothing.
        let r = unsafe { sigaction(signo, &raw const act, std::ptr::null_mut()) };
        r == 0 && handler_of(signo).is_some_and(|(h, _)| h == ours())
    }

    /// One claim at a time, process-wide.
    static CLAIM: Mutex<()> = Mutex::new(());

    /// The realtime signal range.
    pub(crate) fn range() -> (i32, i32) {
        // SAFETY: no arguments; they read constants of the C library.
        unsafe { (__libc_current_sigrtmin(), __libc_current_sigrtmax()) }
    }

    /// Claims `want` (or, with `None`, the highest free realtime signal) for kicks.
    /// `Ok(None)`: none is free.
    pub(crate) fn claim(want: Option<i32>) -> Result<Option<i32>, super::Refused> {
        let _guard = CLAIM
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (lo, hi) = range();
        let free_or_ours = |s: c_int| match handler_of(s) {
            Some((h, _)) if h == ours() => Some(true),
            Some((SIG_DFL, f)) if f & SA_SIGINFO == 0 => Some(false),
            _ => None,
        };
        if let Some(s) = want {
            if s < lo {
                return Err(super::Refused::TooSmall(lo));
            }
            if s > hi {
                return Err(super::Refused::TooLarge(hi));
            }
            return match free_or_ours(s) {
                Some(true) => Ok(Some(s)),
                Some(false) if install(s) => Ok(Some(s)),
                _ => Err(super::Refused::InUse),
            };
        }
        // A signal net-io already holds first, then the highest free one: low
        // realtime signals are the ones programs and libraries pick first.
        if let Some(s) = (lo..=hi).rev().find(|&s| free_or_ours(s) == Some(true)) {
            return Ok(Some(s));
        }
        for s in (lo..=hi).rev() {
            if free_or_ours(s) == Some(false) && install(s) {
                return Ok(Some(s));
            }
        }
        Ok(None)
    }

    /// The declarations here against the community bindings.
    #[cfg(test)]
    mod layout {
        use std::mem::{offset_of, size_of};

        #[test]
        fn test_kick_declarations_match_libc() {
            assert_eq!(size_of::<super::SigAction>(), size_of::<libc::sigaction>());
            assert_eq!(
                offset_of!(super::SigAction, mask),
                offset_of!(libc::sigaction, sa_mask)
            );
            assert_eq!(
                offset_of!(super::SigAction, flags),
                offset_of!(libc::sigaction, sa_flags)
            );
            assert_eq!(size_of::<[u64; 16]>(), size_of::<libc::sigset_t>());
            // glibc types the request `c_ulong` and musl `c_int`; the value is what
            // reaches the system call.
            #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
            let fionbio = libc::FIONBIO as u64;
            assert_eq!(super::FIONBIO, fionbio);
            assert_eq!(super::SA_RESTART, libc::SA_RESTART);
            assert_eq!(super::SA_SIGINFO, libc::SA_SIGINFO);
            assert_eq!(super::range(), (libc::SIGRTMIN(), libc::SIGRTMAX()));
        }
    }
}

/// Elsewhere there are no kicks: claims find no signal.
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    not(net_io_loom)
)))]
pub(crate) mod os {
    /// Never used: no kick is ever enabled here.
    pub(crate) struct Os;

    impl super::KickOs for Os {
        fn set_nonblocking(&self, _: i32, _: bool) {}
        fn signal(&self, _: usize, _: i32) {}
    }

    pub(crate) fn fd_of(_: super::super::Sock<'_>) -> i32 {
        -1
    }

    pub(crate) fn this_thread() -> usize {
        0
    }

    pub(crate) fn unblock(_: i32) {}

    #[allow(clippy::unnecessary_wraps)]
    pub(crate) fn claim(_: Option<i32>) -> Result<Option<i32>, super::Refused> {
        Ok(None)
    }
}

#[cfg(all(test, not(net_io_loom)))]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Rec(Mutex<Vec<String>>);

    impl KickOs for Rec {
        fn set_nonblocking(&self, fd: i32, on: bool) {
            self.0.lock().unwrap().push(format!("nb {fd} {on}"));
        }
        fn signal(&self, thread: usize, signo: i32) {
            self.0.lock().unwrap().push(format!("sig {thread} {signo}"));
        }
    }

    fn kick() -> Kick {
        let k = Kick::new();
        k.enable(40);
        k.set_thread(7);
        k
    }

    #[test]
    fn test_a_wake_before_arming_is_reported_by_the_arming() {
        let (k, os) = (kick(), Rec::default());
        k.wake(&os);
        assert!(!k.arm(3, &os), "the wake is reported");
        assert!(k.arm(3, &os), "and only once");
        assert!(!k.disarm(&os));
        assert!(os.0.lock().unwrap().is_empty(), "no system call");
    }

    #[test]
    fn test_a_wake_while_armed_kicks_once() {
        let (k, os) = (kick(), Rec::default());
        assert!(k.arm(3, &os));
        k.wake(&os);
        k.wake(&os);
        assert!(k.disarm(&os));
        k.handled();
        assert_eq!(
            *os.0.lock().unwrap(),
            ["nb 3 true", "sig 7 40", "nb 3 false"]
        );
        assert!(k.arm(3, &os), "both wakes were handled");
        assert!(!k.disarm(&os));
    }

    #[test]
    fn test_a_wake_after_disarming_waits_for_the_next_arming() {
        let (k, os) = (kick(), Rec::default());
        assert!(k.arm(3, &os));
        assert!(!k.disarm(&os));
        k.wake(&os);
        assert!(os.0.lock().unwrap().is_empty());
        assert!(!k.arm(4, &os));
    }
}

/// The protocol under loom: whatever the interleaving, a wake is either seen by
/// the arming or ends the receive, and the socket is blocking again afterwards.
#[cfg(all(test, net_io_loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicBool, AtomicUsize as Count};

    /// The socket and the thread, as the kick sees them.
    #[derive(Default)]
    struct Model {
        nonblocking: AtomicBool,
        /// A signal is pending on the worker or interrupted it.
        signalled: AtomicBool,
        /// Signals sent.
        signals: Count,
    }

    impl KickOs for Model {
        fn set_nonblocking(&self, _: i32, on: bool) {
            self.nonblocking.store(on, Ordering::SeqCst);
        }
        fn signal(&self, _: usize, _: i32) {
            self.signals.fetch_add(1, Ordering::SeqCst);
            self.signalled.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn loom_no_lost_wake() {
        loom::model(|| {
            let k = Arc::new(Kick::new());
            k.enable(40);
            k.set_thread(1);
            let os = Arc::new(Model::default());
            let (k2, os2) = (k.clone(), os.clone());
            let waker = loom::thread::spawn(move || k2.wake(&*os2));
            if k.arm(3, &*os) {
                // Entering the receive. It would block for good only if the signal
                // already came and went (nothing left to interrupt it) while the
                // socket is still blocking. A signal that comes later interrupts it.
                let signalled_before = os.signalled.load(Ordering::SeqCst);
                let nonblocking = os.nonblocking.load(Ordering::SeqCst);
                assert!(
                    !signalled_before || nonblocking,
                    "a receive entered blocking after the kick's signal"
                );
                waker.join().unwrap();
                // Armed and then woken: the waker saw `ARMED` and kicked.
                assert!(k.disarm(&*os), "armed through a wake, not kicked");
                assert!(os.signalled.load(Ordering::SeqCst));
            } else {
                waker.join().unwrap();
            }
            assert!(!os.nonblocking.load(Ordering::SeqCst), "left non-blocking");
        });
    }

    #[test]
    fn loom_wake_after_disarm_reaches_the_next_arming() {
        loom::model(|| {
            let k = Arc::new(Kick::new());
            k.enable(40);
            k.set_thread(1);
            let os = Arc::new(Model::default());
            let (k2, os2) = (k.clone(), os.clone());
            let waker = loom::thread::spawn(move || k2.wake(&*os2));
            let mut heard = !k.arm(3, &*os);
            if !heard {
                heard = k.disarm(&*os);
                if heard {
                    k.handled();
                }
            }
            waker.join().unwrap();
            if !heard {
                heard = !k.arm(3, &*os);
            }
            assert!(heard, "the wake was lost");
            assert!(!os.nonblocking.load(Ordering::SeqCst), "left non-blocking");
        });
    }

    #[test]
    fn loom_two_wakers_kick_one_arming_once() {
        loom::model(|| {
            let k = Arc::new(Kick::new());
            k.enable(40);
            k.set_thread(1);
            let os = Arc::new(Model::default());
            let wakers: Vec<_> = (0..2)
                .map(|_| {
                    let (k2, os2) = (k.clone(), os.clone());
                    loom::thread::spawn(move || k2.wake(&*os2))
                })
                .collect();
            let armed = k.arm(3, &*os);
            for w in wakers {
                w.join().unwrap();
            }
            if armed {
                assert!(k.disarm(&*os), "armed through two wakes, not kicked");
                k.handled();
            }
            assert!(os.signals.load(Ordering::SeqCst) <= 1, "kicked twice");
            assert!(!os.nonblocking.load(Ordering::SeqCst), "left non-blocking");
            // Both wakes are accounted for: the next arming hears none or one, then none.
            if !k.arm(3, &*os) {
                assert!(k.arm(3, &*os), "a wake reported twice");
            }
            assert!(!k.disarm(&*os));
        });
    }
}
