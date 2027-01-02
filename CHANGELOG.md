<h1 align="center">
    <img width="90px" height="auto" src="https://raw.githubusercontent.com/jamesgober/jamesgober/main/media/icons/hexagon-3.svg" alt="Triple Hexagon">
    <br><b>CHANGELOG</b>
</h1>
<p>
  All notable changes to <code>net-io</code> will be documented in this file. The format is based on <a href="https://keepachangelog.com/en/1.1.0/">Keep a Changelog</a>,
  and this project adheres to <a href="https://semver.org/spec/v2.0.0.html/">Semantic Versioning</a>.
</p>

---

## [Unreleased]

## [0.8.21] - 2027-01-02

A connection's own read and write timeouts, and a wait for a reply with a limit of its own.

### Added

- `SessionContext::set_read_timeout` and `set_write_timeout`: this connection's read and write timeouts from now on, as `set_idle_timeout` does for the idle timeout. A proxy gives its upstream longer gaps without loosening its clients' timeouts.
- `SessionContext::await_reply(within)`: after writing a request, wait for the reply to begin under `within` alone, with no idle timeout, no read timeout and no inbound minimum rate until the first byte. The exchange deadline still runs; the first byte ends the wait; calling it again starts a new wait (after an interim answer); output still queued keeps its write timeout; a FIN or a reset reaches the session at once. A drain does not count a waiting connection as idle.
- `TimeoutKind::Reply` and `CloseReason::ReplyTimeout`, for a reply that did not begin in time.

### Changed

- The reactor keeps 8 bytes less per connection (944 bytes on Windows): a connection's own timeouts are allocated only when its session sets one.

## [0.8.20] - 2027-01-01

A stalled worker could close healthy connections; fixed.

### Fixed

- A stalled worker could close healthy connections: a reactor worker held up past a connection's timeout (by a session that blocked it, or by a busy host) closed the connections whose request, FIN, or room to send arrived meanwhile, as if they had been idle. It now takes what is already waiting before it judges a deadline. A blocking reader that ran late did the same to bytes and an end of stream already waiting for it. The exchange and handshake deadlines stay absolute: a stall longer than those still ends the connection.

## [0.8.19] - 2027-01-01

### Fixed

- Windows: completion ports are made with no reachable limit on running threads, where the limit was 1. Windows counts a thread as running on the port it last took a packet from until it blocks, and at the limit keeps packets from other waiting threads, so a reactor driver moved to another thread while the last one went on computing could wait for as long as that thread ran (D-257).

## [0.8.18] - 2027-01-01

Dialed connections: a server opens outgoing TCP connections on its own event
loop, with the caller's session, under its limits, gate, timers, drain and kill.
Additive: every 0.8 program builds and behaves as before.

### Added

- `ServerHandle::dial(spec, session)` and `SessionContext::dial(spec, session)`, with `DialSpec::tcp(addr)` and its `worker`, `timeout` (default 10 s) and `idle`. The connect runs on a reactor worker, bounded by the worker's timer; `on_open` runs when it connects, and only `on_close(DialFailed(class))` when it does not. A session dials onto its own worker by default (D-256).
- `Limits::max_dialed` and its getter: dialed connections have a cap of their own, 0 until set, counted in the descriptor check.
- `CloseReason::DialFailed(OsErrorClass)`, `RefusalCause::DialCap(max)`, `Event::DialFailed { id, class, code }` (the raw OS error), `Stats::dialed` and `Stats::dial_failed`.

### Changed

- `Stats::open` and a drain count dialed connections.
- `CloseReason` is 12 bytes, 8 before: two variants now carry an `OsErrorClass`.

## [0.8.17] - 2027-01-01

### Added

- `AdoptSpec::worker(WorkerId)`: an adopted connection runs on the named reactor worker instead of the least-loaded one. A session that opens a connection and adopts it with its own `cx.worker()` keeps both ends on one thread. A worker the server lacks, one that does not serve the listener, or any worker on the blocking pool is refused with `InvalidConfig { field: "worker" }`; a full inbox refuses with `Busy` and never sends the connection to another worker (D-254).
- `ServerHandle::adopt`: `Server::adopt` for whoever holds a handle, a session among them.

### Changed

- On the reactor, `Completer::post` and `adopt` made on the target worker's own thread wake nothing: the worker takes the post or the connection before it next waits. Other threads still wake the worker once per burst.

## [0.8.16] - 2027-01-01

A Unix socket as an upstream: a connect with the caller's timeout and limits,
`probe`, and the standard stream after a peer check. Additive: every 0.8 program
builds and behaves as before.

### Added

- `UnixConnection::connect_with` and `UnixConnectOptions`: the connect waits at
  most the caller's timeout for a listener whose backlog is full (10 s before),
  and the connection has the caller's limits. Windows takes no send timeout on a
  connect and does not use it.
- `UnixConnection::probe`, as `TcpConnection::probe`: `Open`, `Readable`, or
  `PeerClosed`, without reading.
- `UnixConnection::into_std_if` (Unix): gives the socket up as a blocking
  `std::os::unix::net::UnixStream` once the caller's check accepts the peer's
  credentials; there is no way to the stream without that check. Nothing is
  written, shut down, or read on the way out, and a kill handle taken earlier
  does nothing to the stream. A refusal, a kill, or bytes already read ahead
  give the connection back in `IntoStdFailed`.

## [0.8.15] - 2027-01-01

`Step::Yield`: a session can give a reactor worker back between turns. Additive:
every 0.8 program builds and behaves as before.

### Added

- `Step::Yield`: flushes like `Write`, then `on_writable` runs at the worker's next
  pass instead of at once. A pass resumes each yielding connection at most once,
  oldest first, and the worker looks at the OS, its timers, kills, and posts
  between passes, so one connection streaming many small pieces no longer holds a
  reactor worker for the whole body. On the blocking driver `on_writable` runs at
  once, after a kill check and the exchange deadline. A session that returns it
  needs net-io 0.8.15 or later.
- Each turn of a yield chain counts as progress for the write timeout, which only
  runs while a flush waits for the peer: a busy chain is never closed by it, a
  peer that stops reading still is. The exchange deadline ends a chain.

### Fixed

- The docs of `Session::on_peer_closed_while_parked` said a reset during a park
  closes with `CloseReason::Io`; it closes with `CloseReason::PeerReset`, as the
  0.8.14 notes say.

## [0.8.14] - 2027-01-01

A parked connection hears its peer's FIN and a reset, and still reads nothing.
Additive: every 0.8 program builds and behaves as before unless it overrides the
new hook.

### Added

- `Session::on_peer_closed_while_parked` and `ParkedFin`: called once when the
  peer sends FIN during a `Step::Park`. `ParkedFin::KeepParking` (default) goes
  on with the park, so a half-closed client still gets its answer;
  `ParkedFin::Next(step)` runs that step. Nothing is read: the next `Read`
  delivers what the peer sent before its FIN, then the end of stream and
  `on_peer_closed`.

### Changed

- A reset during a park closes the connection with `PeerReset` at once, not at
  the park deadline.
- During a park the socket is watched for a FIN or a reset only: bytes the peer
  sends stay in the kernel, as before. On the Windows reactor and on the
  blocking driver off Linux, a FIN or reset that comes with or after such bytes
  is seen when the connection reads again.
- Blocking driver: a park waits in `poll` on the socket and the worker's wake
  channel instead of parking the thread.

## [0.8.13] - 2026-12-31

On Linux the blocking driver now installs a signal handler by default, on the
highest realtime signal that has no handler. A program that uses that signal
itself should turn this off with `ServerBuilder::wake_signal(WakeSignal::Off)`
or give net-io another one with `WakeSignal::Number(n)`.

The blocking driver on Linux no longer waits before each receive between
requests. Additive: every 0.8 program builds unchanged.

### Changed

- Blocking driver, Linux (x86_64, aarch64): a worker waiting for the next
  request, or one another thread may post to, receives at once instead of
  calling `poll` first. A wake (a post, a drain, `wake_all`) that finds it
  inside the receive ends it with a realtime signal sent to that thread. One
  system call less per request: 2.02 against 3.00, and about 2.3 us less CPU
  per request at 64 connections in serve-net's harness.
- net-io installs a handler that does nothing, with `SA_RESTART`, on the
  highest realtime signal that has no handler, once per process. It never
  replaces a handler. The reactor, other systems, and a process with no free
  realtime signal keep the `poll`.

### Added

- `ServerBuilder::wake_signal(WakeSignal)`: `Auto` (default), `Number(n)` for
  a realtime signal the program leaves to net-io, or `Off` for the `poll`.
- `Server::wake_signal` and `ServerHandle::wake_signal`: the signal in use,
  or `None`.
- `ConfigReason::InUse`: a named signal already has another handler.

## [0.8.12] - 2026-12-10

Posts on the blocking driver are no longer lost, and `Completer::post` says
what a caller can rely on. No API change.

### Fixed

- Blocking driver: a second post to a worker before it took the first broke
  that worker's completion queue (it held one slot, and the ring needs two),
  so every later post on it returned `Ok` and never arrived. The queue now has
  at least two slots, and the blocking default `completion_queue` is 2.
- Blocking driver: a post queued behind one just delivered waited for the
  next post or the next input. It now reaches the session before the
  connection waits for input again.

### Changed

- `Completer::post` documents delivery: after the last post that returned
  `Ok`, `on_wake` runs at least once more unless the connection closes, the
  last call carries the last post, calls keep posting order, and earlier
  posts may be merged into a later one (the reactor keeps one waiting post per
  connection).
- `LimitsBuilder::completion_queue` rounds up to at least 2.

## [0.8.11] - 2026-12-10

A failed build gives back the sockets it was given. Additive: every 0.8
program builds unchanged.

### Added

- `ServerBuilder::build_or_give_back` and `BuildFailed`: a build that fails
  gives back the sockets given with `ListenerSpec::adopt`, still open and
  listening, so a restart that fails can try again with the sockets systemd or
  the old server passed down. `build` is unchanged.

## [0.8.10] - 2026-12-09

Two fixes for TLS on the reactor. No API change.

### Fixed

- Reactor, TLS: a record that arrived while the connection's own records were
  out with a send could close the connection as `TlsFailed`. An engine that
  wants room for output before it reads a record found none, because the
  records buffer was with the send. The record now waits for the send to
  complete. Full-duplex traffic reached it: a server pushing while its client
  kept sending.
- Reactor: input that is already buffered (decrypted TLS records, or bytes read
  past a PROXY header) is handed to the session in a loop. It took one level of
  the worker's stack per record before, so a read that held thousands of small
  records could run the stack out.

Security advisory: [GHSA-8jc9-mhxg-3jq9](https://github.com/jamesgober/net-io/security/advisories/GHSA-8jc9-mhxg-3jq9) (the stack overflow fixed above).

## [0.8.9] - 2026-12-09

Wakes on Windows that hold no port. No API change.

### Fixed

- Windows: a server could fail to start with `DriverSetup { source: WSAENOBUFS }`
  when the process had just made thousands of short loopback connections.
  Every wake channel held a loopback UDP port: 257 for a default blocking
  server. A wake is now an AF_UNIX connection from the process to itself, which
  holds no port; the UDP pair is the fallback where AF_UNIX fails (before
  Windows 10 1803).
- The reactor no longer builds a wake for each worker, which it never used; a
  listener its workers accept on keeps one wake instead of one per worker.
- A listener's wake that fails to build is reported with the driver that runs
  it, not always the blocking pool.

## [0.8.8] - 2026-12-07

Returning the allocator's free memory. Additive: every 0.8 program builds
unchanged.

### Added

- `release_free_memory()`: on Linux with glibc, `malloc_trim(0)`, which gives
  the arenas' free memory back to the system; `true` when it released any. On
  musl, macOS, FreeBSD, and Windows a no-op that returns `false`. For an idle
  tick, not a hot path: it locks each arena in turn.

## [0.8.7] - 2026-12-01

The send allowance per path, for QUIC. Additive: every 0.8 program builds
unchanged.

### Added

- `UdpOptions::amplification_per_path`: count the send allowance of an
  unverified peer per address and port, as QUIC does (RFC 9000 section 8),
  instead of per address. Off by default. All ports of one address together
  are still sent at most the factor times what they sent.

## [0.8.6] - 2026-12-01

Packet info on Windows, and replies from a chosen local address. Additive:
every 0.8 program builds unchanged.

### Added

- `UdpSocket::send_to_from` and `UdpSocket::send_to_segments_from`: send
  from a chosen local address, so a socket bound to a wildcard answers from
  the address it was asked on (`IP_PKTINFO`, `IP_SENDSRCADDR` on FreeBSD,
  `IPV6_PKTINFO`). A source of the other family, or an unspecified one, is
  refused with `InvalidConfig` before anything is sent. An address the host
  does not own is refused with `Os` on every system: macOS does not check an
  IPv4 source itself, so the socket checks it there.
- `UdpOptions::packet_info` on Windows (`IP_PKTINFO` and `IPV6_PKTINFO`
  through `WSARecvMsg`). `bind_with` no longer refuses it there.
- On a dual-stack socket, packet info asks for IPv4 datagrams' destination
  too.

### Changed

- The destination that packet info reports is normalized, as the source
  already was: an IPv4 datagram on a dual-stack socket reports its IPv4
  address, not the IPv4-mapped form.

## [0.8.5] - 2026-12-01

Segmentation and receive offload for UDP. Additive: every 0.8 program
builds unchanged.

### Added

- `UdpSocket::send_to_segments` and `UdpSocket::send_to_segments_ecn`: send
  one buffer as datagrams of a given size, the last possibly shorter, and
  return how many went. One system call with segmentation offload
  (`UDP_SEGMENT` on Linux 4.18, `UDP_SEND_MSG_SIZE` on Windows); elsewhere,
  or where the device refuses it, the datagrams go one by one (one
  `sendmmsg` on Linux). Each datagram passes the amplification guard. At most
  `UdpSocket::SEGMENTS_MAX` (64) datagrams and
  `UdpSocket::SEGMENT_BYTES_MAX` (65,507) bytes a call.
- `UdpOptions::gro`: take runs of datagrams the system coalesced on receive
  (`UDP_GRO` on Linux 5.0, `UDP_RECV_MAX_COALESCED_SIZE` on Windows). Off by
  default.
- `UdpSocket::recv_segments` and `Segments`: receive one run, several
  datagrams of one source with receive offload, else one, each charged to
  the budgets on its own. `Segments::datagrams` walks them. A run cut by a
  short buffer keeps its whole datagrams and reports `truncated`.
- A server's UDP listener takes `UdpOptions::gro`; its session still gets
  each datagram on its own.

### Changed

- On a socket bound with `UdpOptions::gro`, the other receive calls fail
  with `InvalidConfig`: a run in their buffer would read as one datagram.

## [0.8.4] - 2026-11-29

ECN for UDP, both ways, on every platform. Additive: every 0.8 program
builds unchanged.

### Added

- `Ecn`, the two-bit ECN field (RFC 3168): `NotEct`, `Ect1`, `Ect0`, `Ce`.
- `UdpOptions::ecn`: read the ECN field of each datagram received
  (`IP_RECVTOS` and `IPV6_RECVTCLASS`; `IP_RECVECN` and `IPV6_RECVECN` on
  Windows). Off by default.
- `UdpSocket::recv_from_ecn` and `UdpSocket::recv_batch_ecn` report the
  field beside each datagram; `UdpSocket::send_to_ecn`, `UdpSocket::send_ecn`
  and `UdpSocket::send_batch_ecn` set it on each datagram sent. On Linux a
  batch stays one `recvmmsg` or `sendmmsg`. Windows receives through
  `WSARecvMsg` and sends through `WSASendMsg`.
- The send calls refuse `Ecn::Ce` with `InvalidConfig` on every system:
  only a congested router sets it, and Windows refuses it itself.

### Fixed

- `UdpSocket::recv_batch` on Linux now reports each datagram's destination
  when the socket was bound with `UdpOptions::packet_info`, as it already
  did on the other systems.

## [0.8.3] - 2026-11-29

Two UDP options a QUIC server needs. Additive: every 0.8 program builds
unchanged.

### Added

- `UdpOptions::send_buffer` and `UdpOptions::receive_buffer`
  (`SO_SNDBUF`, `SO_RCVBUF`), and `UdpSocket::send_buffer` and
  `UdpSocket::receive_buffer` to read what the system gave. A server
  taking bursts from many peers needs several MiB of receive buffer, or
  the kernel drops datagrams before they are read. Where the system
  refuses a size over its limit rather than capping it (FreeBSD and
  macOS, above `kern.ipc.maxsockbuf`), the largest size it takes is set
  instead, so the bind does not fail over a size.
- `UdpOptions::dont_fragment`: the don't-fragment bit on every datagram,
  so a datagram too large for the path is dropped rather than split, as
  QUIC requires (RFC 9000 section 14). On Linux it is `IP_PMTUDISC_PROBE`,
  which also ignores the kernel's cached path MTU, so a forged ICMP
  message cannot shrink what is sent; `IP_DONTFRAG` on macOS and FreeBSD,
  `IP_DONTFRAGMENT` and `IPV6_DONTFRAG` on Windows. Off by default.

## [0.8.2] - 2026-11-20

Three fixes for UDP sockets on the reactor driver, and for building with
`reactor` alone. No API change.

### Fixed

- On Windows, `Driver::register` refused every UDP socket: it asked whether
  the socket was listening before asking its type, and Windows answers that
  question with an error for a datagram socket. The type is checked first now,
  on every platform.
- On Linux, macOS and FreeBSD, a `Receive` that read less than its buffer
  marked the socket as empty. For a UDP socket that is not true (each read
  returns one datagram), so a second datagram already waiting was never
  delivered. On a socket that is not a stream, only `WouldBlock` marks it
  empty now. Streams keep the short-read rule, which is exact for them, so
  TCP costs nothing more; `Driver::register` reads the socket's type once.
- `default-features = false, features = ["reactor"]` did not compile without
  `proxy`. CI now builds and lints every feature on its own.

## [0.8.1] - 2026-11-18

A fix to `close_door`. No API change.

### Fixed

- `close_door` could return while an accept was already under way, and that
  accept could still admit one more connection after the door was closed. It now
  waits for any admission in progress to finish, so when it returns no connection
  is admitted until the next `open_door`. A connection whose accept had begun is
  served, not reset. Called from a gate's `admit` on the thread of an admission,
  it closes the door without waiting. The same fix is in 0.7.3.

## [0.8.0] - 2026-11-18

What the first consumers asked for: a close that delivers the last bytes before it
ends a connection, a drain that tells a session first, workers kept for a
listener, and a faster TLS path on the reactor, with a set of lower-severity fixes.
Every 0.7 program builds unchanged; a UDP server above 100,000 datagrams a second
must raise its global budget.

### Added

- Flush-then-close: after a denial whose bytes went out, the connection
  stops reading, sends what is queued, sends FIN, and discards input until the
  peer's EOF or `Limits::denial_linger` (default 100 ms; zero keeps the immediate
  reset), in any phase, including before the session has seen input.
  `Limits::denial_linger_max` caps how many connections linger at once (default a
  sixteenth of `max_connections`); past it a denial resets as before.
  On Windows this stops the formatted denial being lost to an abortive close.
- `ServerHandle::close_after_flush(id, reason, within)`: a soft kill. The session's
  queued output goes out within the bound, then the connection closes the same
  way. A later `kill` upgrades it to a reset.
- `Session::on_drain(cx) -> Step`: called once when a drain reaches a
  connection between exchanges. The default, `Close`, keeps the old behaviour; any
  other step keeps the connection until the session closes it or the drain
  deadline passes.
- `ListenerSpec::workers(n)`: on the reactor a listener gets workers of its
  own, so an admin listener keeps answering while the shared workers are busy.
- `Limits::first_request_grace` (default 1 s): a drain does not close a
  connection that was just accepted and has sent nothing yet, so a client that
  connected as the drain began still gets its first request answered.
- `UdpOptions::source_prefix(PrefixPolicy)` and `UdpOptions::new_source_burst(n)`:
  how UDP sources are grouped for their budgets, and how many datagrams
  a new source may send at once. `UdpBudget::GLOBAL_DEFAULT` names the default
  socket-wide budget.
- `Stats::workers_lost` and `Stats::workers_detached`.
- `NoGate` implements `Gate`.

### Changed

- A connection whose session wrote while it was idle (a reply in `on_open`, a push
  between exchanges) now lingers on a graceful close instead of closing at once,
  so a request already crossing the reply no longer turns the close into a reset
  that discards the reply. A reply to a request is not counted, even when
  the session set `Idle` before writing it: a connection that answered its
  exchange still closes at once.
- TLS on the reactor: the records a TLS engine writes as its handshake ends
  (session tickets) leave with the session's first reply, and a reply before
  `Step::Close` carries `close_notify` in the same send. A full exchange with a
  closing reply goes from 4 sends to 2. Held records go out at once whenever a
  turn ends without a reply.
- Per-worker listeners on the reactor: each worker accepts on its own
  socket in its own event loop, with no accept thread and no wake between threads
  for each connection. The gate's `admit` for these listeners runs on the worker.
  `remove_listener` still returns only once the group's sockets are closed.
- A graceful close on the reactor that needs no linger no longer calls `shutdown`
  before `close`: the close sends the FIN itself, one system call fewer.
- A drain, a shutdown, and `remove_listener` return at most about 2 s after their
  deadline, even when a blocking handler never returns after its kill; the stop
  then waits up to 2 s for its worker threads and leaves the rest running,
  detached, counted in `Stats::workers_detached`. A detached thread keeps
  its socket until its handler returns. A gate's `admit` must still return
  promptly, since accept threads are joined without a bound.
- A server builds without `.gate(..)`: `NoGate`, the builder's default, admits
  every connection, as `AllowAll` does.
- UDP budgets: a source is a prefix (`UdpOptions::source_prefix`, IPv4
  /32 and IPv6 /64 by default), so one IPv6 host no longer gets a budget per
  address; a source new to the table starts with a burst of 16
  (`new_source_burst`) that fills to the full burst at the budget's rate; and
  every socket now has a global budget by default (`UdpBudget::GLOBAL_DEFAULT`:
  100,000 datagrams/s, 150 MB/s, bursts of 10,000). A server that expects more
  than that must raise it with `UdpOptions::global_budget`. The source table
  costs about 200 bytes per source, 12.5 MiB full (about 130 and 8.5 MiB before).

### Fixed

- A refusal now shows in `Stats` by the time the client sees it; it was counted
  just after the socket closed.
- On the blocking driver, a drain whose deadline ended a graceful close's linger
  reported the close as `Killed(KillReason(0))`; it now keeps the close's own
  reason, as the reactor does, and the drain report counts it graceful.
- A reactor worker whose loop ended on a panic or a failed wait kept receiving
  its share of new connections, which nobody served, and `drain`,
  `shutdown`, and the server's drop waited for them for ever. Such a worker is now
  marked dead: it takes no more connections, what waited for it is closed, its
  own listening socket of a per-worker group goes to the next live worker, and
  `Stats::workers_lost` counts it; with no live worker left, new connections are
  refused as `Busy`.
- A connection dropped by an unwinding panic left its kill slot active, so a
  `KillHandle` used later could shut down whatever socket then held the same
  number. The slot now ends with the connection.
- With `buffer_budget` unset, a reactor server with more than 512 workers was
  refused as if it had the blocking pool's 64 MiB default; `build` and
  `add_listener` now check the budget against the resolved driver's defaults.
- Linux: a file send (`sendfile`) to a peer that had reset raised SIGPIPE, which
  ended a process that keeps the default disposition. SIGPIPE is now blocked on
  the thread for the call.
- `Operation::SendFile` with `len` 0 sent the rest of the file on Windows, macOS,
  and FreeBSD; it now completes as `Ok(0)` with no system call on every platform.
- Linux: `recv_file` could lose bytes when the file failed after they had left
  the socket, and place later bytes at the wrong offset. A file write failure is
  now reported as `Os { op: "write" }` and closes the connection.
- Unix: a signal during a blocking connect reported a failure; the connect now
  goes on within its timeout.
- A systemd take that failed part way left the descriptors it had not reached
  open; it now closes every descriptor of its plan.
- UDP receives: a non-blocking receive returned only when it found a
  datagram within budget, so a flood of dropped datagrams held it; it now reports
  nothing ready after 64 drops. Host and network unreachable, and on Unix
  `EHOSTDOWN`, `ENONET`, `ENOPROTOOPT`, `EPROTO`, and `EMSGSIZE`, and on Windows
  `WSAENETRESET`, are counted and skipped like a refused port instead of ending a
  receive loop. `SIO_UDP_NETRESET` is switched off on Windows. `recv_batch` off
  Linux leaves the socket in the mode it found it in.
- A PROXY v2 LOCAL header with a family other than UNSPEC, or with a short
  address block, was refused; LOCAL now ignores its address block whatever the
  family, as the specification says.
- Windows hand-off: once an adopted socket was closed and Windows reused its
  handle value, a later hand-off naming that value was refused and its socket
  leaked. The claim on a received socket is now its inherit flag.
- Windows: `ListenOptions::reuse_address(true)` set `SO_REUSEADDR`, which lets
  another local socket bind over a live listener. It is now ignored, and
  listeners stay `SO_EXCLUSIVEADDRUSE`.
- Windows: a graceful named-pipe close to a client that never reads held the
  closing thread for a second each time. The closes of one thread now wait at
  most one second in all, which comes back at 100 ms a second.

## [0.7.2] - 2026-11-11

A security release. It fixes the defects below in 0.7.1, and 0.6.3 carries the
same fixes for the 0.6 line. Upgrade, especially on Windows with named pipes or listener hand-off, and
with TLS on the reactor. No API change.

### Security

- Windows, reactor driver: a named-pipe connection whose gate denied a write could
  corrupt the worker's memory and end the process. Pipe IO outside the driver no
  longer reports to the worker's completion port, and the port ignores any
  completion it did not start.
- Windows listener hand-off (`receive_shared`): a forged message could make the
  receiving process take over, or close, one of its own sockets. A socket that is
  not a fresh duplicate is now refused and left alone, and the sender must run as
  the same user and have started before the pipe connected.
- Windows named pipes: a name with `/` or `..` could open a file or a network path
  instead of a pipe. Names with `\` or `/`, the names `.` and `..`, and names over
  247 characters are refused with `InvalidConfig`. A name with `/` used to
  mean a nested pipe name; use another character.
- Reactor with TLS: connections that sent nothing held 128 KiB each of the shared
  buffer budget until their handshake deadline, so enough of them stalled every
  other connection, and the budget did not come back afterwards. A TLS connection
  now takes its buffers when its first bytes arrive, unfinished handshakes hold at
  most a quarter of the budget, and buffers a worker no longer needs go back to the
  budget.
- Unix sockets: binding in a directory other users can write to could change the
  mode or owner of a different file. Mode and owner are now set without going
  through a path another user can change, and a directory that every user can write
  to and that is not sticky is refused with
  `InvalidConfig { reason: ConfigReason::InsecureDirectory }`.

### Added

- `ConfigReason::InsecureDirectory`, `PoolStats::freed`.

## [0.7.1] - 2026-11-08

### Fixed

- On the reactor, an idle TLS connection kept its session's output, with up to
  four spare 16 KiB buffers from its last reply, charged to the shared buffer
  budget. Enough warm idle TLS connections spent the budget, and other
  connections' pushes then failed (`OutputFull`, `Limit(BufferBudget)`). The
  output and the session's input now go back as a plaintext connection's do
  (found by tls-net). Affects 0.7.0; on 0.6 such a connection held its
  128 KiB of TLS buffers as well.

## [0.7.0] - 2026-11-08

Hardening: every known defect of medium severity or above fixed, attack tests for every threat, continuous fuzzing, a
soak, and a database consumer's transport needs.

### Security

- A session that wrote more than one 16 KiB output buffer per flush spent the
  shared buffer budget within seconds, after which other connections stalled and
  the session spun its worker; any client asking for a large reply could cause it.
  Outputs reuse their pool's buffers now, and a push the spent budget refuses
  closes the connection with `Limit(BufferBudget)` (also in 0.6.1).
- On the reactor, bytes read with a PROXY header on a TLS listener reached the
  session as plaintext after the handshake. They go to the TLS engine now
  (also in 0.6.1).
- A gate denial on a TLS connection was written in the clear between records. It
  is an encrypted record now, sent once.
- A panic in a TLS engine or an event sink cost a worker its connections, their
  cap slots, and every later drain. Both run behind panic boundaries, and each
  worker has a last boundary that closes and accounts for what a panic left.
- Released buffers were wiped only up to their current length, so a consumed
  request or decrypted TLS plaintext could reach the next owner. The wipe covers
  everything the buffer held since its last wipe.
- TLS records with no plaintext, or records the engine sends on its own, could
  keep a connection past its idle deadline or its minimum rate, and a handshake
  flight drained a byte at a time held a pool worker past the handshake deadline.
- A listener's own `max_connections` replaced the server's cap; it is refused at
  build now (use `max_per_listener`).
- Windows: a pipe listener with no open instance claims its name again instead of
  joining a pipe another user created under it; clients can check who serves a
  pipe (`PipeConnection::server_pid`, `server_owner_sid`); hand-off refuses a
  socket the process already owns, closes every socket of a failed message, and
  makes received sockets non-inheritable; binding an AF_UNIX path no longer
  deletes a reparse point that is not a socket file.
- Unix: a cut `SCM_RIGHTS` message closes every descriptor it carried; FreeBSD
  sets close-on-exec atomically; systemd and FastCGI descriptors with
  close-on-exec set are not taken (an in-place re-exec).
- UDP: verification is per address and port and expires (`verification_lifetime`,
  60 s), in its own bounded table; a dropped datagram no longer keeps its source
  in the table.
- The public `Driver` holds each registered socket until `deregister`, so a
  dropped socket's number cannot be reused by a connection that then gets another
  connection's bytes.

### Added

- `Backoff`, `TcpConnection::connect_retry`, `probe` (`Health`), and `drain`
  (`Drained`): reconnecting with backoff and jitter, a health check that consumes
  nothing, and a client-side drain.
- `TcpConnection::recv_file`: receives into a file at an offset, by `splice` on
  Linux and by copying elsewhere, under the usual read limits.
- `PipeConnection::server_pid` and `server_owner_sid`.
- `UdpOptions::verification_lifetime`, `UdpOptions::verified_table`,
  `UdpSocket::forget_verified`, `UdpContext::forget_verified`.
- `SharedSocket`, the socket type `Driver::register` takes.
- `descriptor_limit()`: the soft descriptor limit, for placing a cap under it.
- `TlsInfo::with_peer_spki_sha256` and `peer_spki_sha256`: the SHA-256 of a
  verified client certificate's public key, which a TLS engine sets so a session
  can map a mutual-TLS peer to a principal.
- Fuzz targets `wheel`, `rate`, and `udp`, a nightly fuzz workflow, and `tests/soak.rs`.

### Changed

- The reactor sends at most 256 KiB of file between two looks at the OS, in
  256 KiB pieces, so a stream to a fast reader cannot hold off the worker's other
  connections.
- `Driver::register` takes a `SharedSocket`; `BorrowedSocket` is no longer public.
- Timeouts over a year and `max_connections` over 2^20 are refused at build;
  durations at call sites are held to a year.
- `Accepted` and `Admitted` come from the worker that takes the connection, so
  they always precede its `Closed`; one drain emits one `DrainFinished`.
- UDP verification expires and is per port: protocols call `mark_verified` on each
  proof. `amplification_window` is at most an hour.
- A sub-second `Linger::Timeout` rounds up to one second on every OS.

### Fixed

- `TcpConnection::connect_retry` gave up at once on two errors that pass: a
  reset during the connect (a server refusing at its cap) and, on Windows, every
  ephemeral port in use or in TIME_WAIT (10048, 10055); both are retried under
  the backoff now, and a reset during the connect reads as `ConnectionReset`.
  A `local_addr` this host does not have still ends it at once. Found by the 0.7
  soak's pooled client.
- A session that survived a timeout with part of a message held could panic a
  reactor worker (also in 0.6.1).
- The accept batch admitted connections after the door closed; a stop during a
  drain waited for the drain's deadline.
- On the reactor: a paused reader whose wait moved on never resumed; a failed OS
  wait abandoned every connection; a post could lose its wake; a flush behind the
  TLS engine's records lost its timer; a linger that began with a receive out
  never read; idle PROXY connections kept their handshake buffer.
- The minimum rate required nothing at low rates or with a window under twice its
  check interval (found by the new `rate` fuzz target).
- Smaller fixes: drains and sheds could hit a worker's next connection; a flood's
  coalesced tail waited for the next refusal; a persistent accept error spun the
  accept thread; an invalid lane reservation could be hidden by a later one; a
  pipe listener whose name was taken paused instead of failing.
- Windows: a process whose threads ended after using a `TcpConnection` could
  freeze entirely, every thread start and exit waiting: the thread's wake socket
  was closed by a thread-local destructor, under the loader lock. A thread's wake
  now goes to a list of spares for the next thread instead (also in 0.6.2).
- The reactor gave every short connection to its first worker: with all loads at
  0, the least-loaded choice always took worker 0. Ties now go round the workers.
- Windows: a backlog past 200 was silently cut to 200 pending connections, so a
  server whose accept thread fell behind dropped SYNs and clients waited about
  21 s to fail. It is asked for as `SOMAXCONN_HINT` now (also in 0.6.2).
- On the Linux pool a drain could close a handler in the middle of an exchange:
  it shut the read side of a connection whose next request had already arrived,
  and the rest of that request read as end of stream. A drain now leaves such a
  connection to answer first (also in 0.6.2).
- The Windows reactor held a graceful close to the full linger (2 s) when the
  peer reset after reading its reply, as a TLS client that skips `close_notify`
  does, so connections, buffers, and cap slots piled up under short connections.
  A reset now ends the linger (also in 0.6.2).
- A drain could still close a connection in the middle of an exchange when it
  landed just as the connection's request arrived: it is now the connection's
  own thread that decides, through its wake channel, on every system (the Linux
  pool waits before an idle-phase receive for this).
- A connection an accept thread was admitting as a drain began could be closed
  unread by the stop that followed (a reset after 0 bytes, seen in the Windows
  hand-off test). A drain now waits for admissions in progress.
- Idle TLS connections on the reactor kept two 64 KiB buffers each until they
  closed, so the default budget capped a server at about 4,096 TLS connections,
  and idle TLS peers could spend the budget every connection draws from. They
  give the buffers back while they wait, as plaintext connections do.
- Everything fixed in 0.6.1: posts reach connections waiting for input, an idle
  trim releases buffers with a receive out, a stop ends lingers, and a drain
  answers a request that already arrived.

---

## [0.6.2] - 2026-11-06

Fixes for Windows (a deadlock, a backlog cut to 200, and reset closes held for
the whole linger), for the reactor running every short connection on one
worker, and for a drain that could cut a request short on Linux. No API change.

### Fixed

- The Windows reactor held a graceful close to the full linger (2 s) when the
  peer reset after reading its reply, as a TLS client that skips `close_notify`
  does, so connections, buffers, and cap slots piled up under short
  connections. A reset now ends the linger.
- A drain could close a connection in the middle of an exchange: it shut the
  read side of a connection whose next request had already arrived (or arrived
  as the drain looked), and the rest of that request read as end of stream. The
  connection's own thread now decides, through its wake channel, on every
  system; the Linux pool waits before an idle-phase receive for this.
- A connection an accept thread was admitting as a drain began could be closed
  unread by the stop that followed (a reset after 0 bytes, seen in a Windows
  hand-off between two processes). A drain now waits for admissions in
  progress.
- Windows: a backlog past 200 was silently cut to 200 pending connections (the
  default 1,024 included), so a server whose accept thread fell behind on a busy
  host dropped SYNs and those clients waited about 21 s to fail (found by
  ws-net). It is asked for as `SOMAXCONN_HINT` now, up to 65,535, and
  `ListenerInfo::backlog` reports what Windows applies.

- The reactor gave every short connection to its first worker: with all loads at
  0, the least-loaded choice always took worker 0, so one core served a whole
  handshake or request-per-connection load (found by tls-net, at about half of
  the throughput the other workers could add). Ties now go round the workers.

- Windows: a process whose threads ended after using a `TcpConnection` could
  freeze entirely, every thread start and exit waiting. A thread's wake socket
  was closed by its thread-local destructor, which runs under the loader lock,
  and that deadlocked against a thread loading a Winsock extension (the IOCP
  driver and `TransmitFile` do). A thread's wake now goes to a list of spares
  for the next thread instead. Affects 0.3.0 to 0.6.1 on Windows; seen as the
  library tests hanging in about 1 run in 14.

---

## [0.6.1] - 2026-11-04

A patch for serve-net's requests 4 and 7 and three defects found while
hardening for 0.7. No API change.

### Security

- A session that wrote more than one 16 KiB output buffer per flush (a large
  reply, a stream, a WebSocket echo) charged the shared buffer budget anew on every
  flush: the output's spare buffers went to the worker's pool and were never taken
  back. With the default budget (512 MiB on the reactor) it ran out within seconds,
  after which other connections could get no buffer and stalled, and a session whose
  push then took nothing was called back at once for ever, spinning the worker. Any
  client that asks for a large reply could cause it. An output now reuses the pool's
  buffers before charging the budget, and a flush with nothing queued because the
  budget refused it closes that connection with `Limit(BufferBudget)`. Affects 0.6.0
  on both drivers (found by ws-net's soak).
- On the reactor, bytes that arrived with a PROXY header on a TLS listener reached
  the session as if they had been decrypted, once the handshake finished: a client
  (or anyone between it and a proxy in TCP mode) could put bytes in front of the
  real ClientHello and have them read as the TLS peer's. They now go to the TLS
  engine, which refuses them. A ClientHello sent in the same segment as the header
  no longer stalls the handshake. Affects 0.5.0 and 0.6.0 with sessions on the
  reactor behind PROXY with TLS; the blocking pool was not affected.
- A session that survived a read timeout while part of a message waited in its
  buffer could make a reactor worker panic, closing every connection on that worker
  without its closed event. The input now knows when a receive holds its buffer.

### Fixed

- A `Completer::post` now reaches a connection that waits for input, not only a
  parked one, on both drivers, so a WebSocket can be written to from another thread
  (serve-net request 7). A post that arrives while the session is busy is delivered
  at its next wait. On the blocking driver on Linux, a connection whose session took
  a completer waits with one `poll` before each receive so the post can wake it.
- A session step that ends in `Step::Read` while a receive is already out (a
  survived idle timeout, a wake) gives back its idle buffers, as a fresh wait does:
  a trimmed idle connection holds about 1.8 KB, not 4.9 KB (serve-net request 4).
- With an injected clock on the reactor, `Server::shutdown` waited for ever on a
  connection that had closed gracefully and was lingering: a stop or a deadline
  kill now ends a linger, as a single kill already did.
- An accept batch checks the door, a drain, a stop, and the control line before each
  accept, so no connection is admitted after the door closed (serve-net's drain race).
- A drain no longer closes a connection whose next request has already arrived: it
  is answered first, then closed (the drain race's second window).

---

## [0.6.0] - 2026-11-04

Optimisation: the P2 options, files and UDP batches on both drivers, the
competitor harness, and the benchmarks B-1 to B-14 with their numbers.

### Added

- Listener and socket options: `ListenOptions::defer_accept`, `fast_open`,
  `incoming_cpu`, and `user_timeout`. An option the OS lacks fails with
  `Unsupported`. Fast open is off by default: its first data can be replayed.
- `ListenOptions::per_worker` (Linux): one `SO_REUSEPORT` socket and accept
  thread per reactor worker, each feeding its own worker.
- Files: `TcpConnection::send_file` and `Output::push_file`, by `sendfile` on
  Unix and `TransmitFile` on the Windows reactor, reading in pieces where those
  do not apply. The gate checks every MiB. A file that ends early fails the
  connection with `FileTruncated` and the count sent.
- UDP: `recv_batch` and `send_batch` with `DatagramBuffer` and
  `OutgoingDatagram` (`recvmmsg` and `sendmmsg` on Linux), packet info on Unix
  (`UdpOptions::packet_info`), `join_multicast` with `MulticastInterface`, and
  `UdpSession`, `UdpContext`, `ListenerSpec::udp`, and
  `ServerBuilder::udp_sessions` for UDP on a server.
- Adaptive deadlines (`Pressure`): handshake and idle deadlines shrink as the
  server fills, with hysteresis.
- `Limits::lane_reserve`: slots kept for the lanes before a given lane.
- `ListenerSpec::lockdown_allowed`, `Placement` for worker pinning, and the
  PROXY encoders `encode_v1` and `encode_v2`.
- `compare/`: an unpublished harness that runs one load generator against
  `std`, `mio`, `tokio`, `monoio`, and both net-io drivers.
- `benches/lifecycle.rs`: PROXY parsing, post to wake, kill to reset, and drain.

### Changed

- The reactor reads the clock once per turn, not once per event.
- On kqueue the write filter exists only while a send or connect waits, so an
  ACK no longer wakes the loop: 3 system calls per round trip on macOS.
- Parsing a PROXY v1 line tries the other address family only to name an error:
  87 ns per header, from 345.

### Security

- The reactor did not apply the minimum transfer rate to a peer that sent more
  often than the check interval (1 s by default): each arrival moved the check
  later, so a client sending one byte every 40 ms after an opening burst kept its
  connection for as long as it kept sending (slowloris). The rate is now checked
  on every arrival and every send completion. The blocking pool was not affected.
  Affects 0.5.0 with the reactor, the default driver for sessions, and 0.5.0 is
  yanked from crates.io for this reason; lockfiles that already name it still
  build.

### Fixed

- `Server::drain` on the reactor could report a connection it killed at the
  deadline as neither killed nor graceful: the drain could finish between the
  connection's release and its count.
- A buffer moved into an `Output` with `push_buffer` was never handed back, so an
  echo that swapped its input allocated 16 KiB per round trip and ran at a
  fiftieth of the copying echo's rate. An output now keeps one spare and returns
  the rest to the pool when a send completes.

---

## [0.5.0] - 2026-11-02

Feature complete: the reactor on every platform, and Windows as a full peer of
Unix for local sockets and restarts.

### Added

- The reactor: one event loop per worker on epoll (Linux), kqueue (macOS,
  FreeBSD), and I/O completion ports (Windows). `DriverKind::Auto` now picks it
  for sessions; a `BlockingHandler` stays on the pool. Sessions, PROXY, TLS,
  drain, kill, control-line sheds, and `Completer` all run on it.
- The timing wheel: six levels, lazy extension, tickless, never early.
- `new_reactor_driver` and the public `Driver` interface (Tier 3, unstable until
  1.0): register, submit, wait, cancel, deregister, a waker, and operations that
  own their buffers until the completion hands them back.
- Windows named pipes: `PipeListener`, `PipeConnection`, `PipeOptions`,
  `PipeSecurity`, `ListenerSpec::pipe`, and `listen_local` / `connect_local` on
  Windows. Owner-only by default, remote clients always rejected, a name another
  process took is an error, and pipes have the limits, deadlines, kill handle,
  and gate of a socket on both drivers.
- AF_UNIX on Windows: `UnixListener`, `UnixConnection`, `ListenerSpec::unix`.
- The Windows hand-off: `share_listeners`, `SharedListeners`, `receive_shared`,
  with a nonce that makes each hand-off work once.
- Happy Eyeballs: `ConnectOptions::happy_eyeballs` and `attempt_delay`.
- FreeBSD, tested in a VM in CI.
- `docs/ARCHITECTURE.md`, and the examples `named_pipe` and `offload_completer`.

### Changed

- An idle reactor connection holds no buffer, in any phase: an empty input goes
  back to the pool. `Limits` and rate settings are shared between connections,
  and TLS state is boxed, so a connection's state is 848 bytes.
- An empty buffer budget pauses a reactor connection's reads instead of closing
  it: TCP pushes back on the peer, and the read deadline keeps running. Setting
  up a PROXY or TLS handshake on an empty budget still closes with
  `Limit(BufferBudget)`, since nothing has been accepted yet.
- `Operation::Close { abortive }` is honoured on every driver.
- A kill cancels overlapped IO on Windows.

### Fixed

- `descriptor_limit` no longer takes an unlimited macOS or FreeBSD descriptor limit
  for a number.

---

## [0.4.0] - 2026-10-29

Edges: everything around the TCP core that a real deployment meets. Behind a
proxy, on a Unix socket, over UDP, started by systemd or a FastCGI manager,
and restarted without closing the port.

### Added

- PROXY protocol v1 and v2: `ProxyParser` (sans-IO, strict grammar, every
  TLV, CRC32C), `ProxyHeader`, `ProxyAddress`, `Tlv`, `Tlvs`, `ProxySsl`.
  On a server, `ListenerSpec::proxy` reads the header under the handshake
  deadline from trusted proxies only (an untrusted peer is closed before any
  byte is read), sets `ConnectionInfo::real_peer` and `proxy`, moves the
  per-source slot to the real client, and asks the gate again
  (`Gate::readmit`). `ListenerSpec::trusted_proxies` per listener.
- The TLS seam on listeners: `ServerBuilder::tls` and `ListenerSpec::tls`.
  Reads return plaintext, every write is checked by the gate once, and a
  graceful close sends `close_notify`.
- Unix domain sockets: `UnixListener` (`bind`, `bind_with`, `bind_atomic`,
  `accept`, `accept_timeout`), `UnixConnection`, `LocalOptions` (mode 0600 by
  default, owner, group, `require_uid`), peer credentials, descriptor
  passing (`send_descriptors`, `recv_descriptors`, `Descriptors`),
  `listen_local` and `connect_local`, and `ListenerSpec::unix` on servers.
  The socket file gets its mode before it listens; a stale file is removed
  only when nothing listens on it; a listener removes only the file it
  created.
- UDP: `UdpSocket` with truncation detection, per-source and global budgets
  (`UdpBudget`), a bounded source table, and the no-amplification guard
  (`mark_verified`, `amplification_factor`, `amplification_window`),
  `Datagram`, `UdpOptions`, `UdpStats`.
- Restarts: `systemd`, `systemd_named`, `fastcgi_listener`,
  `InheritedListener`, `ListenerHandle`, `ListenerSpec::adopt`,
  `Server::release_listeners`, `send_listeners` and `recv_listeners` (a
  checksummed manifest, credential checks, all or nothing), `HandoffPeer`.
- `Server::add_listener` and `Server::remove_listener` on a running server,
  with the `ListenerClosed` event.
- Back-channels: `Server::adopt` with `AdoptSpec`, and
  `TcpConnection::set_gate`.
- `monotonic_micros`, the clock systemd's `MONOTONIC_USEC` expects.
- `RefusalCause::Credentials`, `ConfigReason::Malformed`.
- Examples: `behind_proxy`, `unix_socket`, `handoff_restart`,
  `systemd_activation`, `fastcgi_detect`, `udp_echo`.
- `docs/SECURITY.md` (draft): the threat model and the threat table with each
  defence's cost and test.
- Fuzz targets for the PROXY parser, the hand-off manifest, the systemd
  environment, CIDR blocks, and trusted-proxy lists (`fuzz/`).

### Changed

- The per-source cap is counted per listener, sized from that listener's
  limits.
- The loom models build under `--cfg net_io_loom` instead of `--cfg loom`, so
  a downstream crate running its own loom models can build net-io.
- `Stats::closes` and `Stats::refusals` iterate the non-zero counters;
  `WorkerId::for_testing`.
- The gate's check covers only bytes it has not approved yet, so the tail of a
  partial send is never counted twice.

### Fixed

- A test that counted connections exactly could fail on a loaded host when
  the server refused a quick reconnect; it now checks bounds.

---

## [0.3.0] - 2026-10-26

TCP and the blocking driver: the first release with working code. Servers
and clients over TCP on Linux, macOS, and Windows (x86_64 and aarch64), with
every limit, the gate seam, sans-IO sessions, kill, and graceful drain.

### Added

- Tier 1: `listen`, `connect`, `serve` (a handler per connection on a pool
  worker), `serve_sessions` (a sans-IO session per connection).
- `TcpListener` and `TcpConnection`: every read under the current phase's
  deadline and the minimum inbound rate, every write under the write
  deadline and the minimum outbound rate, partial writes continued from the
  exact offset, `Read` and `Write`, a `KillHandle` usable from any thread.
  `ConnectOptions` with a total timeout across every resolved address.
- `ServerBuilder` and `Server`: TCP listeners with their own limits, the
  blocking driver (128 workers by default), the door (`open_door`,
  `close_door`), `drain`, `shutdown`, `wait_for_stop`, `ServerHandle`
  (`kill`, `request_stop`, `wake_all`, `completer`), and `Stats` with counts
  per refusal cause and per close reason.
- `Limits` and `LimitsBuilder`: global, per-listener, and per-source caps
  (sources grouped by `PrefixPolicy`), handshake, idle, read, write, park,
  and drain timeouts, `MinRate`, buffer and output budgets, read buffer size
  classes; unset values take the driver's defaults, validated at build
  against the process descriptor limit.
- `Session`, `SessionFactory`, `Step`, `Phase`, `Input` (with the O(1)
  `swap`), `Output`, `SessionContext`; `Completer` for work finished on
  other threads; `BufferPool` with wipe on release.
- The gate seam: `Gate` with admission before any byte is read and a check
  before every write, `Refusal`, `Denial`, `WriteCheck`, `AllowAll`.
- `ControlLine`, `SimpleControl`, `NoControl`: shed lanes, lockdown, drain,
  and stop, read with one atomic load per check.
- `EventSink` and `Event` with coalescing of refusal floods.
- `TrustedProxies`: the one list of proxies whose client-address claims are
  believed, with an allocation-free binary-search lookup (brought forward
  from `0.4.0` for serve-net).
- `SessionContext::set_idle_timeout`: a per-connection idle timeout, for
  example to shorten keep-alive while the worker pool is nearly full.
- `Cidr`, `PrefixKey`, `normalize`, and the error types (`NetError` with
  `class`, `is_retryable`, and `os_error_code`, `CloseReason`,
  `RefusalCause`, and the rest).
- Examples: `echo_blocking`, `echo_sessions`, `kill_and_drain`, `gate`.
- `docs/PERFORMANCE.md` with the 0.3 baselines, `docs/PLATFORM-NOTES.md`.

### Performance

- A keep-alive round trip on Linux is 2 system calls (one `recv`, one
  `send`) and 3 on macOS and Windows (a wait first; see the platform notes).
- No allocation per message after warm-up.
- 64-byte echo on one loopback connection is within 0.1 to 0.4 µs of a
  bare `std` echo per round trip.

### Security

- No byte is read before the gate admits a connection, and no byte leaves
  without passing the gate.
- Caps refuse before any read; a full worker pool refuses with `Busy`
  instead of queueing without bound.
- Out of descriptors, the acceptor sheds one pending connection with the
  reserve descriptor and backs off instead of spinning.
- Slowloris and slow readers are closed by the minimum transfer rate and the
  read and write deadlines.
- A kill never touches a descriptor the owner already closed (a guard bit
  held across the one system call).
- Accepted sockets are not inherited by child processes on any platform.

### Testing

- Socket integration tests for every limit, hook, and close reason, with
  exactly one closed event per connection, also over random interleavings
  of FIN, RST, kill, timeouts, and drain.
- Fault injection through a test-only OS shim, property tests, loom models,
  Miri, a counting allocator, and a descriptor leak test over 100,000
  connections.

---

## [0.2.0] - 2026-10-23

The design lock: the public API is written down in full and the design
behind it recorded. Still no functional code; `0.3.0` brings TCP with the
blocking driver.

### Added

- `docs/API.md`: every public item from `0.3.0` to `1.0.0` with its
  signature, behaviour, errors, cost target, grade, tier, the version that
  ships it, and examples. Tier 1 is `listen`, `connect`, `serve`,
  `serve_sessions`, `listen_local`, and `connect_local`.
- `dev/SYS-SURFACE.md`: the OS functions, constants, and structs the crate
  declares per platform, with the documentation each relies on.
- The gate seam: one `Gate` trait whose per-connection ticket is passed back
  on every check and returned at close with the close reason.
- The TLS seam: an in-place, sans-IO session (`TlsAcceptor`, `TlsSession`)
  that decrypts inside the connection's own read buffer.

### Changed

- `dev/PLAN.md` rewritten: requirements (FR-1 to FR-72, NFR-1 to NFR-20),
  architecture, the threat table with a test and a cost for each threat,
  performance targets, the edge-case list, platform spike results, and
  decisions D-013 to D-060.
- `dev/ROADMAP.md` rewritten to the portfolio's version table (0.6
  optimisation, 0.7 hardening, 0.8 alpha, 0.9 beta added; hardening moved
  from 0.9 to 0.7), with the reconciliation recorded.
- Names use full words (`TcpConnection`, `ConnectionInfo`,
  `SessionContext`, `Input`, `Output`, `Buffer`).
- Unix sockets default to mode `0600`; naming a group gives `0660`.
- `dev/PLAN.md` (earlier, unreleased): the security crates have names and
  repositories (`shield-sec`, `sentinel-sec`); decisions D-010 to D-012.

---

## [0.1.0] - 2026-10-13

The scaffold and the plan. No functional code yet.

### Added

- Crate manifest (edition 2024, MSRV 1.85, no dependencies), `Apache-2.0 OR MIT`
  license, README, REPS, CI (Linux, macOS, Windows on stable and 1.85; audit
  and deny), `deny.toml`, `clippy.toml`, `rustfmt.toml`, `.gitattributes`.
- `dev/PLAN.md`: purpose, the request path and the protocol-free rule, scope
  and where excluded work lives (QUIC in `quic-net`, DNS in `dns-net`, TLS
  through a seam), design principles, architecture (modules, connection
  lifecycle, gate and TLS seams, drivers, PROXY protocol, limits, drain, UDP,
  local sockets), deployment modes, security responsibilities, ecosystem and
  dependencies, testing, open decisions, and the decision log.
- `dev/DIRECTIVES.md` and `dev/ROADMAP.md`.

[Unreleased]: https://github.com/jamesgober/net-io/compare/v0.8.21...HEAD
[0.8.21]: https://github.com/jamesgober/net-io/compare/v0.8.20...v0.8.21
[0.8.20]: https://github.com/jamesgober/net-io/compare/v0.8.19...v0.8.20
[0.8.19]: https://github.com/jamesgober/net-io/compare/v0.8.18...v0.8.19
[0.8.18]: https://github.com/jamesgober/net-io/compare/v0.8.17...v0.8.18
[0.8.17]: https://github.com/jamesgober/net-io/compare/v0.8.16...v0.8.17
[0.8.16]: https://github.com/jamesgober/net-io/compare/v0.8.15...v0.8.16
[0.8.15]: https://github.com/jamesgober/net-io/compare/v0.8.14...v0.8.15
[0.8.14]: https://github.com/jamesgober/net-io/compare/v0.8.13...v0.8.14
[0.8.13]: https://github.com/jamesgober/net-io/compare/v0.8.12...v0.8.13
[0.8.12]: https://github.com/jamesgober/net-io/compare/v0.8.11...v0.8.12
[0.8.11]: https://github.com/jamesgober/net-io/compare/v0.8.10...v0.8.11
[0.8.10]: https://github.com/jamesgober/net-io/compare/v0.8.9...v0.8.10
[0.8.9]: https://github.com/jamesgober/net-io/compare/v0.8.8...v0.8.9
[0.8.8]: https://github.com/jamesgober/net-io/compare/v0.8.7...v0.8.8
[0.8.7]: https://github.com/jamesgober/net-io/compare/v0.8.6...v0.8.7
[0.8.6]: https://github.com/jamesgober/net-io/compare/v0.8.5...v0.8.6
[0.8.5]: https://github.com/jamesgober/net-io/compare/v0.8.4...v0.8.5
[0.8.4]: https://github.com/jamesgober/net-io/compare/v0.8.3...v0.8.4
[0.8.3]: https://github.com/jamesgober/net-io/compare/v0.8.2...v0.8.3
[0.8.2]: https://github.com/jamesgober/net-io/compare/v0.8.1...v0.8.2
[0.8.1]: https://github.com/jamesgober/net-io/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/jamesgober/net-io/compare/v0.7.2...v0.8.0
[0.7.2]: https://github.com/jamesgober/net-io/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/jamesgober/net-io/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/jamesgober/net-io/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/jamesgober/net-io/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/jamesgober/net-io/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/jamesgober/net-io/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/jamesgober/net-io/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/jamesgober/net-io/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/jamesgober/net-io/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/jamesgober/net-io/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jamesgober/net-io/releases/tag/v0.1.0
