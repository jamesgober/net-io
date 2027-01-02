//! Windows (x86_64, aarch64; MSVC and GNU).
//!
//! Declarations come from the Windows SDK headers (`winsock2.h`, `ws2def.h`,
//! `ws2ipdef.h`, `mstcpip.h`, `handleapi.h`); every constant, struct layout,
//! and function signature is checked against `windows-sys` by the `layout`
//! tests at the bottom of this file. Reference: Microsoft Learn, Winsock
//! functions and `SOL_SOCKET` / `IPPROTO_TCP` / `IPPROTO_IPV6` socket options.
//!
//! Sockets in net-io's blocking driver are non-blocking on Windows and every
//! wait is `WSAPoll` with a wake socket: a socket whose blocking receive or send
//! timed out is documented as being in an indeterminate state (decision D-052).

use std::ffi::c_void;
use std::io::{self, IoSlice, Read, Write};
use std::mem::size_of;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::windows::io::{
    AsRawHandle, AsRawSocket, AsSocket, BorrowedSocket, FromRawHandle, FromRawSocket, OwnedHandle,
    OwnedSocket, RawSocket,
};
use std::sync::Once;
use std::time::Duration;

use super::{Interest, Ready, poll_millis, retry_interrupted};

pub(super) type Socket = usize;

/// Winsock error codes net-io classifies.
pub(crate) mod errno {
    pub const WSAEBADF: i32 = 10009;
    pub const WSAEACCES: i32 = 10013;
    pub const WSAEINVAL: i32 = 10022;
    pub const WSAEMFILE: i32 = 10024;
    pub const WSAENOTSOCK: i32 = 10038;
    pub const WSAEADDRINUSE: i32 = 10048;
    pub const WSAEADDRNOTAVAIL: i32 = 10049;
    pub const WSAENETUNREACH: i32 = 10051;
    pub const WSAENOBUFS: i32 = 10055;
    pub const WSAETIMEDOUT: i32 = 10060;
    pub const WSAECONNREFUSED: i32 = 10061;
    pub const WSAEHOSTUNREACH: i32 = 10065;
    #[cfg(feature = "udp")]
    pub const WSAEMSGSIZE: i32 = 10040;
    /// On a datagram socket: an ICMP "time exceeded" report about an earlier send.
    #[cfg(feature = "udp")]
    pub const WSAENETRESET: i32 = 10052;
}

/// How an `accept` failure is handled (FR-9, FR-10). Socket handles do not come
/// from a small table on Windows, so exhaustion is handled with the pause alone.
pub(crate) fn classify_accept(e: &io::Error) -> super::AcceptFailure {
    use super::AcceptFailure as F;
    use errno::*;
    match e.raw_os_error() {
        Some(WSAEMFILE | WSAENOBUFS) => F::Pressure,
        Some(WSAEBADF | WSAEINVAL | WSAENOTSOCK) => F::ListenerFailed,
        _ => F::PerConnection,
    }
}

/// Maps a bind or connect error to its own variant.
/// A connect that failed for want of a local port (every ephemeral port in use or
/// in TIME_WAIT): it passes once ports come free, so a reconnect may wait for it.
pub(crate) fn out_of_ports(e: &io::Error) -> bool {
    use errno::*;
    matches!(
        e.raw_os_error(),
        Some(WSAEADDRINUSE | WSAENOBUFS | WSAEADDRNOTAVAIL)
    )
}

pub(crate) fn classify_addr_error(e: &io::Error) -> super::AddrFailure {
    use super::AddrFailure as F;
    use errno::*;
    match e.raw_os_error() {
        Some(WSAEADDRINUSE) => F::InUse,
        Some(WSAEADDRNOTAVAIL) => F::NotAvailable,
        Some(WSAEACCES) => F::Permission,
        Some(WSAECONNREFUSED) => F::Refused,
        Some(WSAEHOSTUNREACH) => F::HostUnreachable,
        Some(WSAENETUNREACH) => F::NetworkUnreachable,
        Some(WSAETIMEDOUT) => F::TimedOut,
        _ => F::Other,
    }
}

pub(super) mod c {
    pub const AF_UNIX: i32 = 1;
    pub const AF_INET: i32 = 2;
    pub const AF_INET6: i32 = 23;
    pub const SOCK_STREAM: i32 = 1;
    #[cfg(feature = "udp")]
    pub const SOCK_DGRAM: i32 = 2;
    #[cfg(feature = "udp")]
    pub const IPPROTO_UDP: i32 = 17;
    #[cfg(feature = "udp")]
    pub const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    #[cfg(feature = "udp")]
    pub const SIO_UDP_NETRESET: u32 = 0x9800_000F;
    #[cfg(feature = "udp")]
    pub const IP_DONTFRAGMENT: i32 = 14;
    #[cfg(feature = "udp")]
    pub const IPV6_DONTFRAG: i32 = 14;
    /// Asks for each datagram's ECN field; also the type of the record received
    /// and sent (`IP_ECN`, `IPV6_ECN`).
    #[cfg(feature = "udp")]
    pub const IP_RECVECN: i32 = 50;
    #[cfg(feature = "udp")]
    pub const IPV6_RECVECN: i32 = 50;
    #[cfg(feature = "udp")]
    pub const IP_ECN: i32 = 50;
    #[cfg(feature = "udp")]
    pub const IPV6_ECN: i32 = 50;
    #[cfg(feature = "udp")]
    pub const MSG_TRUNC: u32 = 0x100;
    /// Segmentation offload on send: the option, and a record of a `DWORD`.
    /// Asks for each datagram's destination; also the type of the record received,
    /// and of the record that picks the source address on send.
    #[cfg(feature = "udp")]
    pub const IP_PKTINFO: i32 = 19;
    #[cfg(feature = "udp")]
    pub const IPV6_PKTINFO: i32 = 19;
    #[cfg(feature = "udp")]
    pub const UDP_SEND_MSG_SIZE: i32 = 2;
    /// Receive offload: the largest run the stack may coalesce.
    #[cfg(feature = "udp")]
    pub const UDP_RECV_MAX_COALESCED_SIZE: i32 = 3;
    /// The record of a coalesced run: a `DWORD`, the size of each datagram.
    #[cfg(feature = "udp")]
    pub const UDP_COALESCED_INFO: i32 = 3;
    #[cfg(feature = "udp")]
    pub const SIO_GET_EXTENSION_FUNCTION_POINTER: u32 = 0xC800_0006;
    pub const IPPROTO_IP: i32 = 0;
    pub const IPPROTO_TCP: i32 = 6;
    pub const IPPROTO_IPV6: i32 = 41;
    pub const SOL_SOCKET: i32 = 0xffff;
    pub const SO_ACCEPTCONN: i32 = 0x2;
    pub const SO_REUSEADDR: i32 = 0x4;
    pub const SO_EXCLUSIVEADDRUSE: i32 = !SO_REUSEADDR;
    pub const SO_KEEPALIVE: i32 = 0x8;
    pub const SO_LINGER: i32 = 0x80;
    pub const SO_SNDBUF: i32 = 0x1001;
    pub const SO_RCVBUF: i32 = 0x1002;
    pub const SO_ERROR: i32 = 0x1007;
    pub const SO_TYPE: i32 = 0x1008;
    pub const TCP_NODELAY: i32 = 0x1;
    pub const TCP_KEEPIDLE: i32 = 3;
    pub const TCP_MAXRT: i32 = 5;
    pub const TCP_FASTOPEN: i32 = 15;
    pub const TCP_KEEPCNT: i32 = 16;
    pub const TCP_KEEPINTVL: i32 = 17;
    pub const IP_TTL: i32 = 4;
    pub const IPV6_UNICAST_HOPS: i32 = 4;
    pub const IPV6_V6ONLY: i32 = 27;
    pub const POLLRDNORM: i16 = 0x100;
    pub const POLLWRNORM: i16 = 0x10;
    pub const WSA_FLAG_OVERLAPPED: u32 = 0x01;
    pub const WSA_FLAG_NO_HANDLE_INHERIT: u32 = 0x80;
    pub const HANDLE_FLAG_INHERIT: u32 = 0x1;
    pub const INVALID_SOCKET: usize = !0;
    pub const SOCKET_ERROR: i32 = -1;
    pub const WSAEINTR: i32 = 10004;
    pub const WSAEWOULDBLOCK: i32 = 10035;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Linger {
    l_onoff: u16,
    l_linger: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WsaPollFd {
    fd: Socket,
    events: i16,
    revents: i16,
}

#[repr(C)]
struct WsaData {
    w_version: u16,
    w_high_version: u16,
    i_max_sockets: u16,
    i_max_udp_dg: u16,
    lp_vendor_info: *mut u8,
    sz_description: [u8; 257],
    sz_system_status: [u8; 129],
}

/// `OVERLAPPED`. The kernel writes `internal` and `internal_high`.
#[cfg(any(feature = "reactor", feature = "local"))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct Overlapped {
    pub(super) internal: usize,
    pub(super) internal_high: usize,
    pub(super) offset: u32,
    pub(super) offset_high: u32,
    pub(super) event: usize,
}

/// `WSAPROTOCOL_INFOW`.
#[cfg(any(feature = "reactor", feature = "local"))]
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct WsaProtocolInfo {
    pub(super) service_flags1: u32,
    service_flags2: u32,
    service_flags3: u32,
    service_flags4: u32,
    provider_flags: u32,
    provider_id: [u8; 16],
    catalog_entry_id: u32,
    chain_len: i32,
    chain: [u32; 7],
    version: i32,
    address_family: i32,
    max_sockaddr: i32,
    min_sockaddr: i32,
    socket_type: i32,
    pub(super) i_protocol: i32,
    protocol_max_offset: i32,
    network_byte_order: i32,
    security_scheme: i32,
    message_size: u32,
    provider_reserved: u32,
    protocol: [u16; 256],
}

const _: () = assert!(size_of::<SockaddrIn>() == 16);
#[cfg(any(feature = "reactor", feature = "local"))]
const _: () = assert!(size_of::<WsaProtocolInfo>() == 628);
const _: () = assert!(size_of::<SockaddrIn6>() == 28);
const _: () = assert!(size_of::<Linger>() == 4);
const _: () = assert!(size_of::<WsaPollFd>() == 16);
const _: () = assert!(size_of::<WsaData>() == 408);

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAStartup(version: u16, data: *mut WsaData) -> i32;
    fn WSASocketW(
        af: i32,
        ty: i32,
        protocol: i32,
        info: *mut c_void,
        group: u32,
        flags: u32,
    ) -> Socket;
    fn bind(s: Socket, name: *const c_void, len: i32) -> i32;
    fn listen(s: Socket, backlog: i32) -> i32;
    fn connect(s: Socket, name: *const c_void, len: i32) -> i32;
    #[link_name = "accept"]
    fn accept_raw(s: Socket, name: *mut c_void, len: *mut i32) -> Socket;
    fn setsockopt(s: Socket, level: i32, name: i32, value: *const u8, len: i32) -> i32;
    fn getsockopt(s: Socket, level: i32, name: i32, value: *mut u8, len: *mut i32) -> i32;
    fn WSAPoll(fds: *mut WsaPollFd, nfds: u32, timeout: i32) -> i32;
    fn WSAGetLastError() -> i32;
    fn ioctlsocket(s: Socket, cmd: i32, argp: *mut u32) -> i32;
    #[cfg(feature = "local")]
    fn WSADuplicateSocketW(s: Socket, pid: u32, info: *mut WsaProtocolInfo) -> i32;
    #[cfg(feature = "udp")]
    fn recvfrom(
        s: Socket,
        buf: *mut u8,
        len: i32,
        flags: i32,
        from: *mut c_void,
        from_len: *mut i32,
    ) -> i32;
    #[cfg(feature = "udp")]
    fn WSASendMsg(
        s: Socket,
        msg: *const WsaMsg,
        flags: u32,
        sent: *mut u32,
        overlapped: *mut c_void,
        completion: *mut c_void,
    ) -> i32;
    fn WSAIoctl(
        s: Socket,
        code: u32,
        in_buf: *const c_void,
        in_len: u32,
        out_buf: *mut c_void,
        out_len: u32,
        returned: *mut u32,
        overlapped: *mut c_void,
        completion: *mut c_void,
    ) -> i32;
}

#[cfg(feature = "local")]
#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(algorithm: *mut c_void, buffer: *mut u8, len: u32, flags: u32) -> i32;
}

#[cfg(feature = "local")]
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 2;
#[cfg(feature = "local")]
const FROM_PROTOCOL_INFO: i32 = -1;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetHandleInformation(handle: *mut c_void, mask: u32, flags: u32) -> i32;
    fn GetActiveProcessorGroupCount() -> u16;
    fn GetActiveProcessorCount(group: u16) -> u32;
    fn GetCurrentThread() -> *mut c_void;
    fn SetThreadGroupAffinity(
        thread: *mut c_void,
        affinity: *const GroupAffinity,
        previous: *mut GroupAffinity,
    ) -> i32;
    fn CreateEventW(
        attributes: *const c_void,
        manual: i32,
        initial: i32,
        name: *const u16,
    ) -> *mut c_void;
    fn SetEvent(event: *mut c_void) -> i32;
    pub(super) fn CancelIoEx(file: *mut c_void, overlapped: *mut c_void) -> i32;
    fn QueryPerformanceCounter(count: *mut i64) -> i32;
    fn QueryPerformanceFrequency(frequency: *mut i64) -> i32;
}

/// The performance counter in microseconds.
pub(crate) fn monotonic_micros() -> u64 {
    let (mut count, mut freq) = (0i64, 0i64);
    // SAFETY: both calls write one i64 through a live pointer; neither fails on
    // Windows XP and later.
    unsafe {
        QueryPerformanceCounter(&raw mut count);
        QueryPerformanceFrequency(&raw mut freq);
    }
    let (count, freq) = (count.max(0) as u128, freq.max(1) as u128);
    (count * 1_000_000 / freq) as u64
}

/// A borrowed socket handle.
pub(crate) type Sock<'a> = BorrowedSocket<'a>;
/// A raw socket handle.
pub(crate) type RawSock = RawSocket;
/// An owned socket handle.
pub(crate) type OwnedSock = OwnedSocket;

/// Types whose socket handle this layer can borrow.
pub(crate) trait AsSock {
    fn sock(&self) -> Sock<'_>;
}

impl<T: AsSocket> AsSock for T {
    fn sock(&self) -> Sock<'_> {
        self.as_socket()
    }
}

/// A socket number as a borrowed socket.
///
/// # Safety
///
/// `s` is open for as long as the result is used.
#[cfg(feature = "reactor")]
pub(super) unsafe fn borrow(s: Socket) -> Sock<'static> {
    // SAFETY: by this function's contract.
    unsafe { BorrowedSocket::borrow_raw(s as RawSocket) }
}

/// Sets a socket-level option that takes no value.
///
/// # Safety
///
/// None beyond passing a number: a stale socket fails the call.
#[cfg(feature = "reactor")]
pub(super) unsafe fn setsockopt_empty(s: Socket, name: i32) -> io::Result<()> {
    // SAFETY: a null value of length 0 is what these options take.
    cvt(unsafe { setsockopt(s, c::SOL_SOCKET, name, std::ptr::null(), 0) }).map(drop)
}

pub(crate) fn raw_of(sock: Sock<'_>) -> RawSock {
    sock.as_raw_socket()
}

pub(super) fn raw(sock: Sock<'_>) -> Socket {
    // RawSocket is u64; SOCKET is pointer-sized, and both targets here are 64-bit.
    sock.as_raw_socket() as Socket
}

fn last_error() -> io::Error {
    // SAFETY: WSAGetLastError reads this thread's last Winsock error; no arguments.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn cvt(ret: i32) -> io::Result<i32> {
    if ret == c::SOCKET_ERROR {
        Err(last_error())
    } else {
        Ok(ret)
    }
}

static STARTUP: Once = Once::new();

/// Winsock must be started before the first socket call. `WSAStartup` is
/// reference counted, so this coexists with the standard library's own call.
pub(super) fn startup() {
    STARTUP.call_once(|| {
        // SAFETY: WsaData is plain data; zeroed is a valid starting value that
        // WSAStartup overwrites. Version 2.2 is requested as Microsoft documents.
        let mut data: WsaData = unsafe { std::mem::zeroed() };
        // SAFETY: `data` is a live, correctly sized WSADATA.
        let _ = unsafe { WSAStartup(0x0202, &raw mut data) };
    });
}

fn set_int(sock: Sock<'_>, level: i32, name: i32, value: i32) -> io::Result<()> {
    #[cfg(any(test, net_io_shim))]
    super::shim::check(super::shim::Op::SetOption)?;
    // SAFETY: `sock` is open for the call; `value` is a live i32 and the length
    // passed is its size, as setsockopt requires for integer and DWORD options.
    let ret = unsafe {
        setsockopt(
            raw(sock),
            level,
            name,
            (&raw const value).cast::<u8>(),
            size_of::<i32>() as i32,
        )
    };
    cvt(ret).map(drop)
}

fn get_int(sock: Sock<'_>, level: i32, name: i32) -> io::Result<i32> {
    let mut value: i32 = 0;
    let mut len = size_of::<i32>() as i32;
    // SAFETY: `value` and `len` are live locals; `len` holds the size of `value`.
    let ret = unsafe {
        getsockopt(
            raw(sock),
            level,
            name,
            (&raw mut value).cast::<u8>(),
            &raw mut len,
        )
    };
    cvt(ret).map(|_| value)
}

pub(super) fn encode_addr(addr: SocketAddr, out: &mut [u8; 28]) -> i32 {
    match addr {
        SocketAddr::V4(a) => {
            let sa = SockaddrIn {
                sin_family: c::AF_INET as u16,
                sin_port: a.port().to_be(),
                sin_addr: u32::from_ne_bytes(a.ip().octets()),
                sin_zero: [0; 8],
            };
            // SAFETY: `SockaddrIn` is repr(C), Copy, 16 bytes without padding.
            let bytes: [u8; 16] = unsafe { std::mem::transmute(sa) };
            out[..16].copy_from_slice(&bytes);
            16
        }
        SocketAddr::V6(a) => {
            let sa = SockaddrIn6 {
                sin6_family: c::AF_INET6 as u16,
                sin6_port: a.port().to_be(),
                sin6_flowinfo: a.flowinfo().to_be(),
                sin6_addr: a.ip().octets(),
                sin6_scope_id: a.scope_id(),
            };
            // SAFETY: `SockaddrIn6` is repr(C), Copy, 28 bytes without padding.
            let bytes: [u8; 28] = unsafe { std::mem::transmute(sa) };
            out.copy_from_slice(&bytes);
            28
        }
    }
}

/// Room for any socket address Winsock returns (`SOCKADDR_STORAGE`).
#[cfg(feature = "udp")]
#[repr(C, align(8))]
struct AddrBuf([u8; 128]);

/// Decodes an IPv4 or IPv6 socket address written by Winsock.
#[cfg(feature = "udp")]
fn decode_addr(b: &[u8; 128], len: i32) -> Option<SocketAddr> {
    let family = i32::from(u16::from_ne_bytes([b[0], b[1]]));
    let port = u16::from_be_bytes([b[2], b[3]]);
    if family == c::AF_INET && len >= 16 {
        let ip = std::net::Ipv4Addr::new(b[4], b[5], b[6], b[7]);
        Some(SocketAddr::from((ip, port)))
    } else if family == c::AF_INET6 && len >= 28 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&b[8..24]);
        let flow = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
        let scope = u32::from_ne_bytes([b[24], b[25], b[26], b[27]]);
        Some(SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::from(octets),
            port,
            flow,
            scope,
        )))
    } else {
        None
    }
}

/// Creates and binds a UDP socket: not inheritable, `SO_EXCLUSIVEADDRUSE` so no
/// other process can bind the port, `IPV6_V6ONLY` as asked, and ICMP "port
/// unreachable" and "time exceeded" reports switched off (`SIO_UDP_CONNRESET`,
/// `SIO_UDP_NETRESET`), which would otherwise fail the next receive of an
/// unconnected socket.
#[cfg(feature = "udp")]
pub(crate) fn udp_bind(addr: SocketAddr, ipv6_only: bool) -> io::Result<std::net::UdpSocket> {
    #[cfg(any(test, net_io_shim))]
    super::shim::check(super::shim::Op::Socket)?;
    startup();
    let af = if addr.is_ipv6() {
        c::AF_INET6
    } else {
        c::AF_INET
    };
    // SAFETY: as in `tcp_socket`.
    let s = unsafe {
        WSASocketW(
            af,
            c::SOCK_DGRAM,
            c::IPPROTO_UDP,
            std::ptr::null_mut(),
            0,
            c::WSA_FLAG_OVERLAPPED | c::WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if s == c::INVALID_SOCKET {
        return Err(last_error());
    }
    // SAFETY: `s` was just created by WSASocketW, is open, and is owned by no one else.
    let owned = unsafe { OwnedSocket::from_raw_socket(s as RawSocket) };
    set_int(owned.as_socket(), c::SOL_SOCKET, c::SO_EXCLUSIVEADDRUSE, 1)?;
    if addr.is_ipv6() {
        set_int(
            owned.as_socket(),
            c::IPPROTO_IPV6,
            c::IPV6_V6ONLY,
            i32::from(ipv6_only),
        )?;
    }
    for code in [c::SIO_UDP_CONNRESET, c::SIO_UDP_NETRESET] {
        let off: i32 = 0;
        let mut returned = 0u32;
        // SAFETY: both codes take a BOOL input and no output; `off` and
        // `returned` are live locals; no overlapped IO.
        cvt(unsafe {
            WSAIoctl(
                raw(owned.as_socket()),
                code,
                (&raw const off).cast::<c_void>(),
                size_of::<i32>() as u32,
                std::ptr::null_mut(),
                0,
                &raw mut returned,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        })?;
    }
    bind_to(owned.as_socket(), addr)?;
    Ok(std::net::UdpSocket::from(owned))
}

/// One datagram: its length, its source, and whether it was cut to fit `buf`
/// (`WSAEMSGSIZE`; the length is then the bytes copied).
#[cfg(feature = "udp")]
pub(crate) fn udp_recv_from(
    sock: Sock<'_>,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, bool)> {
    #[cfg(any(test, net_io_shim))]
    let buf = match super::shim::io(super::shim::Op::Recv, buf.len())? {
        Some(n) => &mut buf[..n],
        None => buf,
    };
    let mut addr = AddrBuf([0; 128]);
    let mut addr_len = 128i32;
    let len = i32::try_from(buf.len()).unwrap_or(i32::MAX);
    // SAFETY: `buf` is writable for `len` bytes and `addr` for `addr_len`; both
    // live for the call; `sock` is open.
    let n = unsafe {
        recvfrom(
            raw(sock),
            buf.as_mut_ptr(),
            len,
            0,
            addr.0.as_mut_ptr().cast::<c_void>(),
            &raw mut addr_len,
        )
    };
    let (n, truncated) = if n == c::SOCKET_ERROR {
        let e = last_error();
        if e.raw_os_error() != Some(errno::WSAEMSGSIZE) {
            return Err(e);
        }
        (len.unsigned_abs() as usize, true)
    } else {
        (n.unsigned_abs() as usize, false)
    };
    match decode_addr(&addr.0, addr_len) {
        Some(from) => Ok((n, from, truncated)),
        None => Err(io::Error::from(io::ErrorKind::InvalidData)),
    }
}

/// A new TCP socket: overlapped (needed for completion ports and for hand-off
/// receivers) and not inheritable by child processes.
pub(crate) fn tcp_socket(v6: bool) -> io::Result<OwnedSocket> {
    #[cfg(any(test, net_io_shim))]
    super::shim::check(super::shim::Op::Socket)?;
    startup();
    let af = if v6 { c::AF_INET6 } else { c::AF_INET };
    // SAFETY: WSASocketW with a null protocol-info pointer creates a new socket
    // from the plain integer arguments; it returns INVALID_SOCKET on failure.
    let s = unsafe {
        WSASocketW(
            af,
            c::SOCK_STREAM,
            c::IPPROTO_TCP,
            std::ptr::null_mut(),
            0,
            c::WSA_FLAG_OVERLAPPED | c::WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if s == c::INVALID_SOCKET {
        return Err(last_error());
    }
    // SAFETY: `s` was just created by WSASocketW, is open, and is owned by no one else.
    Ok(unsafe { OwnedSocket::from_raw_socket(s as RawSocket) })
}

/// Options set on a listening socket before `bind` and `listen`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ListenParams {
    /// Not applied on Windows (see [`tcp_listener`]).
    #[allow(dead_code)]
    pub reuse_address: bool,
    pub reuse_port: bool,
    pub ipv6_only: bool,
    pub send_buffer: Option<u32>,
    pub receive_buffer: Option<u32>,
    pub backlog: u32,
    pub defer_accept: Option<Duration>,
    pub fast_open: Option<u32>,
    pub incoming_cpu: Option<u32>,
}

/// Creates, configures, binds, and listens, always with `SO_EXCLUSIVEADDRUSE`, so
/// no other socket can bind the same port. `reuse_address` is not applied: on
/// Unix it lets a restart bind while old connections linger, which an exclusive
/// socket on Windows already may (tested with an accepted connection still open),
/// while Windows `SO_REUSEADDR` would let another socket bind over a live listener
/// and take its connections.
pub(crate) fn tcp_listener(addr: SocketAddr, p: &ListenParams) -> io::Result<TcpListener> {
    if p.reuse_port {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SO_REUSEPORT does not exist on Windows",
        ));
    }
    if p.defer_accept.is_some() || p.incoming_cpu.is_some() {
        return Err(io::Error::from(io::ErrorKind::Unsupported));
    }
    let s = tcp_socket(addr.is_ipv6())?;
    set_int(s.as_socket(), c::SOL_SOCKET, c::SO_EXCLUSIVEADDRUSE, 1)?;
    if addr.is_ipv6() {
        set_int(
            s.as_socket(),
            c::IPPROTO_IPV6,
            c::IPV6_V6ONLY,
            i32::from(p.ipv6_only),
        )?;
    }
    if let Some(n) = p.send_buffer {
        set_int(s.as_socket(), c::SOL_SOCKET, c::SO_SNDBUF, clamp_int(n))?;
    }
    if let Some(n) = p.receive_buffer {
        set_int(s.as_socket(), c::SOL_SOCKET, c::SO_RCVBUF, clamp_int(n))?;
    }
    bind_to(s.as_socket(), addr)?;
    #[cfg(any(test, net_io_shim))]
    super::shim::check(super::shim::Op::Listen)?;
    // SAFETY: `s` is an open, bound stream socket.
    cvt(unsafe { listen(raw(s.as_socket()), backlog_arg(p.backlog)) })?;
    if p.fast_open.is_some() {
        set_int(s.as_socket(), c::IPPROTO_TCP, c::TCP_FASTOPEN, 1)?;
    }
    let listener = TcpListener::from(s);
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Whether a file send was turned down, so the bytes must go by reading and writing.
pub(crate) fn send_file_refused(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Unsupported
}

/// Bytes of `file` at `offset`. Windows moves the file's position, which no net-io
/// path relies on.
pub(crate) fn read_file_at(file: &std::fs::File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buf, offset)
}

/// Writes all of `buf` to `file` at `offset`. Windows moves the file's position.
pub(crate) fn write_file_at(
    file: &std::fs::File,
    mut buf: &[u8],
    mut offset: u64,
) -> io::Result<()> {
    while !buf.is_empty() {
        match std::os::windows::fs::FileExt::seek_write(file, buf, offset) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(n) => {
                buf = &buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Whether this OS can pin a thread.
pub(crate) const CAN_PIN: bool = true;

/// `GROUP_AFFINITY`.
#[repr(C)]
struct GroupAffinity {
    mask: usize,
    group: u16,
    reserved: [u16; 3],
}

/// Pins the calling thread to the `cpu`th processor, counting across processor groups.
pub(crate) fn pin_current_thread(cpu: usize) -> io::Result<()> {
    let mut left = cpu;
    // SAFETY: takes no pointers.
    let groups = unsafe { GetActiveProcessorGroupCount() };
    for group in 0..groups {
        // SAFETY: takes no pointers.
        let in_group = unsafe { GetActiveProcessorCount(group) } as usize;
        if left < in_group {
            let affinity = GroupAffinity {
                mask: 1usize << left,
                group,
                reserved: [0; 3],
            };
            // SAFETY: the pseudo handle needs no closing; `affinity` lives for the call,
            // and the previous-affinity pointer may be null.
            let ok = unsafe {
                SetThreadGroupAffinity(
                    GetCurrentThread(),
                    &raw const affinity,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(());
        }
        left -= in_group;
    }
    Err(io::Error::from(io::ErrorKind::InvalidInput))
}

/// `TCP_MAXRT`: how long sent bytes may stay unacknowledged, in whole seconds.
pub(crate) fn set_user_timeout(sock: Sock<'_>, timeout: Duration) -> io::Result<()> {
    set_int(sock, c::IPPROTO_TCP, c::TCP_MAXRT, secs(timeout).max(1))
}

/// Binds `sock` to `addr`.
pub(crate) fn bind_to(sock: Sock<'_>, addr: SocketAddr) -> io::Result<()> {
    #[cfg(any(test, net_io_shim))]
    super::shim::check(super::shim::Op::Bind)?;
    let mut buf = [0u8; 28];
    let len = encode_addr(addr, &mut buf);
    // SAFETY: `buf` holds a valid SOCKADDR of `len` bytes and lives for the call.
    cvt(unsafe { bind(raw(sock), buf.as_ptr().cast::<c_void>(), len) }).map(drop)
}

/// Starts a non-blocking connect. `Ok(true)` when it is in progress.
pub(crate) fn connect_start(sock: Sock<'_>, addr: SocketAddr) -> io::Result<bool> {
    #[cfg(any(test, net_io_shim))]
    super::shim::check(super::shim::Op::Connect)?;
    let mut buf = [0u8; 28];
    let len = encode_addr(addr, &mut buf);
    // SAFETY: as in `bind_to`; the socket is non-blocking, so connect returns at once.
    let ret = unsafe { connect(raw(sock), buf.as_ptr().cast::<c_void>(), len) };
    if ret == 0 {
        return Ok(false);
    }
    let err = last_error();
    if err.raw_os_error() == Some(c::WSAEWOULDBLOCK) {
        Ok(true)
    } else {
        Err(err)
    }
}

/// The pending error of a socket (`SO_ERROR`).
pub(crate) fn take_error(sock: Sock<'_>) -> io::Result<Option<io::Error>> {
    let code = get_int(sock, c::SOL_SOCKET, c::SO_ERROR)?;
    Ok((code != 0).then(|| io::Error::from_raw_os_error(code)))
}

/// Whether `sock` is a listening stream socket.
pub(crate) fn is_listening_stream(sock: Sock<'_>) -> io::Result<bool> {
    // The type first: Windows refuses `SO_ACCEPTCONN` on a datagram socket
    // (`WSAENOPROTOOPT`), and only a stream socket can listen.
    if get_int(sock, c::SOL_SOCKET, c::SO_TYPE)? != c::SOCK_STREAM {
        return Ok(false);
    }
    Ok(get_int(sock, c::SOL_SOCKET, c::SO_ACCEPTCONN)? != 0)
}

/// Identifies a socket handed to this process: a listening TCP stream socket
/// and the address it is bound to.
pub(crate) fn listener_kind(sock: Sock<'_>) -> Result<super::SockKind, super::KindError> {
    use super::{KindError, SockKind};
    let ty = match get_int(sock, c::SOL_SOCKET, c::SO_TYPE) {
        Ok(t) => t,
        Err(e) if e.raw_os_error() == Some(errno::WSAENOTSOCK) => {
            return Err(KindError::NotASocket);
        }
        Err(e) => return Err(KindError::Os(e)),
    };
    if ty != c::SOCK_STREAM {
        return Err(KindError::WrongKind);
    }
    if get_int(sock, c::SOL_SOCKET, c::SO_ACCEPTCONN).map_err(KindError::Os)? == 0 {
        return Err(KindError::NotListening);
    }
    // SAFETY: the socket is open for the call; `ManuallyDrop` keeps this
    // temporary `TcpListener` from closing a socket it does not own.
    let view =
        std::mem::ManuallyDrop::new(unsafe { TcpListener::from_raw_socket(sock.as_raw_socket()) });
    match view.local_addr() {
        Ok(a) => Ok(SockKind::Tcp(a)),
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => Err(KindError::WrongKind),
        Err(e) => Err(KindError::Os(e)),
    }
}

/// Accepts one connection and makes it non-inheritable. An accepted socket takes
/// its inheritance from how the listener was created, not from the listener
/// handle's flag: from a listener created with `WSA_FLAG_NO_HANDLE_INHERIT` (std's,
/// net-io's, and one made from a hand-off description of either) it is never
/// inheritable, so the call below changes nothing. From a listener someone else
/// created inheritable (through `TcpListener::from_std`), it is inheritable until
/// the call below, a window of microseconds in which a process started elsewhere
/// with handle inheritance can get it. Closing that window needs `AcceptEx` into a
/// socket made non-inheritable first, on its own overlapped path (D-016 keeps
/// listeners off the completion ports).
pub(crate) fn accept(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    #[cfg(any(test, net_io_shim))]
    super::shim::check(super::shim::Op::Accept)?;
    let (stream, peer) = listener.accept()?;
    // SAFETY: the handle is the accepted socket, open for the call; clearing
    // HANDLE_FLAG_INHERIT is SetHandleInformation's documented use.
    let ok = unsafe {
        SetHandleInformation(
            stream.as_raw_socket() as *mut c_void,
            c::HANDLE_FLAG_INHERIT,
            0,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    stream.set_nonblocking(true)?;
    Ok((stream, peer))
}

/// Configures a dialed stream for net-io's Windows IO model: non-blocking,
/// every wait in `WSAPoll` (already non-blocking from the connect).
pub(crate) fn prepare_dialed(_stream: &TcpStream) -> io::Result<()> {
    Ok(())
}

/// Whether reads wait in `WSAPoll` first (Windows) or block in `recv` (Unix).
pub(crate) const WAIT_BEFORE_RECV: bool = true;

/// One receive on a non-blocking socket: `WouldBlock` when nothing is there.
pub(crate) fn recv(stream: &super::Stream, buf: &mut [u8]) -> io::Result<usize> {
    retry_interrupted(|| {
        #[cfg(any(test, net_io_shim))]
        let buf = match super::shim::io(super::shim::Op::Recv, buf.len())? {
            Some(n) => &mut buf[..n],
            None => &mut *buf,
        };
        stream.read(buf)
    })
}

/// One byte peeked, never consumed, on a non-blocking socket: `Ok(0)` is the peer's
/// FIN with nothing queued before it, `Ok(1)` bytes queued, `WouldBlock` nothing yet,
/// any other error the connection's failure (a reset). A pipe cannot be peeked
/// here: `Unsupported`.
pub(crate) fn peek_one(stream: &super::Stream) -> io::Result<usize> {
    #[cfg(any(test, net_io_shim))]
    super::shim::check(super::shim::Op::Peek)?;
    match stream.tcp() {
        Some(s) => retry_interrupted(|| s.peek(&mut [0u8; 1])),
        None => Err(io::Error::from(io::ErrorKind::Unsupported)),
    }
}

/// How many bytes wait to be read, without reading them (`FIONREAD`). A pipe:
/// `Unsupported`.
pub(crate) fn bytes_waiting(stream: &super::Stream) -> io::Result<usize> {
    const FIONREAD: i32 = 0x4004_667F;
    let Some(s) = stream.tcp() else {
        return Err(io::Error::from(io::ErrorKind::Unsupported));
    };
    let mut n: u32 = 0;
    // SAFETY: the socket is open for the call (`stream` is borrowed); FIONREAD
    // writes one `u32` through the pointer, which points at `n`.
    let r = unsafe { ioctlsocket(s.as_raw_socket() as Socket, FIONREAD, &raw mut n) };
    if r != 0 {
        return Err(last_error());
    }
    Ok(n as usize)
}

/// Not used on Windows: waits carry the timeout instead.
pub(crate) fn set_recv_timeout(
    _stream: &super::Stream,
    _timeout: Option<Duration>,
) -> io::Result<()> {
    Ok(())
}

/// One send on a non-blocking socket: `WouldBlock` when the buffer is full.
pub(crate) fn send(stream: &super::Stream, buf: &[u8]) -> io::Result<usize> {
    retry_interrupted(|| {
        #[cfg(any(test, net_io_shim))]
        let buf = match super::shim::io(super::shim::Op::Send, buf.len())? {
            Some(n) => &buf[..n],
            None => buf,
        };
        stream.write(buf)
    })
}

/// The largest number of slices passed to one vectored send.
pub(crate) const MAX_SLICES: usize = 64;

/// One vectored send on a non-blocking socket (`WSASend` through std).
pub(crate) fn send_vectored(stream: &super::Stream, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
    let bufs = &bufs[..bufs.len().min(MAX_SLICES)];
    retry_interrupted(|| {
        #[cfg(any(test, net_io_shim))]
        if let Some(n) = super::shim::io(super::shim::Op::Send, bufs.iter().map(|b| b.len()).sum())?
        {
            let first = bufs
                .iter()
                .find(|b| !b.is_empty())
                .map_or(&[][..], |b| &b[..]);
            return stream.write(&first[..n.min(first.len())]);
        }
        stream.write_vectored(bufs)
    })
}

/// The longest AF_UNIX path, terminator included.
pub(crate) const UNIX_PATH_MAX: usize = 108;

const SIO_AF_UNIX_GETPEERPID: u32 = 0x5800_0100;

/// A `sockaddr_un`, and its length.
fn unix_addr(path: &[u8]) -> io::Result<([u8; 2 + UNIX_PATH_MAX], i32)> {
    if path.is_empty() || path.len() >= UNIX_PATH_MAX || path.contains(&0) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let mut addr = [0u8; 2 + UNIX_PATH_MAX];
    addr[..2].copy_from_slice(&1u16.to_ne_bytes());
    addr[2..2 + path.len()].copy_from_slice(path);
    Ok((addr, (2 + path.len() + 1) as i32))
}

/// A new AF_UNIX stream socket.
pub(crate) fn unix_socket() -> io::Result<OwnedSocket> {
    startup();
    // SAFETY: a null protocol-info pointer creates a socket from the plain integers.
    let s = unsafe {
        WSASocketW(
            c::AF_UNIX,
            c::SOCK_STREAM,
            0,
            std::ptr::null_mut(),
            0,
            c::WSA_FLAG_OVERLAPPED | c::WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if s == c::INVALID_SOCKET {
        return Err(last_error());
    }
    // SAFETY: `s` was just created, is open, and is owned by no one else.
    Ok(unsafe { OwnedSocket::from_raw_socket(s as RawSocket) })
}

/// Binds and listens; the path names a new socket file.
pub(crate) fn unix_bind(sock: Sock<'_>, path: &[u8], backlog: u32) -> io::Result<()> {
    let (addr, len) = unix_addr(path)?;
    // SAFETY: `addr` holds a valid SOCKADDR_UN of `len` bytes and lives for the call.
    cvt(unsafe { bind(raw(sock), addr.as_ptr().cast(), len) })?;
    // SAFETY: `sock` is an open, bound stream socket.
    cvt(unsafe { listen(raw(sock), backlog_arg(backlog)) })?;
    Ok(())
}

/// Connects to the socket at `path`.
pub(crate) fn unix_connect(sock: Sock<'_>, path: &[u8]) -> io::Result<()> {
    let (addr, len) = unix_addr(path)?;
    // SAFETY: as in `unix_bind`.
    cvt(unsafe { connect(raw(sock), addr.as_ptr().cast(), len) }).map(drop)
}

/// One accept on a non-blocking AF_UNIX listener. std's `accept` cannot decode the
/// peer's address, so this asks for none. The listener comes from `unix_socket`,
/// so the accepted socket is never inheritable (see [`accept`]); the flag is
/// cleared anyway, for a listener adopted from elsewhere.
#[cfg(feature = "local")]
pub(crate) fn unix_accept(listener: Sock<'_>) -> io::Result<OwnedSocket> {
    #[cfg(any(test, net_io_shim))]
    super::shim::check(super::shim::Op::Accept)?;
    // SAFETY: `listener` is open; no address is asked for.
    let s = unsafe { accept_raw(raw(listener), std::ptr::null_mut(), std::ptr::null_mut()) };
    if s == c::INVALID_SOCKET {
        return Err(last_error());
    }
    // SAFETY: `s` was just accepted, is open, and is owned by no one else.
    let owned = unsafe { OwnedSocket::from_raw_socket(s as RawSocket) };
    // SAFETY: the handle is open; clearing the flag is the call's documented use.
    let ok = unsafe { SetHandleInformation(s as *mut c_void, c::HANDLE_FLAG_INHERIT, 0) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

#[cfg(feature = "local")]
const IO_REPARSE_TAG_AF_UNIX: u32 = 0x8000_0023;
#[cfg(feature = "local")]
const FILE_ATTRIBUTE_TAG_INFO: i32 = 9;
#[cfg(feature = "local")]
const FILE_READ_ATTRIBUTES: u32 = 0x80;
#[cfg(feature = "local")]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(feature = "local")]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// `FILE_ATTRIBUTE_TAG_INFO`.
#[cfg(feature = "local")]
#[repr(C)]
#[derive(Default)]
struct FileAttributeTagInfo {
    attributes: u32,
    tag: u32,
}

#[cfg(feature = "local")]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetFileInformationByHandleEx(
        file: *mut c_void,
        class: i32,
        info: *mut c_void,
        len: u32,
    ) -> i32;
}

/// Whether `path` is an AF_UNIX socket file: a reparse point with the tag
/// `IO_REPARSE_TAG_AF_UNIX`, and not any other kind (a cloud placeholder, an app
/// alias, a deduplicated file). The file itself is opened, not what it points to.
#[cfg(feature = "local")]
pub(crate) fn is_unix_socket_file(path: &std::path::Path) -> io::Result<bool> {
    use std::os::windows::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(7)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let mut info = FileAttributeTagInfo::default();
    // SAFETY: the handle is open; `info` is writable for the length given.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FILE_ATTRIBUTE_TAG_INFO,
            (&raw mut info).cast(),
            size_of::<FileAttributeTagInfo>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.tag == IO_REPARSE_TAG_AF_UNIX)
}

/// The process at the other end of an AF_UNIX connection.
pub(crate) fn unix_peer_pid(sock: Sock<'_>) -> io::Result<u32> {
    let (mut pid, mut returned) = (0u32, 0u32);
    // SAFETY: `pid` is writable for the stated length; no overlapped operation.
    cvt(unsafe {
        WSAIoctl(
            raw(sock),
            SIO_AF_UNIX_GETPEERPID,
            std::ptr::null(),
            0,
            (&raw mut pid).cast(),
            size_of::<u32>() as u32,
            &raw mut returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    })?;
    Ok(pid)
}

/// How many bytes describe a socket for another process (`WSAPROTOCOL_INFOW`).
#[cfg(feature = "local")]
pub(crate) const SHARED_SOCKET: usize = size_of::<WsaProtocolInfo>();

/// Describes `sock` for the process `pid`; the description works there alone.
#[cfg(feature = "local")]
pub(crate) fn share_socket(sock: Sock<'_>, pid: u32) -> io::Result<[u8; SHARED_SOCKET]> {
    let mut out = [0u8; SHARED_SOCKET];
    let mut info = std::mem::MaybeUninit::<WsaProtocolInfo>::zeroed();
    // SAFETY: `info` is writable for its size, and `sock` is open for the call.
    cvt(unsafe { WSADuplicateSocketW(raw(sock), pid, info.as_mut_ptr()) })?;
    // SAFETY: the call filled it, and every field is plain data.
    let bytes = unsafe { std::slice::from_raw_parts(info.as_ptr().cast::<u8>(), SHARED_SOCKET) };
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Held while a socket made from a description is checked and claimed, so two
/// hand-offs that name one handle (a description used twice, in one frame or two)
/// cannot both see it unclaimed.
#[cfg(feature = "local")]
static CLAIMING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The socket a description from [`share_socket`] names, not inheritable.
/// `AlreadyExists` when it names a socket this process already owns, through an
/// earlier description or any other way: that one keeps its single owner, and
/// nothing is closed.
///
/// Windows makes the socket in this process when the sender describes it, and the
/// description names it by its handle value here, so a forged one can name any
/// socket the process holds; `WSASocketW` then returns that socket. A fresh
/// duplicate is inheritable (the sender's flag), while every socket net-io or std
/// makes is not, and adoption clears the flag: a socket that is not inheritable is
/// already owned here and is left alone. The flag is the claim. It belongs to the
/// handle, so when the owner closes the socket and Windows gives the value to a
/// new duplicate, that one is inheritable again and is taken: nothing about a
/// value outlives its socket. The check and the clear run under one lock.
#[cfg(feature = "local")]
pub(crate) fn socket_from_shared(blob: &[u8; SHARED_SOCKET]) -> io::Result<OwnedSocket> {
    startup();
    let mut info = std::mem::MaybeUninit::<WsaProtocolInfo>::uninit();
    // SAFETY: `info` has room for the bytes, and any bytes are a valid WsaProtocolInfo.
    unsafe {
        std::ptr::copy_nonoverlapping(blob.as_ptr(), info.as_mut_ptr().cast::<u8>(), SHARED_SOCKET);
    }
    let claiming = CLAIMING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: the structure is live for the call; the kernel checks what it holds.
    let s = unsafe {
        WSASocketW(
            FROM_PROTOCOL_INFO,
            FROM_PROTOCOL_INFO,
            FROM_PROTOCOL_INFO,
            info.as_mut_ptr().cast(),
            0,
            c::WSA_FLAG_OVERLAPPED | c::WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if s == c::INVALID_SOCKET {
        return Err(last_error());
    }
    let mut flags = 0u32;
    // SAFETY: `flags` is written during the call; a value that is not an open
    // handle fails it. Nothing here takes ownership of `s` yet.
    if unsafe { GetHandleInformation(s as *mut c_void, &raw mut flags) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & c::HANDLE_FLAG_INHERIT == 0 {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists));
    }
    // SAFETY: `s` is open and inheritable, so the sender's duplicate made it and
    // nothing else in the process owns it; the lock keeps another adoption from
    // reaching this point with the same handle before the flag is cleared.
    let sock = unsafe { OwnedSocket::from_raw_socket(s as RawSocket) };
    // The flag passed above does not reach a socket made from a description (the
    // sender's duplicate is inheritable), so it is cleared here: this is the claim.
    // SAFETY: the handle is open; clearing the flag is the call's documented use.
    if unsafe { SetHandleInformation(s as *mut c_void, c::HANDLE_FLAG_INHERIT, 0) } == 0 {
        let e = io::Error::last_os_error();
        drop(sock);
        return Err(e);
    }
    drop(claiming);
    Ok(sock)
}

#[cfg(any(test, feature = "local"))]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetHandleInformation(handle: *mut c_void, flags: *mut u32) -> i32;
}

/// Whether a process this one starts with handle inheritance would get `sock`.
#[cfg(test)]
pub(crate) fn is_inheritable(sock: Sock<'_>) -> io::Result<bool> {
    let mut flags = 0u32;
    // SAFETY: the socket is open for the call; `flags` is written during it.
    if unsafe { GetHandleInformation(raw(sock) as *mut c_void, &raw mut flags) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(flags & c::HANDLE_FLAG_INHERIT != 0)
}

/// Bytes from the OS's preferred random source.
#[cfg(feature = "local")]
pub(crate) fn random_bytes(out: &mut [u8]) -> io::Result<()> {
    // SAFETY: `out` is writable for its length; a null algorithm with this flag means
    // the system's preferred source.
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            out.as_mut_ptr(),
            u32::try_from(out.len()).unwrap_or(u32::MAX),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(io::Error::other("BCryptGenRandom failed"));
    }
    Ok(())
}

/// Waits until any of `socks` (at most 64) can write or has failed; bit `i` of the
/// result stands for `socks[i]`, and 0 means the timeout passed. `WSAPoll` reports a
/// refused connect through `POLLERR` and `POLLHUP`, which every call watches.
pub(crate) fn wait_writable(socks: &[Sock<'_>], timeout: Duration) -> io::Result<u64> {
    let mut fds: Vec<WsaPollFd> = socks
        .iter()
        .map(|s| WsaPollFd {
            fd: raw(*s),
            events: c::POLLWRNORM,
            revents: 0,
        })
        .collect();
    let ms = poll_millis(Some(timeout));
    // SAFETY: `fds` is a live slice of initialized WSAPOLLFD structs whose sockets are
    // open for the call (borrowed in `socks`).
    retry_interrupted(|| cvt(unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, ms) }))?;
    Ok(fds
        .iter()
        .enumerate()
        .filter(|(_, f)| f.revents != 0)
        .fold(0, |mask, (i, _)| mask | (1 << i)))
}

/// Waits until `sock` is ready for `interest`, `wake` fires, or `timeout` passes.
pub(crate) fn wait(
    sock: Sock<'_>,
    interest: Interest,
    wake: Option<&Wake>,
    timeout: Option<Duration>,
) -> io::Result<Ready> {
    #[cfg(any(test, net_io_shim))]
    super::shim::check(super::shim::Op::Wait)?;
    let events = match interest {
        Interest::Read | Interest::Hangup => c::POLLRDNORM,
        Interest::Write => c::POLLWRNORM,
    };
    let mut fds = [
        WsaPollFd {
            fd: raw(sock),
            events,
            revents: 0,
        },
        WsaPollFd {
            fd: wake.map_or(c::INVALID_SOCKET, |w| w.channel.polled()),
            events: c::POLLRDNORM,
            revents: 0,
        },
    ];
    let nfds: u32 = if wake.is_some() { 2 } else { 1 };
    let ms = poll_millis(timeout);
    // SAFETY: `fds` is a live array of `nfds` initialized WSAPOLLFD structs whose
    // sockets are open for the call.
    let n = match retry_interrupted(|| cvt(unsafe { WSAPoll(fds.as_mut_ptr(), nfds, ms) })) {
        Ok(n) => n,
        // A kill's `CancelIoEx` ended the wait; the kill flag says why.
        Err(e) if e.raw_os_error() == Some(c::WSAEINTR) => return Ok(Ready::Woken),
        Err(e) => return Err(e),
    };
    if n == 0 {
        return Ok(Ready::TimedOut);
    }
    if fds[1].revents != 0 {
        if let Some(w) = wake {
            w.drain();
        }
        return Ok(Ready::Woken);
    }
    Ok(Ready::Socket)
}

/// Waits on the wake channel alone (or until `timeout`). `true` when woken.
pub(crate) fn wait_wake(wake: &Wake, timeout: Option<Duration>) -> io::Result<bool> {
    let mut fds = [WsaPollFd {
        fd: wake.channel.polled(),
        events: c::POLLRDNORM,
        revents: 0,
    }];
    let ms = poll_millis(timeout);
    // SAFETY: `fds` holds one initialized WSAPOLLFD whose socket `wake` owns for the call.
    let n = retry_interrupted(|| cvt(unsafe { WSAPoll(fds.as_mut_ptr(), 1, ms) }))?;
    if n > 0 {
        wake.drain();
    }
    Ok(n > 0)
}

/// Not used on Windows: `shutdown` does not wake a blocked receive there (spike S-2),
/// and net-io's Windows waits use wake sockets instead.
///
/// # Safety
///
/// `raw` must be an open socket for the call.
pub(crate) unsafe fn shutdown_read_raw(raw: RawSock) {
    // Not found is the usual answer: only a pipe's or a reactor's IO is overlapped.
    // SAFETY: `raw` is open, by this function's contract; null means all operations.
    let _ = unsafe { CancelIoEx(raw as usize as *mut c_void, std::ptr::null_mut()) };
}

fn clamp_int(n: u32) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// The `listen` backlog for `n` pending connections. Windows takes a plain number
/// as at most 200; a backlog past that is asked for as `SOMAXCONN_HINT(n)` (the
/// negative of `n`), which Windows holds to 200 to 65,535 (D-175).
fn backlog_arg(n: u32) -> i32 {
    const PLAIN_MAX: u32 = 200;
    const HINT_MAX: u32 = 65_535;
    if n <= PLAIN_MAX {
        clamp_int(n)
    } else {
        -clamp_int(n.min(HINT_MAX))
    }
}

/// Linger: `None` = off, `Some(0)` = abortive, `Some(d)` = wait up to `d` seconds.
pub(crate) fn set_linger(sock: Sock<'_>, linger: Option<Duration>) -> io::Result<()> {
    let value = Linger {
        l_onoff: u16::from(linger.is_some()),
        // Whole seconds, rounded up: a sub-second linger truncated to 0 would reset
        // the connection, the opposite of what was asked. Zero stays the reset.
        l_linger: linger.map_or(0, |d| {
            let secs = d.as_secs() + u64::from(d.subsec_nanos() > 0);
            u16::try_from(secs).unwrap_or(u16::MAX)
        }),
    };
    // SAFETY: `value` is a live repr(C) LINGER and the length is its size.
    let ret = unsafe {
        setsockopt(
            raw(sock),
            c::SOL_SOCKET,
            c::SO_LINGER,
            (&raw const value).cast::<u8>(),
            size_of::<Linger>() as i32,
        )
    };
    cvt(ret).map(drop)
}

/// The linger setting.
pub(crate) fn linger(sock: Sock<'_>) -> io::Result<Option<Duration>> {
    let mut value = Linger {
        l_onoff: 0,
        l_linger: 0,
    };
    let mut len = size_of::<Linger>() as i32;
    // SAFETY: `value` and `len` are live locals; `len` holds the struct's size.
    let ret = unsafe {
        getsockopt(
            raw(sock),
            c::SOL_SOCKET,
            c::SO_LINGER,
            (&raw mut value).cast::<u8>(),
            &raw mut len,
        )
    };
    cvt(ret)?;
    Ok((value.l_onoff != 0).then(|| Duration::from_secs(u64::from(value.l_linger))))
}

/// Keepalive (Windows 10 1709+ for idle and interval, 1703+ for count).
pub(crate) fn set_keepalive(
    sock: Sock<'_>,
    keepalive: Option<(Duration, Duration, u32)>,
) -> io::Result<()> {
    match keepalive {
        None => set_int(sock, c::SOL_SOCKET, c::SO_KEEPALIVE, 0),
        Some((idle, interval, count)) => {
            set_int(sock, c::SOL_SOCKET, c::SO_KEEPALIVE, 1)?;
            set_int(sock, c::IPPROTO_TCP, c::TCP_KEEPIDLE, secs(idle))?;
            set_int(sock, c::IPPROTO_TCP, c::TCP_KEEPINTVL, secs(interval))?;
            set_int(sock, c::IPPROTO_TCP, c::TCP_KEEPCNT, clamp_int(count))
        }
    }
}

/// The keepalive setting.
pub(crate) fn keepalive(sock: Sock<'_>) -> io::Result<Option<(Duration, Duration, u32)>> {
    if get_int(sock, c::SOL_SOCKET, c::SO_KEEPALIVE)? == 0 {
        return Ok(None);
    }
    let idle = get_int(sock, c::IPPROTO_TCP, c::TCP_KEEPIDLE)?;
    let interval = get_int(sock, c::IPPROTO_TCP, c::TCP_KEEPINTVL)?;
    let count = get_int(sock, c::IPPROTO_TCP, c::TCP_KEEPCNT)?;
    Ok(Some((
        Duration::from_secs(u64::try_from(idle).unwrap_or(0)),
        Duration::from_secs(u64::try_from(interval).unwrap_or(0)),
        u32::try_from(count).unwrap_or(0),
    )))
}

fn secs(d: Duration) -> i32 {
    i32::try_from(d.as_secs().max(1)).unwrap_or(i32::MAX)
}

/// Sets the don't-fragment bit on every datagram sent (`IP_DONTFRAGMENT`,
/// `IPV6_DONTFRAG`); an IPv6 socket that also carries IPv4 (`dual`) gets both.
#[cfg(feature = "udp")]
pub(crate) fn udp_dont_fragment(sock: Sock<'_>, v6: bool, dual: bool) -> io::Result<()> {
    if v6 {
        set_int(sock, c::IPPROTO_IPV6, c::IPV6_DONTFRAG, 1)?;
        if dual {
            set_int(sock, c::IPPROTO_IP, c::IP_DONTFRAGMENT, 1)?;
        }
        Ok(())
    } else {
        set_int(sock, c::IPPROTO_IP, c::IP_DONTFRAGMENT, 1)
    }
}

/// `WSABUF`.
#[cfg(feature = "udp")]
#[repr(C)]
struct WsaBuf {
    len: u32,
    buf: *mut u8,
}

/// `WSAMSG`.
#[cfg(feature = "udp")]
#[repr(C)]
struct WsaMsg {
    name: *mut c_void,
    namelen: i32,
    buffers: *mut WsaBuf,
    count: u32,
    control: WsaBuf,
    flags: u32,
}

/// `WSARecvMsg`, an extension function: looked up through `WSAIoctl`.
#[cfg(feature = "udp")]
type RecvMsg = unsafe extern "system" fn(
    s: Socket,
    msg: *mut WsaMsg,
    received: *mut u32,
    overlapped: *mut c_void,
    completion: *mut c_void,
) -> i32;

/// `WSAID_WSARECVMSG`, by its fields.
#[cfg(feature = "udp")]
#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[cfg(feature = "udp")]
const WSAID_WSARECVMSG: Guid = Guid {
    data1: 0xf689_d7c8,
    data2: 0x6f1f,
    data3: 0x436b,
    data4: [0x8a, 0x53, 0xe5, 0x4f, 0xe3, 0x51, 0xc3, 0x22],
};

/// The system's `WSARecvMsg`, looked up on the first socket that needs it. Every
/// UDP socket here comes from the system's own provider (`WSASocketW` with no
/// protocol info), so one lookup serves them all.
#[cfg(feature = "udp")]
fn recv_msg(sock: Sock<'_>) -> io::Result<RecvMsg> {
    static FOUND: std::sync::OnceLock<RecvMsg> = std::sync::OnceLock::new();
    if let Some(f) = FOUND.get() {
        return Ok(*f);
    }
    let guid = WSAID_WSARECVMSG;
    let mut f: Option<RecvMsg> = None;
    let mut returned = 0u32;
    // SAFETY: the code takes a GUID in and writes one function pointer, and `f`
    // (an `Option` of a function pointer, the size of a pointer, with `None` as null)
    // has room for it; both live for the call; `sock` is open.
    cvt(unsafe {
        WSAIoctl(
            raw(sock),
            c::SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw const guid).cast(),
            size_of::<Guid>() as u32,
            (&raw mut f).cast(),
            size_of::<Option<RecvMsg>>() as u32,
            &raw mut returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    })?;
    let f = f.ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
    Ok(*FOUND.get_or_init(|| f))
}

/// Asks for each datagram's ECN field (`IP_RECVECN`, `IPV6_RECVECN`); an IPv6
/// socket that also carries IPv4 (`dual`) asks for both.
#[cfg(feature = "udp")]
pub(crate) fn udp_ecn(sock: Sock<'_>, v6: bool, dual: bool) -> io::Result<()> {
    if v6 {
        set_int(sock, c::IPPROTO_IPV6, c::IPV6_RECVECN, 1)?;
        if dual {
            set_int(sock, c::IPPROTO_IP, c::IP_RECVECN, 1)?;
        }
        Ok(())
    } else {
        set_int(sock, c::IPPROTO_IP, c::IP_RECVECN, 1)
    }
}

/// Asks for each datagram's destination address (`IP_PKTINFO`, `IPV6_PKTINFO`);
/// an IPv6 socket that also carries IPv4 (`dual`) asks for both.
#[cfg(feature = "udp")]
pub(crate) fn udp_packet_info(sock: Sock<'_>, v6: bool, dual: bool) -> io::Result<()> {
    if v6 {
        set_int(sock, c::IPPROTO_IPV6, c::IPV6_PKTINFO, 1)?;
        if dual {
            set_int(sock, c::IPPROTO_IP, c::IP_PKTINFO, 1)?;
        }
        Ok(())
    } else {
        set_int(sock, c::IPPROTO_IP, c::IP_PKTINFO, 1)
    }
}

/// The largest run the stack may coalesce on receive: the most a UDP datagram can
/// carry.
#[cfg(feature = "udp")]
const COALESCED_MAX: i32 = 65_527;

/// Asks the stack to hand over runs of datagrams it coalesced
/// (`UDP_RECV_MAX_COALESCED_SIZE`), each with a `UDP_COALESCED_INFO` record.
#[cfg(feature = "udp")]
pub(crate) fn udp_gro(sock: Sock<'_>) -> io::Result<()> {
    set_int(
        sock,
        c::IPPROTO_UDP,
        c::UDP_RECV_MAX_COALESCED_SIZE,
        COALESCED_MAX,
    )
}

/// Whether the stack splits one send into datagrams (`UDP_SEND_MSG_SIZE`). A stack
/// without it might send the whole buffer as one datagram, so the option is read
/// first.
#[cfg(feature = "udp")]
pub(crate) fn udp_gso(sock: Sock<'_>) -> bool {
    get_int(sock, c::IPPROTO_UDP, c::UDP_SEND_MSG_SIZE).is_ok()
}

/// A segmented send is never refused for the path here: the stack segments in
/// software where the device cannot.
#[cfg(feature = "udp")]
pub(crate) fn gso_refused(_e: &io::Error) -> bool {
    false
}

/// Room for the control messages of one datagram, aligned for `WSACMSGHDR`: a
/// packet-info record of either family, an ECN record, and a segment record.
#[cfg(feature = "udp")]
#[repr(C, align(8))]
struct Control([u8; 128]);

/// `WSACMSGHDR` is 16 bytes (`SIZE_T` length, `INT` level, `INT` type); its data
/// starts at 16, and the next record at the length rounded up to 8.
#[cfg(feature = "udp")]
const CMSG_HDR: usize = 16;

/// One datagram with its destination, its ECN field, and the size of a coalesced
/// run, through `WSARecvMsg`.
#[cfg(feature = "udp")]
pub(crate) fn udp_recv_meta(sock: Sock<'_>, buf: &mut [u8]) -> io::Result<super::Meta> {
    #[cfg(any(test, net_io_shim))]
    let buf = match super::shim::io(super::shim::Op::Recv, buf.len())? {
        Some(n) => &mut buf[..n],
        None => buf,
    };
    let recv = recv_msg(sock)?;
    let mut addr = AddrBuf([0; 128]);
    let mut control = Control([0; 128]);
    let mut data = WsaBuf {
        len: u32::try_from(buf.len()).unwrap_or(u32::MAX),
        buf: buf.as_mut_ptr(),
    };
    let mut msg = WsaMsg {
        name: addr.0.as_mut_ptr().cast::<c_void>(),
        namelen: 128,
        buffers: &raw mut data,
        count: 1,
        control: WsaBuf {
            len: 128,
            buf: control.0.as_mut_ptr(),
        },
        flags: 0,
    };
    let mut got = 0u32;
    // SAFETY: `msg` points at `addr` (128 bytes), one buffer over `buf` (writable for
    // its stated length), and `control` (128 bytes); all live for the call, which is
    // not overlapped; `sock` is open and `recv` is the provider's `WSARecvMsg`.
    let ret = unsafe {
        recv(
            raw(sock),
            &raw mut msg,
            &raw mut got,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    let truncated = if ret == c::SOCKET_ERROR {
        let e = last_error();
        if e.raw_os_error() != Some(errno::WSAEMSGSIZE) {
            return Err(e);
        }
        got = data.len;
        true
    } else {
        msg.flags & c::MSG_TRUNC != 0
    };
    let from = decode_addr(&addr.0, msg.namelen)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    let used = (msg.control.len as usize).min(control.0.len());
    let (destination, ecn, segment) = parse_control(&control.0[..used]);
    Ok(super::Meta {
        len: got as usize,
        from,
        truncated,
        destination,
        ecn,
        segment,
    })
}

/// What a datagram's control messages say: the destination (`IN_PKTINFO` or
/// `IN6_PKTINFO`, the address first), the ECN field (an `INT`), and the size of
/// each datagram of a coalesced run (a `DWORD`); `None` and zeros where absent.
#[cfg(feature = "udp")]
fn parse_control(control: &[u8]) -> (Option<std::net::IpAddr>, u8, usize) {
    let (mut destination, mut ecn, mut segment) = (None, 0, 0);
    let mut at = 0;
    while at + CMSG_HDR <= control.len() {
        let field = |o: usize, n: usize| control.get(at + o..at + o + n);
        let (Some(len), Some(level), Some(ty)) = (field(0, 8), field(8, 4), field(12, 4)) else {
            break;
        };
        let len =
            usize::try_from(u64::from_ne_bytes(len.try_into().unwrap_or([0; 8]))).unwrap_or(0);
        let level = i32::from_ne_bytes(level.try_into().unwrap_or([0; 4]));
        let ty = i32::from_ne_bytes(ty.try_into().unwrap_or([0; 4]));
        if len < CMSG_HDR {
            break;
        }
        let bytes = |n: usize| {
            control
                .get(at + CMSG_HDR..at + CMSG_HDR + n)
                .filter(|_| len >= CMSG_HDR + n)
        };
        if level == c::IPPROTO_IP && ty == c::IP_PKTINFO {
            if let Some(o) = bytes(4).and_then(|o| <[u8; 4]>::try_from(o).ok()) {
                destination = Some(std::net::IpAddr::from(o));
            }
        } else if level == c::IPPROTO_IPV6 && ty == c::IPV6_PKTINFO {
            if let Some(o) = bytes(16).and_then(|o| <[u8; 16]>::try_from(o).ok()) {
                destination = Some(std::net::IpAddr::from(o));
            }
        }
        let value = bytes(4).map(|v| u32::from_ne_bytes(v.try_into().unwrap_or([0; 4])));
        let ecn_record = (level == c::IPPROTO_IP && ty == c::IP_ECN)
            || (level == c::IPPROTO_IPV6 && ty == c::IPV6_ECN);
        if let Some(v) = value {
            if ecn_record {
                ecn = v.to_le_bytes()[0] & 3;
            } else if level == c::IPPROTO_UDP && ty == c::UDP_COALESCED_INFO {
                segment = v as usize;
            }
        }
        at += (len + 7) & !7;
    }
    (destination, ecn, segment)
}

/// Writes one record of `data` at the start of `out`; returns its
/// `WSA_CMSG_SPACE`.
#[cfg(feature = "udp")]
fn put_record(out: &mut [u8], level: i32, ty: i32, data: &[u8]) -> usize {
    out[..8].copy_from_slice(&((CMSG_HDR + data.len()) as u64).to_ne_bytes());
    out[8..12].copy_from_slice(&level.to_ne_bytes());
    out[12..16].copy_from_slice(&ty.to_ne_bytes());
    out[CMSG_HDR..CMSG_HDR + data.len()].copy_from_slice(data);
    CMSG_HDR + ((data.len() + 7) & !7)
}

/// Sends one datagram to `to` with `ecn` in its ECN field, through `WSASendMsg`:
/// `IP_ECN` for an IPv4 datagram, an IPv4-mapped destination included, and
/// `IPV6_ECN` for an IPv6 one. Without `named`, the message names no address: a
/// send on a connected socket to its peer, `to`, which then gives only the family.
#[cfg(feature = "udp")]
pub(crate) fn udp_send_ecn(
    sock: Sock<'_>,
    buf: &[u8],
    to: SocketAddr,
    named: bool,
    ecn: u8,
) -> io::Result<usize> {
    udp_send_msg(sock, buf, to, named, Some(ecn), None, None)
}

/// Sends `buf` to `to` (as [`udp_send_ecn`] for `named`) through `WSASendMsg`,
/// with `ecn` in the ECN field when given, split by the stack into datagrams of
/// `segment` bytes, the last possibly shorter, when given (`UDP_SEND_MSG_SIZE`;
/// only where [`udp_gso`] said yes), and from `source` when given (`IP_PKTINFO`
/// or `IPV6_PKTINFO`, by the family the datagram goes out as; interface zero).
#[cfg(feature = "udp")]
pub(crate) fn udp_send_msg(
    sock: Sock<'_>,
    buf: &[u8],
    to: SocketAddr,
    named: bool,
    ecn: Option<u8>,
    segment: Option<u16>,
    source: Option<std::net::IpAddr>,
) -> io::Result<usize> {
    let mut addr = [0u8; 28];
    let addr_len = encode_addr(to, &mut addr);
    let v4 = match to {
        SocketAddr::V4(_) => true,
        SocketAddr::V6(a) => a.ip().to_ipv4_mapped().is_some(),
    };
    let (level, ty) = if v4 {
        (c::IPPROTO_IP, c::IP_ECN)
    } else {
        (c::IPPROTO_IPV6, c::IPV6_ECN)
    };
    let mut control = Control([0; 128]);
    let mut used = 0;
    if let Some(ecn) = ecn {
        let data = u32::from(ecn & 3).to_ne_bytes();
        used += put_record(&mut control.0, level, ty, &data);
    }
    if let Some(segment) = segment {
        let at = &mut control.0[used..];
        let data = u32::from(segment).to_ne_bytes();
        used += put_record(at, c::IPPROTO_UDP, c::UDP_SEND_MSG_SIZE, &data);
    }
    match (v4, source) {
        // `IN_PKTINFO`: the address, then the interface index.
        (true, Some(std::net::IpAddr::V4(a))) => {
            let mut data = [0u8; 8];
            data[..4].copy_from_slice(&a.octets());
            used += put_record(&mut control.0[used..], c::IPPROTO_IP, c::IP_PKTINFO, &data);
        }
        // `IN6_PKTINFO`, the same way.
        (false, Some(std::net::IpAddr::V6(a))) => {
            let mut data = [0u8; 20];
            data[..16].copy_from_slice(&a.octets());
            let at = &mut control.0[used..];
            used += put_record(at, c::IPPROTO_IPV6, c::IPV6_PKTINFO, &data);
        }
        _ => {}
    }
    let mut data = WsaBuf {
        len: u32::try_from(buf.len()).unwrap_or(u32::MAX),
        buf: buf.as_ptr().cast_mut(),
    };
    let msg = WsaMsg {
        name: if named {
            addr.as_mut_ptr().cast::<c_void>()
        } else {
            std::ptr::null_mut()
        },
        namelen: if named { addr_len } else { 0 },
        buffers: &raw mut data,
        count: 1,
        control: WsaBuf {
            len: used as u32,
            buf: if used == 0 {
                std::ptr::null_mut()
            } else {
                control.0.as_mut_ptr()
            },
        },
        flags: 0,
    };
    let mut sent = 0u32;
    // SAFETY: `msg` points at `addr` (its encoded length) or at no name, one buffer
    // over `buf` (the call only reads it), and `control` (`used` bytes of records,
    // or none); all live for the call, which is not overlapped; `sock` is open.
    cvt(unsafe {
        WSASendMsg(
            raw(sock),
            &raw const msg,
            0,
            &raw mut sent,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    })?;
    Ok(sent as usize)
}

/// Sets `SO_SNDBUF` and returns the effective value.
pub(crate) fn set_send_buffer(sock: Sock<'_>, bytes: u32) -> io::Result<u32> {
    set_int(sock, c::SOL_SOCKET, c::SO_SNDBUF, clamp_int(bytes))?;
    send_buffer(sock)
}

/// Whether a buffer size was refused as over the system's limit.
#[cfg(feature = "udp")]
pub(crate) fn buffer_size_refused(e: &io::Error) -> bool {
    e.raw_os_error() == Some(errno::WSAENOBUFS)
}

/// The effective `SO_SNDBUF`.
pub(crate) fn send_buffer(sock: Sock<'_>) -> io::Result<u32> {
    Ok(u32::try_from(get_int(sock, c::SOL_SOCKET, c::SO_SNDBUF)?).unwrap_or(0))
}

/// Sets `SO_RCVBUF` and returns the effective value.
pub(crate) fn set_receive_buffer(sock: Sock<'_>, bytes: u32) -> io::Result<u32> {
    set_int(sock, c::SOL_SOCKET, c::SO_RCVBUF, clamp_int(bytes))?;
    receive_buffer(sock)
}

/// The effective `SO_RCVBUF`.
pub(crate) fn receive_buffer(sock: Sock<'_>) -> io::Result<u32> {
    Ok(u32::try_from(get_int(sock, c::SOL_SOCKET, c::SO_RCVBUF)?).unwrap_or(0))
}

/// `TCP_NODELAY`.
pub(crate) fn set_nodelay(sock: Sock<'_>, on: bool) -> io::Result<()> {
    set_int(sock, c::IPPROTO_TCP, c::TCP_NODELAY, i32::from(on))
}

/// `TCP_NODELAY`.
pub(crate) fn nodelay(sock: Sock<'_>) -> io::Result<bool> {
    Ok(get_int(sock, c::IPPROTO_TCP, c::TCP_NODELAY)? != 0)
}

/// `IP_TTL` or `IPV6_UNICAST_HOPS`.
pub(crate) fn set_ttl(sock: Sock<'_>, v6: bool, hops: u8) -> io::Result<()> {
    if v6 {
        set_int(sock, c::IPPROTO_IPV6, c::IPV6_UNICAST_HOPS, i32::from(hops))
    } else {
        set_int(sock, c::IPPROTO_IP, c::IP_TTL, i32::from(hops))
    }
}

/// `IP_TTL` or `IPV6_UNICAST_HOPS`.
pub(crate) fn ttl(sock: Sock<'_>, v6: bool) -> io::Result<u8> {
    let v = if v6 {
        get_int(sock, c::IPPROTO_IPV6, c::IPV6_UNICAST_HOPS)?
    } else {
        get_int(sock, c::IPPROTO_IP, c::IP_TTL)?
    };
    Ok(u8::try_from(v).unwrap_or(u8::MAX))
}

/// Socket handles are not drawn from a small per-process table on Windows.
pub(crate) fn descriptor_limit() -> Option<u64> {
    None
}

/// No-op on Windows: the process heap decommits large free blocks on its own,
/// and net-io declares no heap call for a forced trim.
pub(crate) fn release_free_memory() -> bool {
    false
}

/// A wake-up channel: a socket a wait can include, and an event for the waits
/// that cannot take a socket (named pipes).
///
/// The socket is an AF_UNIX connection to this process itself, which holds no
/// port: a server's wakes (one per blocking worker and accept thread) once took
/// a loopback UDP port each, and a process that had just made thousands of short
/// loopback connections could fail to get one (`WSAENOBUFS`, D-244). The UDP
/// pair stays as the fallback where AF_UNIX is missing (Windows before 1803) or
/// the temporary folder's path is too long for a socket address.
#[derive(Debug)]
pub(crate) struct Wake {
    channel: Channel,
    event: OwnedHandle,
    thread: std::sync::OnceLock<std::thread::Thread>,
}

#[derive(Debug)]
enum Channel {
    /// The two ends of an AF_UNIX connection: a wake writes to `tx`, a wait
    /// includes `rx`. Both are non-blocking.
    Unix { rx: TcpStream, tx: TcpStream },
    /// A loopback UDP socket connected to itself, non-blocking.
    Udp(UdpSocket),
}

impl Channel {
    /// `n` channels: AF_UNIX connections made through one listening socket, or
    /// UDP pairs if that fails.
    fn many(n: usize) -> io::Result<Vec<Channel>> {
        match unix_pairs(n) {
            Ok(pairs) => Ok(pairs
                .into_iter()
                .map(|(rx, tx)| Channel::Unix { rx, tx })
                .collect()),
            Err(_) => (0..n)
                .map(|_| {
                    let socket = UdpSocket::bind("127.0.0.1:0")?;
                    socket.connect(socket.local_addr()?)?;
                    socket.set_nonblocking(true)?;
                    Ok(Channel::Udp(socket))
                })
                .collect(),
        }
    }

    /// The socket a wait includes.
    fn polled(&self) -> Socket {
        match self {
            Channel::Unix { rx, .. } => rx.as_raw_socket() as Socket,
            Channel::Udp(s) => s.as_raw_socket() as Socket,
        }
    }

    fn send(&self) {
        match self {
            // A full buffer means a wake is already pending.
            Channel::Unix { tx, .. } => {
                let mut tx: &TcpStream = tx;
                let _ = tx.write(&[1]);
            }
            Channel::Udp(s) => {
                let _ = s.send(&[1]);
            }
        }
    }

    fn drain(&self) {
        let mut buf = [0u8; 64];
        match self {
            Channel::Unix { rx, .. } => {
                let mut rx: &TcpStream = rx;
                while matches!(rx.read(&mut buf), Ok(n) if n > 0) {}
            }
            Channel::Udp(s) => while s.recv(&mut buf).is_ok() {},
        }
    }
}

/// `n` AF_UNIX connections from this process to itself, each `(rx, tx)` and
/// non-blocking, made through one listening socket whose file lives in the
/// temporary folder only until the last is accepted (one file for a whole
/// server's wakes: creating and deleting it is most of the cost). Each accepted
/// end must report this process as its peer, so a connection another process
/// slipped in is closed and never used.
fn unix_pairs(n: usize) -> io::Result<Vec<(TcpStream, TcpStream)>> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let path = std::env::temp_dir().join(format!(
        "net-io-wake-{pid}-{}.sock",
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let bytes = path
        .to_str()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?
        .as_bytes();
    let listener = unix_socket()?;
    unix_bind(listener.as_socket(), bytes, 8)?;
    let pairs = (0..n)
        .map(|_| {
            let tx = unix_socket()?;
            unix_connect(tx.as_socket(), bytes)?;
            // Our connection is queued, so each accept returns at once; at most
            // the backlog's worth of others can come before it.
            for _ in 0..16 {
                // SAFETY: `listener` is open; no address is asked for.
                let s = unsafe {
                    accept_raw(
                        raw(listener.as_socket()),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if s == c::INVALID_SOCKET {
                    return Err(last_error());
                }
                // SAFETY: `s` was just accepted, is open, and is owned by no one else.
                let rx = unsafe { OwnedSocket::from_raw_socket(s as RawSocket) };
                if unix_peer_pid(rx.as_socket())? != pid || unix_peer_pid(tx.as_socket())? != pid {
                    continue;
                }
                let (rx, tx) = (TcpStream::from(rx), TcpStream::from(tx));
                rx.set_nonblocking(true)?;
                tx.set_nonblocking(true)?;
                return Ok((rx, tx));
            }
            Err(io::Error::from(io::ErrorKind::ConnectionRefused))
        })
        .collect();
    drop(listener);
    let _ = std::fs::remove_file(&path);
    pairs
}

impl Wake {
    pub(crate) fn new() -> io::Result<Wake> {
        Wake::many(1)?
            .pop()
            .ok_or_else(|| io::Error::from(io::ErrorKind::Other))
    }

    /// `n` wakes, made together: one listening socket for all of them.
    pub(crate) fn many(n: usize) -> io::Result<Vec<Wake>> {
        Channel::many(n)?.into_iter().map(Wake::with).collect()
    }

    fn with(channel: Channel) -> io::Result<Wake> {
        // SAFETY: no attributes, no name; an auto-reset event, not signaled.
        let raw = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Wake {
            channel,
            // SAFETY: `raw` was just returned, is open, and has no other owner.
            event: unsafe { OwnedHandle::from_raw_handle(raw) },
            thread: std::sync::OnceLock::new(),
        })
    }

    /// Whether the channel holds a port (the UDP fallback).
    #[cfg(test)]
    pub(crate) fn holds_port(&self) -> bool {
        matches!(self.channel, Channel::Udp(_))
    }

    /// Also unpark this thread on every wake (a worker parked without a socket).
    pub(crate) fn bind_thread(&self, thread: std::thread::Thread) {
        let _ = self.thread.set(thread);
    }

    /// Ends the current or next wait that includes this channel. Never blocks.
    pub(crate) fn wake(&self) {
        self.channel.send();
        // SAFETY: the event is open while `self` lives.
        let _ = unsafe { SetEvent(self.event.as_raw_handle()) };
        if let Some(t) = self.thread.get() {
            t.unpark();
        }
    }

    /// Kicks are a Linux mechanism (D-248): Windows workers always wait first.
    #[allow(clippy::unused_self)]
    pub(crate) fn kick(&self) -> Option<&super::Kick> {
        None
    }

    /// Kicks are a Linux mechanism: nothing to turn on.
    #[allow(clippy::unused_self)]
    pub(crate) fn enable_kick(&self, _: i32) {}

    /// Kicks are a Linux mechanism: nothing heard through one to consume.
    pub(crate) fn clear(&self) {
        self.drain();
    }

    fn drain(&self) {
        self.channel.drain();
    }

    /// The event a wait on a pipe includes.
    #[cfg(feature = "local")]
    pub(super) fn event_raw(&self) -> *mut c_void {
        self.event.as_raw_handle()
    }

    /// Consumes a wake seen through the event.
    #[cfg(feature = "local")]
    pub(super) fn take(&self) {
        self.drain();
    }
}

/// Signature checks for the layout tests: an extern declaration here and the
/// `windows-sys` one are both cast to an `extern "system"` function pointer, and
/// every argument and the result reduced to what the calling convention sees (an
/// integer of a size and signedness, or a pointer). Pointer types differ between
/// the two only in what they point to, which the convention does not see.
#[cfg(test)]
pub(super) mod abi {
    use std::mem::size_of;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Shape {
        Int { bytes: usize, signed: bool },
        Ptr,
    }

    pub(crate) trait Arg {
        const SHAPE: Shape;
    }

    macro_rules! ints {
        ($($t:ty => $signed:expr),*) => {
            $(impl Arg for $t {
                const SHAPE: Shape = Shape::Int { bytes: size_of::<$t>(), signed: $signed };
            })*
        };
    }
    ints!(i8 => true, i16 => true, i32 => true, i64 => true, isize => true,
          u8 => false, u16 => false, u32 => false, u64 => false, usize => false);

    impl<T> Arg for *mut T {
        const SHAPE: Shape = Shape::Ptr;
    }

    impl<T> Arg for *const T {
        const SHAPE: Shape = Shape::Ptr;
    }

    /// `WSAIoctl`'s completion routine: a nullable function pointer.
    impl Arg for windows_sys::Win32::Networking::WinSock::LPWSAOVERLAPPED_COMPLETION_ROUTINE {
        const SHAPE: Shape = Shape::Ptr;
    }

    pub(crate) trait Sig {
        fn shape() -> Vec<Shape>;
    }

    macro_rules! sigs {
        ($($a:ident)*) => {
            impl<R: Arg, $($a: Arg),*> Sig for unsafe extern "system" fn($($a),*) -> R {
                fn shape() -> Vec<Shape> {
                    vec![$(<$a as Arg>::SHAPE,)* R::SHAPE]
                }
            }
        };
    }
    sigs!();
    sigs!(A);
    sigs!(A B);
    sigs!(A B C);
    sigs!(A B C D);
    sigs!(A B C D E);
    sigs!(A B C D E F);
    sigs!(A B C D E F G);
    sigs!(A B C D E F G H);
    sigs!(A B C D E F G H I);

    pub(crate) fn shape<F: Sig>(_: F) -> Vec<Shape> {
        F::shape()
    }

    /// Asserts that `$ours` and `$theirs`, each cast to a function pointer with as
    /// many arguments as there are `_`, have the same shape.
    macro_rules! same_abi {
        ($ours:path, $theirs:path, $($arg:tt)*) => {
            assert_eq!(
                $crate::sys::windows::abi::shape(
                    $ours as unsafe extern "system" fn($($arg)*) -> _
                ),
                $crate::sys::windows::abi::shape(
                    $theirs as unsafe extern "system" fn($($arg)*) -> _
                ),
                "{}",
                stringify!($ours)
            )
        };
    }
    pub(crate) use same_abi;

    /// The shapes tell arity, size, signedness, and pointers apart.
    #[test]
    fn test_shapes_tell_signatures_apart() {
        extern "system" fn a(_: i32, _: *mut u8) -> i32 {
            0
        }
        extern "system" fn b(_: u32, _: *const u16) -> i32 {
            0
        }
        extern "system" fn c(_: i64, _: usize) -> i32 {
            0
        }
        extern "system" fn d(_: i32, _: *const u32) -> i32 {
            0
        }
        extern "system" fn e(_: i32) -> i32 {
            0
        }
        let a = shape(a as unsafe extern "system" fn(_, _) -> _);
        let b = shape(b as unsafe extern "system" fn(_, _) -> _);
        let c = shape(c as unsafe extern "system" fn(_, _) -> _);
        let d = shape(d as unsafe extern "system" fn(_, _) -> _);
        let e = shape(e as unsafe extern "system" fn(_) -> _);
        assert_ne!(a, b, "signedness");
        assert_ne!(a, c, "size and pointer");
        assert_ne!(a, e, "arity");
        assert_eq!(a, d, "what a pointer points to is not seen");
    }
}

#[cfg(test)]
mod layout {
    //! Cross-checks the declarations above against `windows-sys` (a dev-dependency).
    use super::*;
    use windows_sys::Win32::Foundation as wf;
    use windows_sys::Win32::Networking::WinSock as ws;

    #[test]
    fn test_layout_constants_match_windows_sys() {
        assert_eq!(c::AF_INET as i64, ws::AF_INET as i64);
        assert_eq!(c::AF_INET6 as i64, ws::AF_INET6 as i64);
        assert_eq!(c::SOCK_STREAM as i64, ws::SOCK_STREAM as i64);
        assert_eq!(c::IPPROTO_IP as i64, ws::IPPROTO_IP as i64);
        assert_eq!(c::IPPROTO_TCP as i64, ws::IPPROTO_TCP as i64);
        assert_eq!(c::IPPROTO_IPV6 as i64, ws::IPPROTO_IPV6 as i64);
        assert_eq!(c::SOL_SOCKET as i64, ws::SOL_SOCKET as i64);
        assert_eq!(c::SO_ACCEPTCONN as i64, ws::SO_ACCEPTCONN as i64);
        assert_eq!(c::SO_REUSEADDR as i64, ws::SO_REUSEADDR as i64);
        assert_eq!(
            c::SO_EXCLUSIVEADDRUSE as i64,
            ws::SO_EXCLUSIVEADDRUSE as i64
        );
        assert_eq!(c::SO_KEEPALIVE as i64, ws::SO_KEEPALIVE as i64);
        assert_eq!(c::SO_LINGER as i64, ws::SO_LINGER as i64);
        assert_eq!(c::SO_SNDBUF as i64, ws::SO_SNDBUF as i64);
        assert_eq!(c::SO_RCVBUF as i64, ws::SO_RCVBUF as i64);
        assert_eq!(c::SO_ERROR as i64, ws::SO_ERROR as i64);
        assert_eq!(c::SO_TYPE as i64, ws::SO_TYPE as i64);
        assert_eq!(c::TCP_NODELAY as i64, ws::TCP_NODELAY as i64);
        assert_eq!(c::TCP_KEEPIDLE as i64, ws::TCP_KEEPIDLE as i64);
        assert_eq!(c::TCP_KEEPCNT as i64, ws::TCP_KEEPCNT as i64);
        assert_eq!(c::TCP_KEEPINTVL as i64, ws::TCP_KEEPINTVL as i64);
        assert_eq!(c::IP_TTL as i64, ws::IP_TTL as i64);
        assert_eq!(c::IPV6_UNICAST_HOPS as i64, ws::IPV6_UNICAST_HOPS as i64);
        assert_eq!(c::IPV6_V6ONLY as i64, ws::IPV6_V6ONLY as i64);
        assert_eq!(c::POLLRDNORM as i64, ws::POLLRDNORM as i64);
        assert_eq!(c::POLLWRNORM as i64, ws::POLLWRNORM as i64);
        assert_eq!(
            c::WSA_FLAG_OVERLAPPED as i64,
            ws::WSA_FLAG_OVERLAPPED as i64
        );
        assert_eq!(
            c::WSA_FLAG_NO_HANDLE_INHERIT as i64,
            ws::WSA_FLAG_NO_HANDLE_INHERIT as i64
        );
        assert_eq!(
            c::HANDLE_FLAG_INHERIT as i64,
            wf::HANDLE_FLAG_INHERIT as i64
        );
        assert_eq!(c::INVALID_SOCKET, ws::INVALID_SOCKET);
        assert_eq!(c::SOCKET_ERROR as i64, ws::SOCKET_ERROR as i64);
        assert_eq!(c::WSAEWOULDBLOCK as i64, ws::WSAEWOULDBLOCK as i64);
    }

    #[test]
    fn test_layout_errno_match_windows_sys() {
        use errno::*;
        assert_eq!(WSAEBADF as i64, ws::WSAEBADF as i64);
        assert_eq!(WSAEACCES as i64, ws::WSAEACCES as i64);
        assert_eq!(WSAEINVAL as i64, ws::WSAEINVAL as i64);
        assert_eq!(WSAEMFILE as i64, ws::WSAEMFILE as i64);
        assert_eq!(WSAENOTSOCK as i64, ws::WSAENOTSOCK as i64);
        assert_eq!(WSAEADDRINUSE as i64, ws::WSAEADDRINUSE as i64);
        assert_eq!(WSAEADDRNOTAVAIL as i64, ws::WSAEADDRNOTAVAIL as i64);
        assert_eq!(WSAENETUNREACH as i64, ws::WSAENETUNREACH as i64);
        assert_eq!(WSAENOBUFS as i64, ws::WSAENOBUFS as i64);
        assert_eq!(WSAETIMEDOUT as i64, ws::WSAETIMEDOUT as i64);
        assert_eq!(WSAECONNREFUSED as i64, ws::WSAECONNREFUSED as i64);
        assert_eq!(WSAEHOSTUNREACH as i64, ws::WSAEHOSTUNREACH as i64);
    }

    #[test]
    fn test_layout_structs_match_windows_sys() {
        assert_eq!(size_of::<SockaddrIn>(), size_of::<ws::SOCKADDR_IN>());
        assert_eq!(size_of::<SockaddrIn6>(), size_of::<ws::SOCKADDR_IN6>());
        assert_eq!(size_of::<Linger>(), size_of::<ws::LINGER>());
        assert_eq!(size_of::<WsaPollFd>(), size_of::<ws::WSAPOLLFD>());
        assert_eq!(size_of::<WsaData>(), size_of::<ws::WSADATA>());
        assert_eq!(
            std::mem::offset_of!(WsaPollFd, revents),
            std::mem::offset_of!(ws::WSAPOLLFD, revents)
        );
        assert_eq!(
            std::mem::offset_of!(WsaData, lp_vendor_info),
            std::mem::offset_of!(ws::WSADATA, lpVendorInfo)
        );
        assert_eq!(
            std::mem::offset_of!(SockaddrIn6, sin6_scope_id),
            std::mem::offset_of!(ws::SOCKADDR_IN6, Anonymous)
        );
    }

    #[cfg(feature = "local")]
    #[test]
    fn test_layout_socket_files_match_windows_sys() {
        use windows_sys::Win32::Storage::FileSystem as fs;
        assert_eq!(FILE_ATTRIBUTE_TAG_INFO, fs::FileAttributeTagInfo);
        assert_eq!(FILE_READ_ATTRIBUTES, fs::FILE_READ_ATTRIBUTES);
        assert_eq!(
            FILE_FLAG_OPEN_REPARSE_POINT,
            fs::FILE_FLAG_OPEN_REPARSE_POINT
        );
        assert_eq!(FILE_FLAG_BACKUP_SEMANTICS, fs::FILE_FLAG_BACKUP_SEMANTICS);
        assert_eq!(
            size_of::<FileAttributeTagInfo>(),
            size_of::<fs::FILE_ATTRIBUTE_TAG_INFO>()
        );
        assert_eq!(
            std::mem::offset_of!(FileAttributeTagInfo, tag),
            std::mem::offset_of!(fs::FILE_ATTRIBUTE_TAG_INFO, ReparseTag)
        );
        // `IO_REPARSE_TAG_AF_UNIX` is not in the enabled windows-sys features: a
        // socket file made here carries it.
        let path = std::env::temp_dir().join(format!("nio-tag-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let sock = unix_socket().unwrap();
        unix_bind(sock.as_socket(), path.to_str().unwrap().as_bytes(), 1).unwrap();
        assert!(is_unix_socket_file(&path).unwrap());
        drop(sock);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"x").unwrap();
        assert!(!is_unix_socket_file(&path).unwrap());
        std::fs::remove_file(&path).unwrap();
    }

    /// Accepted sockets are never inheritable when the listener was created
    /// without inheritance, even before `accept` clears the flag.
    #[test]
    fn test_accepted_sockets_start_non_inheritable() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _) = listener.accept().unwrap();
        assert!(!is_inheritable(stream.as_socket()).unwrap());
    }

    #[cfg(feature = "local")]
    #[test]
    fn test_accepted_unix_sockets_start_non_inheritable() {
        let path = std::env::temp_dir().join(format!("nio-inh-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let bytes = path.to_str().unwrap().as_bytes();
        let listener = unix_socket().unwrap();
        unix_bind(listener.as_socket(), bytes, 1).unwrap();
        let client = unix_socket().unwrap();
        unix_connect(client.as_socket(), bytes).unwrap();
        // SAFETY: the listener is open; no address is asked for.
        let s = unsafe {
            accept_raw(
                raw(listener.as_socket()),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_ne!(s, c::INVALID_SOCKET);
        // SAFETY: `s` was just accepted and is owned by no one else.
        let accepted = unsafe { OwnedSocket::from_raw_socket(s as RawSocket) };
        assert!(!is_inheritable(accepted.as_socket()).unwrap());
        drop((accepted, client, listener));
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(feature = "udp")]
    #[test]
    fn test_layout_udp_matches_windows_sys() {
        assert_eq!(c::SOCK_DGRAM as i64, ws::SOCK_DGRAM as i64);
        assert_eq!(c::IPPROTO_UDP as i64, ws::IPPROTO_UDP as i64);
        assert_eq!(c::SIO_UDP_CONNRESET as i64, ws::SIO_UDP_CONNRESET as i64);
        assert_eq!(c::SIO_UDP_NETRESET as i64, ws::SIO_UDP_NETRESET as i64);
        assert_eq!(c::IP_DONTFRAGMENT as i64, ws::IP_DONTFRAGMENT as i64);
        assert_eq!(c::IPV6_DONTFRAG as i64, ws::IPV6_DONTFRAG as i64);
        assert_eq!(c::IP_RECVECN as i64, ws::IP_RECVECN as i64);
        assert_eq!(c::IPV6_RECVECN as i64, ws::IPV6_RECVECN as i64);
        assert_eq!(c::IP_ECN as i64, ws::IP_ECN as i64);
        assert_eq!(c::IPV6_ECN as i64, ws::IPV6_ECN as i64);
        assert_eq!(c::MSG_TRUNC as i64, ws::MSG_TRUNC as i64);
        assert_eq!(c::UDP_SEND_MSG_SIZE as i64, ws::UDP_SEND_MSG_SIZE as i64);
        assert_eq!(c::IP_PKTINFO as i64, ws::IP_PKTINFO as i64);
        assert_eq!(c::IPV6_PKTINFO as i64, ws::IPV6_PKTINFO as i64);
        assert_eq!(std::mem::offset_of!(ws::IN_PKTINFO, ipi_addr), 0);
        assert_eq!(size_of::<ws::IN_PKTINFO>(), 8);
        assert_eq!(std::mem::offset_of!(ws::IN6_PKTINFO, ipi6_addr), 0);
        assert_eq!(size_of::<ws::IN6_PKTINFO>(), 20);
        assert_eq!(
            c::UDP_RECV_MAX_COALESCED_SIZE as i64,
            ws::UDP_RECV_MAX_COALESCED_SIZE as i64
        );
        assert_eq!(c::UDP_COALESCED_INFO as i64, ws::UDP_COALESCED_INFO as i64);
        assert_eq!(
            c::SIO_GET_EXTENSION_FUNCTION_POINTER as i64,
            ws::SIO_GET_EXTENSION_FUNCTION_POINTER as i64
        );
        let guid = ws::WSAID_WSARECVMSG;
        assert_eq!(
            (
                WSAID_WSARECVMSG.data1,
                WSAID_WSARECVMSG.data2,
                WSAID_WSARECVMSG.data3,
                WSAID_WSARECVMSG.data4
            ),
            (guid.data1, guid.data2, guid.data3, guid.data4)
        );
        assert_eq!(size_of::<Guid>(), size_of::<windows_sys::core::GUID>());
        assert_eq!(size_of::<WsaBuf>(), size_of::<ws::WSABUF>());
        assert_eq!(
            std::mem::offset_of!(WsaBuf, buf),
            std::mem::offset_of!(ws::WSABUF, buf)
        );
        assert_eq!(size_of::<WsaMsg>(), size_of::<ws::WSAMSG>());
        for (ours, theirs) in [
            (
                std::mem::offset_of!(WsaMsg, namelen),
                std::mem::offset_of!(ws::WSAMSG, namelen),
            ),
            (
                std::mem::offset_of!(WsaMsg, buffers),
                std::mem::offset_of!(ws::WSAMSG, lpBuffers),
            ),
            (
                std::mem::offset_of!(WsaMsg, count),
                std::mem::offset_of!(ws::WSAMSG, dwBufferCount),
            ),
            (
                std::mem::offset_of!(WsaMsg, control),
                std::mem::offset_of!(ws::WSAMSG, Control),
            ),
            (
                std::mem::offset_of!(WsaMsg, flags),
                std::mem::offset_of!(ws::WSAMSG, dwFlags),
            ),
        ] {
            assert_eq!(ours, theirs);
        }
        assert_eq!(CMSG_HDR, size_of::<ws::CMSGHDR>());
        assert_eq!(errno::WSAEMSGSIZE as i64, ws::WSAEMSGSIZE as i64);
        assert_eq!(errno::WSAENETRESET as i64, ws::WSAENETRESET as i64);
        assert!(size_of::<AddrBuf>() >= size_of::<ws::SOCKADDR_STORAGE>());
    }

    #[cfg(feature = "udp")]
    #[test]
    fn test_udp_dont_fragment_sets_the_option() {
        let a = udp_bind("127.0.0.1:0".parse().unwrap(), true).unwrap();
        udp_dont_fragment(a.as_socket(), false, false).unwrap();
        assert_eq!(
            get_int(a.as_socket(), c::IPPROTO_IP, c::IP_DONTFRAGMENT).unwrap(),
            1
        );
        let b = udp_bind("[::]:0".parse().unwrap(), false).unwrap();
        udp_dont_fragment(b.as_socket(), true, true).unwrap();
        assert_eq!(
            get_int(b.as_socket(), c::IPPROTO_IPV6, c::IPV6_DONTFRAG).unwrap(),
            1
        );
        assert_eq!(
            get_int(b.as_socket(), c::IPPROTO_IP, c::IP_DONTFRAGMENT).unwrap(),
            1
        );
    }

    #[cfg(feature = "udp")]
    #[test]
    fn test_udp_recv_reports_truncation_and_source() {
        let a = udp_bind("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let b = udp_bind("[::1]:0".parse().unwrap(), true).unwrap();
        let src = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        src.send_to(&[1u8; 100], a.local_addr().unwrap()).unwrap();
        let mut small = [0u8; 10];
        let (n, from, truncated) = udp_recv_from(a.as_socket(), &mut small).unwrap();
        assert!(truncated);
        assert_eq!(n, 10);
        assert_eq!(from, src.local_addr().unwrap());
        let src6 = std::net::UdpSocket::bind("[::1]:0").unwrap();
        src6.send_to(&[], b.local_addr().unwrap()).unwrap();
        let (n, from, truncated) = udp_recv_from(b.as_socket(), &mut small).unwrap();
        assert_eq!((n, truncated), (0, false));
        assert_eq!(from, src6.local_addr().unwrap());
    }

    /// Every function declared in this file against its `windows-sys` declaration.
    #[test]
    fn test_layout_signatures_match_windows_sys() {
        use super::abi::same_abi;
        use windows_sys::Win32::System::{IO as io_sys, Performance as perf, Threading as th};
        same_abi!(WSAStartup, ws::WSAStartup, _, _);
        same_abi!(WSASocketW, ws::WSASocketW, _, _, _, _, _, _);
        same_abi!(bind, ws::bind, _, _, _);
        same_abi!(listen, ws::listen, _, _);
        same_abi!(connect, ws::connect, _, _, _);
        same_abi!(setsockopt, ws::setsockopt, _, _, _, _, _);
        same_abi!(getsockopt, ws::getsockopt, _, _, _, _, _);
        same_abi!(WSAPoll, ws::WSAPoll, _, _, _);
        same_abi!(WSAGetLastError, ws::WSAGetLastError,);
        same_abi!(SetHandleInformation, wf::SetHandleInformation, _, _, _);
        same_abi!(GetHandleInformation, wf::GetHandleInformation, _, _);
        same_abi!(
            GetActiveProcessorGroupCount,
            th::GetActiveProcessorGroupCount,
        );
        same_abi!(GetActiveProcessorCount, th::GetActiveProcessorCount, _);
        same_abi!(GetCurrentThread, th::GetCurrentThread,);
        same_abi!(SetThreadGroupAffinity, th::SetThreadGroupAffinity, _, _, _);
        same_abi!(CreateEventW, th::CreateEventW, _, _, _, _);
        same_abi!(SetEvent, th::SetEvent, _);
        same_abi!(CancelIoEx, io_sys::CancelIoEx, _, _);
        same_abi!(QueryPerformanceCounter, perf::QueryPerformanceCounter, _);
        same_abi!(
            QueryPerformanceFrequency,
            perf::QueryPerformanceFrequency,
            _
        );
        #[cfg(feature = "udp")]
        same_abi!(recvfrom, ws::recvfrom, _, _, _, _, _, _);
        #[cfg(feature = "udp")]
        same_abi!(WSASendMsg, ws::WSASendMsg, _, _, _, _, _, _);
        #[cfg(any(feature = "udp", feature = "local"))]
        same_abi!(WSAIoctl, ws::WSAIoctl, _, _, _, _, _, _, _, _, _);
        #[cfg(feature = "local")]
        {
            use windows_sys::Win32::Security::Cryptography as crypt;
            use windows_sys::Win32::Storage::FileSystem as fs;
            same_abi!(accept_raw, ws::accept, _, _, _);
            same_abi!(WSADuplicateSocketW, ws::WSADuplicateSocketW, _, _, _);
            same_abi!(BCryptGenRandom, crypt::BCryptGenRandom, _, _, _, _);
            same_abi!(
                GetFileInformationByHandleEx,
                fs::GetFileInformationByHandleEx,
                _,
                _,
                _,
                _
            );
        }
    }

    /// Constants and layouts the tests above do not reach.
    #[test]
    fn test_layout_remaining_constants_and_offsets_match_windows_sys() {
        use std::mem::offset_of;
        use windows_sys::Win32::System::SystemInformation as si;
        assert_eq!(c::TCP_MAXRT as i64, ws::TCP_MAXRT as i64);
        assert_eq!(c::TCP_FASTOPEN as i64, ws::TCP_FASTOPEN as i64);
        assert_eq!(c::WSAEINTR as i64, ws::WSAEINTR as i64);
        assert_eq!(size_of::<GroupAffinity>(), size_of::<si::GROUP_AFFINITY>());
        assert_eq!(
            offset_of!(GroupAffinity, group),
            offset_of!(si::GROUP_AFFINITY, Group)
        );
        #[cfg(feature = "local")]
        {
            use windows_sys::Win32::Security::Cryptography as crypt;
            assert_eq!(c::AF_UNIX as i64, ws::AF_UNIX as i64);
            assert_eq!(
                SIO_AF_UNIX_GETPEERPID as i64,
                ws::SIO_AF_UNIX_GETPEERPID as i64
            );
            assert_eq!(FROM_PROTOCOL_INFO as i64, ws::FROM_PROTOCOL_INFO as i64);
            assert_eq!(
                BCRYPT_USE_SYSTEM_PREFERRED_RNG as i64,
                crypt::BCRYPT_USE_SYSTEM_PREFERRED_RNG as i64
            );
            let path = size_of::<ws::SOCKADDR_UN>() - offset_of!(ws::SOCKADDR_UN, sun_path);
            assert_eq!(UNIX_PATH_MAX, path);
        }
        #[cfg(any(feature = "reactor", feature = "local"))]
        {
            use windows_sys::Win32::System::IO as io_sys;
            assert_eq!(size_of::<Overlapped>(), size_of::<io_sys::OVERLAPPED>());
            assert_eq!(
                offset_of!(Overlapped, internal_high),
                offset_of!(io_sys::OVERLAPPED, InternalHigh)
            );
            assert_eq!(
                offset_of!(Overlapped, offset),
                offset_of!(io_sys::OVERLAPPED, Anonymous)
            );
            assert_eq!(
                offset_of!(Overlapped, event),
                offset_of!(io_sys::OVERLAPPED, hEvent)
            );
            type Info = ws::WSAPROTOCOL_INFOW;
            assert_eq!(size_of::<WsaProtocolInfo>(), size_of::<Info>());
            for (ours, theirs) in [
                (
                    offset_of!(WsaProtocolInfo, provider_id),
                    offset_of!(Info, ProviderId),
                ),
                (
                    offset_of!(WsaProtocolInfo, catalog_entry_id),
                    offset_of!(Info, dwCatalogEntryId),
                ),
                (
                    offset_of!(WsaProtocolInfo, chain_len),
                    offset_of!(Info, ProtocolChain),
                ),
                (
                    offset_of!(WsaProtocolInfo, version),
                    offset_of!(Info, iVersion),
                ),
                (
                    offset_of!(WsaProtocolInfo, address_family),
                    offset_of!(Info, iAddressFamily),
                ),
                (
                    offset_of!(WsaProtocolInfo, socket_type),
                    offset_of!(Info, iSocketType),
                ),
                (
                    offset_of!(WsaProtocolInfo, i_protocol),
                    offset_of!(Info, iProtocol),
                ),
                (
                    offset_of!(WsaProtocolInfo, message_size),
                    offset_of!(Info, dwMessageSize),
                ),
                (
                    offset_of!(WsaProtocolInfo, provider_reserved),
                    offset_of!(Info, dwProviderReserved),
                ),
                (
                    offset_of!(WsaProtocolInfo, protocol),
                    offset_of!(Info, szProtocol),
                ),
            ] {
                assert_eq!(ours, theirs);
            }
        }
    }

    #[test]
    fn test_wake_holds_no_port_and_leaves_no_file() {
        let prefix = format!("net-io-wake-{}-", std::process::id());
        let wakes: Vec<Wake> = (0..8).map(|_| Wake::new().unwrap()).collect();
        // AF_UNIX is in every Windows this runs on (1803 and later).
        assert!(wakes.iter().all(|w| !w.holds_port()));
        for w in &wakes {
            w.wake();
            w.wake();
            assert!(wait_wake(w, Some(Duration::from_secs(5))).unwrap());
            // Both wakes were consumed by the one wait.
            assert!(!wait_wake(w, Some(Duration::ZERO)).unwrap());
        }
        // Made together through one listening socket, each is still its own
        // channel: waking one wakes no other.
        let batch = Wake::many(8).unwrap();
        assert!(batch.iter().all(|w| !w.holds_port()));
        batch[3].wake();
        for (i, w) in batch.iter().enumerate() {
            let woken = wait_wake(
                w,
                Some(Duration::from_millis(if i == 3 { 5_000 } else { 0 })),
            );
            assert_eq!(woken.unwrap(), i == 3, "wake {i}");
        }
        // Other tests in this process make wakes meanwhile, and each one's file
        // lives for the microseconds its pairs take to connect: a file this test
        // left behind is still there after them.
        let left = || {
            std::fs::read_dir(std::env::temp_dir())
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
                .count()
        };
        let until = std::time::Instant::now() + Duration::from_secs(2);
        while left() > 0 && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(left(), 0, "a wake left its socket file behind");
    }

    #[test]
    fn test_wake_ends_wait() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let w = Wake::new().unwrap();
        w.wake();
        assert_eq!(
            wait(
                l.as_socket(),
                Interest::Read,
                Some(&w),
                Some(Duration::from_secs(5))
            )
            .unwrap(),
            Ready::Woken
        );
        assert_eq!(
            wait(
                l.as_socket(),
                Interest::Read,
                Some(&w),
                Some(Duration::from_millis(10))
            )
            .unwrap(),
            Ready::TimedOut
        );
    }

    /// A backlog past 200 holds that many pending connections: a plain number is
    /// capped at 200 on Windows, and the 201st connect waited 21 s for a SYN-ACK
    /// (D-175, found by ws-net under load).
    #[test]
    fn test_backlog_past_two_hundred_is_kept() {
        let l =
            crate::TcpListener::bind_with("127.0.0.1:0", crate::ListenOptions::new().backlog(1024))
                .unwrap();
        let at = l.local_addr().unwrap();
        let mut held = Vec::new();
        for _ in 0..300 {
            let s = std::net::TcpStream::connect_timeout(&at, Duration::from_secs(2));
            held.push(s.expect("queued without an accept"));
        }
        assert_eq!(held.len(), 300);
    }

    #[test]
    fn test_listener_exclusive_by_default() {
        let p = ListenParams {
            reuse_address: false,
            reuse_port: false,
            ipv6_only: true,
            send_buffer: None,
            receive_buffer: None,
            backlog: 16,
            defer_accept: None,
            fast_open: None,
            incoming_cpu: None,
        };
        let l = tcp_listener("127.0.0.1:0".parse().unwrap(), &p).unwrap();
        assert!(is_listening_stream(l.as_socket()).unwrap());
        // A datagram socket is not listening, and asking is not an error.
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(!is_listening_stream(u.as_socket()).unwrap());
        assert_eq!(
            get_int(l.as_socket(), c::SOL_SOCKET, c::SO_EXCLUSIVEADDRUSE).unwrap(),
            1
        );
        let second = tcp_listener(l.local_addr().unwrap(), &p);
        assert!(second.is_err());
    }

    /// `reuse_address` asks for Unix semantics; on Windows it keeps the port
    /// exclusive, so another socket asking for `SO_REUSEADDR` cannot bind over it.
    #[test]
    fn test_reuse_address_keeps_the_port_exclusive() {
        let p = ListenParams {
            reuse_address: true,
            reuse_port: false,
            ipv6_only: true,
            send_buffer: None,
            receive_buffer: None,
            backlog: 16,
            defer_accept: None,
            fast_open: None,
            incoming_cpu: None,
        };
        let l = tcp_listener("127.0.0.1:0".parse().unwrap(), &p).unwrap();
        assert_eq!(
            get_int(l.as_socket(), c::SOL_SOCKET, c::SO_EXCLUSIVEADDRUSE).unwrap(),
            1
        );
        let at = l.local_addr().unwrap();
        let s = tcp_socket(false).unwrap();
        set_int(s.as_socket(), c::SOL_SOCKET, c::SO_REUSEADDR, 1).unwrap();
        assert!(
            bind_to(s.as_socket(), at).is_err(),
            "bound over the listener"
        );
        // A restart binds again at once, with an accepted connection still open.
        let _client = TcpStream::connect(at).unwrap();
        let (accepted, _) = l.accept().unwrap();
        drop(l);
        let again = tcp_listener(at, &p).expect("the port is free again");
        drop((again, accepted));
    }

    #[test]
    fn test_linger_and_keepalive_round_trip() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let s = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        set_linger(s.as_socket(), Some(Duration::ZERO)).unwrap();
        assert_eq!(linger(s.as_socket()).unwrap(), Some(Duration::ZERO));
        set_keepalive(
            s.as_socket(),
            Some((Duration::from_secs(30), Duration::from_secs(5), 4)),
        )
        .unwrap();
        assert_eq!(
            keepalive(s.as_socket()).unwrap(),
            Some((Duration::from_secs(30), Duration::from_secs(5), 4))
        );
        set_ttl(s.as_socket(), false, 33).unwrap();
        assert_eq!(ttl(s.as_socket(), false).unwrap(), 33);
    }
}
