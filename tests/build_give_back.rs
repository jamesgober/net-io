//! `ServerBuilder::build_or_give_back`: a build that fails gives back the sockets
//! it was given with `ListenerSpec::adopt`, still listening, so a restart that
//! fails can try again with them (serve-net D-059).

mod common;

use std::io::Read;
use std::net::{SocketAddr, TcpListener};

use common::client;
use net_io::{ListenerHandle, ListenerSpec, NetError, Server, ServerBuilder};

fn greeter(spec: ListenerSpec) -> ServerBuilder<impl net_io::Workload> {
    ServerBuilder::new()
        .listener(spec)
        .workers(2)
        .handler(|conn| {
            conn.send_all(b"hi")?;
            Ok(())
        })
}

/// A listening socket from a server that then stops: what a restart inherits.
fn inherited() -> (ListenerHandle, SocketAddr) {
    let old = greeter(ListenerSpec::tcp("127.0.0.1:0"))
        .build()
        .expect("old server");
    let at = common::addr(&old);
    let mut handles = old.release_listeners().expect("release");
    let _ = old.shutdown(std::time::Instant::now());
    (handles.pop().expect("one listener"), at)
}

fn greets(server: &Server, at: SocketAddr) {
    server.open_door().expect("open");
    let mut c = client(at);
    let mut got = [0u8; 2];
    c.read_exact(&mut got).expect("greeting");
    assert_eq!(&got, b"hi");
}

/// A listener that cannot bind fails the build after the adopted socket was
/// taken in: the socket comes back and a second build serves on it.
#[test]
fn test_a_bind_failure_gives_back_the_adopted_socket() {
    let (handle, at) = inherited();
    let taken = TcpListener::bind("127.0.0.1:0").expect("bind");
    let busy = taken.local_addr().expect("addr");
    let failed = greeter(ListenerSpec::adopt(handle))
        .listener(ListenerSpec::tcp(busy))
        .build_or_give_back()
        .expect_err("the second listener's address is taken");
    assert!(
        matches!(
            failed.error,
            NetError::AddrInUse { .. } | NetError::Os { .. }
        ),
        "{:?}",
        failed.error
    );
    assert_eq!(failed.adopted.len(), 1);
    assert_eq!(failed.adopted[0].local().socket_addr(), Some(at));
    let handle = failed.adopted.into_iter().next().expect("handle");
    let server = greeter(ListenerSpec::adopt(handle))
        .build_or_give_back()
        .expect("second build");
    greets(&server, at);
}

/// A check that fails before anything binds gives the socket back too, and a
/// failed build's error converts to the `NetError` alone.
#[test]
fn test_a_config_failure_gives_back_the_adopted_socket() {
    let (handle, at) = inherited();
    let failed = greeter(ListenerSpec::adopt(handle))
        .workers(0)
        .build_or_give_back()
        .expect_err("no workers");
    assert!(matches!(
        failed.error,
        NetError::InvalidConfig {
            field: "workers",
            ..
        }
    ));
    assert_eq!(failed.adopted.len(), 1);
    assert_eq!(failed.to_string(), failed.error.to_string());
    let handle = failed.adopted.into_iter().next().expect("handle");
    let server = greeter(ListenerSpec::adopt(handle))
        .build_or_give_back()
        .expect("second build");
    greets(&server, at);
    let e: NetError = greeter(ListenerSpec::tcp("127.0.0.1:0"))
        .workers(0)
        .build_or_give_back()
        .expect_err("no workers")
        .into();
    assert!(matches!(e, NetError::InvalidConfig { .. }));
}

/// A build that succeeds holds the socket as `build` does: the copy it made
/// for the failure case is closed, and the server's shutdown closes the socket.
#[test]
fn test_a_successful_build_keeps_no_copy() {
    let (handle, at) = inherited();
    let server = greeter(ListenerSpec::adopt(handle))
        .build_or_give_back()
        .expect("build");
    greets(&server, at);
    let _ = server.shutdown(std::time::Instant::now());
    assert!(
        std::net::TcpStream::connect(at).is_err(),
        "the socket outlived the server"
    );
}

/// An adopted Unix socket keeps its file through a failed build.
#[cfg(all(unix, feature = "local"))]
#[test]
fn test_a_unix_socket_keeps_its_file_through_a_failed_build() {
    use std::os::unix::net::UnixStream;

    let dir = std::env::temp_dir().join(format!("net-io-give-back-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("api.sock");
    let _ = std::fs::remove_file(&path);
    let old = greeter(ListenerSpec::unix(&path, net_io::LocalOptions::new()))
        .build()
        .expect("old server");
    let mut handles = old.release_listeners().expect("release");
    let _ = old.shutdown(std::time::Instant::now());
    let handle = handles.pop().expect("one listener");
    let failed = greeter(ListenerSpec::adopt(handle))
        .workers(0)
        .build_or_give_back()
        .expect_err("no workers");
    assert!(path.exists(), "the socket file went with the failed build");
    let handle = failed.adopted.into_iter().next().expect("handle");
    let server = greeter(ListenerSpec::adopt(handle))
        .build_or_give_back()
        .expect("second build");
    server.open_door().expect("open");
    let mut c = UnixStream::connect(&path).expect("connect");
    let mut got = [0u8; 2];
    c.read_exact(&mut got).expect("greeting");
    assert_eq!(&got, b"hi");
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}
