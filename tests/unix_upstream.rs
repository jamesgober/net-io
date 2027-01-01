//! A Unix socket as an upstream: `connect_with` (timeout and limits), `probe`,
//! and `into_std_if`, which gives the stream up only after a peer check.

#![cfg(all(unix, feature = "local"))]

use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use net_io::{
    ConfigReason, Health, KillReason, Limits, NetError, UnixConnectOptions, UnixConnection,
    UnixListener,
};

/// A fresh private directory under the temp dir.
fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nio-up-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir(&d).expect("dir");
    d
}

fn my_uid(d: &std::path::Path) -> u32 {
    std::fs::metadata(d).expect("stat").uid()
}

/// A listener and one connection to it, both ends.
fn pair(tag: &str) -> (PathBuf, UnixListener, UnixConnection, UnixConnection) {
    let d = dir(tag);
    let p = d.join("s.sock");
    let listener = UnixListener::bind(&p).expect("bind");
    let client = UnixConnection::connect(&p).expect("connect");
    let (server, _) = listener.accept().expect("accept");
    (d, listener, client, server)
}

#[test]
fn test_connect_with_refuses_a_zero_timeout() {
    let d = dir("zero");
    let p = d.join("s.sock");
    let _listener = UnixListener::bind(&p).expect("bind");
    let err = UnixConnection::connect_with(&p, UnixConnectOptions::new().timeout(Duration::ZERO))
        .expect_err("zero timeout");
    assert!(
        matches!(
            err,
            NetError::InvalidConfig {
                field: "timeout",
                reason: ConfigReason::Zero
            }
        ),
        "{err:?}"
    );
}

#[test]
fn test_connect_with_applies_its_limits() {
    let d = dir("limits");
    let p = d.join("s.sock");
    let listener = UnixListener::bind(&p).expect("bind");
    let limits = Limits::builder()
        .read_timeout(Duration::from_millis(200))
        .build()
        .expect("limits");
    let mut client = UnixConnection::connect_with(&p, UnixConnectOptions::new().limits(limits))
        .expect("connect");
    let (_server, _) = listener.accept().expect("accept");
    let t = Instant::now();
    let mut b = [0u8; 1];
    let err = client.recv(&mut b).expect_err("read timeout");
    assert!(matches!(err, NetError::TimedOut { .. }), "{err:?}");
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
}

/// Linux makes a connect wait while the listener's backlog is full; the wait ends
/// at the caller's timeout, not at 10 s.
#[test]
#[cfg(target_os = "linux")]
fn test_connect_with_times_out_on_a_full_backlog() {
    let d = dir("backlog");
    let p = d.join("s.sock");
    let _listener =
        UnixListener::bind_with(&p, net_io::LocalOptions::new().backlog(1)).expect("bind");
    let options = UnixConnectOptions::new().timeout(Duration::from_millis(200));
    let mut held = Vec::new();
    for _ in 0..16 {
        let t = Instant::now();
        match UnixConnection::connect_with(&p, options.clone()) {
            Ok(c) => held.push(c),
            Err(NetError::TimedOut { .. }) => {
                let took = t.elapsed();
                assert!(
                    took >= Duration::from_millis(150) && took < Duration::from_secs(3),
                    "{took:?}"
                );
                return;
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    panic!("{} connects, none waited", held.len());
}

#[test]
fn test_probe_tells_open_readable_and_peer_closed() {
    let (_d, _l, mut client, mut server) = pair("probe");
    assert_eq!(client.probe().expect("probe"), Health::Open);
    server.send_all(b"x").expect("send");
    let t = Instant::now();
    while client.probe().expect("probe") != Health::Readable {
        assert!(t.elapsed() < Duration::from_secs(5), "never readable");
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut b = [0u8; 1];
    client.recv_exact(&mut b).expect("recv");
    drop(server);
    let t = Instant::now();
    while client.probe().expect("probe") != Health::PeerClosed {
        assert!(t.elapsed() < Duration::from_secs(5), "never closed");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn test_into_std_if_refused_gives_the_connection_back() {
    let (d, _l, client, mut server) = pair("refused");
    let me = my_uid(&d);
    let mut seen = None;
    let failed = client
        .into_std_if(|peer| {
            seen = peer.uid;
            false
        })
        .expect_err("refused");
    assert_eq!(seen, Some(me), "the check saw the peer's credentials");
    assert!(
        matches!(
            failed.error,
            NetError::PermissionDenied {
                what: "peer credentials"
            }
        ),
        "{:?}",
        failed.error
    );
    let mut client = failed.conn.expect("connection given back");
    client.send_all(b"still here").expect("send");
    let mut b = [0u8; 10];
    server.recv_exact(&mut b).expect("recv");
    assert_eq!(&b, b"still here");
}

#[test]
fn test_into_std_if_gives_a_blocking_stream_two_threads_can_use() {
    let (d, _l, client, mut server) = pair("std");
    let me = my_uid(&d);
    let kill = client.kill_handle();
    let stream = client
        .into_std_if(|peer| peer.uid == Some(me))
        .expect("into_std");
    // A kill handle taken before does nothing to the stream.
    assert!(!kill.kill(KillReason(3)), "the kill reached the stream");

    // Blocking, with no timeout of net-io's: a read waits for its own timeout.
    stream
        .set_read_timeout(Some(Duration::from_millis(100)))
        .expect("timeout");
    let t = Instant::now();
    let mut b = [0u8; 1];
    let err = (&stream).read(&mut b).expect_err("nothing sent");
    assert!(
        matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
        "{err:?}"
    );
    assert!(
        t.elapsed() >= Duration::from_millis(80),
        "{:?}",
        t.elapsed()
    );
    stream.set_read_timeout(None).expect("timeout");

    // One thread reads, this one writes.
    let mut reader = stream.try_clone().expect("clone");
    let pump = std::thread::spawn(move || {
        let mut got = [0u8; 4];
        reader.read_exact(&mut got).expect("read");
        got
    });
    server.send_all(b"pong").expect("send");
    (&stream).write_all(b"ping").expect("write");
    let mut back = [0u8; 4];
    server.recv_exact(&mut back).expect("recv");
    assert_eq!(&back, b"ping");
    assert_eq!(&pump.join().expect("pump"), b"pong");
}

#[test]
fn test_into_std_if_after_a_kill_gives_the_connection_back() {
    let (d, _l, client, _server) = pair("killed");
    let me = my_uid(&d);
    assert!(client.kill_handle().kill(KillReason(4)));
    let failed = client
        .into_std_if(|peer| peer.uid == Some(me))
        .expect_err("killed");
    assert!(
        matches!(
            failed.error,
            NetError::Killed {
                reason: KillReason(4)
            }
        ),
        "{:?}",
        failed.error
    );
    assert!(failed.conn.is_some());
}
