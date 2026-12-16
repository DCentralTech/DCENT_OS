//! FIX-H / H-03 (2026-11-03): kernel-level verification that the shared
//! pool-socket option set arms TCP dead-peer detection.
//!
//! The production module (`src/v1/connection.rs`) is
//! `#![forbid(unsafe_code)]`, so raw `getsockopt` verification cannot live
//! in unit tests. This integration-test crate has no such restriction and
//! checks the REAL kernel socket options on a live loopback connection:
//! SO_KEEPALIVE=1, TCP_KEEPIDLE=45, TCP_KEEPINTVL=15, TCP_KEEPCNT=3 and
//! TCP_NODELAY=1 — the cgminer-parity dead-peer detection class (~90 s
//! worst case) that replaced the old 300 s silent-dead-peer window.

use std::os::fd::AsRawFd;
use std::time::Duration;

use dcentrald_stratum::v1::connection::{
    configure_pool_stream, POOL_TCP_KEEPALIVE_IDLE, POOL_TCP_KEEPALIVE_INTERVAL,
    POOL_TCP_KEEPALIVE_RETRIES,
};

fn getsockopt_i32(fd: i32, level: i32, opt: i32) -> i32 {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is a live TCP socket owned by the caller; `value`/`len`
    // are valid initialized outputs for the requested integer option.
    let status = unsafe {
        libc::getsockopt(
            fd,
            level,
            opt,
            &mut value as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    assert_eq!(status, 0);
    assert_eq!(
        len as usize,
        std::mem::size_of::<libc::c_int>(),
        "integer socket option must return exactly c_int"
    );
    value
}

#[tokio::test]
async fn pool_stream_socket_options_arm_kernel_keepalive_and_nodelay() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _accepted = listener.accept().await.unwrap();

    configure_pool_stream(&client);

    let fd = client.as_raw_fd();
    assert_eq!(
        getsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE),
        1,
        "SO_KEEPALIVE must be armed on pool sockets"
    );
    assert_eq!(
        getsockopt_i32(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE),
        POOL_TCP_KEEPALIVE_IDLE.as_secs() as i32,
        "first probe after the 45 s idle window (cgminer parity)"
    );
    assert_eq!(
        getsockopt_i32(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL),
        POOL_TCP_KEEPALIVE_INTERVAL.as_secs() as i32,
        "15 s between keepalive probes"
    );
    assert_eq!(
        getsockopt_i32(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT),
        POOL_TCP_KEEPALIVE_RETRIES as i32,
        "peer declared dead after 3 failed probes (~90 s worst case)"
    );
    assert_eq!(
        getsockopt_i32(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY),
        1,
        "TCP_NODELAY must stay armed for low-latency share submission"
    );
}

#[test]
fn keepalive_tuning_matches_the_documented_detection_class() {
    // Constants re-asserted from outside the crate: the math the fix's
    // rationale depends on (45 + 3*15 = 90 s dead-peer detection).
    assert_eq!(POOL_TCP_KEEPALIVE_IDLE, Duration::from_secs(45));
    assert_eq!(POOL_TCP_KEEPALIVE_INTERVAL, Duration::from_secs(15));
    assert_eq!(POOL_TCP_KEEPALIVE_RETRIES, 3);
    assert_eq!(
        POOL_TCP_KEEPALIVE_IDLE + POOL_TCP_KEEPALIVE_INTERVAL * POOL_TCP_KEEPALIVE_RETRIES,
        Duration::from_secs(90)
    );
}
