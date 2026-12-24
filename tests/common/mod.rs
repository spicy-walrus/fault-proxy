//! What several test programs need.
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

/// A port that is free, for a program that is told its port. Not one from `:0`: once let go, the system may give that to another test before the
/// program takes it. It gives nobody these by itself, and each test program begins at another place. The UDP port of that number is held as long
/// as this program runs: so another one that comes by sees that it is given out.
pub fn free_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let from = std::process::id().wrapping_mul(101);
    let mut ports = (0..12_000).map(|_| 20_000 + (from.wrapping_add(NEXT.fetch_add(1, Relaxed)) % 12_000) as u16);
    let given = |port: &u16| {
        let Ok(held) = std::net::UdpSocket::bind(("127.0.0.1", *port)) else { return false };
        let free = std::net::TcpListener::bind(("127.0.0.1", *port)).is_ok();
        if free {
            std::mem::forget(held);
        }
        free
    };
    ports.find(given).expect("a free port")
}

/// curl. Windows' own, and the one that comes with Git there, can't speak HTTP/2, and take no certificate that names no list of revoked ones: one from
/// curl.se can, and `ZESTY_TEST_CURL` says where it is. It has to be named: Windows looks among its own programs before it looks in PATH.
#[allow(dead_code)] // not every test program asks for anything
pub fn curl() -> std::ffi::OsString {
    std::env::var_os("ZESTY_TEST_CURL").unwrap_or_else(|| "curl".into())
}
