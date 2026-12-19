//! `wg-hello <lan-ip> [port]` — run the spike server and print a QR code for the phone.
//! Keys are generated on first run into ~/.config/fault-proxy/spike-wg (mode 0600) and reused.

use std::fs;
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use boringtun::x25519::{PublicKey, StaticSecret};
use qrcode::{render::unicode, QrCode};
use wg_hello::{client_config, random_secret, Server};

fn load_or_create(dir: &Path, name: &str) -> Result<StaticSecret> {
    let path = dir.join(name);
    if let Ok(bytes) = fs::read(&path) {
        let arr: [u8; 32] = bytes.try_into().map_err(|_| anyhow::anyhow!("{} is not 32 bytes", path.display()))?;
        return Ok(StaticSecret::from(arr));
    }
    let secret = random_secret()?;
    fs::write(&path, secret.to_bytes())?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    Ok(secret)
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let lan_ip = args.next().context("usage: wg-hello <this Mac's LAN IP> [port]")?;
    let port: u16 = args.next().map(|p| p.parse()).transpose()?.unwrap_or(51820);

    let dir = PathBuf::from(std::env::var("HOME")?).join(".config/fault-proxy/spike-wg");
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let server_secret = load_or_create(&dir, "server.secret")?;
    let peer_secret = load_or_create(&dir, "peer.secret")?;

    let endpoint: SocketAddr = format!("{lan_ip}:{port}").parse()?;
    let config = client_config(&peer_secret, &PublicKey::from(&server_secret), endpoint);
    let code = QrCode::new(config.as_bytes())?;
    // Also on disk (0600), for importing as a file or showing the QR in a viewer.
    for (name, body) in [("phone.conf", config.clone()), ("phone-qr.svg", code.render::<qrcode::render::svg::Color>().min_dimensions(480, 480).build())] {
        let path = dir.join(name);
        fs::write(&path, body)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    let qr = code.render::<unicode::Dense1x2>().quiet_zone(true).build();
    println!("Scan with the WireGuard app (Add tunnel → Create from QR code):\n{qr}");
    println!("While the tunnel is on, the phone has no internet: this spike only logs what it sends.\n");

    let socket = UdpSocket::bind(("0.0.0.0", port))?;
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    let mut server = Server::new(server_secret, PublicKey::from(&peer_secret));
    let mut peer_addr: Option<SocketAddr> = None;
    let mut buf = vec![0u8; 65_535];
    let mut last_tick = Instant::now();
    println!("listening on udp {port}");
    loop {
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                peer_addr = Some(from);
                let (replies, flows) = server.handle_datagram(from, &buf[..n]);
                for r in replies {
                    socket.send_to(&r, from)?;
                }
                for f in flows {
                    match f.dns_name {
                        Some(name) => println!("dns  {name}"),
                        None => println!("{:<4} {}:{}", f.proto, f.dst, f.dst_port),
                    }
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(e) => return Err(e.into()),
        }
        if last_tick.elapsed() >= Duration::from_millis(250) {
            last_tick = Instant::now();
            if let (Some(packet), Some(to)) = (server.tick(), peer_addr) {
                socket.send_to(&packet, to)?;
            }
        }
    }
}
