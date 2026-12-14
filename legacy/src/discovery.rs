//! Only a listening receiver announces itself. A beacon is an address hint,
//! never an identity. The TCP handshake authenticates the actual peer.
use std::{
    net::{Ipv4Addr, UdpSocket},
    time::{Duration, Instant},
};

const PORT: u16 = 42682;
const BEACON: &[u8] = b"Switchboard/2/receive";

pub struct Discovery {
    socket: Option<UdpSocket>,
    last: Option<(Ipv4Addr, Instant)>,
    advert: Option<(UdpSocket, Ipv4Addr, Instant)>,
}

impl Discovery {
    pub fn new() -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, PORT))
            .ok()
            .filter(|s| s.set_nonblocking(true).is_ok());
        Self {
            socket,
            last: None,
            advert: None,
        }
    }

    pub fn announce(&mut self, ip: Ipv4Addr) {
        let Some(dest) = if_addrs::get_if_addrs()
            .unwrap_or_default()
            .into_iter()
            .find_map(|a| match a.addr {
                if_addrs::IfAddr::V4(v) if v.ip == ip => v.broadcast,
                _ => None,
            })
        else {
            return;
        };
        if let Ok(s) = UdpSocket::bind((ip, 0)) {
            if s.set_broadcast(true).is_ok() && s.set_nonblocking(true).is_ok() {
                self.advert = Some((s, dest, Instant::now()));
            }
        }
    }

    pub fn stop(&mut self) {
        self.advert = None;
        self.last = None;
    }

    pub fn tick(&mut self) -> Option<Ipv4Addr> {
        if let Some((s, dest, next)) = &mut self.advert {
            if Instant::now() >= *next {
                let _ = s.send_to(BEACON, (*dest, PORT));
                *next = Instant::now() + Duration::from_millis(700);
            }
        }
        let socket = self.socket.as_ref()?;
        let mut buf = [0; 64];
        for _ in 0..16 {
            let Ok((n, peer)) = socket.recv_from(&mut buf) else {
                break;
            };
            if let std::net::IpAddr::V4(ip) = peer.ip() {
                if self.advert.is_none() && ip.is_private() && &buf[..n] == BEACON {
                    self.last = Some((ip, Instant::now()));
                }
            }
        }
        self.last
            .filter(|(_, t)| t.elapsed() < Duration::from_secs(3))
            .map(|(ip, _)| ip)
    }
}
