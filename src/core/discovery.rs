//! Only a listening receiver announces itself. A beacon is an address hint,
//! never an identity. The TCP handshake authenticates the actual peer.
use super::settings::Link;
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, UdpSocket},
    thread,
    time::{Duration, Instant, SystemTime},
};

const PORT: u16 = 42682;
const BEACON: &[u8] = b"Switchboard/3/receive";
const NAMED: &[u8] = b"Switchboard/4/receive ";
const LIVE: Duration = Duration::from_secs(3);
const LIMIT: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub name: String,
    pub ip: Ipv4Addr,
    pub virtual_: bool,
    mask: Ipv4Addr,
    broadcast: Option<Ipv4Addr>,
}

impl Address {
    #[cfg(test)]
    pub(crate) fn fixture(name: &str, ip: Ipv4Addr) -> Self {
        Address {
            name: name.into(),
            ip,
            virtual_: is_virtual(name),
            mask: Ipv4Addr::new(255, 255, 255, 0),
            broadcast: None,
        }
    }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::from(self.mask);
        mask != 0 && (u32::from(self.ip) & mask) == (u32::from(ip) & mask)
    }
}

pub fn local_addresses() -> Vec<Address> {
    let mut list: Vec<Address> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|a| match a.addr {
            if_addrs::IfAddr::V4(v) if v.ip.is_private() => Some(Address {
                virtual_: is_virtual(&a.name),
                name: a.name,
                ip: v.ip,
                mask: v.netmask,
                broadcast: v.broadcast,
            }),
            _ => None,
        })
        .collect();
    list.sort_by_key(|a| (a.virtual_, a.ip));
    list.dedup_by_key(|a| a.ip);
    list
}

fn is_virtual(name: &str) -> bool {
    let n = name.to_lowercase();
    let physical = ["en", "eth", "wl", "wi-fi", "wifi", "ethernet", "wlan"]
        .iter()
        .any(|p| n.starts_with(p));
    !physical
        || [
            "vethernet",
            "vmware",
            "vmnet",
            "virtualbox",
            "vbox",
            "docker",
            "br-",
            "veth",
            "virbr0",
            "wsl",
            "hyper-v",
            "utun",
            "tun",
            "tap",
            "bridge",
            "vpn",
            "nord",
            "tailscale",
            "zerotier",
            "wireguard",
            "wg",
            "hamachi",
            "radmin",
            "proton",
            "mullvad",
            "virtual",
            "loopback",
            "awdl",
            "llw",
            "anpi",
        ]
        .iter()
        .any(|p| n.contains(p))
}

/// Enumerating interfaces can stall. Keep it off the input and UI threads.
/// The wall clock also advances through sleep on platforms where Instant pauses.
pub fn watch(mut last: Vec<Address>, send: impl Fn(Vec<Address>, bool) -> bool + Send + 'static) {
    let _ = thread::Builder::new()
        .name("networks".into())
        .spawn(move || loop {
            let before = SystemTime::now();
            thread::sleep(Duration::from_secs(3));
            let resumed = before.elapsed().is_ok_and(|d| d > Duration::from_secs(12));
            let now = local_addresses();
            if now != last || resumed {
                if !send(now.clone(), resumed) {
                    break;
                }
                last = now;
            }
        });
}

/// Keep an explicit adapter if it still exists. After a dock change choose
/// another physical network only if unambiguous. Never roam onto a VPN.
pub fn listener_address(ips: &[Address], saved: Ipv4Addr, adapter: &str) -> Option<Ipv4Addr> {
    if let Some(a) = ips
        .iter()
        .find(|a| a.ip == saved && (a.name == adapter || (adapter.is_empty() && !a.virtual_)))
    {
        return Some(a.ip);
    }
    if !adapter.is_empty() {
        // One adapter can have several private subnets. After an address
        // change only follow it when there is exactly one possible address.
        let mut matching = ips.iter().filter(|a| a.name == adapter);
        if let Some(first) = matching.next() {
            return matching.next().is_none().then_some(first.ip);
        }
    }
    if !adapter.is_empty() && is_virtual(adapter) {
        return None;
    }
    let mut physical = ips.iter().filter(|a| !a.virtual_);
    let only = physical.next()?;
    physical.next().is_none().then_some(only.ip)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nearby {
    pub ip: Ipv4Addr,
    /// Unverified display hint. The actual name comes from the authenticated Hello.
    pub name: Option<String>,
}

/// Always try the remembered address first. Rotate other current candidates
/// with it, so an unrelated or stale beacon can never displace a working peer.
pub fn candidate(link: Link, failed: u32, nearby: &[Nearby]) -> Ipv4Addr {
    if link.listening || failed == 0 {
        return link.ip;
    }
    let mut others = nearby.iter().filter(|p| p.ip != link.ip);
    let count = others.clone().count();
    let index = (failed as usize) % (count + 1);
    if index == 0 {
        link.ip
    } else {
        others.nth(index - 1).map_or(link.ip, |p| p.ip)
    }
}

struct Advert {
    socket: UdpSocket,
    dest: Ipv4Addr,
    next: Instant,
    expires: Option<Instant>,
    name: Option<Vec<u8>>,
}

pub struct Discovery {
    socket: Option<UdpSocket>,
    next_bind: Instant,
    peers: BTreeMap<Ipv4Addr, (Instant, Option<String>)>,
    advert: Option<Advert>,
}

impl Discovery {
    pub fn new() -> Self {
        Self {
            socket: Self::bind(),
            next_bind: Instant::now() + LIVE,
            peers: BTreeMap::new(),
            advert: None,
        }
    }

    fn bind() -> Option<UdpSocket> {
        // Unit tests should never compete with a running Switchboard for the UDP port.
        if cfg!(test) {
            None
        } else {
            UdpSocket::bind((Ipv4Addr::UNSPECIFIED, PORT))
                .ok()
                .filter(|s| s.set_nonblocking(true).is_ok())
        }
    }

    pub fn available(&self) -> bool {
        self.socket.is_some()
    }

    pub fn announce(&mut self, adapter: &Address, name: Option<&str>) {
        self.stop();
        let Some(dest) = adapter.broadcast else {
            return;
        };
        let Ok(socket) = UdpSocket::bind((adapter.ip, 0)) else {
            return;
        };
        if socket.set_broadcast(true).is_ok() && socket.set_nonblocking(true).is_ok() {
            let name = name.map(|v| {
                let mut data = NAMED.to_vec();
                data.extend(
                    super::settings::label(v)
                        .chars()
                        .take(40)
                        .collect::<String>()
                        .bytes(),
                );
                data
            });
            let next = Instant::now();
            let expires = name.as_ref().map(|_| next + super::session::LISTEN_WINDOW);
            self.advert = Some(Advert {
                socket,
                dest,
                next,
                expires,
                name,
            });
        }
    }

    pub fn stop(&mut self) {
        self.advert = None;
        self.clear_peers();
    }

    pub fn clear_peers(&mut self) {
        self.peers.clear();
    }

    fn observe(&mut self, ip: Ipv4Addr, data: &[u8], now: Instant) {
        if !ip.is_private() || (!self.peers.contains_key(&ip) && self.peers.len() >= LIMIT) {
            return;
        }
        if data == BEACON {
            self.peers.entry(ip).or_insert((now, None)).0 = now;
        } else if let Some(text) = data
            .strip_prefix(NAMED)
            .and_then(|raw| std::str::from_utf8(raw).ok())
        {
            // Never treat broadcast text as formatting or allow directional controls.
            let name: String = text
                .trim()
                .chars()
                .filter(|c| c.is_alphanumeric() || " ._()-".contains(*c))
                .take(40)
                .collect();
            if !name.is_empty() {
                self.peers.insert(ip, (now, Some(name)));
            }
        }
    }

    pub fn tick(&mut self, adapters: &[Address], all: bool) -> Vec<Nearby> {
        let now = Instant::now();
        // A development copy may have owned the discovery port at startup.
        if self.socket.is_none() && now >= self.next_bind {
            self.socket = Self::bind();
            self.next_bind = now + LIVE;
        }
        // A pending socket handshake must never extend name advertisement.
        if self
            .advert
            .as_ref()
            .and_then(|a| a.expires)
            .is_some_and(|t| now >= t)
        {
            self.advert = None;
        }
        if let Some(a) = self.advert.as_mut() {
            if now >= a.next {
                let _ = a.socket.send_to(BEACON, (a.dest, PORT));
                if let Some(bytes) = &a.name {
                    let _ = a.socket.send_to(bytes, (a.dest, PORT));
                }
                a.next = now + Duration::from_millis(700);
            }
        }
        self.peers
            .retain(|_, (seen, _)| now.duration_since(*seen) < LIVE);
        let mut buf = [0; 256];
        for _ in 0..32 {
            let Some(socket) = self.socket.as_ref() else {
                break;
            };
            let (n, peer) = match socket.recv_from(&mut buf) {
                Ok(packet) => packet,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    self.socket = None;
                    self.next_bind = now + LIVE;
                    break;
                }
            };
            let std::net::IpAddr::V4(ip) = peer.ip() else {
                continue;
            };
            if self.advert.is_none()
                && !adapters.iter().any(|a| a.ip == ip)
                && adapters
                    .iter()
                    .any(|a| (all || !a.virtual_) && a.contains(ip))
            {
                self.observe(ip, &buf[..n], now);
            }
        }
        self.peers
            .iter()
            .map(|(&ip, (_, name))| Nearby {
                ip,
                name: name.clone(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_wifi_and_ethernet_count_as_real() {
        for real in [
            "WiFi",
            "Wi-Fi",
            "Ethernet",
            "Ethernet 2",
            "en0",
            "eth0",
            "enp3s0",
            "wlp2s0",
            "wlan0",
        ] {
            assert!(!is_virtual(real), "{real}");
        }
        for other in [
            "vEthernet (WSL (Hyper-V firewall))",
            "NordLynx",
            "Tailscale",
            "OpenVPN Data Channel Offload for NordVPN",
            "docker0",
            "br-1a2b3c",
            "virbr0",
            "utun3",
            "bridge100",
            "VMware Network Adapter VMnet8",
            "VirtualBox Host-Only Network",
            "Local Area Connection* 2",
        ] {
            assert!(is_virtual(other), "{other}");
        }
    }

    fn adapter(name: &str, last: u8) -> Address {
        Address::fixture(name, Ipv4Addr::new(192, 168, 1, last))
    }

    #[test]
    fn moved_listener_follows_dhcp_but_not_an_ambiguous_or_virtual_network() {
        let ip = adapter("Wi-Fi", 2).ip;
        let wifi = adapter("Wi-Fi", 3);
        let ethernet = adapter("Ethernet", 4);
        let vpn = adapter("VPN", 5);
        let all = [wifi.clone(), ethernet.clone(), vpn.clone()];
        assert_eq!(listener_address(&all, ip, "Wi-Fi"), Some(wifi.ip));
        assert_eq!(listener_address(&all, ethernet.ip, "Wi-Fi"), Some(wifi.ip));
        assert_eq!(listener_address(&all, ip, "en2"), None);
        assert_eq!(listener_address(&[vpn], ip, "Wi-Fi"), None);
        assert_eq!(listener_address(&[ethernet.clone(), wifi], ip, "VPN"), None);
        assert_eq!(
            listener_address(std::slice::from_ref(&ethernet), ip, "Wi-Fi"),
            Some(ethernet.ip)
        );
    }

    #[test]
    fn discovery_keeps_multiple_hints_and_expires_them() {
        let mut d = Discovery::new();
        let now = Instant::now();
        let ip = |n| Ipv4Addr::new(192, 168, 1, n);
        d.observe(ip(1), b"Switchboard/4/receive Desk\n1", now);
        d.observe(ip(1), BEACON, now);
        d.observe(ip(2), BEACON, now);
        d.observe(ip(3), BEACON, now - LIVE);
        d.observe(ip(4), b"not switchboard", now);
        d.observe(Ipv4Addr::new(8, 8, 8, 8), BEACON, now);
        let nearby = d.tick(&[], false);
        assert_eq!(nearby.len(), 2);
        assert_eq!(nearby[0].name.as_deref(), Some("Desk1"));
        let saved = Link {
            listening: false,
            ip: ip(9),
        };
        for (attempt, next) in [9, 1, 2, 9, 1].into_iter().enumerate() {
            assert_eq!(candidate(saved, attempt as u32, &nearby), ip(next));
        }
    }
}
