//! Connection lifecycle. Only an authenticated session can replace a saved
//! address. A timeout, interface event or beacon can only schedule an attempt.
use super::*;

const MISSING_NETWORK: &str = "This network is no longer available. Choose another network.";
const LOCAL_ADDRESS: &str =
    "That address belongs to this computer. Enter the other computer’s address.";
const NO_NETWORK: &str = "Choose a network shared with the other computer.";
const RECONNECT_EXPIRED: &str =
    "No connection after two minutes. Choose Reconnect on both computers.";
const WAIT_EXPIRED: &str =
    "The other computer didn’t connect in two minutes. Wait again when it’s ready.";
const LOST: &str = "Connection lost.";
const TIMED_OUT: &str = "Connection timed out.";
const CLOSED: &str = "Connection closed. Check the other computer and try again.";
const PORT_BUSY: &str = "Port 42681 is already in use. Check for another Switchboard window.";

/// A private wait listens on the chosen address once. Reconnect may try
/// multiple addresses, but every attempt shares the original deadline.
#[derive(Clone, Copy)]
pub(super) struct RequestWindow {
    pub(super) until: Instant,
    retry: Option<Link>,
}

impl Recovery {
    fn for_failure(reason: &str) -> Option<Self> {
        match reason {
            MISSING_NETWORK | NO_NETWORK => Some(Self::Network),
            WAIT_EXPIRED => Some(Self::WaitExpired),
            LOCAL_ADDRESS => Some(Self::AddressChanged),
            PORT_BUSY => Some(Self::PortBusy),
            DIFFERENT => Some(Self::DifferentPeer),
            INCOMPATIBLE => Some(Self::Incompatible),
            REFUSED | NO_ANSWER | UNREACHABLE | LOST | TIMED_OUT | CLOSED | RECONNECT_EXPIRED => {
                Some(Self::Unanswered)
            }
            _ => None,
        }
    }
}

fn backoff(failure: u32, reason: &str) -> Duration {
    let seconds = if reason == INCOMPATIBLE {
        60
    } else {
        match failure {
            0 | 1 => 2,
            2 => 5,
            3 => 10,
            4 => 30,
            _ => 60,
        }
    };
    Duration::from_secs(seconds)
}

impl Engine {
    /// Explicit attempts are temporary. Only a successful session may set
    /// settings.link and opt back into future automatic retries.
    pub(super) fn retry_route(&self) -> Option<Link> {
        self.request.and_then(|r| r.retry).or(self.settings.link)
    }

    pub(super) fn reconnect(&mut self) {
        if self.session.is_some()
            || self.retry_at.is_some()
            || !self.snapshot.remembered
            || self.settings.saved_route.is_none()
            || self.settings.link.is_some()
        {
            return;
        }
        let now = Instant::now();
        self.failed_tries = 0;
        self.snapshot.recovery = None;
        self.request = Some(RequestWindow {
            until: now + session::LISTEN_WINDOW,
            retry: self.settings.saved_route,
        });
        self.retry(now);
    }

    pub(super) fn expire_reconnect(&mut self) {
        let reason = match self.snapshot.recovery {
            _ if self.request.is_some_and(|r| r.retry.is_none()) => WAIT_EXPIRED,
            Some(Recovery::Incompatible) => INCOMPATIBLE,
            Some(Recovery::DifferentPeer) => DIFFERENT,
            Some(Recovery::Network) => NO_NETWORK,
            Some(Recovery::PortBusy) => PORT_BUSY,
            Some(Recovery::AddressChanged) => LOCAL_ADDRESS,
            _ => RECONNECT_EXPIRED,
        };
        self.drop_link();
        self.disconnect(reason, Tone::Attention);
    }

    pub(super) fn begin(&mut self, ip: Ipv4Addr, listening: bool) {
        if self.session.is_some() {
            return;
        }
        self.retry_at = None;
        if !ip.is_private() {
            self.drop_link();
            self.status(
                "Use a private IPv4 address on your local network.",
                Tone::Attention,
            );
            return;
        }
        let adapter = self.snapshot.addresses.iter().find(|a| a.ip == ip);
        if listening && adapter.is_none() {
            self.disconnect(MISSING_NETWORK, Tone::Attention);
            return;
        }
        if !listening && adapter.is_some() {
            self.disconnect(LOCAL_ADDRESS, Tone::Attention);
            return;
        }
        let link = Link { listening, ip };
        let reconnect = self.retry_route().is_some() || (listening && self.snapshot.remembered);
        self.link = Some(link);
        self.generation = self.generation.wrapping_add(1);
        let generation = self.generation;
        let tx = self.tx.clone();
        let intent = if self.settings.link.is_some() {
            session::Intent::Reconnect
        } else if self.snapshot.remembered {
            session::Intent::ManualTrusted
        } else {
            session::Intent::Pair
        };
        if listening && intent == session::Intent::ManualTrusted && self.request.is_none() {
            self.request = Some(RequestWindow {
                until: Instant::now() + session::LISTEN_WINDOW,
                retry: None,
            });
        }
        self.session = Some(Session::begin(link, intent, move |e| {
            let _ = tx.send(Msg::Net(generation, e));
        }));
        self.confirming = false;
        self.approved = false;
        self.pairing_clipboard = ClipboardMode::Off;
        self.socket_seen = false;
        self.last_seen = Instant::now();
        if let Some(adapter) = adapter {
            // Only a first-time pairing window advertises a computer name.
            self.discovery.announce(
                adapter,
                (intent == session::Intent::Pair).then_some(self.local.name.as_str()),
            );
        } else {
            self.discovery.stop();
        }
        if reconnect {
            if !matches!(
                self.snapshot.recovery,
                Some(Recovery::Incompatible | Recovery::DifferentPeer)
            ) {
                self.snapshot.recovery = None;
                self.status(Self::reconnecting(listening), Tone::Info);
            }
        } else if listening {
            self.status("Visible on your local network.", Tone::Info);
        } else {
            self.status("Connecting to the other computer…", Tone::Info);
        }
        self.dirty = true;
    }

    pub(super) fn reconnecting(listening: bool) -> &'static str {
        if listening {
            "Waiting for the paired computer to reconnect…"
        } else {
            "Reconnecting to the paired computer…"
        }
    }

    /// Explicit disconnect, forget or a failure that needs user action.
    pub(super) fn drop_link(&mut self) {
        self.retry_at = None;
        self.request = None;
        self.failed_tries = 0;
        self.snapshot.recovery = None;
        if let Some(link) = self.settings.link.take() {
            self.settings.saved_route = Some(link);
            self.save();
        }
    }

    pub(super) fn clear_pair(&mut self) {
        self.settings.clear_pair();
        self.snapshot.remembered = false;
        self.snapshot.last_failure = None;
        self.snapshot.recovery = None;
        self.snapshot.clipboard = ClipboardMode::Off;
        self.snapshot.lock_together = false;
        self.save();
    }

    pub(super) fn save(&mut self) {
        let failed = self.settings.save().is_err();
        if failed != self.snapshot.save_failed {
            self.snapshot.save_failed = failed;
            self.dirty = true;
        }
        self.unsaved = failed && self.settings.writable_config();
        self.next_save = Instant::now() + Duration::from_secs(1);
    }

    pub(super) fn stop_attempt(&mut self) {
        // Dropping first revokes clipboard jobs before local input cleanup.
        self.session = None;
        self.end_handoff_locally();
        self.generation = self.generation.wrapping_add(1);
        self.discovery.stop();
        self.link = None;
        self.socket_seen = false;
        self.confirming = false;
        self.approved = false;
        self.collision = None;
        self.dragging = false;
        self.peer = None;
        self.peer_features = 0;
        self.seams.clear();
        self.doc = None;
        self.snapshot.interrupted_layout = None;
        self.invalidate_layouts();
        self.undo = None;
        self.last_resize = None;
        self.pending_probe = None;
        self.snapshot.connected_at = None;
        self.snapshot.peer_version = None;
        self.snapshot.latency = None;
        self.snapshot.peer_locked = false;
        self.snapshot.peer_lock_enabled = false;
        self.snapshot.peer_lock_supported = false;
        self.snapshot.sharing = ClipboardMode::Off;
        self.snapshot.clipboard_notice = None;
        self.snapshot.hotkey_conflict = false;
        self.platform.set_hotkey(None);
        self.snapshot.phase = Phase::Idle;
    }

    pub(super) fn disconnect(&mut self, reason: &'static str, tone: Tone) {
        self.stop_attempt();
        self.snapshot.recovery = Recovery::for_failure(reason);
        if tone == Tone::Danger || tone == Tone::Attention {
            self.snapshot.last_failure = Some(reason);
        }
        if let Some(link) = self.retry_route() {
            self.failed_tries = self.failed_tries.saturating_add(1);
            let mut delay = backoff(self.failed_tries, reason);
            if self.request.is_some() && reason != INCOMPATIBLE {
                // Leave room to try discovered addresses before the window closes.
                delay = delay.min(Duration::from_secs(10));
            }
            self.retry_at = Some(Instant::now() + delay);
            if reason == INCOMPATIBLE || reason == DIFFERENT {
                self.status(reason, Tone::Attention);
            } else if self.failed_tries >= EXPLAIN_AFTER {
                self.status(
                    &format!("Still trying to reconnect. {reason}"),
                    Tone::Attention,
                );
            } else {
                self.status(Self::reconnecting(link.listening), Tone::Info);
            }
        } else {
            self.request = None;
            self.status(reason, tone);
        }
    }

    pub(super) fn networks_changed(&mut self, addresses: Vec<Address>, resumed: bool) {
        self.snapshot.addresses = addresses;
        self.discovery.clear_peers();
        self.snapshot.nearby.clear();
        self.dirty = true;
        if self.paired() || self.confirming || self.socket_seen {
            // A transient adapter change must not interrupt live input or pairing.
            return;
        }
        if let Some(active) = self.link {
            let gone = active.listening
                && !self.snapshot.addresses.iter().any(|a| {
                    a.ip == active.ip
                        && (!a.virtual_ || self.settings.all_networks)
                        && (self.retry_route().is_none()
                            || self.settings.adapter.is_empty()
                            || self.settings.adapter == a.name)
                });
            if !gone && (!resumed || self.retry_route().is_none()) {
                return;
            }
            if self.retry_route().is_none() {
                if active.listening {
                    self.disconnect(MISSING_NETWORK, Tone::Attention);
                }
                return;
            }
            self.stop_attempt();
        }
        if self.retry_route().is_some() {
            self.failed_tries = 0;
            self.retry_at = Some(Instant::now());
        }
    }

    pub(super) fn retry(&mut self, now: Instant) {
        let Some(link) = self.retry_route() else {
            self.retry_at = None;
            return;
        };
        let ip = if link.listening {
            let Some(ip) = discovery::listener_address(
                &self.snapshot.addresses,
                link.ip,
                &self.settings.adapter,
            )
            .filter(|candidate| {
                // An explicitly identified adapter is a network choice, not
                // permission to listen elsewhere after a dock change.
                self.snapshot.addresses.iter().any(|a| {
                    a.ip == *candidate
                        && (!a.virtual_ || self.settings.all_networks)
                        && (self.settings.adapter.is_empty() || a.name == self.settings.adapter)
                })
            }) else {
                self.retry_at = Some(now + Duration::from_secs(30));
                self.snapshot.recovery = Some(Recovery::Network);
                self.status(NO_NETWORK, Tone::Attention);
                return;
            };
            ip
        } else {
            discovery::candidate(link, self.failed_tries, &self.snapshot.nearby)
        };
        self.begin(ip, link.listening);
    }

    pub(super) fn network(&mut self, event: NetEvent) -> Result<(), &'static str> {
        // A handshake result can be queued before the next timer tick.
        if self.request.is_some_and(|r| Instant::now() >= r.until) {
            self.expire_reconnect();
            return Ok(());
        }
        match event {
            NetEvent::ListeningAgain => {
                self.socket_seen = false;
                if self.snapshot.remembered {
                    self.status(Self::reconnecting(true), Tone::Info);
                } else {
                    self.status(
                        "A different computer answered. Still visible to the intended computer.",
                        Tone::Attention,
                    );
                }
            }
            NetEvent::Pairing => {
                self.socket_seen = true;
                self.last_seen = Instant::now();
                if self.snapshot.recovery == Some(Recovery::Unanswered) {
                    self.snapshot.recovery = None;
                }
                if self.snapshot.recovery.is_none() {
                    self.status("Checking the other computer…", Tone::Info);
                }
            }
            NetEvent::Confirm(code) => {
                self.discovery.stop();
                if self.retry_route().is_some() || self.snapshot.remembered {
                    return Err(DIFFERENT);
                }
                self.confirming = true;
                self.last_seen = Instant::now();
                self.snapshot.phase = Phase::Confirm(code);
                self.status(
                    "Only approve if both screens show the same six digits.",
                    Tone::Attention,
                );
            }
            NetEvent::Connected => {
                self.discovery.stop();
                self.retry_at = None;
                self.request = None;
                self.snapshot.recovery = None;
                let paired_now = self.approved;
                if paired_now {
                    self.settings.lock_together = false;
                    self.snapshot.lock_together = false;
                    self.settings.clipboard = self.pairing_clipboard;
                    self.snapshot.clipboard = self.pairing_clipboard;
                }
                self.failed_tries = 0;
                self.confirming = false;
                self.approved = false;
                self.last_seen = Instant::now();
                self.snapshot.connected_at = Some(self.last_seen);
                self.next_probe = self.last_seen;
                if let Some(s) = self.session.as_mut() {
                    s.paired = true;
                }
                self.snapshot.remembered = true;
                self.snapshot.nearby.clear();
                let mut changed = paired_now
                    || self.settings.link != self.link
                    || self.settings.saved_route != self.link;
                self.settings.link = self.link;
                self.settings.saved_route = self.link;
                if let Some(Link { ip, listening }) = self.link {
                    if listening {
                        if paired_now {
                            self.settings.peer_address.clear();
                        }
                        changed |= self.settings.local_address != ip.to_string();
                        self.settings.local_address = ip.to_string();
                        if let Some(addr) = self.snapshot.addresses.iter().find(|a| a.ip == ip) {
                            let name = super::super::settings::label(&addr.name);
                            changed |= self.settings.adapter != name;
                            self.settings.adapter = name;
                        }
                    } else {
                        changed |= self.settings.peer_address != ip.to_string();
                        self.settings.peer_address = ip.to_string();
                    }
                }
                if changed {
                    self.save();
                }
                self.snapshot.hotkey_conflict = !self.platform.set_hotkey(self.settings.hotkey);
                self.send(Message::Hello {
                    machine: self.local.id,
                    name: self.local.name.clone(),
                    displays: self.local.displays.clone(),
                    scale: self.local.scale_hint,
                    os: Os::current().to_u8(),
                })?;
                self.send(Message::Features(self.features()))?;
                self.send(Message::Version(env!("CARGO_PKG_VERSION").into()))?;
                self.ready_status();
            }
            NetEvent::TrustMissing => {
                self.drop_link();
                self.clear_pair();
                return Err("The saved pairing is missing. Pair again manually.");
            }
            NetEvent::TrustError(reason) => {
                self.drop_link();
                return Err(reason);
            }
            NetEvent::Failed(error) => {
                if self.paired() {
                    return Err(LOST);
                }
                return Err(match error.kind() {
                    io::ErrorKind::AddrInUse => PORT_BUSY,
                    io::ErrorKind::AddrNotAvailable => MISSING_NETWORK,
                    io::ErrorKind::NotConnected => DIFFERENT,
                    io::ErrorKind::PermissionDenied => {
                        self.drop_link();
                        "Pairing failed. Check both computers before pairing again."
                    }
                    io::ErrorKind::InvalidData => INCOMPATIBLE,
                    io::ErrorKind::ConnectionRefused if !self.socket_seen => REFUSED,
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                        if !self.socket_seen && self.link.is_some_and(|l| l.listening) =>
                    {
                        if self.snapshot.remembered {
                            WAIT_EXPIRED
                        } else {
                            "Visibility expired. Choose Make visible to try again."
                        }
                    }
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock if !self.socket_seen => {
                        NO_ANSWER
                    }
                    io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => {
                        UNREACHABLE
                    }
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => TIMED_OUT,
                    io::ErrorKind::Interrupted => "Disconnected.",
                    _ => CLOSED,
                });
            }
            NetEvent::Message(at, m) => self.incoming(at, m, None)?,
            NetEvent::Clipboard(transfer) => self.clipboard.apply(transfer),
            NetEvent::ClipboardNotice(reason) => self.clipboard_notice(reason),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_rate_is_bounded_and_incompatible_versions_wait_a_minute() {
        for (failure, seconds) in [2, 5, 10, 30, 60, 60].into_iter().enumerate() {
            assert_eq!(backoff(failure as u32 + 1, NO_ANSWER).as_secs(), seconds);
        }
        assert_eq!(backoff(1, INCOMPATIBLE).as_secs(), 60);
    }
}
