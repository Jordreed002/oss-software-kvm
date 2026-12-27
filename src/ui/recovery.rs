//! One decision for the home screen, sidebar and native menu.
use super::*;
use engine::Recovery;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
    Reconnect,
    Connect,
    Wait,
    WaitAgain,
    Network,
    Firewall,
    Address,
    Guide,
    Retry,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Self::Reconnect => "Reconnect",
            Self::Connect => "Connect",
            Self::Wait => "Wait for the other computer",
            Self::WaitAgain => "Wait again",
            Self::Network => "Choose network",
            Self::Firewall => "Review firewall",
            Self::Address => "Choose another address",
            Self::Guide => "Open update guide",
            Self::Retry => "Retry now",
        }
    }
}

pub(super) struct Prompt {
    pub reason: &'static str,
    pub hint: &'static str,
    pub action: Option<Action>,
}

impl Prompt {
    pub fn alternative(&self, s: &Snapshot) -> Option<Action> {
        if s.phase != Phase::Idle || !s.remembered {
            return None;
        }
        match self.action {
            Some(Action::Connect) => Some(Action::Wait),
            Some(Action::Reconnect) => None,
            _ if s.saved_route.is_some() => Some(Action::Reconnect),
            Some(Action::WaitAgain) => Some(Action::Connect),
            _ => None,
        }
    }
}

pub(super) fn stop_label(s: &Snapshot) -> &'static str {
    match s.phase {
        _ if s.reconnect_until.is_some() => "Cancel",
        _ if s.reconnecting || connected(s.phase) => "Disconnect",
        Phase::Listening => "Stop waiting",
        Phase::Confirm(_) => "Cancel pairing",
        _ => "Cancel",
    }
}

const OTHER: &str =
    "Open Switchboard on the other computer. If you disconnected there too, choose Reconnect there.";

impl App {
    pub(super) fn prompt(&self, s: &Snapshot) -> Prompt {
        use Action::*;
        let idle = s.phase == Phase::Idle;
        let restricted = s
            .active_link
            .or_else(|| s.saved_route.filter(|_| s.retry_at.is_some()))
            .filter(|link| link.listening)
            .is_some_and(|link| {
                let fw = self.firewall.lock().unwrap();
                fw.state.as_ref().is_some_and(|report| {
                    report.local == Some(link.ip)
                        && self.local == report.local
                        && report.problem()
                        && [report.tcp, report.udp].iter().any(|state| {
                            !matches!(state, firewall::State::Unknown | firewall::State::Allowed)
                        })
                })
            });
        let fallback = if idle && s.remembered {
            Some(if s.saved_route.is_some() {
                Reconnect
            } else {
                Connect
            })
        } else if s.reconnecting
            && s.retry_at.is_some_and(|at| at > Instant::now())
            && s.reconnect_until.is_none_or(|until| until > Instant::now())
        {
            Some(Retry)
        } else {
            None
        };
        let (reason, hint, action) = match s.recovery {
            Some(Recovery::WaitExpired) => (
                "Wait ended",
                "No connection in two minutes. Wait here again and choose Connect on the other computer.",
                Some(WaitAgain),
            ),
            Some(Recovery::PortBusy) => (
                "Connection port in use",
                "Close any other copy of Switchboard on this computer, then try again.",
                fallback,
            ),
            Some(Recovery::AddressChanged) => (
                "Address changed",
                "That address now belongs to this computer. Enter the address shown on the other one.",
                Some(Address),
            ),
            Some(Recovery::DifferentPeer) if !s.remembered => (
                "Computer already paired",
                "The other computer is paired with another device. Choose a different computer or forget the old pairing there first.",
                Some(Address),
            ),
            Some(Recovery::DifferentPeer) => (
                "A different computer answered",
                "Your pairing is unchanged. Enter the address shown on your paired computer.",
                Some(Address),
            ),
            Some(Recovery::Incompatible) => (
                "Incompatible versions",
                concat!(
                    "This computer runs Switchboard ",
                    env!("CARGO_PKG_VERSION"),
                    ". Update both computers to the same version."
                ),
                Some(Guide),
            ),
            Some(Recovery::Network) => (
                "Check this network",
                "Choose a network both computers use.",
                Some(Network),
            ),
            _ if restricted && s.phase == Phase::Listening => (
                "Incoming connections restricted",
                "The firewall on this computer may be blocking Switchboard.",
                Some(Firewall),
            ),
            Some(Recovery::Unanswered) => (
                if idle { "No answer" } else { "No answer yet" },
                if s.remembered && s.saved_route.is_some() {
                    OTHER
                } else if s.remembered {
                    "Open Switchboard on both computers. Choose Connect on one and wait on the other."
                } else {
                    "Open Switchboard on the other computer and choose Make visible."
                },
                fallback,
            ),
            None => match s.phase {
                Phase::Idle if s.remembered && s.saved_route.is_none() => (
                    "Not connected",
                    "Choose Connect on one computer and wait on the other.",
                    fallback,
                ),
                Phase::Idle => (
                    "Not connected",
                    "If you disconnected both computers, choose Reconnect on both.",
                    fallback,
                ),
                Phase::Listening if s.remembered => (
                    "Waiting for your paired computer",
                    if s.reconnect_until.is_some() && !s.saved_route.is_some_and(|l| l.listening) {
                        "Choose Connect or Manual setup on the other computer, then enter this address."
                    } else {
                        OTHER
                    },
                    fallback,
                ),
                Phase::Listening => (
                    "Visible nearby",
                    "Choose this computer on the other screen. If it doesn’t appear, use Manual setup there.",
                    None,
                ),
                Phase::Connecting if s.reconnecting => ("Reconnecting", OTHER, fallback),
                Phase::Connecting => ("Connecting", "Leave Switchboard open on both screens.", None),
                Phase::Confirm(_) => ("Compare the code", "", None),
                Phase::Approved => (
                    "Waiting for approval",
                    "Confirm the matching code on the other computer.",
                    None,
                ),
                _ => ("Connected", "", None),
            },
        };
        Prompt {
            reason,
            hint,
            action,
        }
    }

    pub(super) fn perform(&mut self, s: &Snapshot, action: Action) {
        use Action::*;
        match action {
            Reconnect => {
                self.manual = false;
                self.network_first = false;
                self.engine.send(Command::Reconnect);
            }
            Retry => self.engine.send(Command::RetryNow),
            Guide => self.updates.open_guide(),
            Firewall => self.open_page(Page::Network),
            Wait | WaitAgain
                if self.local.is_some()
                    && s.addresses
                        .iter()
                        .filter(|a| s.all_networks || !a.virtual_)
                        .count()
                        == 1 =>
            {
                self.listen();
            }
            Connect | Network | Address | Wait | WaitAgain => {
                if s.phase != Phase::Idle {
                    self.engine.send(Command::Disconnect);
                }
                self.settings = false;
                self.manual = true;
                self.network_first = matches!(action, Network | Wait | WaitAgain);
                if s.remembered {
                    self.peer.clone_from(&s.peer_address);
                }
                self.phase_at = Instant::now();
            }
        }
    }
}
