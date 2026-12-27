//! The engine thread: owns the session, the platform and the handoff state
//! machine. Everything is symmetric: either machine can send, one direction
//! is active at a time, and simultaneous crossings cancel each other.
//!
//! All producers (UI commands, network, captured input) feed one queue, so
//! the engine handles events strictly in order without locks on the hot path.

mod connection;
mod layouts;
mod sharing;

pub use super::settings::presets::{valid_layout_name, MAX_LAYOUT_NAME, MAX_LAYOUT_PRESETS};
pub use layouts::{InterruptedLayout, LayoutPreset};

use super::{
    arrangement::{self, contains, inward, Machine, Seam, Side},
    clipboard::{self, Clipboard, ClipboardMode},
    discovery::{self, Address, Discovery, Nearby},
    keymap::{self, Os, Translator},
    proto::{
        Display, Doc, Inputs, Message, Placement, FEATURE_CLIPBOARD, FEATURE_DIAGNOSTICS,
        FEATURE_IMAGES, FEATURE_LOCK, FEATURE_LOCKED, FEATURE_LOCK_ENABLED, FEATURE_PREFERENCES,
    },
    requests::{self, Request},
    session::{self, NetEvent, Session},
    settings::{Crossing, Link, Settings, Theme},
};
use crate::platform::{self, Captured, Platform};
use std::{
    io,
    net::Ipv4Addr,
    sync::{
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

/// Pixels inside the edge where the pointer appears after a crossing.
pub(crate) const INSET: i32 = 4;
/// Distance from a seam that arms sender edge detection.
const ARM_MARGIN: i32 = 12;
/// Distance into the display that arms receiver return detection.
const RETURN_ARM: i32 = 24;
/// Ignore return crossings this soon after entering.
const ENTRY_GRACE: Duration = Duration::from_millis(160);
/// Receiving with the mouse shared: this computer's own mouse moving this far
/// (native units) while the peer sends no motion takes control back here.
const TAKEOVER: i32 = 48;
/// ...after the peer's motion has been quiet this long.
const TAKEOVER_QUIET: Duration = Duration::from_millis(250);
const EDGE_POLL: Duration = Duration::from_millis(4);
const DISPLAY_POLL: Duration = Duration::from_secs(2);
const LOCK_POLL: Duration = Duration::from_millis(500);
const DIFFERENT: &str =
    "That address belongs to a different computer. Check the pairing on both screens.";
pub(crate) const INCOMPATIBLE: &str =
    "The other computer runs an incompatible version. Update both.";
const REFUSED: &str = "The other computer refused the connection.";
const NO_ANSWER: &str = "The other computer didn't answer. Check that both are on the same network and that its firewall allows Switchboard.";
const UNREACHABLE: &str =
    "This computer can't reach that address. Check that both computers are on the same network.";
/// Failed reconnects before the status says why, instead of just "Reconnecting…".
const EXPLAIN_AFTER: u32 = 3;
/// While control is on the other side, how often to tell each OS that someone
/// is using it, so neither dims, sleeps or locks mid-handoff.
const KEEP_AWAKE: Duration = Duration::from_secs(30);
/// Time for the OS to confirm an incoming lock request.
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// `Crossing::Pause`: how long the pointer stays at the edge before crossing.
const EDGE_PAUSE: Duration = Duration::from_millis(250);
/// `Crossing::DoubleTap`: the most time between the two pushes.
const EDGE_TAP: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Info,
    Attention,
    Success,
    Live,
    Danger,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Listening,
    Connecting,
    /// Compare this code on both screens.
    Confirm(u32),
    /// Approved here; waiting for the other side.
    Approved,
    Ready,
    Sending(Inputs),
    Receiving(Inputs),
}

/// Current, actionable connection problem. Distinct from the last interruption
/// retained for diagnostics after a connection is restored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovery {
    Network,
    Unanswered,
    WaitExpired,
    AddressChanged,
    PortBusy,
    DifferentPeer,
    Incompatible,
}

/// What the UI shows. Replaced wholesale on every change.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub phase: Phase,
    pub status: String,
    pub tone: Tone,
    pub local: Machine,
    pub peer: Option<Machine>,
    pub doc: Option<Doc>,
    pub layout_presets: Vec<LayoutPreset>,
    pub suggested_layout: Option<String>,
    pub layout_epoch: u64,
    pub layouts_available: bool,
    pub interrupted_layout: Option<InterruptedLayout>,
    pub seams: Vec<Seam>,
    pub nearby: Vec<Nearby>,
    pub addresses: Vec<Address>,
    pub discovery_available: bool,
    pub active_link: Option<Link>,
    pub saved_route: Option<Link>,
    pub reconnecting: bool,
    /// Deadline for an explicit reconnect or a private manual wait.
    pub reconnect_until: Option<Instant>,
    pub recovery: Option<Recovery>,
    pub retry_at: Option<Instant>,
    pub failed_tries: u32,
    pub last_failure: Option<&'static str>,
    pub connected_at: Option<Instant>,
    pub peer_version: Option<String>,
    pub latency: Option<Duration>,
    pub peer_name: String,
    pub save_failed: bool,
    pub config_unavailable: bool,
    pub hotkey: Option<u8>,
    pub hotkey_conflict: bool,
    pub close_to_tray: bool,
    pub can_undo: bool,
    pub arranging: bool,
    pub health_check: u64,
    pub inputs: Inputs,
    pub speed: f64,
    pub peer_address: String,
    pub local_address: String,
    pub permitted: bool,
    pub supports_edges: bool,
    /// A paired computer is remembered, so Forget has something to clear.
    pub remembered: bool,
    pub theme: Theme,
    pub all_networks: bool,
    pub clipboard: ClipboardMode,
    pub sharing: ClipboardMode,
    pub clipboard_notice: Option<&'static str>,
    pub lock_supported: bool,
    pub peer_lock_supported: bool,
    pub peer_lock_enabled: bool,
    pub local_locked: bool,
    pub peer_locked: bool,
    pub lock_together: bool,
    pub crossing: Crossing,
    /// The pointer doesn't cross edges for now. Not saved.
    pub stay_here: bool,
    /// The engine stopped for an update; close the window.
    pub closing: bool,
}

impl Snapshot {
    pub fn can_share(&self) -> bool {
        self.phase == Phase::Ready
            && !self.arranging
            && !self.local_locked
            && !self.peer_locked
            && self.permitted
            && !self.local.displays.is_empty()
            && self
                .peer
                .as_ref()
                .is_some_and(|peer| !peer.displays.is_empty())
    }
}

pub enum Command {
    Listen(Ipv4Addr),
    Connect(Ipv4Addr),
    Reconnect,
    Disconnect,
    RetryNow,
    Forget,
    Approve {
        code: u32,
        clipboard: ClipboardMode,
    },
    /// Share button / F8 in the window: start or stop a handoff.
    Toggle,
    SetInputs(Inputs),
    SetSpeed(f64),
    SetAddresses {
        local: String,
        peer: String,
    },
    SetTheme(Theme),
    SetAllNetworks(bool),
    SetClipboard(ClipboardMode),
    SetHotkey(Option<u8>),
    SetCloseToTray(bool),
    UiResponsive(u64),
    DismissNotice,
    DismissLayoutNotice,
    LayoutInterrupted {
        peer: u64,
        draft: Option<String>,
    },
    UndoLayout,
    ResetLayout,
    SaveLayout {
        name: String,
        epoch: u64,
        overwrite: bool,
    },
    ApplyLayout {
        name: String,
        epoch: u64,
    },
    DeleteLayout {
        name: String,
        epoch: u64,
    },
    SetLockTogether(bool),
    SetCrossing(Crossing),
    StayHere(bool),
    /// The user placed the peer machine on the map.
    PlacePeer(Placement),
    /// A scroll edit, computed from one particular layout.
    ResizePeer {
        placement: Placement,
        epoch: u64,
    },
    /// The map is being dragged; pause edge crossings.
    Dragging(bool),
    Quit,
}

enum Msg {
    Ui(Command),
    Net(u64, NetEvent),
    Captured(Captured),
    Updater(Request),
    Clipboard(clipboard::Event),
    Networks(Vec<Address>, bool),
}

pub struct Handle {
    tx: Sender<Msg>,
    pub snapshot: Arc<Mutex<Snapshot>>,
    thread: thread::JoinHandle<()>,
}

impl Handle {
    /// Headless UI tests use a sink for commands, never the user's platform or settings.
    #[cfg(test)]
    pub(crate) fn fixture(local: Machine) -> (Self, Receiver<Command>) {
        let snapshot = Arc::new(Mutex::new(initial_snapshot(&Settings::default(), local)));
        let (tx, rx) = mpsc::channel();
        let (commands, observed) = mpsc::channel();
        let thread = thread::spawn(move || {
            for message in rx {
                if let Msg::Ui(command) = message {
                    if commands.send(command).is_err() {
                        break;
                    }
                }
            }
        });
        (
            Self {
                tx,
                snapshot,
                thread,
            },
            observed,
        )
    }

    pub fn send(&self, command: Command) {
        let _ = self.tx.send(Msg::Ui(command));
    }
    /// A new frame may have been published since the pointer event was read.
    /// The engine separately checks for changes pending publication.
    pub fn commit_drag(&self, placement: Placement, epoch: u64) {
        let latest = self.snapshot.lock().unwrap();
        if latest.layout_epoch == epoch {
            self.send(Command::PlacePeer(placement));
        } else {
            self.send(Command::LayoutInterrupted {
                peer: placement.machine,
                draft: None,
            });
        }
    }
    pub fn snapshot(&self) -> Snapshot {
        self.snapshot.lock().unwrap().clone()
    }
    /// Stops the engine and waits until input is released and settings are
    /// saved: the process ends right after this.
    pub fn quit(&self) {
        self.send(Command::Quit);
        let until = Instant::now() + Duration::from_secs(1);
        while !self.thread.is_finished() && Instant::now() < until {
            thread::sleep(Duration::from_millis(5));
        }
    }
}

fn initial_snapshot(settings: &Settings, local: Machine) -> Snapshot {
    Snapshot {
        phase: Phase::Idle,
        status: "Input stays on this computer.".into(),
        tone: Tone::Neutral,
        local,
        peer: None,
        doc: None,
        layout_presets: Vec::new(),
        suggested_layout: None,
        layout_epoch: 0,
        layouts_available: false,
        interrupted_layout: None,
        seams: Vec::new(),
        nearby: Vec::new(),
        addresses: Vec::new(),
        discovery_available: false,
        active_link: None,
        saved_route: settings.saved_route,
        reconnecting: false,
        reconnect_until: None,
        recovery: None,
        retry_at: None,
        failed_tries: 0,
        last_failure: None,
        connected_at: None,
        latency: None,
        peer_version: None,
        peer_name: settings.peer_name.clone(),
        save_failed: settings.load_failed,
        config_unavailable: settings.load_failed && !settings.writable_config(),
        hotkey: settings.hotkey,
        hotkey_conflict: false,
        close_to_tray: settings.close_to_tray,
        can_undo: false,
        arranging: false,
        health_check: 0,
        inputs: settings.inputs,
        speed: settings.speed,
        peer_address: settings.peer_address.clone(),
        local_address: settings.local_address.clone(),
        permitted: true,
        supports_edges: true,
        remembered: false,
        theme: settings.theme,
        all_networks: settings.all_networks,
        clipboard: settings.clipboard,
        sharing: ClipboardMode::Off,
        clipboard_notice: None,
        lock_supported: false,
        peer_lock_supported: false,
        peer_lock_enabled: false,
        local_locked: false,
        peer_locked: false,
        lock_together: settings.lock_together,
        crossing: settings.crossing,
        stay_here: false,
        closing: false,
    }
}

/// Starts the engine thread. `repaint` is called whenever the snapshot changes.
pub fn start(repaint: impl Fn() + Send + 'static) -> Handle {
    let (tx, rx) = mpsc::channel();
    let trusted = super::trust::load();
    // An unreadable credential is not a forgotten pairing. Preserve the
    // saved route and layouts, but wait for an explicit action before retrying.
    let remembered = !matches!(trusted, Ok(None));
    let mut settings = Settings::load(remembered);
    if trusted.is_err() {
        settings.link = None;
    }
    let local = Machine {
        id: settings.machine,
        name: platform::machine_name(),
        displays: Vec::new(),
        scale_hint: 1.0,
        os: Some(Os::current()),
    };
    let mut initial = initial_snapshot(&settings, local);
    initial.remembered = remembered;
    if trusted.is_err() {
        initial.status =
            "Couldn’t read the paired computer. Check the settings folder or forget the pairing."
                .into();
        initial.tone = Tone::Danger;
    }
    initial.addresses = discovery::local_addresses();
    let network_tx = tx.clone();
    discovery::watch(initial.addresses.clone(), move |ips, woke| {
        network_tx.send(Msg::Networks(ips, woke)).is_ok()
    });
    let snapshot = Arc::new(Mutex::new(initial));
    let shared = snapshot.clone();
    let sink_tx = tx.clone();
    let engine_tx = tx.clone();
    let request_tx = tx.clone();
    let thread = thread::Builder::new()
        .name("engine".into())
        .spawn(move || {
            let sink: platform::Sink = Arc::new(move |c| {
                let _ = sink_tx.send(Msg::Captured(c));
            });
            let platform = platform::create(sink);
            let engine = Engine::new(settings, platform, engine_tx, shared, Box::new(repaint));
            requests::watch(move |r| {
                let _ = request_tx.send(Msg::Updater(r));
            });
            engine.run(rx);
        })
        .expect("spawn engine thread");
    Handle {
        tx,
        snapshot,
        thread,
    }
}

/// Receiver-side pointer smoothing: spread larger bursts over at most three
/// screen updates; store only the displacement still owed.
#[derive(Default, Debug)]
struct Motion {
    x: i32,
    y: i32,
    steps: i32,
    due: Option<Instant>,
}

impl Motion {
    const INTERVAL: Duration = Duration::from_micros(3500);

    fn reverses(&self, x: i32, y: i32) -> bool {
        self.x.signum() * x < 0 || self.y.signum() * y < 0
    }

    fn push(&mut self, dx: i32, dy: i32) {
        self.x += dx;
        self.y += dy;
        self.steps = if self.x.abs().max(self.y.abs()) < 4 {
            1
        } else {
            3
        };
        self.due.get_or_insert_with(Instant::now);
    }

    fn step(&mut self, finish: bool) -> Option<(i32, i32)> {
        let due = self.due?;
        let now = Instant::now();
        if !finish && now < due {
            return None;
        }
        if finish || now.duration_since(due) >= Self::INTERVAL {
            self.steps = 1;
        }
        let dx = self.x / self.steps;
        let dy = self.y / self.steps;
        self.x -= dx;
        self.y -= dy;
        self.steps = (self.steps - 1).max(1);
        self.due = (self.x != 0 || self.y != 0).then(|| now + Self::INTERVAL);
        Some((dx, dy))
    }
}

struct Sending {
    id: u32,
    inputs: Inputs,
    /// Where the local pointer reappears on Esc / Stop.
    origin: Option<(i32, i32)>,
    started: Instant,
    /// Sub-pixel motion owed after the speed and scale factors.
    remainder: (f64, f64),
    /// Local-to-peer distance ratio from the two placements' scales.
    ratio: f64,
    /// Shortcut translation for this handoff (held state matches ups to downs).
    keys: Translator,
}

struct Receiving {
    id: u32,
    inputs: Inputs,
    entered: Instant,
    returning: bool,
    /// Virtual pointer in local coordinates (the engine is its authority).
    at: (i32, i32),
    return_armed: bool,
    held: u8,
    last_motion: Instant,
    /// Where the peer's motion last put the pointer; this computer's own
    /// mouse moving far from here means someone is using it.
    anchor: (i32, i32),
}

#[allow(clippy::large_enum_variant)] // One instance, owned by the engine.
enum Handoff {
    None,
    Sending(Sending),
    Receiving(Receiving),
}

/// The pointer against a crossing edge, for `Crossing::Pause` and `DoubleTap`.
#[derive(Default)]
struct EdgeGuard {
    /// Since when the pointer has sat on a crossing edge, if it does.
    since: Option<Instant>,
    /// When it first arrived at an edge, waiting for the second push.
    tapped: Option<Instant>,
}

impl EdgeGuard {
    fn leave(&mut self) {
        self.since = None;
    }

    /// The pointer is on a crossing edge: may it cross now?
    fn ready(&mut self, crossing: Crossing, now: Instant) -> bool {
        let arrived = self.since.is_none();
        let since = *self.since.get_or_insert(now);
        match crossing {
            Crossing::Immediate => true,
            Crossing::Pause => now.duration_since(since) >= EDGE_PAUSE,
            Crossing::DoubleTap if arrived => {
                let second = self
                    .tapped
                    .is_some_and(|t| now.duration_since(t) <= EDGE_TAP);
                self.tapped = if second { None } else { Some(now) };
                second
            }
            Crossing::DoubleTap => false,
        }
    }
}

struct Engine {
    settings: Settings,
    platform: Box<dyn Platform>,
    tx: Sender<Msg>,
    shared: Arc<Mutex<Snapshot>>,
    repaint: Box<dyn Fn() + Send>,
    snapshot: Snapshot,
    dirty: bool,

    session: Option<Session>,
    generation: u64,
    /// The address and role of the latest session.
    link: Option<Link>,
    /// Next attempt, set only between sessions.
    retry_at: Option<Instant>,
    /// A private manual wait or a bounded attempt using the saved route.
    request: Option<connection::RequestWindow>,
    confirming: bool,
    approved: bool,
    pairing_clipboard: ClipboardMode,
    socket_seen: bool,
    /// Reconnect attempts that failed in a row, and why the last one did.
    failed_tries: u32,
    last_seen: Instant,
    discovery: Discovery,
    next_discovery: Instant,
    next_probe: Instant,
    pending_probe: Option<(u32, Instant)>,
    /// A user-initiated ping for the updater has to cross the UI event loop.
    checking_health: bool,

    local: Machine,
    peer: Option<Machine>,
    /// `Features` bits the peer announced; 0 until it does.
    peer_features: u32,
    clipboard: Clipboard,
    doc: Option<Doc>,
    undo: Option<Doc>,
    displays_settle_at: Option<Instant>,
    drag_epoch: u64,
    last_resize: Option<Instant>,
    seams: Vec<Seam>,
    next_lock_poll: Instant,
    next_display_poll: Instant,

    handoff: Handoff,
    /// Wait for the matching Stop after simultaneous crossings.
    collision: Option<u32>,
    armed: bool,
    edge: EdgeGuard,
    /// When this computer last told its OS someone is using it.
    awake_at: Option<Instant>,
    /// The screen's lock state at the last poll.
    screen_locked: bool,
    /// When the other computer last locked this one.
    locked_by_peer: Option<Instant>,
    dragging: bool,
    motion: Motion,
    pending: Option<Msg>,
    next_id: u32,
    /// Settings changed and are not yet on disk.
    unsaved: bool,
    next_save: Instant,
}

impl Engine {
    fn new(
        settings: Settings,
        mut platform: Box<dyn Platform>,
        tx: Sender<Msg>,
        shared: Arc<Mutex<Snapshot>>,
        repaint: Box<dyn Fn() + Send>,
    ) -> Self {
        let snapshot = shared.lock().unwrap().clone();
        let local = Machine {
            id: settings.machine,
            name: platform::machine_name(),
            displays: platform.displays(),
            scale_hint: platform.scale_hint(),
            os: Some(Os::current()),
        };
        let permitted = platform.permitted();
        let retry_at = settings.link.map(|_| Instant::now());
        let clip_tx = tx.clone();
        let clipboard = Clipboard::start(move |event| {
            let _ = clip_tx.send(Msg::Clipboard(event));
        });
        let locked = platform.locked();
        let retry_save = settings.load_failed && settings.writable_config();
        let mut engine = Engine {
            settings,
            platform,
            tx,
            shared,
            repaint,
            snapshot,
            dirty: true,
            session: None,
            generation: 0,
            link: None,
            retry_at,
            request: None,
            confirming: false,
            approved: false,
            pairing_clipboard: ClipboardMode::Off,
            socket_seen: false,
            failed_tries: 0,
            last_seen: Instant::now(),
            discovery: Discovery::new(),
            next_discovery: Instant::now(),
            next_probe: Instant::now(),
            pending_probe: None,
            checking_health: false,
            local,
            peer: None,
            peer_features: 0,
            clipboard,
            doc: None,
            undo: None,
            displays_settle_at: None,
            drag_epoch: 0,
            last_resize: None,
            seams: Vec::new(),
            next_lock_poll: Instant::now() + LOCK_POLL,
            next_display_poll: Instant::now() + DISPLAY_POLL,
            handoff: Handoff::None,
            collision: None,
            armed: false,
            edge: EdgeGuard::default(),
            awake_at: None,
            screen_locked: locked.unwrap_or(false),
            locked_by_peer: None,
            dragging: false,
            motion: Motion::default(),
            pending: None,
            next_id: rand::random(),
            unsaved: retry_save,
            next_save: Instant::now(),
        };
        engine.snapshot.permitted = permitted;
        engine.snapshot.supports_edges = engine.platform.supports_edges();
        engine.snapshot.lock_supported = locked.is_some();
        engine.snapshot.discovery_available = engine.discovery.available();
        if !permitted {
            engine.status(platform::permission_hint(), Tone::Attention);
        }
        engine
    }

    fn run(mut self, rx: Receiver<Msg>) {
        loop {
            let wait = self.next_wake();
            let first = match self.pending.take() {
                Some(m) => Some(m),
                None => match rx.recv_timeout(wait) {
                    Ok(m) => Some(m),
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(RecvTimeoutError::Disconnected) => break,
                },
            };
            if let Some(m) = first {
                if !self.handle(m, &rx) {
                    break;
                }
                // Drain whatever else is queued before the periodic work.
                for _ in 0..256 {
                    let next = match self.pending.take() {
                        Some(m) => m,
                        None => match rx.try_recv() {
                            Ok(m) => m,
                            Err(_) => break,
                        },
                    };
                    if !self.handle(next, &rx) {
                        self.shutdown();
                        return;
                    }
                }
            }
            if let Err(reason) = self.tick() {
                self.disconnect(reason, Tone::Danger);
            }
            self.publish();
        }
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.session = None;
        self.end_handoff_locally();
        self.platform.set_hotkey(None);
        if self.unsaved {
            self.save();
        }
        requests::clean_exit();
        if self.snapshot.closing {
            self.dirty = true;
            self.publish();
            // A window that does not repaint must not hold up the update.
            thread::spawn(|| {
                thread::sleep(Duration::from_secs(3));
                std::process::exit(0);
            });
        }
    }

    /// Answers the updater. False when the engine has to stop.
    fn updater(&mut self, request: Request) -> bool {
        // Comparing a code cannot resume by itself either.
        let busy = !matches!(self.handoff, Handoff::None)
            || self.collision.is_some()
            || self.dragging
            || self.request.is_some()
            || (self.session.is_some() && !self.paired() && self.settings.link.is_none())
            || self.confirming
            || self.approved;
        if request == Request::Quit && busy {
            return true;
        }
        if request == Request::Check {
            if !self.checking_health {
                self.checking_health = true;
                self.snapshot.health_check = self.snapshot.health_check.wrapping_add(1);
                self.dirty = true;
            }
            return true;
        }
        if self.unsaved {
            self.save();
        }
        if request == Request::Quit && self.snapshot.save_failed {
            return true;
        }
        self.snapshot.closing = request.accept();
        !self.snapshot.closing
    }

    fn confirm_health(&mut self, nonce: u64) -> bool {
        if !self.checking_health || self.snapshot.health_check != nonce {
            return false;
        }
        self.checking_health = false;
        !self.snapshot.save_failed
            && !self.local.displays.is_empty()
            && self.platform.startup_ready()
    }

    fn next_wake(&self) -> Duration {
        let now = Instant::now();
        let mut wait = Duration::from_millis(50);
        if let Some(due) = self.motion.due {
            wait = wait.min(due.saturating_duration_since(now));
        }
        if self.polling_edges() {
            wait = wait.min(EDGE_POLL);
        }
        wait
    }

    fn paired(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.paired)
    }

    fn polling_edges(&self) -> bool {
        self.paired()
            && matches!(self.handoff, Handoff::None)
            && self.collision.is_none()
            && !self.dragging
            && self.settings.inputs.mouse()
            && self.snapshot.supports_edges
            && !self.seams.is_empty()
            && !self.snapshot.stay_here
            && !self.blocked_by_lock()
            && self.snapshot.permitted
    }

    // ---------------------------------------------------------------- status

    fn status(&mut self, text: &str, tone: Tone) {
        self.snapshot.status = text.to_owned();
        self.snapshot.tone = tone;
        self.dirty = true;
    }

    fn publish(&mut self) {
        if !self.dirty {
            return;
        }
        self.dirty = false;
        self.publish_layouts();
        let route = self.retry_route();
        let s = &mut self.snapshot;
        s.phase = match (&self.session, &self.handoff) {
            // Between attempts: show the same as during one.
            (None, _) if self.retry_at.is_some() => match route {
                Some(Link {
                    listening: true, ..
                }) => Phase::Listening,
                _ => Phase::Connecting,
            },
            (None, _) => Phase::Idle,
            (Some(_), Handoff::Sending(h)) => Phase::Sending(h.inputs),
            (Some(_), Handoff::Receiving(h)) => Phase::Receiving(h.inputs),
            (Some(s), _) if s.paired => Phase::Ready,
            (Some(_), _) if self.approved => Phase::Approved,
            (Some(_), _) if self.confirming => match s.phase {
                Phase::Confirm(code) => Phase::Confirm(code),
                _ => Phase::Approved,
            },
            (Some(s), _) if s.listening => Phase::Listening,
            (Some(_), _) => Phase::Connecting,
        };
        s.active_link = self.link;
        s.saved_route = self.settings.saved_route;
        s.reconnect_until = self.request.map(|r| r.until);
        s.reconnecting = s.reconnect_until.is_some()
            || (self.settings.link.is_some() && s.connected_at.is_none());
        s.retry_at = self.retry_at;
        s.failed_tries = self.failed_tries;
        s.can_undo = self.undo.is_some();
        s.arranging = self.dragging;
        s.local_locked = self.screen_locked || self.locked_by_peer.is_some();
        s.peer_name = self.settings.peer_name.clone();
        s.local = self.local.clone();
        s.peer = self.peer.clone();
        s.doc = self.doc.clone();
        s.seams = self.seams.clone();
        s.inputs = self.settings.inputs;
        s.speed = self.settings.speed;
        s.peer_address = self.settings.peer_address.clone();
        s.local_address = self.settings.local_address.clone();
        *self.shared.lock().unwrap() = s.clone();
        (self.repaint)();
    }

    fn ready_status(&mut self) {
        let text = if self.peer.is_none() {
            "Exchanging displays…"
        } else if self.missing_displays() {
            "Waiting for displays on both computers. Input stays local."
        } else if self.screen_locked || self.locked_by_peer.is_some() {
            "Input paused while this computer is locked."
        } else if self.snapshot.peer_locked {
            "The other computer is locked. Unlock it there to share input."
        } else if !self.snapshot.permitted {
            platform::permission_hint()
        } else if self.dragging {
            "Finish editing or previewing the layout to share input."
        } else if self.snapshot.stay_here {
            "Edge crossing is paused. Choose Share input to switch."
        } else if self.settings.inputs == Inputs::Keyboard {
            "Choose Share input to type on the other computer."
        } else if !self.snapshot.supports_edges {
            "This desktop can’t track pointer edges. Choose Share input to switch."
        } else if self.seams.is_empty() {
            "Drag the other computer’s displays against one of yours."
        } else {
            match self.settings.crossing {
                Crossing::Immediate => "Move across an orange edge. Press Esc to return.",
                Crossing::Pause => "Pause at an orange edge. Press Esc to return.",
                Crossing::DoubleTap => "Push twice at an orange edge. Press Esc to return.",
            }
        };
        self.status(
            text,
            if self.blocked_by_lock() || !self.snapshot.permitted || self.missing_displays() {
                Tone::Attention
            } else {
                Tone::Success
            },
        );
    }

    // -------------------------------------------------------------- messages

    fn handle(&mut self, m: Msg, rx: &Receiver<Msg>) -> bool {
        match m {
            Msg::Ui(Command::Quit) => return false,
            Msg::Ui(c) => self.command(c),
            Msg::Net(generation, _) if generation != self.generation => (),
            Msg::Net(_, NetEvent::Message(at, Message::Move { dx, dy })) => {
                let (dx, dy) = self.collapse(rx, i32::from(dx), i32::from(dy));
                if let Err(reason) =
                    self.incoming(at, Message::Move { dx: 0, dy: 0 }, Some((dx, dy)))
                {
                    self.disconnect(reason, Tone::Danger);
                }
            }
            Msg::Net(_, event) => {
                if let Err(reason) = self.network(event) {
                    self.disconnect(reason, Tone::Danger);
                }
            }
            Msg::Captured(c) => self.captured(c),
            Msg::Updater(r) => return self.updater(r),
            Msg::Clipboard(clipboard::Event::Send(transfer)) => {
                if let Some(s) = &self.session {
                    s.send_clipboard(transfer);
                }
            }
            Msg::Clipboard(clipboard::Event::Notice(reason)) => self.clipboard_notice(reason),
            Msg::Networks(ips, woke) => self.networks_changed(ips, woke),
        }
        true
    }

    /// Merge queued motion, stopping at reversals and anything else.
    fn collapse(&mut self, rx: &Receiver<Msg>, mut dx: i32, mut dy: i32) -> (i32, i32) {
        for _ in 0..31 {
            let Ok(next) = rx.try_recv() else { break };
            if let Msg::Net(g, NetEvent::Message(_, Message::Move { dx: x, dy: y })) = &next {
                let (x, y) = (i32::from(*x), i32::from(*y));
                if *g == self.generation
                    && dx.signum() * x.signum() >= 0
                    && dy.signum() * y.signum() >= 0
                {
                    dx += x;
                    dy += y;
                    continue;
                }
            }
            self.pending = Some(next);
            break;
        }
        (dx, dy)
    }

    fn command(&mut self, c: Command) {
        match c {
            Command::Listen(ip) | Command::Connect(ip) => {
                if self.session.is_none() {
                    self.drop_link();
                    self.begin(ip, matches!(c, Command::Listen(_)));
                }
            }
            Command::Reconnect => self.reconnect(),
            Command::RetryNow => {
                // A delayed tray click must never tear down a live handshake.
                if self.retry_at.is_some() && self.session.is_none() && self.retry_route().is_some()
                {
                    self.retry_at = Some(Instant::now());
                }
            }
            Command::Disconnect => {
                if self.session.is_some() || self.retry_at.is_some() {
                    self.drop_link();
                    self.disconnect("Disconnected. Input stays on this computer.", Tone::Neutral)
                }
            }
            Command::Forget => {
                if self.session.is_none() {
                    self.drop_link();
                    match session::forget() {
                        Ok(()) => {
                            self.clear_pair();
                            self.status(
                                "Pairing forgotten. The next connection shows a new code.",
                                Tone::Neutral,
                            )
                        }
                        Err(_) => {
                            self.status("Could not forget the paired computer.", Tone::Danger)
                        }
                    }
                }
            }
            Command::Approve { code, clipboard } => {
                if self.confirming && !self.approved && self.snapshot.phase == Phase::Confirm(code)
                {
                    if self.session.as_ref().is_some_and(|s| s.approve()) {
                        self.approved = true;
                        self.pairing_clipboard = clipboard;
                        self.status(
                            "Waiting for the other computer to confirm…",
                            Tone::Attention,
                        );
                    } else {
                        self.disconnect("Pairing failed.", Tone::Danger);
                    }
                }
            }
            Command::Toggle => self.toggle(),
            Command::SetInputs(inputs) => {
                if matches!(self.handoff, Handoff::None) {
                    self.settings.inputs = inputs;
                    self.unsaved = true;
                    self.dirty = true;
                    if self.paired() {
                        self.ready_status();
                    }
                }
            }
            Command::SetSpeed(speed) => {
                self.settings.speed = speed.clamp(0.5, 4.0);
                self.unsaved = true;
                self.dirty = true;
            }
            Command::SetAddresses { local, peer } => {
                // A manual entry is a draft. Do not replace a paired address
                // before the new destination has authenticated.
                if self.session.is_none()
                    && (local != self.settings.local_address
                        || (!self.snapshot.remembered && peer != self.settings.peer_address))
                {
                    self.settings.local_address = local;
                    if !self.snapshot.remembered {
                        self.settings.peer_address = peer;
                    }
                    self.unsaved = true;
                    self.dirty = true;
                }
            }
            Command::SetTheme(theme) => {
                self.settings.theme = theme;
                self.snapshot.theme = theme;
                self.unsaved = true;
                self.dirty = true;
            }
            Command::UiResponsive(nonce) => {
                if self.confirm_health(nonce) {
                    Request::Check.accept();
                }
            }
            Command::DismissNotice => {
                self.snapshot.clipboard_notice = None;
                self.dirty = true;
            }
            Command::SetCloseToTray(on) => {
                self.settings.close_to_tray = on;
                self.snapshot.close_to_tray = on;
                self.save();
                self.dirty = true;
            }
            Command::SetHotkey(key) => {
                if matches!(self.handoff, Handoff::None)
                    && key.is_none_or(|n| (1..=12).contains(&n))
                {
                    self.settings.hotkey = key;
                    self.snapshot.hotkey = key;
                    self.snapshot.hotkey_conflict = self.paired() && !self.platform.set_hotkey(key);
                    self.save();
                    self.dirty = true;
                }
            }
            Command::SetClipboard(mode) => {
                if mode != self.settings.clipboard {
                    self.settings.clipboard = mode;
                    self.snapshot.clipboard = mode;
                    self.snapshot.clipboard_notice = None;
                    self.update_sharing(true);
                    self.preferences_changed();
                }
            }
            Command::SetLockTogether(on) => {
                if !on || self.snapshot.lock_supported {
                    self.settings.lock_together = on;
                    self.snapshot.lock_together = on;
                    self.preferences_changed();
                }
            }
            Command::SetCrossing(crossing) => {
                self.settings.crossing = crossing;
                self.snapshot.crossing = crossing;
                if self.paired() && matches!(self.handoff, Handoff::None) {
                    self.ready_status();
                }
                self.edge = EdgeGuard::default();
                self.unsaved = true;
                self.dirty = true;
            }
            Command::StayHere(on) => {
                self.snapshot.stay_here = on;
                if self.paired() && matches!(self.handoff, Handoff::None) {
                    self.ready_status();
                }
                // Turning it off with the pointer on an edge must not cross.
                self.armed = false;
                self.edge = EdgeGuard::default();
                self.dirty = true;
            }
            Command::SetAllNetworks(on) => {
                self.settings.all_networks = on;
                self.snapshot.all_networks = on;
                self.discovery.clear_peers();
                self.snapshot.nearby.clear();
                self.save();
                self.dirty = true;
            }
            Command::PlacePeer(p) => {
                if self.dragging
                    && self.drag_epoch == self.snapshot.layout_epoch
                    && self.layouts_available()
                {
                    self.place_peer(p);
                } else if self.peer.as_ref().is_some_and(|peer| peer.id == p.machine) {
                    self.interrupt_layout(None);
                }
            }
            Command::DismissLayoutNotice => {
                self.snapshot.interrupted_layout = None;
                self.dirty = true;
            }
            Command::LayoutInterrupted { peer, draft } => {
                if self.peer.as_ref().is_some_and(|p| p.id == peer) {
                    self.interrupt_layout(draft);
                }
            }
            Command::ResizePeer { placement, epoch } => {
                if !self.dragging && epoch == self.snapshot.layout_epoch && self.layouts_available()
                {
                    self.place_peer(placement);
                }
            }
            Command::SaveLayout {
                name,
                epoch,
                overwrite,
            } => self.save_layout(name, epoch, overwrite),
            Command::ApplyLayout { name, epoch } => self.apply_layout(name, epoch),
            Command::DeleteLayout { name, epoch } => self.delete_layout(name, epoch),
            Command::UndoLayout | Command::ResetLayout => {
                if !self.dragging && self.layouts_available() {
                    let reset = matches!(c, Command::ResetLayout);
                    let desired = if reset {
                        self.peer
                            .as_ref()
                            .map(|peer| arrangement::initial_doc(&self.local, peer, self.local.id))
                    } else {
                        self.undo.take()
                    };
                    if let Some(doc) = desired {
                        self.replace_layout(doc, reset);
                    }
                }
            }
            Command::Dragging(on) => {
                if on && !self.dragging {
                    // Capture what the map could see. An edit from the peer
                    // may already be queued in this batch, before publication.
                    self.drag_epoch = self.shared.lock().unwrap().layout_epoch;
                }
                self.dragging = on;
                self.armed = false;
                self.edge = EdgeGuard::default();
                self.dirty = true;
                if self.paired() && matches!(self.handoff, Handoff::None) {
                    self.ready_status();
                }
            }
            Command::Quit => (),
        }
    }

    /// Ends any handoff without telling the peer.
    fn end_handoff_locally(&mut self) {
        match std::mem::replace(&mut self.handoff, Handoff::None) {
            Handoff::Sending(h) => {
                self.platform
                    .release(if h.inputs.mouse() { h.origin } else { None });
                if h.inputs.mouse() {
                    self.ease_off_seams();
                }
            }
            Handoff::Receiving(h) => {
                self.motion = Motion::default();
                self.platform.release_injected();
                if h.inputs.mouse() {
                    self.ease_off_seams();
                }
                // Control is back with the other computer: take what was copied here.
                self.offer_clipboard();
            }
            Handoff::None => (),
        }
        self.armed = false;
        self.dirty = true;
    }

    fn send(&mut self, m: Message) -> Result<(), &'static str> {
        match &self.session {
            Some(s) if s.send(m) => Ok(()),
            _ => Err("Connection interrupted."),
        }
    }

    // ----------------------------------------------------------- arrangement

    fn missing_displays(&self) -> bool {
        self.local.displays.is_empty()
            || self
                .peer
                .as_ref()
                .is_some_and(|peer| peer.displays.is_empty())
    }

    fn store_doc(&mut self) {
        if let (Some(doc), Some(peer)) = (&self.doc, &self.peer) {
            self.settings.layouts.insert(peer.id, doc.clone());
            self.unsaved = true;
        }
    }

    fn recompute(&mut self) {
        self.invalidate_layouts();
        self.seams = match (&self.doc, &self.peer) {
            (Some(doc), Some(peer)) => arrangement::seams(doc, &self.local, peer),
            _ => Vec::new(),
        };
        self.armed = false;
        self.dirty = true;
    }

    /// Repair the document for current displays; publish if it changed.
    fn settle(&mut self, force_send: bool) -> Result<(), &'static str> {
        let (Some(doc), Some(peer)) = (self.doc.as_mut(), self.peer.as_ref()) else {
            return Ok(());
        };
        let changed = arrangement::repair(doc, &self.local, peer);
        if changed {
            doc.version = doc.version.saturating_add(1);
            doc.author = self.local.id;
        }
        let doc = doc.clone();
        self.recompute();
        self.store_doc();
        if changed || force_send {
            self.send(Message::Layout(doc))?;
        }
        Ok(())
    }

    fn place_peer(&mut self, p: Placement) {
        if !self.paired()
            || !matches!(self.handoff, Handoff::None)
            || self.peer.as_ref().is_none_or(|m| m.id != p.machine)
        {
            return;
        }
        let Some(mut doc) = self.doc.clone() else {
            return;
        };
        let Some(slot) = doc.placement_mut(p.machine) else {
            return;
        };
        let resize = slot.scale != p.scale;
        if *slot == p {
            return;
        }
        *slot = p;
        let coalesce = resize
            && self
                .last_resize
                .is_some_and(|t| t.elapsed() < Duration::from_millis(450));
        self.replace_layout(doc, !coalesce);
        self.last_resize = resize.then(Instant::now);
    }

    fn replace_layout(&mut self, mut doc: Doc, remember: bool) {
        let (Some(current), Some(peer)) = (&self.doc, &self.peer) else {
            return;
        };
        arrangement::repair(&mut doc, &self.local, peer);
        if remember {
            self.undo = Some(current.clone());
        }
        doc.version = current.version.saturating_add(1);
        doc.author = self.local.id;
        self.doc = Some(doc.clone());
        self.last_resize = None;
        self.recompute();
        self.store_doc();
        if self.paired() {
            if let Err(reason) = self.send(Message::Layout(doc)) {
                self.disconnect(reason, Tone::Danger);
                return;
            }
            if matches!(self.handoff, Handoff::None) {
                self.ready_status();
            }
        }
    }

    /// A peer edit may race a handoff. Release input using the old seams.
    fn return_input_for_layout(&mut self) -> Result<(), &'static str> {
        if !matches!(self.handoff, Handoff::None) {
            self.stop_handoff()?;
            self.status(
                "Displays changed · Input returned to this computer",
                Tone::Attention,
            );
        }
        Ok(())
    }

    fn displays_changed(&mut self, displays: Vec<Display>) -> Result<(), &'static str> {
        self.return_input_for_layout()?;
        self.undo = None;
        self.local.displays = displays;
        self.layout_displays_changed();
        if self.paired() {
            self.send(Message::Displays(self.local.displays.clone()))?;
        }
        self.settle(false)?;
        if self.paired() {
            self.ready_status();
        }
        Ok(())
    }

    // ------------------------------------------------------------- incoming

    fn incoming(
        &mut self,
        at: Instant,
        m: Message,
        motion: Option<(i32, i32)>,
    ) -> Result<(), &'static str> {
        if at.elapsed() > Duration::from_secs(2) {
            return Err("Connection stalled.");
        }
        self.last_seen = at;
        // Finish owed motion before keys, buttons or a stop.
        if motion.is_none()
            && !matches!(m, Message::Ping | Message::Lock | Message::Features(_))
            && self.motion.due.is_some()
        {
            self.advance(true)?;
        }
        if let Some((dx, dy)) = motion {
            return self.remote_motion(dx, dy);
        }
        match m {
            Message::Ping => (),
            Message::Hello {
                machine,
                name,
                displays,
                scale,
                os,
            } => {
                let name = super::settings::label(&name);
                if self.settings.peer_name != name {
                    self.settings.peer_name = name.clone();
                    self.unsaved = true;
                }
                let peer = Machine {
                    id: machine,
                    name,
                    displays,
                    scale_hint: scale,
                    os: Os::from_u8(os),
                };
                let doc = self
                    .settings
                    .layouts
                    .get(&peer.id)
                    .cloned()
                    .unwrap_or_else(|| arrangement::initial_doc(&self.local, &peer, self.local.id));
                self.peer = Some(peer);
                self.doc = Some(doc);
                self.layout_displays_changed();
                self.settle(true)?;
                self.ready_status();
            }
            Message::Displays(displays) => {
                if !self
                    .peer
                    .as_ref()
                    .is_some_and(|peer| layouts::displays_differ(&peer.displays, &displays))
                {
                    return Ok(());
                }
                self.return_input_for_layout()?;
                self.undo = None;
                if let Some(peer) = self.peer.as_mut() {
                    peer.displays = displays;
                }
                self.layout_displays_changed();
                self.settle(false)?;
                self.ready_status();
            }
            Message::Layout(doc) => {
                if self.doc.as_ref().is_none_or(|d| doc.newer_than(d)) {
                    let sharing = !matches!(self.handoff, Handoff::None);
                    if sharing
                        && self.doc.as_ref().is_none_or(|current| {
                            current
                                .placements
                                .iter()
                                .any(|p| doc.placement(p.machine) != Some(p))
                        })
                    {
                        self.return_input_for_layout()?;
                    }
                    self.undo = None;
                    self.last_resize = None;
                    self.doc = Some(doc);
                    self.settle(false)?;
                    if !sharing && self.paired() {
                        self.ready_status();
                    }
                }
            }
            Message::Enter { id, inputs, at } => self.remote_enter(id, inputs, at)?,
            Message::Return { id, at } => {
                if let Handoff::Sending(h) = &mut self.handoff {
                    if h.id != id {
                        return Ok(());
                    }
                    if let Some(at) = at {
                        h.origin = Some(at);
                    }
                    self.stop_handoff()?;
                    self.ready_status();
                }
            }
            Message::Denied { id } => {
                if matches!(&self.handoff, Handoff::Sending(h) if h.id == id) {
                    self.stop_handoff()?;
                    self.status(
                        "The other computer can’t accept input. Check its layout editor, lock screen and input permissions.",
                        Tone::Attention,
                    );
                }
            }
            Message::Stop { id } => {
                if self.collision == Some(id) {
                    self.collision = None;
                    self.ready_status();
                } else if matches!(&self.handoff, Handoff::Receiving(h) if h.id == id) {
                    self.end_handoff_locally();
                    self.ready_status();
                }
            }
            Message::Features(bits) => self.peer_preferences(bits)?,
            Message::Lock => self.lock_requested()?,
            Message::LockFailed => {
                if self.settings.lock_together {
                    self.status(
                        "The other computer did not confirm its lock. Check it directly.",
                        Tone::Attention,
                    );
                }
            }
            Message::Version(version) => {
                // Release packages carry three numeric components. Never echo
                // arbitrary text from a remote machine into the copied report.
                if version.len() <= 17
                    && version.split('.').count() == 3
                    && version
                        .split('.')
                        .all(|v| v.parse::<u16>().is_ok_and(|n| n.to_string() == v))
                {
                    self.snapshot.peer_version = Some(version);
                    self.dirty = true;
                }
            }
            Message::Probe(id) => self.send(Message::Echo(id))?,
            Message::Echo(id) => {
                if let Some((pending, started)) = self.pending_probe {
                    if pending == id {
                        self.snapshot.latency = Some(at.saturating_duration_since(started));
                        self.pending_probe = None;
                        self.dirty = true;
                    }
                }
            }
            // Reassembled by the session; never reach the engine.
            Message::ClipBegin { .. } | Message::ClipData { .. } | Message::Unknown(_) => (),
            Message::Move { .. } => unreachable!("motion is handled above"),
            Message::Button { button, down } => {
                if let Handoff::Receiving(h) = &mut self.handoff {
                    if h.inputs.mouse() && !h.returning && button < 5 {
                        let bit = 1u8 << button;
                        if down != (h.held & bit != 0) {
                            h.held ^= bit;
                            let at = h.at;
                            self.platform.button(at, button, down);
                        }
                    }
                }
            }
            Message::Wheel { dx, dy } => {
                if let Handoff::Receiving(h) = &self.handoff {
                    if h.inputs.mouse() && !h.returning {
                        let at = h.at;
                        self.platform.wheel(at, i32::from(dx), i32::from(dy));
                    }
                }
            }
            Message::Key { scan, down } => {
                if let Handoff::Receiving(h) = &self.handoff {
                    if h.inputs.keys() && !h.returning && !self.platform.key(scan, down) {
                        self.status(
                            "This computer blocked a key from the other computer.",
                            Tone::Attention,
                        );
                    }
                }
            }
        }
        Ok(())
    }

    fn remote_enter(
        &mut self,
        id: u32,
        inputs: Inputs,
        at: Option<(i32, i32)>,
    ) -> Result<(), &'static str> {
        if self.collision.is_some() {
            return Ok(());
        }
        if matches!(self.handoff, Handoff::Sending(_)) {
            // Both crossed at once: both sides cancel and wait for the other's Stop.
            self.stop_handoff()?;
            self.collision = Some(id);
            self.status(
                "Both computers tried to send at once · Try again",
                Tone::Attention,
            );
            return Ok(());
        }
        if matches!(self.handoff, Handoff::Receiving(_)) {
            return Ok(());
        }
        self.poll_lock()?;
        if self.blocked_by_lock() || self.dragging || self.missing_displays() {
            self.send(Message::Denied { id })?;
            self.ready_status();
            return Ok(());
        }
        if !self.platform.permitted() {
            self.snapshot.permitted = false;
            self.send(Message::Denied { id })?;
            self.status(platform::permission_hint(), Tone::Attention);
            return Ok(());
        }
        let start = at
            .or_else(|| self.platform.cursor())
            .or_else(|| self.primary_center())
            .unwrap_or((0, 0));
        self.motion = Motion::default();
        if inputs.mouse() && at.is_some() {
            self.platform.warp(start);
        }
        self.invalidate_layouts();
        self.handoff = Handoff::Receiving(Receiving {
            id,
            inputs,
            entered: Instant::now(),
            returning: false,
            at: start,
            return_armed: false,
            held: 0,
            last_motion: Instant::now(),
            anchor: start,
        });
        let from = self.peer_name();
        self.status(
            &match inputs {
                Inputs::Both => format!("Receiving keyboard and mouse from {from}"),
                Inputs::Keyboard => {
                    format!("Receiving keyboard from {from} · This mouse stays local")
                }
                Inputs::Pointer => {
                    format!("Receiving mouse from {from} · This keyboard stays local")
                }
            },
            Tone::Live,
        );
        Ok(())
    }

    /// Native units on the peer per native unit here, so a movement covers
    /// the same distance on the map (Windows pixels vs. Mac points).
    fn motion_ratio(&self) -> f64 {
        let (Some(doc), Some(peer)) = (&self.doc, &self.peer) else {
            return 1.0;
        };
        match (doc.placement(self.local.id), doc.placement(peer.id)) {
            (Some(l), Some(r)) if r.scale > 0.0 => (l.scale / r.scale).clamp(0.1, 10.0),
            _ => 1.0,
        }
    }

    fn peer_name(&self) -> String {
        self.peer
            .as_ref()
            .map(|p| p.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "the other computer".into())
    }

    fn primary_center(&self) -> Option<(i32, i32)> {
        let d = self
            .local
            .displays
            .iter()
            .find(|d| d.primary)
            .or(self.local.displays.first())?;
        Some((d.x + d.w / 2, d.y + d.h / 2))
    }

    fn remote_motion(&mut self, dx: i32, dy: i32) -> Result<(), &'static str> {
        let Handoff::Receiving(h) = &self.handoff else {
            return Ok(());
        };
        if !h.inputs.mouse() || h.returning {
            return Ok(());
        }
        if self.motion.reverses(dx, dy) {
            self.advance(true)?;
        }
        self.motion.push(dx, dy);
        self.advance(false)
    }

    /// Apply one smoothing step to the virtual pointer and detect returns.
    fn advance(&mut self, finish: bool) -> Result<(), &'static str> {
        let Some((dx, dy)) = self.motion.step(finish) else {
            return Ok(());
        };
        let Handoff::Receiving(h) = &mut self.handoff else {
            self.motion = Motion::default();
            return Ok(());
        };
        if dx == 0 && dy == 0 {
            return Ok(());
        }
        let from = h.at;
        let target = (from.0.saturating_add(dx), from.1.saturating_add(dy));
        let displays = &self.local.displays;
        let current = displays.iter().position(|d| contains(d, from));

        // Return across a seam: the target leaves the current display through
        // one of its seams, away from where we entered.
        if let Some(ci) = current {
            let d = &displays[ci];
            let far = self
                .seams
                .iter()
                .filter(|s| s.local == ci)
                .map(|s| inward(d, s.side, from))
                .min()
                .unwrap_or(i32::MAX);
            if far >= RETURN_ARM {
                h.return_armed = true;
            }
            if h.return_armed && h.held == 0 && h.entered.elapsed() >= ENTRY_GRACE {
                let peer = self.peer.as_ref();
                for s in self.seams.iter().filter(|s| s.local == ci) {
                    let out = inward(d, s.side, target) < 0
                        && inward(d, s.side, target) < inward(d, s.side, from);
                    let Some(along) = out.then(|| s.along(clamp_into(d, target))).flatten() else {
                        continue;
                    };
                    let Some(rd) = peer.and_then(|p| p.displays.get(s.remote)) else {
                        continue;
                    };
                    let back = s.cross(along, rd, INSET);
                    let id = h.id;
                    h.returning = true;
                    h.return_armed = false;
                    self.motion = Motion::default();
                    self.platform.release_injected();
                    self.send(Message::Return { id, at: Some(back) })?;
                    self.status("Returning control…", Tone::Live);
                    return Ok(());
                }
            }
        }

        let next = clamp_desktop(displays, current, from, target);
        h.at = next;
        h.anchor = next;
        h.last_motion = Instant::now();
        self.platform.motion(next, dx, dy);
        Ok(())
    }

    // ------------------------------------------------------------- sending

    fn captured(&mut self, c: Captured) {
        let result = match c {
            Captured::Hotkey => {
                self.toggle();
                Ok(())
            }
            _ => {
                let Handoff::Sending(h) = &mut self.handoff else {
                    return;
                };
                match c {
                    Captured::Escape | Captured::Lost => {
                        self.stop_handoff().map(|()| self.ready_status())
                    }
                    Captured::Move { dx, dy } if h.inputs.mouse() => {
                        let speed = self.settings.speed * h.ratio;
                        let x = h.remainder.0 + f64::from(dx) * speed;
                        let y = h.remainder.1 + f64::from(dy) * speed;
                        let (ix, iy) = (x.trunc(), y.trunc());
                        h.remainder = (x - ix, y - iy);
                        let (mut ix, mut iy) = (ix as i32, iy as i32);
                        let mut result = Ok(());
                        while (ix != 0 || iy != 0) && result.is_ok() {
                            let sx = ix.clamp(-32768, 32767);
                            let sy = iy.clamp(-32768, 32767);
                            ix -= sx;
                            iy -= sy;
                            result = self.send(Message::Move {
                                dx: sx as i16,
                                dy: sy as i16,
                            });
                        }
                        result
                    }
                    Captured::Button { button, down } if h.inputs.mouse() => {
                        self.send(Message::Button { button, down })
                    }
                    Captured::Wheel { dx, dy } if h.inputs.mouse() => self.send(Message::Wheel {
                        dx: dx.clamp(-32768, 32767) as i16,
                        dy: dy.clamp(-32768, 32767) as i16,
                    }),
                    Captured::Key { scan, down } if h.inputs.keys() => {
                        let mut out = Vec::with_capacity(2);
                        h.keys.map(scan, down, &mut out);
                        out.into_iter()
                            .try_for_each(|(scan, down)| self.send(Message::Key { scan, down }))
                    }
                    _ => Ok(()),
                }
            }
        };
        if let Err(reason) = result {
            self.disconnect(reason, Tone::Danger);
        }
    }

    /// Share button or configured shortcut.
    fn toggle(&mut self) {
        if !self.paired() || self.collision.is_some() {
            return;
        }
        let result = match &mut self.handoff {
            Handoff::Sending(_) => self.stop_handoff().map(|()| self.ready_status()),
            Handoff::Receiving(h) if !h.returning => self.hand_back(),
            Handoff::Receiving(_) => Ok(()),
            Handoff::None => {
                let origin = self.platform.cursor();
                self.start_sending(None, origin)
            }
        };
        if let Err(reason) = result {
            self.disconnect(reason, Tone::Danger);
        }
    }

    /// Receiving: ask the peer to take its input back, leaving the pointer
    /// where it is.
    fn hand_back(&mut self) -> Result<(), &'static str> {
        let Handoff::Receiving(h) = &mut self.handoff else {
            return Ok(());
        };
        h.returning = true;
        let id = h.id;
        self.motion = Motion::default();
        self.platform.release_injected();
        self.status("Returning control…", Tone::Live);
        self.send(Message::Return { id, at: None })
    }

    /// Receiving with the mouse shared: has this computer's own mouse moved
    /// away from where the peer left the pointer? Also lets the virtual
    /// pointer follow small local nudges.
    fn local_mouse_took_over(&mut self) -> bool {
        let Handoff::Receiving(h) = &mut self.handoff else {
            return false;
        };
        if !h.inputs.mouse() || h.returning || h.last_motion.elapsed() <= Duration::from_millis(40)
        {
            return false;
        }
        let Some(pt) = self.platform.cursor() else {
            return false;
        };
        h.at = pt;
        let moved = (pt.0 - h.anchor.0).abs().max((pt.1 - h.anchor.1).abs());
        moved >= TAKEOVER
            && h.held == 0
            && h.last_motion.elapsed() >= TAKEOVER_QUIET
            && h.entered.elapsed() >= ENTRY_GRACE
    }

    /// After a handoff, a pointer left within `ARM_MARGIN` of a seam could
    /// never re-arm it: pushing against a screen edge doesn't move it. Step it
    /// just far enough inside that the next push toward the seam crosses.
    fn ease_off_seams(&mut self) {
        let Some(mut pt) = self.platform.cursor() else {
            return;
        };
        let Some(li) = self.local.displays.iter().position(|d| contains(d, pt)) else {
            return;
        };
        let d = self.local.displays[li].clone();
        let start = pt;
        for s in self.seams.iter().filter(|s| s.local == li) {
            let depth = inward(&d, s.side, pt);
            if depth < ARM_MARGIN && s.along(pt).is_some() {
                pt = step_inside(&d, s.side, pt, ARM_MARGIN - depth);
            }
        }
        if pt != start {
            self.platform.warp(pt);
        }
    }

    fn start_sending(
        &mut self,
        entry: Option<(i32, i32)>,
        origin: Option<(i32, i32)>,
    ) -> Result<(), &'static str> {
        self.poll_lock()?;
        if self.blocked_by_lock()
            || self.dragging
            || !self.snapshot.permitted
            || self.missing_displays()
        {
            self.ready_status();
            return Ok(());
        }
        if !self.platform.permitted() {
            self.snapshot.permitted = false;
            self.status(platform::permission_hint(), Tone::Attention);
            self.send(Message::Features(self.features()))?;
            return Ok(());
        }
        let inputs = self.settings.inputs;
        // Unknown peer OS: translate as if it were this OS (identity).
        let peer_os = self
            .peer
            .as_ref()
            .and_then(|p| p.os)
            .unwrap_or(Os::current());
        if let Err(why) = self.platform.capture(inputs) {
            self.status(why, Tone::Attention);
            return Ok(());
        }
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        self.invalidate_layouts();
        self.handoff = Handoff::Sending(Sending {
            id,
            inputs,
            origin,
            started: Instant::now(),
            remainder: (0.0, 0.0),
            ratio: self.motion_ratio(),
            keys: Translator::new(Os::current(), peer_os, keymap::Options::default()),
        });
        self.armed = false;
        self.send(Message::Enter {
            id,
            inputs,
            at: entry,
        })?;
        self.offer_clipboard();
        let to = self.peer_name();
        self.status(
            &match inputs {
                Inputs::Both => format!("Sharing keyboard and mouse with {to} · Esc to return"),
                Inputs::Keyboard => format!("Sharing keyboard with {to} · Esc to return"),
                Inputs::Pointer => format!("Sharing mouse with {to} · Esc to return"),
            },
            Tone::Live,
        );
        Ok(())
    }

    /// Ends the active handoff and tells the peer.
    fn stop_handoff(&mut self) -> Result<(), &'static str> {
        let ended = match &self.handoff {
            Handoff::Sending(h) => Some((true, h.id)),
            Handoff::Receiving(h) => Some((false, h.id)),
            Handoff::None => None,
        };
        let mut ups = Vec::new();
        if let Handoff::Sending(h) = &mut self.handoff {
            h.keys.release_all(&mut ups);
        }
        self.end_handoff_locally();
        for (scan, down) in ups {
            self.send(Message::Key { scan, down })?;
        }
        match ended {
            Some((true, id)) => self.send(Message::Stop { id })?,
            Some((false, id)) => self.send(Message::Return { id, at: None })?,
            None => (),
        }
        Ok(())
    }

    fn poll_edges(&mut self) -> Result<(), &'static str> {
        if !self.polling_edges() {
            return Ok(());
        }
        if self.platform.buttons_down() {
            self.armed = false;
            return Ok(());
        }
        let Some(pt) = self.platform.cursor() else {
            return Ok(());
        };
        let Some(li) = self.local.displays.iter().position(|d| contains(d, pt)) else {
            self.armed = false;
            return Ok(());
        };
        let d = self.local.displays[li].clone();
        let mine: Vec<Seam> = self
            .seams
            .iter()
            .filter(|s| s.local == li)
            .copied()
            .collect();
        let nearest = mine.iter().map(|s| inward(&d, s.side, pt)).min();
        if nearest.is_none_or(|n| n >= ARM_MARGIN) {
            self.armed = true;
            self.edge.leave();
            return Ok(());
        }
        if !self.armed {
            self.edge.leave();
            return Ok(());
        }
        let hit = mine.iter().find_map(|s| {
            if inward(&d, s.side, pt) != 0 {
                return None;
            }
            let along = s.along(pt)?;
            let rd = self
                .peer
                .as_ref()
                .and_then(|p| p.displays.get(s.remote))
                .cloned()?;
            Some((*s, along, rd))
        });
        let Some((s, along, rd)) = hit else {
            self.edge.leave();
            return Ok(());
        };
        if !self.edge.ready(self.settings.crossing, Instant::now()) {
            return Ok(());
        }
        self.armed = false;
        self.edge = EdgeGuard::default();
        let entry = s.cross(along, &rd, INSET);
        let origin = step_inside(&d, s.side, pt, INSET);
        self.start_sending(Some(entry), Some(origin))
    }

    // ---------------------------------------------------------------- tick

    fn tick(&mut self) -> Result<(), &'static str> {
        let now = Instant::now();
        // Batch disk writes (scroll-resizing sends many edits per second).
        if self.unsaved && now >= self.next_save {
            self.save();
        }
        if now >= self.next_lock_poll {
            self.next_lock_poll = now + LOCK_POLL;
            self.poll_lock()?;
        }
        if self.motion.due.is_some_and(|d| d <= now) {
            self.advance(false)?;
        }
        // Someone picked up this computer's own mouse: give control back here.
        if self.local_mouse_took_over() {
            self.hand_back()?;
        }
        if let Handoff::Sending(h) = &self.handoff {
            if h.started.elapsed() > Duration::from_secs(1) && !self.paired() {
                self.end_handoff_locally();
            }
        }
        if now >= self.next_display_poll {
            self.next_display_poll = now + DISPLAY_POLL;
            let displays = self.platform.displays();
            // Publish an empty group once, so the peer also suspends input
            // and cannot save our last-known monitors as a current setup.
            if layouts::displays_differ(&self.local.displays, &displays) {
                self.displays_changed(displays)?;
            }
            let edges = self.platform.supports_edges();
            if edges != self.snapshot.supports_edges {
                self.snapshot.supports_edges = edges;
                self.armed = false;
                self.edge = EdgeGuard::default();
                self.dirty = true;
                if self.paired() && matches!(self.handoff, Handoff::None) {
                    self.ready_status();
                }
            }
            let permitted = self.platform.permitted();
            // The evdev device list can change while basic access stays
            // available, e.g. a keyboard reconnects while a mouse remains.
            #[cfg(target_os = "linux")]
            if permitted && self.snapshot.permitted && self.paired() {
                let conflict = !self.platform.set_hotkey(self.settings.hotkey);
                if self.snapshot.hotkey_conflict != conflict {
                    self.snapshot.hotkey_conflict = conflict;
                    self.dirty = true;
                }
            }
            if permitted != self.snapshot.permitted {
                self.snapshot.permitted = permitted;
                if self.paired() {
                    if !permitted {
                        self.stop_handoff()?;
                    } else {
                        self.snapshot.hotkey_conflict =
                            !self.platform.set_hotkey(self.settings.hotkey);
                    }
                    self.send(Message::Features(self.features()))?;
                    self.ready_status();
                } else if permitted && self.snapshot.status == platform::permission_hint() {
                    self.status("Input stays on this computer.", Tone::Neutral);
                }
                self.dirty = true;
            }
        }
        if self.displays_settle_at.is_some_and(|due| now >= due) {
            self.displays_settle_at = None;
            self.dirty = true;
        }
        // Process a pending display change before using the crossing map.
        self.poll_edges()?;
        if matches!(self.handoff, Handoff::None) {
            self.awake_at = None;
        } else if self
            .awake_at
            .is_none_or(|t| now.duration_since(t) >= KEEP_AWAKE)
        {
            self.platform.user_active();
            self.awake_at = Some(now);
        }
        if !self.paired() && now >= self.next_discovery {
            self.next_discovery = now + Duration::from_millis(150);
            let nearby = self
                .discovery
                .tick(&self.snapshot.addresses, self.settings.all_networks);
            if nearby != self.snapshot.nearby
                || self.snapshot.discovery_available != self.discovery.available()
            {
                self.snapshot.nearby = nearby;
                self.snapshot.discovery_available = self.discovery.available();
                self.dirty = true;
            }
        }
        if self.request.is_some_and(|r| now >= r.until) {
            self.expire_reconnect();
        } else if self.session.is_none() && self.retry_at.is_some_and(|t| t <= now) {
            self.retry(now);
        }
        if self.paired() && self.peer_features & FEATURE_DIAGNOSTICS != 0 && now >= self.next_probe
        {
            self.next_probe = now + Duration::from_secs(5);
            let id = rand::random();
            self.pending_probe = Some((id, now));
            self.send(Message::Probe(id))?;
        }
        let Some(s) = self.session.as_mut() else {
            return Ok(());
        };
        if !s.heartbeat() {
            return Err("Connection interrupted.");
        }
        let limit = if s.paired {
            Duration::from_secs(2)
        } else if self.confirming {
            Duration::from_secs(95)
        } else {
            Duration::from_secs(10)
        };
        if self.socket_seen && s.connected_socket() && self.last_seen.elapsed() > limit {
            return Err("Connection stalled.");
        }
        Ok(())
    }
}

/// Clamp a point into a display.
fn clamp_into(d: &Display, (x, y): (i32, i32)) -> (i32, i32) {
    (x.clamp(d.x, d.x + d.w - 1), y.clamp(d.y, d.y + d.h - 1))
}

/// Keep the virtual pointer on the desktop, sliding along edges.
fn clamp_desktop(
    displays: &[Display],
    current: Option<usize>,
    from: (i32, i32),
    target: (i32, i32),
) -> (i32, i32) {
    let on = |p| displays.iter().any(|d| contains(d, p));
    if on(target) {
        return target;
    }
    if on((target.0, from.1)) {
        let d = displays
            .iter()
            .find(|d| contains(d, (target.0, from.1)))
            .unwrap();
        return clamp_into(d, target);
    }
    if on((from.0, target.1)) {
        let d = displays
            .iter()
            .find(|d| contains(d, (from.0, target.1)))
            .unwrap();
        return clamp_into(d, target);
    }
    match current.and_then(|i| displays.get(i)) {
        Some(d) => clamp_into(d, target),
        None => displays
            .iter()
            .map(|d| clamp_into(d, target))
            .min_by_key(|p| (p.0 - target.0).abs() + (p.1 - target.1).abs())
            .unwrap_or(target),
    }
}

/// Move a point `inset` pixels away from a side, into the display.
fn step_inside(d: &Display, side: Side, (x, y): (i32, i32), inset: i32) -> (i32, i32) {
    let p = match side {
        Side::Left => (x + inset, y),
        Side::Right => (x - inset, y),
        Side::Top => (x, y + inset),
        Side::Bottom => (x, y - inset),
    };
    clamp_into(d, p)
}

#[cfg(test)]
mod tests {
    mod regressions;
    use super::*;

    /// A desktop with one 1920x1080 display and a seam along its bottom edge.
    #[derive(Default)]
    struct Fake {
        cursor: (i32, i32),
        warps: usize,
        releases: usize,
        keys: Vec<(u16, bool)>,
        buttons: Vec<(u8, bool)>,
        active: usize,
        input_stalled: bool,
        locks: usize,
        locked: Option<bool>,
    }
    struct FakePlatform(Arc<Mutex<Fake>>);
    impl Platform for FakePlatform {
        fn displays(&mut self) -> Vec<Display> {
            vec![screen()]
        }
        fn scale_hint(&mut self) -> f64 {
            1.0
        }
        fn cursor(&mut self) -> Option<(i32, i32)> {
            Some(self.0.lock().unwrap().cursor)
        }
        fn buttons_down(&mut self) -> bool {
            false
        }
        fn capture(&mut self, _: Inputs) -> Result<(), platform::CaptureError> {
            Ok(())
        }
        fn release(&mut self, warp: Option<(i32, i32)>) {
            if let Some(at) = warp {
                self.warp(at);
            }
        }
        fn set_hotkey(&mut self, _: Option<u8>) -> bool {
            true
        }
        fn warp(&mut self, at: (i32, i32)) {
            let mut f = self.0.lock().unwrap();
            f.cursor = at;
            f.warps += 1;
        }
        fn motion(&mut self, at: (i32, i32), _: i32, _: i32) {
            self.warp(at);
        }
        fn button(&mut self, _: (i32, i32), button: u8, down: bool) {
            self.0.lock().unwrap().buttons.push((button, down));
        }
        fn wheel(&mut self, _: (i32, i32), _: i32, _: i32) {}
        fn key(&mut self, scan: u16, down: bool) -> bool {
            self.0.lock().unwrap().keys.push((scan, down));
            true
        }
        fn release_injected(&mut self) {
            self.0.lock().unwrap().releases += 1;
        }
        fn permitted(&mut self) -> bool {
            true
        }
        fn startup_ready(&mut self) -> bool {
            !self.0.lock().unwrap().input_stalled
        }
        fn user_active(&mut self) {
            self.0.lock().unwrap().active += 1;
        }
        fn locked(&mut self) -> Option<bool> {
            self.0.lock().unwrap().locked
        }
        fn lock_screen(&mut self) -> bool {
            let mut f = self.0.lock().unwrap();
            f.locks += 1;
            f.locked = Some(true);
            true
        }
    }

    fn screen() -> Display {
        Display {
            x: 0,
            y: 0,
            w: 1920,
            h: 1080,
            primary: true,
        }
    }

    fn engine(cursor: (i32, i32)) -> (Engine, Arc<Mutex<Fake>>) {
        let fake = Arc::new(Mutex::new(Fake {
            cursor,
            locked: Some(false),
            ..Fake::default()
        }));
        let settings = Settings::default();
        let local = Machine {
            id: settings.machine,
            name: "test".into(),
            displays: vec![screen()],
            scale_hint: 1.0,
            os: None,
        };
        let shared = Arc::new(Mutex::new(initial_snapshot(&settings, local)));
        let (tx, _) = mpsc::channel();
        let mut e = Engine::new(
            settings,
            Box::new(FakePlatform(fake.clone())),
            tx,
            shared,
            Box::new(|| {}),
        );
        e.seams = vec![Seam {
            local: 0,
            side: Side::Bottom,
            local_range: (0, 1920),
            remote: 0,
            remote_range: (0, 1440),
        }];
        (e, fake)
    }

    fn receiving(at: (i32, i32), inputs: Inputs) -> Handoff {
        let long_ago = Instant::now() - Duration::from_secs(1);
        Handoff::Receiving(Receiving {
            id: 1,
            inputs,
            entered: long_ago,
            returning: false,
            at,
            return_armed: false,
            held: 0,
            last_motion: long_ago,
            anchor: at,
        })
    }

    fn depth(fake: &Arc<Mutex<Fake>>) -> i32 {
        inward(&screen(), Side::Bottom, fake.lock().unwrap().cursor)
    }

    #[test]
    fn pointer_left_on_a_seam_is_stepped_inside_so_it_can_cross_again() {
        // Control came back while the pointer sat on the edge toward the peer.
        let (mut e, fake) = engine((500, 1079));
        e.handoff = receiving((500, 1079), Inputs::Both);
        e.end_handoff_locally();
        assert_eq!(depth(&fake), ARM_MARGIN);
        assert_eq!(fake.lock().unwrap().cursor.0, 500);

        // Sending ended: the pointer reappears at its origin, 4 px inside.
        let (mut e, fake) = engine((0, 0));
        e.handoff = Handoff::Sending(Sending {
            id: 1,
            inputs: Inputs::Both,
            origin: Some((500, 1075)),
            started: Instant::now(),
            remainder: (0.0, 0.0),
            ratio: 1.0,
            keys: Translator::new(Os::current(), Os::current(), keymap::Options::default()),
        });
        e.end_handoff_locally();
        assert_eq!(depth(&fake), ARM_MARGIN);
    }

    #[test]
    fn pointer_away_from_seams_or_keyboard_only_is_left_alone() {
        let (mut e, fake) = engine((500, 400));
        e.handoff = receiving((500, 400), Inputs::Both);
        e.end_handoff_locally();
        assert_eq!(fake.lock().unwrap().warps, 0);

        let (mut e, fake) = engine((500, 1079));
        e.handoff = receiving((500, 1079), Inputs::Keyboard);
        e.end_handoff_locally();
        assert_eq!(fake.lock().unwrap().warps, 0);
    }

    #[test]
    fn using_this_computers_mouse_while_receiving_takes_control_back() {
        // A deliberate move with the local mouse.
        let (mut e, fake) = engine((560, 500));
        e.handoff = receiving((500, 500), Inputs::Both);
        assert!(e.local_mouse_took_over());

        // A small bump only moves the virtual pointer along.
        let (mut e, _) = engine((520, 500));
        e.handoff = receiving((500, 500), Inputs::Both);
        assert!(!e.local_mouse_took_over());
        assert!(matches!(&e.handoff, Handoff::Receiving(h) if h.at == (520, 500)));

        // Not while the peer is still moving the pointer, holding a button,
        // or sharing only its keyboard.
        let (mut e, _) = engine((600, 500));
        e.handoff = receiving((500, 500), Inputs::Both);
        if let Handoff::Receiving(h) = &mut e.handoff {
            h.last_motion = Instant::now() - Duration::from_millis(100);
        }
        assert!(!e.local_mouse_took_over());
        e.handoff = receiving((500, 500), Inputs::Both);
        if let Handoff::Receiving(h) = &mut e.handoff {
            h.held = 1;
        }
        assert!(!e.local_mouse_took_over());
        e.handoff = receiving((500, 500), Inputs::Keyboard);
        assert!(!e.local_mouse_took_over());

        // Taking over asks the peer to stop; no session here, so only the
        // local state is checked.
        let _ = fake;
        let (mut e, _) = engine((600, 500));
        e.handoff = receiving((500, 500), Inputs::Both);
        let _ = e.hand_back();
        assert!(matches!(&e.handoff, Handoff::Receiving(h) if h.returning));
    }

    #[test]
    fn failed_connects_say_why_once_retrying_keeps_failing() {
        let (mut e, _) = engine((0, 0));
        let failed = |e: &mut Engine, kind: io::ErrorKind| {
            e.network(NetEvent::Failed(kind.into())).unwrap_err()
        };
        assert_eq!(failed(&mut e, io::ErrorKind::ConnectionRefused), REFUSED);
        assert_eq!(failed(&mut e, io::ErrorKind::TimedOut), NO_ANSWER);
        assert_eq!(failed(&mut e, io::ErrorKind::HostUnreachable), UNREACHABLE);
        // Once the other computer answered, a timeout is not about reaching it.
        e.socket_seen = true;
        assert_eq!(
            failed(&mut e, io::ErrorKind::TimedOut),
            "Connection timed out."
        );

        // A remembered link retries quietly at first, then explains.
        e.settings.link = Some(Link {
            listening: false,
            ip: Ipv4Addr::new(192, 168, 0, 2),
        });
        for _ in 1..EXPLAIN_AFTER {
            e.disconnect(NO_ANSWER, Tone::Danger);
            assert_eq!(e.snapshot.status, Engine::reconnecting(false));
        }
        e.disconnect(NO_ANSWER, Tone::Danger);
        assert_eq!(
            e.snapshot.status,
            format!("Still trying to reconnect. {NO_ANSWER}")
        );
        assert_eq!(e.snapshot.tone, Tone::Attention);
    }

    #[test]
    fn the_edge_guard_waits_for_a_pause_or_a_second_push() {
        let t0 = Instant::now();
        let ms = |n| t0 + Duration::from_millis(n);

        let mut g = EdgeGuard::default();
        assert!(g.ready(Crossing::Immediate, t0));

        let mut g = EdgeGuard::default();
        assert!(!g.ready(Crossing::Pause, ms(0)));
        assert!(!g.ready(Crossing::Pause, ms(200)));
        assert!(g.ready(Crossing::Pause, ms(260)));
        // Leaving the edge starts the pause over.
        g.leave();
        assert!(!g.ready(Crossing::Pause, ms(300)));

        let mut g = EdgeGuard::default();
        assert!(!g.ready(Crossing::DoubleTap, ms(0)));
        // Resting against the edge is not a second push.
        assert!(!g.ready(Crossing::DoubleTap, ms(100)));
        g.leave();
        assert!(g.ready(Crossing::DoubleTap, ms(300)));
        // Too slow: the second push only counts as a new first one.
        let mut g = EdgeGuard::default();
        assert!(!g.ready(Crossing::DoubleTap, ms(0)));
        g.leave();
        assert!(!g.ready(Crossing::DoubleTap, ms(700)));
        g.leave();
        assert!(g.ready(Crossing::DoubleTap, ms(900)));
    }

    #[test]
    fn a_lock_from_the_other_computer_needs_consent_here() {
        let (mut e, fake) = engine((0, 0));
        e.incoming(Instant::now(), Message::Lock, None).unwrap();
        assert_eq!(fake.lock().unwrap().locks, 0);

        let (session, _out) = Session::test_pair();
        e.session = Some(session);
        e.settings.lock_together = true;
        e.peer_preferences(FEATURE_PREFERENCES | FEATURE_LOCK | FEATURE_LOCK_ENABLED)
            .unwrap();
        e.incoming(Instant::now(), Message::Lock, None).unwrap();
        assert_eq!(fake.lock().unwrap().locks, 1);
        // Noticing its own lock right after must not lock the other back.
        assert!(e.locked_by_peer.is_some());
        e.poll_lock().unwrap();
        assert!(e.screen_locked);
    }

    #[test]
    fn control_on_either_side_keeps_this_computer_awake() {
        let (mut e, fake) = engine((500, 500));
        e.tick().unwrap();
        assert_eq!(fake.lock().unwrap().active, 0);
        e.handoff = receiving((500, 500), Inputs::Both);
        e.tick().unwrap();
        e.tick().unwrap();
        assert_eq!(
            fake.lock().unwrap().active,
            1,
            "once on crossing, then every KEEP_AWAKE"
        );
        e.awake_at = Some(Instant::now() - KEEP_AWAKE);
        e.tick().unwrap();
        assert_eq!(fake.lock().unwrap().active, 2);
    }
}
