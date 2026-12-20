//! The engine thread: owns the session, the platform and the handoff state
//! machine. Everything is symmetric: either machine can send, one direction
//! is active at a time, and simultaneous crossings cancel each other.
//!
//! All producers (UI commands, network, captured input) feed one queue, so
//! the engine handles events strictly in order without locks on the hot path.

use super::{
    arrangement::{self, contains, inward, Machine, Seam, Side},
    clipboard::Clipboard,
    keymap::{self, Os, Translator},
    discovery::Discovery,
    proto::{Display, Doc, Inputs, Message, Placement, FEATURE_CLIPBOARD},
    requests::{self, Request},
    session::{self, NetEvent, Session},
    settings::{Link, Settings, Theme},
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
const INSET: i32 = 4;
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
/// Pause between attempts to get a lost connection back.
const RETRY: Duration = Duration::from_secs(2);
const INCOMPATIBLE: &str = "The other computer runs an incompatible version. Update both.";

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

/// What the UI shows. Replaced wholesale on every change.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub phase: Phase,
    pub status: String,
    pub tone: Tone,
    pub local: Machine,
    pub peer: Option<Machine>,
    pub doc: Option<Doc>,
    pub seams: Vec<Seam>,
    pub nearby: Option<Ipv4Addr>,
    pub inputs: Inputs,
    pub speed: f64,
    pub peer_address: String,
    pub local_address: String,
    pub permitted: bool,
    /// A paired computer is remembered, so Forget has something to clear.
    pub remembered: bool,
    pub theme: Theme,
    pub all_networks: bool,
    pub clipboard: bool,
    /// The engine stopped for an update; close the window.
    pub closing: bool,
}

pub enum Command {
    Listen(Ipv4Addr),
    Connect(Ipv4Addr),
    Disconnect,
    Forget,
    Approve,
    /// Share button / F8 in the window: start or stop a handoff.
    Toggle,
    SetInputs(Inputs),
    SetSpeed(f64),
    SetAddresses { local: String, peer: String },
    SetTheme(Theme),
    SetAllNetworks(bool),
    SetClipboard(bool),
    /// The user placed the peer machine on the map.
    PlacePeer(Placement),
    /// The map is being dragged; pause edge crossings.
    Dragging(bool),
    Quit,
}

enum Msg {
    Ui(Command),
    Net(u64, NetEvent),
    Captured(Captured),
    Updater(Request),
    /// The local clipboard, to send to the peer.
    Clipboard(u8, Vec<u8>),
}

pub struct Handle {
    tx: Sender<Msg>,
    pub snapshot: Arc<Mutex<Snapshot>>,
    thread: thread::JoinHandle<()>,
}

impl Handle {
    pub fn send(&self, command: Command) {
        let _ = self.tx.send(Msg::Ui(command));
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
        seams: Vec::new(),
        nearby: None,
        inputs: settings.inputs,
        speed: settings.speed,
        peer_address: settings.peer_address.clone(),
        local_address: settings.local_address.clone(),
        permitted: true,
        remembered: super::trust::load().ok().flatten().is_some(),
        theme: settings.theme,
        all_networks: settings.all_networks,
        clipboard: settings.clipboard,
        closing: false,
    }
}

/// Starts the engine thread. `repaint` is called whenever the snapshot changes.
pub fn start(repaint: impl Fn() + Send + 'static) -> Handle {
    let (tx, rx) = mpsc::channel();
    let settings = Settings::load();
    let local = Machine {
        id: settings.machine,
        name: platform::machine_name(),
        displays: Vec::new(),
        scale_hint: 1.0,
        os: Some(Os::current()),
    };
    let snapshot = Arc::new(Mutex::new(initial_snapshot(&settings, local)));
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
    Handle { tx, snapshot, thread }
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
        self.steps = if self.x.abs().max(self.y.abs()) < 4 { 1 } else { 3 };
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
    /// When to try `settings.link` again; set only without a session.
    retry_at: Option<Instant>,
    confirming: bool,
    approved: bool,
    socket_seen: bool,
    last_seen: Instant,
    discovery: Discovery,
    next_discovery: Instant,

    local: Machine,
    peer: Option<Machine>,
    /// `Features` bits the peer announced; 0 until it does.
    peer_features: u32,
    clipboard: Clipboard,
    doc: Option<Doc>,
    seams: Vec<Seam>,
    next_display_poll: Instant,

    handoff: Handoff,
    collision: bool,
    armed: bool,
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
        let clipboard = Clipboard::start(move |kind, bytes| {
            let _ = clip_tx.send(Msg::Clipboard(kind, bytes));
        });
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
            confirming: false,
            approved: false,
            socket_seen: false,
            last_seen: Instant::now(),
            discovery: Discovery::new(),
            next_discovery: Instant::now(),
            local,
            peer: None,
            peer_features: 0,
            clipboard,
            doc: None,
            seams: Vec::new(),
            next_display_poll: Instant::now() + DISPLAY_POLL,
            handoff: Handoff::None,
            collision: false,
            armed: false,
            dragging: false,
            motion: Motion::default(),
            pending: None,
            next_id: rand::random(),
            unsaved: false,
            next_save: Instant::now(),
        };
        engine.snapshot.permitted = permitted;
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
        self.end_handoff_locally();
        self.session = None;
        self.platform.set_hotkey(false);
        let _ = self.settings.save();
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
            || self.collision
            || self.dragging
            || self.confirming
            || self.approved;
        if request == Request::Quit && busy {
            return true;
        }
        self.snapshot.closing = request.accept() && request != Request::Check;
        !self.snapshot.closing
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
            && !self.collision
            && !self.dragging
            && self.settings.inputs.mouse()
            && !self.seams.is_empty()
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
        let s = &mut self.snapshot;
        s.phase = match (&self.session, &self.handoff) {
            // Between attempts: show the same as during one.
            (None, _) if self.retry_at.is_some() => match self.settings.link {
                Some(Link { listening: true, .. }) => Phase::Listening,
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
            "Connected · Exchanging displays…"
        } else if self.settings.inputs == Inputs::Keyboard {
            "Connected · Press F8 or Share input to type on the other computer"
        } else if self.seams.is_empty() {
            "Connected · Drag the other computer's displays against one of yours"
        } else {
            "Connected · Move across the orange edge on either computer"
        };
        self.status(text, Tone::Success);
    }

    // -------------------------------------------------------------- messages

    fn handle(&mut self, m: Msg, rx: &Receiver<Msg>) -> bool {
        match m {
            Msg::Ui(Command::Quit) => return false,
            Msg::Ui(c) => self.command(c),
            Msg::Net(generation, _) if generation != self.generation => (),
            Msg::Net(_, NetEvent::Message(at, Message::Move { dx, dy })) => {
                let (dx, dy) = self.collapse(rx, i32::from(dx), i32::from(dy));
                if let Err(reason) = self.incoming(at, Message::Move { dx: 0, dy: 0 }, Some((dx, dy))) {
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
            Msg::Clipboard(kind, bytes) => {
                if self.shares_clipboard() {
                    if let Some(s) = self.session.as_mut() {
                        s.send_clipboard(kind, &bytes);
                    }
                }
            }
        }
        true
    }

    /// Merge queued motion, stopping at reversals and anything else.
    fn collapse(&mut self, rx: &Receiver<Msg>, mut dx: i32, mut dy: i32) -> (i32, i32) {
        for _ in 0..31 {
            let Ok(next) = rx.try_recv() else { break };
            if let Msg::Net(g, NetEvent::Message(_, Message::Move { dx: x, dy: y })) = &next {
                let (x, y) = (i32::from(*x), i32::from(*y));
                if *g == self.generation && dx.signum() * x.signum() >= 0 && dy.signum() * y.signum() >= 0 {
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
                            self.snapshot.remembered = false;
                            self.status("Pairing forgotten. The next connection shows a new code.", Tone::Neutral)
                        }
                        Err(_) => self.status("Could not forget the paired computer.", Tone::Danger),
                    }
                }
            }
            Command::Approve => {
                if self.confirming && !self.approved {
                    if self.session.as_ref().is_some_and(|s| s.approve()) {
                        self.approved = true;
                        self.status("Waiting for the other computer to confirm…", Tone::Attention);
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
                if local != self.settings.local_address || peer != self.settings.peer_address {
                    self.settings.local_address = local;
                    self.settings.peer_address = peer;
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
            Command::SetClipboard(on) => {
                self.settings.clipboard = on;
                self.snapshot.clipboard = on;
                self.unsaved = true;
                self.dirty = true;
            }
            Command::SetAllNetworks(on) => {
                self.settings.all_networks = on;
                self.snapshot.all_networks = on;
                self.unsaved = true;
                self.dirty = true;
            }
            Command::PlacePeer(p) => self.place_peer(p),
            Command::Dragging(on) => {
                self.dragging = on;
                self.armed = false;
            }
            Command::Quit => (),
        }
    }

    fn begin(&mut self, ip: Ipv4Addr, listening: bool) {
        if self.session.is_some() {
            return;
        }
        self.retry_at = None;
        if !ip.is_private() {
            self.drop_link();
            self.status("Use a private IPv4 address on your local network.", Tone::Attention);
            return;
        }
        self.link = Some(Link { listening, ip });
        self.generation += 1;
        let generation = self.generation;
        let tx = self.tx.clone();
        self.session = Some(Session::begin(ip, listening, move |e| {
            let _ = tx.send(Msg::Net(generation, e));
        }));
        self.confirming = false;
        self.approved = false;
        self.socket_seen = false;
        self.last_seen = Instant::now();
        if listening {
            self.discovery.announce(ip);
        } else {
            self.discovery.stop();
        }
        if self.settings.link.is_some() {
            // Keep anything the user has to act on.
            if self.snapshot.tone != Tone::Attention {
                self.status(Self::reconnecting(listening), Tone::Info);
            }
        } else if listening {
            self.status("Waiting for the other computer to connect…", Tone::Info);
        } else {
            self.status(&format!("Connecting to {ip}…"), Tone::Info);
        }
        self.dirty = true;
    }

    fn reconnecting(listening: bool) -> &'static str {
        if listening {
            "Waiting for the other computer to reconnect…"
        } else {
            "Reconnecting to the other computer…"
        }
    }

    /// Stop reconnecting by itself: the user chose otherwise, or it cannot work.
    fn drop_link(&mut self) {
        self.retry_at = None;
        if self.settings.link.take().is_some() {
            self.save();
        }
    }

    /// Writes the settings now; tries again later if that fails.
    fn save(&mut self) {
        self.unsaved = self.settings.save().is_err();
        self.next_save = Instant::now() + Duration::from_secs(1);
    }

    fn disconnect(&mut self, reason: &str, tone: Tone) {
        self.end_handoff_locally();
        self.session = None;
        self.generation += 1;
        self.discovery.stop();
        self.confirming = false;
        self.approved = false;
        self.collision = false;
        self.dragging = false;
        self.peer = None;
        self.peer_features = 0;
        self.seams.clear();
        self.doc = None;
        self.platform.set_hotkey(false);
        self.snapshot.phase = Phase::Idle;
        match self.settings.link {
            Some(link) => {
                self.retry_at = Some(Instant::now() + RETRY);
                if reason == INCOMPATIBLE {
                    self.status(reason, Tone::Attention);
                } else {
                    self.status(Self::reconnecting(link.listening), Tone::Info);
                }
            }
            None => self.status(reason, tone),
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

    fn shares_clipboard(&self) -> bool {
        self.settings.clipboard && self.peer_features & FEATURE_CLIPBOARD != 0 && self.paired()
    }

    fn offer_clipboard(&self) {
        if self.shares_clipboard() {
            self.clipboard.offer();
        }
    }

    fn send(&mut self, m: Message) -> Result<(), &'static str> {
        match &self.session {
            Some(s) if s.send(m) => Ok(()),
            _ => Err("Connection interrupted."),
        }
    }

    fn network(&mut self, event: NetEvent) -> Result<(), &'static str> {
        match event {
            NetEvent::Pairing => {
                self.socket_seen = true;
                self.last_seen = Instant::now();
                self.discovery.stop();
                // Retries must not blink over something the user has to act on.
                if self.settings.link.is_none() || self.snapshot.tone != Tone::Attention {
                    self.status("Checking the other computer…", Tone::Info);
                }
            }
            NetEvent::Confirm(code) => {
                self.confirming = true;
                self.last_seen = Instant::now();
                self.snapshot.phase = Phase::Confirm(code);
                let c = format!("{code:06}");
                self.status(
                    &format!("Do both screens show {} {}? Choose Match only if they do.", &c[..3], &c[3..]),
                    Tone::Attention,
                );
            }
            NetEvent::Connected => {
                self.confirming = false;
                self.approved = false;
                self.last_seen = Instant::now();
                if let Some(s) = self.session.as_mut() {
                    s.paired = true;
                }
                self.snapshot.remembered = true;
                if self.settings.link != self.link {
                    self.settings.link = self.link;
                    self.save();
                }
                self.platform.set_hotkey(true);
                let hello = Message::Hello {
                    machine: self.local.id,
                    name: self.local.name.clone(),
                    displays: self.local.displays.clone(),
                    scale: self.local.scale_hint,
                    os: Os::current().to_u8(),
                };
                self.send(hello)?;
                self.send(Message::Features(FEATURE_CLIPBOARD))?;
                self.ready_status();
            }
            NetEvent::Failed(error) => {
                if self.paired() {
                    return Err("Connection lost. Connect again to continue.");
                }
                return Err(match error.kind() {
                    io::ErrorKind::AddrInUse => "Port 42681 is already in use.",
                    io::ErrorKind::AddrNotAvailable => "Choose an address assigned to this computer.",
                    io::ErrorKind::PermissionDenied => {
                        self.drop_link();
                        "Pairing failed. Choose Forget on both computers, then pair again."
                    }
                    io::ErrorKind::InvalidData => INCOMPATIBLE,
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "Connection timed out.",
                    io::ErrorKind::Interrupted => "Disconnected.",
                    _ => "Connection closed. Check the address and try again.",
                })
            }
            NetEvent::Message(at, m) => self.incoming(at, m, None)?,
            NetEvent::Clipboard(kind, bytes) => {
                if self.shares_clipboard() {
                    self.clipboard.apply(kind, bytes);
                }
            }
        }
        Ok(())
    }

    // ----------------------------------------------------------- arrangement

    fn store_doc(&mut self) {
        if let (Some(doc), Some(peer)) = (&self.doc, &self.peer) {
            self.settings.layouts.insert(peer.id, doc.clone());
            self.unsaved = true;
        }
    }

    fn recompute(&mut self) {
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
            doc.version += 1;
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
        let Some(doc) = self.doc.as_mut() else { return };
        let Some(slot) = doc.placement_mut(p.machine) else {
            return;
        };
        *slot = p;
        // The UI snapped against a snapshot that may be stale.
        if let Some(peer) = self.peer.as_ref() {
            arrangement::repair(doc, &self.local, peer);
        }
        doc.version += 1;
        doc.author = self.local.id;
        let doc = doc.clone();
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

    fn displays_changed(&mut self, displays: Vec<Display>) -> Result<(), &'static str> {
        self.local.displays = displays;
        if !matches!(self.handoff, Handoff::None) {
            self.stop_handoff()?;
            self.status("Displays changed · Input returned to this computer", Tone::Attention);
        }
        if self.paired() {
            self.send(Message::Displays(self.local.displays.clone()))?;
        }
        self.settle(false)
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
        if motion.is_none() && !matches!(m, Message::Ping) && self.motion.due.is_some() {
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
                self.settle(true)?;
                self.ready_status();
            }
            Message::Displays(displays) => {
                if let Some(peer) = self.peer.as_mut() {
                    peer.displays = displays;
                }
                self.settle(false)?;
            }
            Message::Layout(doc) => {
                if self.doc.as_ref().is_none_or(|d| doc.newer_than(d)) {
                    self.doc = Some(doc);
                    self.settle(false)?;
                    if matches!(self.handoff, Handoff::None) && self.paired() {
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
                        "The other computer can't accept input yet. Allow Switchboard there, then try again.",
                        Tone::Attention,
                    );
                }
            }
            Message::Stop { id } => {
                if self.collision {
                    self.collision = false;
                    self.ready_status();
                } else if matches!(&self.handoff, Handoff::Receiving(h) if h.id == id) {
                    self.end_handoff_locally();
                    self.ready_status();
                }
            }
            Message::Features(bits) => self.peer_features = bits,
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
                        self.status("This computer blocked a key from the other computer.", Tone::Attention);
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
        if self.collision {
            return Ok(());
        }
        if matches!(self.handoff, Handoff::Sending(_)) {
            // Both crossed at once: both sides cancel and wait for the other's Stop.
            self.stop_handoff()?;
            self.collision = true;
            self.status("Both computers tried to send at once · Try again", Tone::Attention);
            return Ok(());
        }
        if matches!(self.handoff, Handoff::Receiving(_)) {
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
                Inputs::Keyboard => format!("Receiving keyboard from {from} · This mouse stays local"),
                Inputs::Pointer => format!("Receiving mouse from {from} · This keyboard stays local"),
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
                    let out = inward(d, s.side, target) < 0 && inward(d, s.side, target) < inward(d, s.side, from);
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
                    Captured::Escape | Captured::Lost => self.stop_handoff().map(|()| self.ready_status()),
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

    /// Share button / F8.
    fn toggle(&mut self) {
        if !self.paired() || self.collision {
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
        if !h.inputs.mouse() || h.returning || h.last_motion.elapsed() <= Duration::from_millis(40) {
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
        let inputs = self.settings.inputs;
        // Unknown peer OS: translate as if it were this OS (identity).
        let peer_os = self.peer.as_ref().and_then(|p| p.os).unwrap_or(Os::current());
        if let Err(why) = self.platform.capture(inputs) {
            self.status(why, Tone::Attention);
            return Ok(());
        }
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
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
        self.send(Message::Enter { id, inputs, at: entry })?;
        self.offer_clipboard();
        let to = self.peer_name();
        self.status(
            &match inputs {
                Inputs::Both => format!("Sharing keyboard and mouse with {to} · Esc to return"),
                Inputs::Keyboard => format!("Sharing keyboard with {to} · Esc or F8 to return"),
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
        if let Handoff::Sending(h) = &mut self.handoff {
            let mut ups = Vec::new();
            h.keys.release_all(&mut ups);
            for (scan, down) in ups {
                self.send(Message::Key { scan, down })?;
            }
        }
        self.end_handoff_locally();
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
        let mine: Vec<Seam> = self.seams.iter().filter(|s| s.local == li).copied().collect();
        let nearest = mine.iter().map(|s| inward(&d, s.side, pt)).min();
        if nearest.is_none_or(|n| n >= ARM_MARGIN) {
            self.armed = true;
            return Ok(());
        }
        if !self.armed {
            return Ok(());
        }
        for s in &mine {
            if inward(&d, s.side, pt) != 0 {
                continue;
            }
            let Some(along) = s.along(pt) else { continue };
            let Some(rd) = self.peer.as_ref().and_then(|p| p.displays.get(s.remote)).cloned() else {
                continue;
            };
            self.armed = false;
            let entry = s.cross(along, &rd, INSET);
            let origin = step_inside(&d, s.side, pt, INSET);
            return self.start_sending(Some(entry), Some(origin));
        }
        Ok(())
    }

    // ---------------------------------------------------------------- tick

    fn tick(&mut self) -> Result<(), &'static str> {
        let now = Instant::now();
        // Batch disk writes (scroll-resizing sends many edits per second).
        if self.unsaved && now >= self.next_save {
            self.save();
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
        self.poll_edges()?;
        if now >= self.next_display_poll {
            self.next_display_poll = now + DISPLAY_POLL;
            let displays = self.platform.displays();
            if displays != self.local.displays && !displays.is_empty() {
                self.displays_changed(displays)?;
            }
            let permitted = self.platform.permitted();
            if permitted != self.snapshot.permitted {
                self.snapshot.permitted = permitted;
                self.dirty = true;
            }
        }
        if self.session.is_none() && self.retry_at.is_some_and(|t| t <= now) {
            match self.settings.link {
                Some(link) => self.begin(link.ip, link.listening),
                None => self.retry_at = None,
            }
        }
        if self.session.is_none() && now >= self.next_discovery {
            self.next_discovery = now + Duration::from_millis(100);
            let nearby = self.discovery.tick();
            if nearby != self.snapshot.nearby {
                self.snapshot.nearby = nearby;
                self.dirty = true;
            }
        } else if let Some(s) = &self.session {
            if !s.paired && now >= self.next_discovery {
                self.next_discovery = now + Duration::from_millis(100);
                self.discovery.tick();
            }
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
        let d = displays.iter().find(|d| contains(d, (target.0, from.1))).unwrap();
        return clamp_into(d, target);
    }
    if on((from.0, target.1)) {
        let d = displays.iter().find(|d| contains(d, (from.0, target.1))).unwrap();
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
    use super::*;

    /// A desktop with one 1920x1080 display and a seam along its bottom edge.
    struct Fake {
        cursor: (i32, i32),
        warps: usize,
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
        fn set_hotkey(&mut self, _: bool) {}
        fn warp(&mut self, at: (i32, i32)) {
            let mut f = self.0.lock().unwrap();
            f.cursor = at;
            f.warps += 1;
        }
        fn motion(&mut self, at: (i32, i32), _: i32, _: i32) {
            self.warp(at);
        }
        fn button(&mut self, _: (i32, i32), _: u8, _: bool) {}
        fn wheel(&mut self, _: (i32, i32), _: i32, _: i32) {}
        fn key(&mut self, _: u16, _: bool) -> bool {
            true
        }
        fn release_injected(&mut self) {}
        fn permitted(&mut self) -> bool {
            true
        }
    }

    fn screen() -> Display {
        Display { x: 0, y: 0, w: 1920, h: 1080, primary: true }
    }

    fn engine(cursor: (i32, i32)) -> (Engine, Arc<Mutex<Fake>>) {
        let fake = Arc::new(Mutex::new(Fake { cursor, warps: 0 }));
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
        let mut e = Engine::new(settings, Box::new(FakePlatform(fake.clone())), tx, shared, Box::new(|| {}));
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
}
