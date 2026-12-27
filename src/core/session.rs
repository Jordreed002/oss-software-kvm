//! One TCP session: listen or connect, pair, then exchange protocol v2
//! records. Network events go to a caller-supplied sink (the engine queue);
//! outgoing messages go through a writer thread that merges motion for at
//! most 2 ms, sending the first movement immediately.
//!
//! Clipboard transfers wait in a separate queue that the writer drains only
//! when no input is waiting, and at a capped rate, so the socket never holds
//! more than a little clipboard data ahead of a keystroke.

use super::{
    clipboard::{self, ClipboardMode, Permit, Transfer},
    proto::{Message, CLIP_CHUNK},
    secure,
    settings::Link,
    trust,
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Shutdown, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

pub const PORT: u16 = 42681;
const APPROVAL_WINDOW: Duration = Duration::from_secs(90);
pub(super) const LISTEN_WINDOW: Duration = Duration::from_secs(120);
/// Largest clipboard transfer accepted from the peer.
pub const MAX_CLIP: usize = 32 * 1024 * 1024;
/// One clipboard record per interval: about 8 MB/s, far below a LAN's speed.
const CLIP_PACE: Duration = Duration::from_millis(2);

type Bulk = Arc<Mutex<Transfers>>;

/// What the writer thread sends: input and control first, then clipboard.
struct Outbox {
    commands: Receiver<Message>,
    bulk: Bulk,
}

/// A manual listener always expires, even when it has remembered a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Intent {
    Pair,
    ManualTrusted,
    Reconnect,
}

impl Intent {
    fn listen_until(self, now: Instant) -> Option<Instant> {
        (self != Self::Reconnect).then_some(now + LISTEN_WINDOW)
    }
}

pub enum NetEvent {
    /// An unrelated peer answered. Keep the original visibility deadline.
    ListeningAgain,
    TrustMissing,
    /// A peer connected; the handshake is under way.
    Pairing,
    /// First pairing: show this 6-digit code and ask for approval.
    Confirm(u32),
    Connected,
    Message(Instant, Message),
    /// A complete clipboard transfer from the peer.
    Clipboard(Transfer),
    ClipboardNotice(&'static str),
    TrustError(&'static str),
    Failed(io::Error),
}

pub struct Session {
    pub listening: bool,
    pub paired: bool,
    out: SyncSender<Message>,
    bulk: Bulk,
    approval: SyncSender<()>,
    socket: Arc<Mutex<Option<TcpStream>>>,
    closed: Arc<AtomicBool>,
    last_ping: Instant,
}

/// Erases the remembered peer; the next connection needs a compared code.
pub fn forget() -> io::Result<()> {
    trust::forget()
}

impl Session {
    pub fn begin(link: Link, intent: Intent, sink: impl Fn(NetEvent) + Send + 'static) -> Self {
        let (out, commands) = mpsc::sync_channel(256);
        let (approval, approvals) = mpsc::sync_channel(1);
        let socket = Arc::new(Mutex::new(None));
        let closed = Arc::new(AtomicBool::new(false));
        let (shared, flag) = (socket.clone(), closed.clone());
        let bulk = Bulk::default();
        let queue = bulk.clone();
        thread::Builder::new()
            .name("session".into())
            .spawn(move || {
                let outbox = Outbox {
                    commands,
                    bulk: queue.clone(),
                };
                if let Err(error) = run(link, intent, &sink, outbox, approvals, &shared, &flag) {
                    if let Ok(mut transfers) = queue.lock() {
                        transfers.close();
                    }
                    if !flag.load(Ordering::Acquire) {
                        sink(NetEvent::Failed(error));
                    }
                }
            })
            .expect("spawn session thread");
        Self {
            listening: link.listening,
            paired: false,
            out,
            bulk,
            approval,
            socket,
            closed,
            last_ping: Instant::now(),
        }
    }

    /// The user confirmed the code matches. False if the session already ended.
    pub fn approve(&self) -> bool {
        !matches!(
            self.approval.try_send(()),
            Err(TrySendError::Disconnected(_))
        )
    }

    pub fn send(&self, message: Message) -> bool {
        self.out.try_send(message).is_ok()
    }

    pub fn set_clipboard(&self, mode: ClipboardMode) {
        if let Ok(mut transfers) = self.bulk.lock() {
            transfers.set_mode(mode);
        }
    }

    pub(super) fn clipboard_permit(&self) -> Option<Permit> {
        self.bulk.lock().ok()?.permit.clone()
    }

    /// Queues a clipboard transfer behind input, replacing any unsent one.
    pub fn send_clipboard(&self, transfer: Transfer) {
        if let Ok(mut transfers) = self.bulk.lock() {
            transfers.enqueue(transfer);
        }
        // Wakes the writer if it is idle; a full queue means it is awake.
        let _ = self.out.try_send(Message::Ping);
    }

    /// Keeps the peer's 2 s read timeout from expiring.
    pub fn heartbeat(&mut self) -> bool {
        if self.paired && self.last_ping.elapsed() >= Duration::from_millis(500) {
            self.last_ping = Instant::now();
            // A full queue means data is flowing; only a closed one is fatal.
            return !matches!(
                self.out.try_send(Message::Ping),
                Err(TrySendError::Disconnected(_))
            );
        }
        true
    }

    pub fn connected_socket(&self) -> bool {
        self.socket.lock().map(|s| s.is_some()).unwrap_or(false)
    }

    /// Exercise the real engine and its outbound queue without touching LAN or user data.
    #[cfg(test)]
    pub fn test_pair() -> (Self, Receiver<Message>) {
        let (out, rx) = mpsc::sync_channel(256);
        (
            Self {
                listening: false,
                paired: true,
                out,
                bulk: Bulk::default(),
                approval: mpsc::sync_channel(1).0,
                socket: Arc::default(),
                closed: Arc::default(),
                last_ping: Instant::now(),
            },
            rx,
        )
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Ok(mut transfers) = self.bulk.lock() {
            transfers.close();
        }
        self.closed.store(true, Ordering::Release);
        if let Ok(guard) = self.socket.lock() {
            if let Some(socket) = guard.as_ref() {
                let _ = socket.shutdown(Shutdown::Both);
            }
        }
    }
}

fn listen(
    listener: &TcpListener,
    ip: Ipv4Addr,
    until: Option<Instant>,
    closed: &AtomicBool,
) -> io::Result<TcpStream> {
    while until.is_none_or(|deadline| Instant::now() < deadline) {
        if closed.load(Ordering::Acquire) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        match listener.accept() {
            Ok((socket, peer)) => {
                if matches!(peer.ip(), IpAddr::V4(addr) if addr.is_private() && addr != ip) {
                    socket.set_nonblocking(false)?;
                    return Ok(socket);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50))
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

/// Both users must approve within `APPROVAL_WINDOW`. Returns the reader once
/// the local approval was sent and the peer's was authenticated.
fn await_approval(
    writer: &mut secure::Writer,
    reader: secure::Reader,
    approvals: &Receiver<()>,
) -> io::Result<secure::Reader> {
    let deadline = Instant::now() + APPROVAL_WINDOW;
    let (done, peer) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = reader;
        let _ = done.send(reader.recv_approval(deadline).map(|()| reader));
    });
    let tick = Duration::from_millis(50);
    let (mut local, mut reader) = (false, None);
    while !local || reader.is_none() {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if !local {
            match approvals.recv_timeout(tick) {
                Ok(()) => {
                    writer.send_approval()?;
                    local = true;
                }
                Err(RecvTimeoutError::Timeout) => (),
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(io::ErrorKind::Interrupted.into())
                }
            }
        }
        if reader.is_none() {
            match peer.recv_timeout(if local { tick } else { Duration::ZERO }) {
                Ok(result) => reader = Some(result?),
                Err(RecvTimeoutError::Timeout) => (),
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(io::ErrorKind::ConnectionAborted.into())
                }
            }
        }
    }
    Ok(reader.unwrap())
}

fn establish(
    mut next: impl FnMut() -> io::Result<TcpStream>,
    listening: bool,
    known: Option<&secure::Secret>,
    sink: &impl Fn(NetEvent),
    shared: &Mutex<Option<TcpStream>>,
    closed: &AtomicBool,
) -> io::Result<(TcpStream, secure::Handshake)> {
    loop {
        let stream = next()?;
        let socket = stream.try_clone()?;
        *shared
            .lock()
            .map_err(|_| io::Error::from(io::ErrorKind::Other))? = Some(socket.try_clone()?);
        if closed.load(Ordering::Acquire) {
            let _ = socket.shutdown(Shutdown::Both);
            return Err(io::ErrorKind::Interrupted.into());
        }
        sink(NetEvent::Pairing);
        match secure::pair(stream, listening, known) {
            Ok(handshake) => return Ok((socket, handshake)),
            Err(e) if listening && e.kind() == io::ErrorKind::NotConnected => {
                // Another computer's background discovery must not end a
                // pairing window or back off this listener's known peer.
                let _ = socket.shutdown(Shutdown::Both);
                shared
                    .lock()
                    .map_err(|_| io::Error::from(io::ErrorKind::Other))?
                    .take();
                sink(NetEvent::ListeningAgain);
            }
            Err(e) => return Err(e),
        }
    }
}

fn run(
    link: Link,
    intent: Intent,
    sink: &impl Fn(NetEvent),
    outbox: Outbox,
    approvals: Receiver<()>,
    shared: &Mutex<Option<TcpStream>>,
    closed: &AtomicBool,
) -> io::Result<()> {
    // Fail early (and explicitly) on a damaged store rather than downgrading.
    let known = match trust::load() {
        Ok(None) if intent != Intent::Pair => {
            sink(NetEvent::TrustMissing);
            return Ok(());
        }
        Ok(known) => known,
        Err(_) => {
            sink(NetEvent::TrustError(
                "Couldn’t read the saved pairing. Check file permissions or forget the pairing.",
            ));
            return Ok(());
        }
    };
    let Link { ip, listening } = link;
    let until = intent.listen_until(Instant::now());
    let listener = if listening {
        let listener = TcpListener::bind((ip, PORT))?;
        listener.set_nonblocking(true)?;
        Some(listener)
    } else {
        None
    };
    let (socket, handshake) = establish(
        || match &listener {
            Some(listener) => listen(listener, ip, until, closed),
            None => TcpStream::connect_timeout(&(ip, PORT).into(), Duration::from_secs(5)),
        },
        listening,
        known.as_ref(),
        sink,
        shared,
        closed,
    )?;
    drop(listener);
    let secure::Handshake {
        mut writer,
        mut reader,
        sas,
        remember,
    } = handshake;
    drop(known);
    // Even a trusted handshake can finish after the listening window closed.
    if until.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    if let Some(code) = sas {
        if intent != Intent::Pair {
            return Err(io::ErrorKind::TimedOut.into());
        }
        sink(NetEvent::Confirm(code));
        reader = await_approval(&mut writer, reader, &approvals).inspect_err(|_| {
            let _ = socket.shutdown(Shutdown::Both);
        })?;
        if closed.load(Ordering::Acquire) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if let Some(secret) = &remember {
            if trust::save(secret).is_err() {
                sink(NetEvent::TrustError(
                    "Couldn’t save the pairing. Check the settings folder and try again.",
                ));
                return Ok(());
            }
        }
    }
    drop(remember);
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    sink(NetEvent::Connected);

    let bulk = outbox.bulk.clone();
    let writer_socket = socket.try_clone()?;
    thread::Builder::new()
        .name("session-writer".into())
        .spawn(move || write_loop(writer, outbox, writer_socket))?;

    loop {
        match Message::decode(&reader.recv()?)? {
            Message::ClipBegin { id, kind, len } => {
                let result = bulk.lock().unwrap().begin(id, kind, len);
                if let Err(reason) = result {
                    sink(NetEvent::ClipboardNotice(reason));
                }
            }
            Message::ClipData { id, data } => {
                let result = bulk.lock().unwrap().data(id, &data);
                if let Some(transfer) = result {
                    sink(NetEvent::Clipboard(transfer));
                }
            }
            message => sink(NetEvent::Message(Instant::now(), message)),
        }
    }
}

/// The session's one active grant, partial read and unsent bytes are replaced
/// under the same lock. Never hold this lock across socket or clipboard I/O.
#[derive(Default)]
struct Transfers {
    closed: bool,
    permit: Option<Permit>,
    incoming: Option<(u32, u8, usize, Vec<u8>)>,
    outgoing: Option<(Transfer, Option<usize>)>,
    clip_id: u32,
}

impl Transfers {
    fn close(&mut self) {
        self.set_mode(ClipboardMode::Off);
        self.closed = true;
    }

    fn set_mode(&mut self, mode: ClipboardMode) {
        if self.closed {
            return;
        }
        if let Some(old) = self.permit.take() {
            old.revoke();
        }
        self.incoming = None;
        self.outgoing = None;
        self.clip_id = self.clip_id.wrapping_add(1);
        self.permit = Permit::new(mode);
    }

    fn enqueue(&mut self, transfer: Transfer) {
        if self
            .permit
            .as_ref()
            .is_some_and(|p| p.same(&transfer.permit) && p.allows(transfer.kind))
            && clipboard::validate(transfer.kind, transfer.bytes.len()).is_ok()
        {
            self.clip_id = self.clip_id.wrapping_add(1);
            self.outgoing = Some((transfer, None));
        }
    }

    // Build a single chunk per writer tick, avoiding a second full copy on
    // the input thread. None means we still need to send the header.
    fn pop_front(&mut self) -> Option<Message> {
        let (transfer, offset) = self.outgoing.as_mut()?;
        let id = self.clip_id;
        let Some(start) = *offset else {
            *offset = Some(0);
            return Some(Message::ClipBegin {
                id,
                kind: transfer.kind,
                len: transfer.bytes.len() as u32,
            });
        };
        let end = (start + CLIP_CHUNK).min(transfer.bytes.len());
        let data = transfer.bytes[start..end].to_vec();
        if end == transfer.bytes.len() {
            self.outgoing = None;
        } else {
            *offset = Some(end);
        }
        Some(Message::ClipData { id, data })
    }

    fn begin(&mut self, id: u32, kind: u8, len: u32) -> Result<(), &'static str> {
        self.incoming = None;
        if self.permit.as_ref().is_some_and(|p| p.allows(kind)) {
            let len = len as usize;
            clipboard::validate(kind, len)?;
            self.incoming = Some((id, kind, len, Vec::with_capacity(len.min(1 << 20))));
        }
        Ok(())
    }

    fn data(&mut self, id: u32, data: &[u8]) -> Option<Transfer> {
        let (cur, _, len, buf) = self.incoming.as_mut()?;
        if *cur != id {
            return None;
        }
        if buf.len() + data.len() > *len {
            self.incoming = None;
            return None;
        }
        buf.extend_from_slice(data);
        if buf.len() < *len {
            return None;
        }
        let (_, kind, _, bytes) = self.incoming.take()?;
        Some(Transfer {
            permit: self.permit.clone()?,
            kind,
            bytes,
        })
    }
}

/// Next message to write: input first, then paced clipboard records.
fn next_message(
    commands: &Receiver<Message>,
    bulk: &Bulk,
    next_clip: &mut Instant,
) -> Option<Message> {
    loop {
        match commands.try_recv() {
            Ok(m) => return Some(m),
            Err(mpsc::TryRecvError::Disconnected) => return None,
            Err(mpsc::TryRecvError::Empty) => (),
        }
        let waiting = bulk.lock().map(|q| q.outgoing.is_some()).unwrap_or(false);
        if !waiting {
            return commands.recv().ok();
        }
        let now = Instant::now();
        if now >= *next_clip {
            *next_clip = now + CLIP_PACE;
            if let Some(m) = bulk.lock().ok().and_then(|mut q| q.pop_front()) {
                return Some(m);
            }
            continue;
        }
        match commands.recv_timeout(*next_clip - now) {
            Ok(m) => return Some(m),
            Err(RecvTimeoutError::Timeout) => (),
            Err(RecvTimeoutError::Disconnected) => return None,
        }
    }
}

fn write_loop(mut writer: secure::Writer, outbox: Outbox, socket: TcpStream) {
    let Outbox { commands, bulk } = outbox;
    let mut pending = None;
    let mut next_motion = Instant::now();
    let mut next_clip = Instant::now();
    while let Some(mut message) = pending
        .take()
        .or_else(|| next_message(&commands, &bulk, &mut next_clip))
    {
        // Send the first movement immediately. Merge high-rate reports for at
        // most 2 ms, ending the batch at once on a click, key or reversal.
        if let Message::Move {
            ref mut dx,
            ref mut dy,
        } = message
        {
            while let Some(wait) = next_motion.checked_duration_since(Instant::now()) {
                let Ok(next) = commands.recv_timeout(wait) else {
                    break;
                };
                if let Message::Move { dx: x, dy: y } = next {
                    let same_way = dx.signum() * x.signum() >= 0 && dy.signum() * y.signum() >= 0;
                    let sx = i32::from(*dx) + i32::from(x);
                    let sy = i32::from(*dy) + i32::from(y);
                    if same_way && i16::try_from(sx).is_ok() && i16::try_from(sy).is_ok() {
                        *dx = sx as i16;
                        *dy = sy as i16;
                        continue;
                    }
                }
                pending = Some(next);
                break;
            }
            next_motion = Instant::now() + Duration::from_millis(2);
        }
        let encoded = message.encode();
        if let Message::ClipBegin { id, .. } | Message::ClipData { id, .. } = message {
            // The grant may have changed since popping this record.
            if !bulk
                .lock()
                .is_ok_and(|q| q.permit.is_some() && id == q.clip_id)
            {
                continue;
            }
        }
        if writer.send(&encoded).is_err() {
            break;
        }
    }
    if let Ok(mut transfers) = bulk.lock() {
        transfers.close();
    }
    let _ = socket.shutdown(Shutdown::Both);
}

#[cfg(test)]
mod clipboard_tests {
    use super::*;

    #[test]
    fn manual_visibility_is_limited_even_for_a_known_pair() {
        let now = Instant::now();
        assert_eq!(Intent::Pair.listen_until(now), Some(now + LISTEN_WINDOW));
        assert_eq!(
            Intent::ManualTrusted.listen_until(now),
            Some(now + LISTEN_WINDOW)
        );
        assert_eq!(Intent::Reconnect.listen_until(now), None);
    }

    #[test]
    fn unrelated_reconnect_does_not_close_a_manual_pairing_window() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let timeout = Duration::from_secs(4);
        let client = thread::spawn(move || {
            let wrong = TcpStream::connect_timeout(&addr, timeout).unwrap();
            let saved = secure::Secret([7; secure::SECRET_LEN]);
            let error = secure::pair(wrong, false, Some(&saved)).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::NotConnected);
            let intended = TcpStream::connect_timeout(&addr, timeout).unwrap();
            secure::pair(intended, false, None).unwrap().sas
        });
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + timeout;
        let events = std::cell::RefCell::new(Vec::new());
        let (_, handshake) = establish(
            || loop {
                match listener.accept() {
                    Ok((s, _)) => {
                        s.set_nonblocking(false)?;
                        break Ok(s);
                    }
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(e) => break Err(e),
                }
            },
            true,
            None,
            &|e| events.borrow_mut().push(e),
            &Mutex::new(None),
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(handshake.sas.is_some());
        assert_eq!(client.join().unwrap(), handshake.sas);
        assert!(matches!(
            events.into_inner().as_slice(),
            [
                NetEvent::Pairing,
                NetEvent::ListeningAgain,
                NetEvent::Pairing
            ]
        ));
    }
    use clipboard::{PNG, TEXT};

    #[test]
    fn byte_limit_applies_before_queueing_and_reassembly() {
        let mut q = Transfers::default();
        q.set_mode(ClipboardMode::TextAndImages);
        let permit = q.permit.clone().unwrap();
        for len in [MAX_CLIP - 1, MAX_CLIP, MAX_CLIP + 1] {
            let expected = len <= MAX_CLIP;
            q.enqueue(Transfer {
                permit: permit.clone(),
                kind: PNG,
                bytes: vec![0; len],
            });
            assert_eq!(q.outgoing.take().is_some(), expected);
            assert_eq!(q.begin(1, PNG, len as u32).is_ok(), expected);
            assert_eq!(q.incoming.is_some(), expected);
        }
    }

    #[test]
    fn opt_out_discards_partial_transfers_and_revokes_pending_jobs() {
        let mut q = Transfers::default();
        q.set_mode(ClipboardMode::TextAndImages);
        let permit = q.permit.clone().unwrap();
        let transfer = || Transfer {
            permit: permit.clone(),
            kind: PNG,
            bytes: vec![1, 2],
        };
        q.enqueue(transfer());
        assert!(matches!(q.pop_front(), Some(Message::ClipBegin { .. })));
        let id = q.clip_id;
        q.begin(1, PNG, 2).unwrap();
        assert!(q.data(1, &[1]).is_none());
        q.set_mode(ClipboardMode::Off);
        q.set_mode(ClipboardMode::TextAndImages);
        assert_ne!(q.clip_id, id);
        assert!(q.data(1, &[2]).is_none());
        assert!(q.pop_front().is_none());
        q.enqueue(transfer());
        assert!(q.pop_front().is_none());
        assert!(!permit.active());
    }

    #[test]
    fn inbound_checks_permission_before_allocating_and_closing_revokes_pending_writes() {
        let mut q = Transfers::default();
        q.begin(1, TEXT, 2).unwrap();
        assert!(q.incoming.is_none());
        q.set_mode(ClipboardMode::Text);
        q.begin(2, PNG, 2).unwrap();
        assert!(q.incoming.is_none());
        q.begin(3, TEXT, 2).unwrap();
        let pending = q.data(3, &[1, 2]).unwrap();
        q.close();
        q.set_mode(ClipboardMode::Text);
        assert!(!pending.permit.active());
        assert!(q.permit.is_none());
    }
}
