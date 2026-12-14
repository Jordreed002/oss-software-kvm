//! One TCP session: listen or connect, pair, then exchange protocol v2
//! records. Network events go to a caller-supplied sink (the engine queue);
//! outgoing messages go through a writer thread that merges motion for at
//! most 2 ms, sending the first movement immediately.

use super::{proto::Message, secure, trust};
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
const LISTEN_WINDOW: Duration = Duration::from_secs(120);

pub enum NetEvent {
    /// A peer connected; the handshake is under way.
    Pairing,
    /// First pairing: show this 6-digit code and ask for approval.
    Confirm(u32),
    Connected,
    Message(Instant, Message),
    Failed(io::Error),
}

pub struct Session {
    pub listening: bool,
    pub paired: bool,
    out: SyncSender<Message>,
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
    pub fn begin(ip: Ipv4Addr, listening: bool, sink: impl Fn(NetEvent) + Send + 'static) -> Self {
        let (out, commands) = mpsc::sync_channel(256);
        let (approval, approvals) = mpsc::sync_channel(1);
        let socket = Arc::new(Mutex::new(None));
        let closed = Arc::new(AtomicBool::new(false));
        let (shared, flag) = (socket.clone(), closed.clone());
        thread::Builder::new()
            .name("session".into())
            .spawn(move || {
                if let Err(error) = run(ip, listening, &sink, commands, approvals, &shared, &flag) {
                    if !flag.load(Ordering::Acquire) {
                        sink(NetEvent::Failed(error));
                    }
                }
            })
            .expect("spawn session thread");
        Self {
            listening,
            paired: false,
            out,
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
}

impl Drop for Session {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(guard) = self.socket.lock() {
            if let Some(socket) = guard.as_ref() {
                let _ = socket.shutdown(Shutdown::Both);
            }
        }
    }
}

fn listen(ip: Ipv4Addr, closed: &AtomicBool) -> io::Result<TcpStream> {
    let listener = TcpListener::bind((ip, PORT))?;
    listener.set_nonblocking(true)?;
    let until = Instant::now() + LISTEN_WINDOW;
    while Instant::now() < until {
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

fn run(
    ip: Ipv4Addr,
    listening: bool,
    sink: &impl Fn(NetEvent),
    commands: Receiver<Message>,
    approvals: Receiver<()>,
    shared: &Mutex<Option<TcpStream>>,
    closed: &AtomicBool,
) -> io::Result<()> {
    // Fail early (and explicitly) on a damaged store rather than downgrading.
    let known = trust::load()?;
    let stream = if listening {
        listen(ip, closed)?
    } else {
        TcpStream::connect_timeout(&(ip, PORT).into(), Duration::from_secs(5))?
    };
    let socket = stream.try_clone()?;
    *shared.lock().map_err(|_| io::Error::from(io::ErrorKind::Other))? = Some(socket.try_clone()?);
    if closed.load(Ordering::Acquire) {
        let _ = socket.shutdown(Shutdown::Both);
        return Err(io::ErrorKind::Interrupted.into());
    }
    sink(NetEvent::Pairing);
    // The listener is side B of the handshake.
    let secure::Handshake {
        mut writer,
        mut reader,
        sas,
        remember,
    } = secure::pair(stream, listening, known.as_ref())?;
    drop(known);
    if let Some(code) = sas {
        sink(NetEvent::Confirm(code));
        reader = await_approval(&mut writer, reader, &approvals).inspect_err(|_| {
            let _ = socket.shutdown(Shutdown::Both);
        })?;
        if let Some(secret) = &remember {
            trust::save(secret)?;
        }
    }
    drop(remember);
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    sink(NetEvent::Connected);

    let writer_socket = socket.try_clone()?;
    thread::Builder::new()
        .name("session-writer".into())
        .spawn(move || write_loop(writer, commands, writer_socket))?;

    loop {
        let message = Message::decode(&reader.recv()?)?;
        sink(NetEvent::Message(Instant::now(), message));
    }
}

fn write_loop(mut writer: secure::Writer, commands: Receiver<Message>, socket: TcpStream) {
    let mut pending = None;
    let mut next_motion = Instant::now();
    while let Some(mut message) = pending.take().or_else(|| commands.recv().ok()) {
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
        if writer.send(&message.encode()).is_err() {
            break;
        }
    }
    let _ = socket.shutdown(Shutdown::Both);
}
