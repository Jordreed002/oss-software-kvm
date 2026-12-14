use crate::{frame::Frame, secure};
use std::{
    io,
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

#[path = "trust.rs"]
mod trust;

const PORT: u16 = 42681;
const APPROVAL_WINDOW: Duration = Duration::from_secs(90);

pub enum Event {
    Pairing(TcpStream),
    /// First pairing with an unrecognized peer: show this 6-digit code (format
    /// `{:06}`) and ask the user to confirm it matches the other device, then
    /// call `Session::approve`. Recognized peers skip straight to `Connected`.
    Confirm(u32),
    Connected,
    Incoming(Instant, Frame),
    Failed(io::Error),
}

pub struct Session {
    pub receiver: bool,
    events: Receiver<Event>,
    pending: Option<Event>,
    notified: Arc<AtomicBool>,
    pub socket: Option<TcpStream>,
    pub paired: bool,
    last_ping: Instant,
    out: SyncSender<Frame>,
    approval: SyncSender<()>,
}

/// Erases the remembered peer; the next connection needs a compared code.
pub fn forget() -> io::Result<()> {
    trust::forget()
}

impl Session {
    pub fn begin(ip: Ipv4Addr, receiver: bool, wake: impl Fn() + Send + 'static) -> Self {
        let (tx, events) = mpsc::sync_channel(128);
        let (out, commands) = mpsc::sync_channel(128);
        let (approval, approvals) = mpsc::sync_channel(1);
        let notified = Arc::new(AtomicBool::new(false));
        let posted = notified.clone();
        thread::spawn(move || {
            let notify = || {
                if !posted.swap(true, Ordering::AcqRel) {
                    wake();
                }
            };
            if let Err(error) = run(ip, receiver, &tx, commands, approvals, &notify) {
                let _ = tx.try_send(Event::Failed(error));
                notify();
            }
        });
        Self {
            receiver,
            events,
            pending: None,
            notified,
            socket: None,
            paired: false,
            last_ping: Instant::now(),
            out,
            approval,
        }
    }

    /// Clear the wake flag before draining so arrivals during the drain
    /// can post another wake. Never wait for a second sample.
    pub fn next(&mut self) -> Result<Event, TryRecvError> {
        self.notified.store(false, Ordering::Release);
        let first = match self.pending.take() {
            Some(e) => e,
            None => self.events.try_recv()?,
        };
        let Event::Incoming(at, Frame::Move { mut dx, mut dy }) = first else {
            return Ok(first);
        };
        // Collapse queued motion, stopping at reversals, clicks, keys and
        // the signed 12-bit limit of the AppKit bridge.
        for _ in 0..31 {
            let Ok(next) = self.events.try_recv() else {
                break;
            };
            if let Event::Incoming(_, Frame::Move { dx: x, dy: y }) = next {
                if i32::from(dx) * i32::from(x) >= 0
                    && i32::from(dy) * i32::from(y) >= 0
                    && (-2048..=2047).contains(&(dx + x))
                    && (-2048..=2047).contains(&(dy + y))
                {
                    dx += x;
                    dy += y;
                    continue;
                }
            }
            self.pending = Some(next);
            break;
        }
        Ok(Event::Incoming(at, Frame::Move { dx, dy }))
    }

    /// The user confirmed the `Event::Confirm` code matches the other device.
    /// Returns false if the session has already ended.
    pub fn approve(&self) -> bool {
        !matches!(
            self.approval.try_send(()),
            Err(TrySendError::Disconnected(_))
        )
    }

    pub fn send(&self, frame: Frame) -> bool {
        self.out.try_send(frame).is_ok()
    }

    // Only a responsive widget can keep a remote keyboard session alive.
    pub fn heartbeat(&mut self) -> bool {
        if self.paired && self.last_ping.elapsed() >= Duration::from_millis(500) {
            self.last_ping = Instant::now();
            return self.send(Frame::Ping);
        }
        true
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(socket) = &self.socket {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
}

fn listen(ip: Ipv4Addr, commands: &Receiver<Frame>) -> io::Result<TcpStream> {
    let listener = TcpListener::bind((ip, PORT))?;
    listener.set_nonblocking(true)?;
    let until = Instant::now() + Duration::from_secs(120);
    while Instant::now() < until {
        match listener.accept() {
            Ok((socket, peer)) => {
                if matches!(peer.ip(), std::net::IpAddr::V4(addr) if addr.is_private() && addr != ip)
                {
                    socket.set_nonblocking(false)?;
                    return Ok(socket);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
            Err(e) => return Err(e),
        }
        if !matches!(
            commands.recv_timeout(Duration::from_millis(50)),
            Err(RecvTimeoutError::Timeout)
        ) {
            return Err(io::ErrorKind::Interrupted.into());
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
    receiver: bool,
    events: &SyncSender<Event>,
    commands: Receiver<Frame>,
    approvals: Receiver<()>,
    notify: &impl Fn(),
) -> io::Result<()> {
    // Fail early (and explicitly) on a damaged store rather than downgrading.
    let known = trust::load()?;
    let stream = if receiver {
        listen(ip, &commands)?
    } else {
        TcpStream::connect_timeout(&(ip, PORT).into(), Duration::from_secs(5))?
    };
    let socket = stream.try_clone()?;
    let closed = || io::Error::from(io::ErrorKind::ConnectionAborted);
    events
        .try_send(Event::Pairing(socket.try_clone()?))
        .map_err(|_| closed())?;
    let secure::Handshake {
        mut writer,
        mut reader,
        sas,
        remember,
    } = secure::pair(stream, receiver, known.as_ref())?;
    drop(known);
    if let Some(code) = sas {
        events
            .try_send(Event::Confirm(code))
            .map_err(|_| closed())?;
        reader = await_approval(&mut writer, reader, &approvals).map_err(|e| {
            let _ = socket.shutdown(Shutdown::Both);
            e
        })?;
        if let Some(secret) = &remember {
            trust::save(secret)?;
        }
    }
    drop(remember);
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    events.try_send(Event::Connected).map_err(|_| closed())?;
    notify();

    thread::spawn(move || {
        let mut pending = None;
        let mut next_motion = Instant::now();
        while let Some(mut frame) = pending.take().or_else(|| commands.recv().ok()) {
            // Send the first movement immediately. Merge high-rate reports for
            // at most 2 ms, ending the batch immediately on a click or key.
            if let Frame::Move {
                ref mut dx,
                ref mut dy,
            } = frame
            {
                while let Some(wait) = next_motion.checked_duration_since(Instant::now()) {
                    let Ok(next) = commands.recv_timeout(wait) else {
                        break;
                    };
                    if let Frame::Move { dx: x, dy: y } = next {
                        let sx = i32::from(*dx) + i32::from(x);
                        let sy = i32::from(*dy) + i32::from(y);
                        if (-2048..=2047).contains(&sx) && (-2048..=2047).contains(&sy) {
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
            if writer.send(frame.encode()).is_err() {
                break;
            }
        }
        let _ = socket.shutdown(Shutdown::Both);
    });

    loop {
        let frame = Frame::decode(reader.recv()?)?;
        events
            .try_send(Event::Incoming(Instant::now(), frame))
            .map_err(|_| closed())?;
        notify();
    }
}
