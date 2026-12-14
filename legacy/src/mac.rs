//! Main-thread bridge for the AppKit widget. Dropping the link closes the socket.
use crate::discovery::Discovery;
use crate::{
    frame::{Frame, Inputs},
    session::{Event, Session},
};
use std::{
    cell::RefCell,
    ffi::{c_char, CStr},
    net::Ipv4Addr,
    sync::mpsc::TryRecvError,
    time::{Duration, Instant},
};

struct Link {
    session: Session,
    sending: Option<Inputs>,
    receiving: Option<Inputs>,
    discard_until_stop: bool,
    last_seen: Instant,
    confirming: bool,
}

thread_local! {
    static LINK: RefCell<Option<Link>> = const { RefCell::new(None) };
    static DISCOVERY: RefCell<Discovery> = RefCell::new(Discovery::new());
}

#[no_mangle]
pub extern "C" fn sb_discover() -> i32 {
    DISCOVERY.with_borrow_mut(|d| d.tick().map_or(0, |ip| u32::from(ip) as i32))
}

#[no_mangle]
pub extern "C" fn sb_approve() -> i32 {
    LINK.with_borrow(|slot| {
        slot.as_ref()
            .is_some_and(|l| l.confirming && l.session.approve()) as i32
    })
}

#[no_mangle]
pub extern "C" fn sb_forget() -> i32 {
    (LINK.with_borrow(Option::is_none) && crate::session::forget().is_ok()) as i32
}

const KEY: i32 = 0x10000;

extern "C" {
    fn sb_input_ready();
}

// The caller owns both NUL-terminated strings for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn sb_begin(
    address: *const c_char,
    _code: *const c_char,
    receiver: i32,
) -> i32 {
    if address.is_null() || LINK.with_borrow(Option::is_some) {
        return 0;
    }
    let Some(ip) = CStr::from_ptr(address)
        .to_str()
        .ok()
        .and_then(|a| a.trim().parse::<Ipv4Addr>().ok())
        .filter(Ipv4Addr::is_private)
    else {
        return 0;
    };
    let receiver = receiver != 0;
    if receiver {
        DISCOVERY.with_borrow_mut(|d| d.announce(ip));
    }
    LINK.set(Some(Link {
        session: Session::begin(ip, receiver, || unsafe { sb_input_ready() }),
        confirming: false,
        sending: None,
        receiving: None,
        discard_until_stop: false,
        last_seen: Instant::now(),
    }));
    1
}

impl Link {
    fn poll(&mut self) -> i32 {
        let s = &mut self.session;
        if !s.heartbeat() {
            return -1;
        }
        loop {
            match s.next() {
                Ok(Event::Pairing(socket)) => {
                    DISCOVERY.with_borrow_mut(Discovery::stop);
                    s.socket = Some(socket);
                    self.last_seen = Instant::now();
                }
                Ok(Event::Confirm(number)) => {
                    self.confirming = true;
                    self.last_seen = Instant::now();
                    return 0x40000000 | number as i32;
                }
                Ok(Event::Connected) => {
                    self.confirming = false;
                    s.paired = true;
                    self.last_seen = Instant::now();
                    return 1;
                }
                Ok(Event::Incoming(at, frame)) => {
                    if at.elapsed() > Duration::from_secs(2) {
                        return -1;
                    }
                    self.last_seen = at;
                    match frame {
                        Frame::Ping => continue,
                        Frame::Layout(edge) => return 0xa0000 | edge as i32,
                        Frame::Start { edge, y }
                            if self.receiving.is_none() && !self.discard_until_stop =>
                        {
                            // Simultaneous crossings cancel on both ends. Neither side
                            // injects input back into the other side's capture window.
                            if self.sending.is_some() {
                                self.discard_until_stop = true;
                                return 0x70000 | y as i32;
                            }
                            let devices = Inputs::from_index(edge >> 2);
                            self.receiving = Some(devices);
                            let base = if edge & 2 == 0 { 0x20000 } else { 0x80000 };
                            return base
                                | ((devices as i32) << 20)
                                | ((edge as i32 & 1) << 16)
                                | y as i32;
                        }
                        Frame::Return(y) => {
                            if self.sending.is_some() {
                                return 0x70000 | y as i32;
                            }
                        }
                        Frame::Stop if self.discard_until_stop => {
                            self.discard_until_stop = false;
                        }
                        _ if self.discard_until_stop => continue,
                        Frame::Move { dx, dy } if self.receiving.is_some_and(Inputs::mouse) => {
                            return 0x10000000 | (dx as i32 & 4095) << 12 | (dy as i32 & 4095)
                        }
                        Frame::Button { button, down }
                            if self.receiving.is_some_and(Inputs::mouse) =>
                        {
                            return 0x50000 | button as i32 | (down as i32) << 8
                        }
                        Frame::Wheel(delta) if self.receiving.is_some_and(Inputs::mouse) => {
                            return 0x60000 | delta as u16 as i32
                        }
                        Frame::Stop if self.receiving.is_some() => {
                            self.receiving = None;
                            return 3;
                        }
                        Frame::Key {
                            scan,
                            extended,
                            down,
                        } if self.receiving.is_some_and(Inputs::keys) => {
                            return KEY | scan as i32 | (extended as i32) << 8 | (down as i32) << 9;
                        }
                        _ => return -1,
                    }
                }
                Err(TryRecvError::Empty) => {
                    let limit = Duration::from_secs(if s.paired {
                        2
                    } else if self.confirming {
                        95
                    } else {
                        10
                    });
                    return if s.socket.is_some() && self.last_seen.elapsed() > limit {
                        -1
                    } else {
                        0
                    };
                }
                Ok(Event::Failed(_)) | Err(TryRecvError::Disconnected) => return -1,
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn sb_poll() -> i32 {
    if LINK.with_borrow(|s| s.as_ref().is_some_and(|l| !l.session.paired)) {
        DISCOVERY.with_borrow_mut(|d| {
            d.tick();
        });
    }
    LINK.with_borrow_mut(|slot| {
        let result = slot.as_mut().map_or(0, Link::poll);
        if result < 0 {
            DISCOVERY.with_borrow_mut(Discovery::stop);
            *slot = None;
        }
        result
    })
}

#[no_mangle]
pub extern "C" fn sb_send(event: i32) -> i32 {
    LINK.with_borrow_mut(|slot| {
        let Some(link) = slot else { return 0 };
        if !link.session.paired {
            return 0;
        }
        if link.receiving.is_some() {
            return (event >> 16 == 7 && link.session.send(Frame::Return(event as u16))) as i32;
        }
        let mut next = link.sending;
        let frame = match event {
            n if next.is_none()
                && !link.discard_until_stop
                && (0..=2).contains(&(n >> 20))
                && matches!((n >> 17) & 7, 1 | 4) =>
            {
                let inputs = Inputs::from_index((n >> 20) as u8);
                let edge = (((n >> 16) & 1) | if n & 0x80000 != 0 { 2 } else { 0 }) as u8;
                next = Some(inputs);
                Frame::start(edge, n as u16, inputs)
            }
            n if next.is_some_and(Inputs::mouse) && n >> 24 == 16 => Frame::Move {
                dx: (n << 8 >> 20) as i16,
                dy: (n << 20 >> 20) as i16,
            },
            n if next.is_some_and(Inputs::mouse) && n >> 16 == 5 && n & 255 < 3 => Frame::Button {
                button: n as u8,
                down: n & 256 != 0,
            },
            n if next.is_some_and(Inputs::mouse) && n >> 16 == 6 => Frame::Wheel(n as i16),
            3 if next.is_some() => {
                next = None;
                Frame::Stop
            }
            n if next.is_some_and(Inputs::keys) && n & !0x37f == KEY && n & 127 != 0 => {
                Frame::Key {
                    scan: (n & 127) as u8,
                    extended: n & 256 != 0,
                    down: n & 512 != 0,
                }
            }
            _ => return 0,
        };
        if !link.session.send(frame) {
            *slot = None;
            return 0;
        }
        link.sending = next;
        1
    })
}

#[no_mangle]
pub extern "C" fn sb_end() {
    DISCOVERY.with_borrow_mut(Discovery::stop);
    LINK.set(None);
}
