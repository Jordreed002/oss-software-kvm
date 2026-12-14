use std::io;

/// The transport listener can initiate a handoff just like the connector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum Inputs {
    #[default]
    Both = 0,
    Keyboard = 1,
    Pointer = 2,
}

impl Inputs {
    pub fn from_index(index: u8) -> Self {
        match index {
            1 => Self::Keyboard,
            2 => Self::Pointer,
            _ => Self::Both,
        }
    }
    pub fn keys(self) -> bool {
        self != Self::Pointer
    }
    pub fn mouse(self) -> bool {
        self != Self::Keyboard
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame {
    Ping,
    Start {
        edge: u8,
        y: u16,
    },
    Return(u16),
    Layout(u8),
    Move {
        dx: i16,
        dy: i16,
    },
    Button {
        button: u8,
        down: bool,
    },
    Wheel(i16),
    Stop,
    Key {
        scan: u8,
        extended: bool,
        down: bool,
    },
}

impl Frame {
    // Two low bits select the entry side, the next two select the devices.
    pub fn start(edge: u8, y: u16, inputs: Inputs) -> Self {
        Self::Start {
            edge: (edge & 3) | (inputs as u8) << 2,
            y,
        }
    }

    /// Panics if a key scan is outside 1..=127.
    pub fn encode(self) -> [u8; 4] {
        match self {
            Self::Ping => [0, 0, 0, 0],
            Self::Start { edge, y } => [1, edge, (y >> 8) as u8, y as u8],
            Self::Layout(edge) => [8, edge, 0, 0],
            Self::Return(y) => [4, 0, (y >> 8) as u8, y as u8],
            Self::Move { dx, dy } => {
                let x = dx.clamp(-2048, 2047) as u16;
                let y = dy.clamp(-2048, 2047) as u16;
                [
                    5,
                    (x >> 4) as u8,
                    ((x << 4) as u8) | ((y >> 8) as u8 & 15),
                    y as u8,
                ]
            }
            Self::Button { button, down } => [6, button, down as u8, 0],
            Self::Wheel(delta) => [7, 0, (delta >> 8) as u8, delta as u8],
            Self::Stop => [2, 0, 0, 0],
            Self::Key {
                scan,
                extended,
                down,
            } => {
                assert!((1..=127).contains(&scan), "invalid key scan");
                [3, scan, extended as u8, down as u8]
            }
        }
    }

    pub fn decode(raw: [u8; 4]) -> io::Result<Self> {
        match raw {
            [0, 0, 0, 0] => Ok(Self::Ping),
            [8, edge @ 0..=3, 0, 0] => Ok(Self::Layout(edge)),
            [1, edge @ 0..=11, a, b] => Ok(Self::Start {
                edge,
                y: u16::from_be_bytes([a, b]),
            }),
            [4, 0, a, b] => Ok(Self::Return(u16::from_be_bytes([a, b]))),
            [5, a, b, c] => Ok(Self::Move {
                dx: i16::from_be_bytes([a, b]) >> 4,
                dy: (i16::from_be_bytes([b, c]) << 4) >> 4,
            }),
            [6, button @ 0..=2, down @ 0..=1, 0] => Ok(Self::Button {
                button,
                down: down == 1,
            }),
            [7, 0, a, b] => Ok(Self::Wheel(i16::from_be_bytes([a, b]))),
            [2, 0, 0, 0] => Ok(Self::Stop),
            [3, scan @ 1..=127, extended @ 0..=1, down @ 0..=1] => Ok(Self::Key {
                scan,
                extended: extended == 1,
                down: down == 1,
            }),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "invalid frame")),
        }
    }
}
