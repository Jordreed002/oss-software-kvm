use std::cell::RefCell;
use std::rc::Rc;

use super::*;

const PIPE_CAPACITY: usize = 1024;
const OBSERVATION_CAPACITY: usize = 8192;

struct Pipe {
    bytes: VecDeque<u8>,
    writer_closed: bool,
    reader_closed: bool,
    observation: Option<VecDeque<u8>>,
}

impl Pipe {
    fn new() -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(Self {
            bytes: VecDeque::with_capacity(PIPE_CAPACITY),
            writer_closed: false,
            reader_closed: false,
            observation: None,
        }))
    }

    fn append(&mut self, bytes: &[u8]) {
        self.bytes.extend(bytes);
        if let Some(observed) = &mut self.observation {
            assert!(
                observed.len() + bytes.len() <= OBSERVATION_CAPACITY,
                "wire observation overflowed"
            );
            observed.extend(bytes);
        }
    }
}

pub(super) struct WireObservation {
    pipe: Rc<RefCell<Pipe>>,
    decoder: FrameDecoder,
}

impl WireObservation {
    pub(super) fn frames(&mut self) -> Vec<FrameV1> {
        let mut pipe = self.pipe.borrow_mut();
        let bytes = pipe.observation.as_mut().expect("wire observation missing");
        let mut frames = Vec::new();
        while !bytes.is_empty() {
            let spare = self.decoder.spare();
            let count = spare.len().min(bytes.len());
            for (slot, byte) in spare.iter_mut().zip(bytes.drain(..count)) {
                *slot = byte;
            }
            let frame = self
                .decoder
                .advance(count)
                .unwrap_or_else(|_| panic!("wire observation failed to decode"));
            if let Some(frame) = frame {
                frames.push(frame);
            }
        }
        frames
    }
}

pub(super) struct MemoryStream {
    incoming: Rc<RefCell<Pipe>>,
    outgoing: Rc<RefCell<Pipe>>,
    pub(super) read_override: Option<Poll<Result<usize, ()>>>,
    pub(super) write_pending: bool,
    pub(super) flush: Poll<Result<(), ()>>,
    pub(super) hidden_write: usize,
    pub(super) write_limit: usize,
    pub(super) drop_probe: Option<Box<dyn FnOnce()>>,
}

impl MemoryStream {
    pub(super) fn pair() -> (Self, Self) {
        let to_source = Pipe::new();
        let to_receiver = Pipe::new();
        (
            Self::new(Rc::clone(&to_source), Rc::clone(&to_receiver)),
            Self::new(to_receiver, to_source),
        )
    }

    fn new(incoming: Rc<RefCell<Pipe>>, outgoing: Rc<RefCell<Pipe>>) -> Self {
        Self {
            incoming,
            outgoing,
            read_override: None,
            write_pending: false,
            flush: Poll::Ready(Ok(())),
            hidden_write: 0,
            write_limit: PIPE_CAPACITY,
            drop_probe: None,
        }
    }

    pub(super) fn inject(&self, bytes: &[u8]) {
        let mut input = self.incoming.borrow_mut();
        assert!(input.bytes.len() + bytes.len() <= PIPE_CAPACITY);
        input.append(bytes);
    }

    pub(super) fn observe_incoming(&self, sender: Role) -> WireObservation {
        let mut pipe = self.incoming.borrow_mut();
        assert!(
            pipe.bytes.is_empty() && pipe.observation.is_none(),
            "wire observation must start on an empty stream"
        );
        pipe.observation = Some(VecDeque::with_capacity(OBSERVATION_CAPACITY));
        WireObservation {
            pipe: Rc::clone(&self.incoming),
            decoder: FrameDecoder::new(sender),
        }
    }

    pub(super) fn inject_frame(&self, frame: FrameV1, sender: Role) {
        self.inject(frame.encode(sender).bytes());
    }

    pub(super) fn incoming_len(&self) -> usize {
        self.incoming.borrow().bytes.len()
    }

    pub(super) fn peer_half_closes(&self) {
        self.incoming.borrow_mut().writer_closed = true;
    }
}

impl ByteStream for MemoryStream {
    fn read(&mut self, bytes: &mut [u8]) -> Poll<Result<usize, ()>> {
        if let Some(outcome) = self.read_override {
            return outcome;
        }
        let mut pipe = self.incoming.borrow_mut();
        let count = bytes.len().min(pipe.bytes.len());
        if count == 0 && !pipe.writer_closed {
            return Poll::Pending;
        }
        for (output, byte) in bytes.iter_mut().zip(pipe.bytes.drain(..count)) {
            *output = byte;
        }
        Poll::Ready(Ok(count))
    }

    fn write(&mut self, bytes: &[u8]) -> Poll<Result<usize, ()>> {
        let mut pipe = self.outgoing.borrow_mut();
        if pipe.reader_closed {
            return Poll::Ready(Err(()));
        }
        let available = PIPE_CAPACITY - pipe.bytes.len();
        if self.write_pending {
            let count = available
                .min(bytes.len())
                .min(core::mem::take(&mut self.hidden_write));
            pipe.append(&bytes[..count]);
            return Poll::Pending;
        }
        let count = available.min(bytes.len()).min(self.write_limit);
        if count == 0 {
            return Poll::Pending;
        }
        pipe.append(&bytes[..count]);
        Poll::Ready(Ok(count))
    }

    fn flush(&mut self) -> Poll<Result<(), ()>> {
        if self.outgoing.borrow().reader_closed {
            Poll::Ready(Err(()))
        } else {
            self.flush
        }
    }
}

impl Drop for MemoryStream {
    fn drop(&mut self) {
        if let Some(probe) = self.drop_probe.take() {
            probe();
        }
        self.incoming.borrow_mut().reader_closed = true;
        self.outgoing.borrow_mut().writer_closed = true;
    }
}

/// Fixture only. The byte mixing gives distinguishable test values and
/// has no cryptographic properties.
pub(super) struct ScriptedSecrets {
    connection: u8,
    next_nonce: u128,
    pub(super) fail_export: bool,
    pub(super) swap_proofs: bool,
}

impl ScriptedSecrets {
    pub(super) const fn new(connection: u8, next_nonce: u128) -> Self {
        Self {
            connection,
            next_nonce,
            fail_export: false,
            swap_proofs: false,
        }
    }
}

impl FixtureSecrets for ScriptedSecrets {
    fn nonce(&mut self) -> Result<Nonce, ()> {
        let nonce = self.next_nonce.to_be_bytes();
        self.next_nonce = self.next_nonce.checked_add(1).ok_or(())?;
        Ok(nonce)
    }

    fn export(&mut self, label: &[u8], context: &[u8; 99]) -> Result<Proof, ()> {
        if self.fail_export {
            return Err(());
        }
        let discriminator = match label {
            LINK_LABEL => 0x10,
            READY_LABEL if !self.swap_proofs => 0x20,
            READY_LABEL => 0x40,
            START_LABEL if !self.swap_proofs => 0x40,
            START_LABEL => 0x20,
            _ => return Err(()),
        };
        let mut proof = [self.connection ^ discriminator; 32];
        for (index, byte) in context.iter().enumerate() {
            let value = &mut proof[index % 32];
            *value = value.rotate_left(1).wrapping_add(*byte);
        }
        Ok(proof)
    }
}
