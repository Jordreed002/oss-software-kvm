use std::collections::VecDeque;
use std::task::Poll;

use kvm_keyboard_route::{Published, Timestamp};

use crate::codec::{Encoded, FrameV1, Role};

use super::{deadline, Fault, FRAME_BUDGET};

/// Pending can hide progress in the lower layer.
pub(super) trait ByteStream {
    fn read(&mut self, bytes: &mut [u8]) -> Poll<Result<usize, ()>>;
    fn write(&mut self, bytes: &[u8]) -> Poll<Result<usize, ()>>;
    fn flush(&mut self) -> Poll<Result<(), ()>>;
}

pub(super) const ORDINARY_SLOTS: usize = 6;
const STOP_SLOTS: usize = 2;

pub(super) struct Controls {
    urgent: VecDeque<FrameV1>,
    ordinary: VecDeque<FrameV1>,
}

impl Controls {
    pub(super) fn new() -> Self {
        Self {
            urgent: VecDeque::with_capacity(STOP_SLOTS),
            ordinary: VecDeque::with_capacity(ORDINARY_SLOTS),
        }
    }

    pub(super) fn push(&mut self, frame: FrameV1) -> Result<(), Fault> {
        let (queue, limit) = match frame {
            FrameV1::SourceStop(..) | FrameV1::ReceiverStop(..) | FrameV1::Terminal(..) => {
                (&mut self.urgent, STOP_SLOTS)
            }
            _ => (&mut self.ordinary, ORDINARY_SLOTS),
        };
        if queue.len() == limit {
            return Err(Fault::Queue);
        }
        queue.push_back(frame);
        Ok(())
    }

    pub(super) fn pop(&mut self) -> Option<FrameV1> {
        if let Some(frame) = self.urgent.pop_front() {
            return Some(frame);
        }
        if let Some(index) = self
            .ordinary
            .iter()
            .position(|frame| matches!(frame, FrameV1::Reply(..)))
        {
            return self.ordinary.remove(index);
        }
        self.ordinary.pop_front()
    }

    pub(super) fn clear(&mut self) {
        self.urgent.clear();
        self.ordinary.clear();
    }
}

pub(super) struct Write {
    pub(super) frame: FrameV1,
    pub(super) deadline: Timestamp,
    pub(super) polled: bool,
    bytes: Encoded,
    offset: usize,
    pub(super) publication: Option<Published>,
}

impl Write {
    pub(super) fn refresh(&mut self, frame: FrameV1, role: Role) -> bool {
        if frame == self.frame {
            return true;
        }
        if self.polled {
            // Safety is a snapshot at the first write poll. A complete
            // frame may already be visible remotely before local flush.
            // Preserve it while finishing that flush. An incomplete write
            // with uncertain progress still requires connection abort.
            return self.flushing();
        }
        self.frame = frame;
        self.bytes = frame.encode(role);
        true
    }

    pub(super) fn new(
        frame: FrameV1,
        role: Role,
        publication: Option<Published>,
        now: Timestamp,
        phase_end: Timestamp,
    ) -> Result<Self, Fault> {
        Ok(Self {
            frame,
            deadline: deadline(now, FRAME_BUDGET)?.min(phase_end),
            polled: false,
            bytes: frame.encode(role),
            offset: 0,
            publication,
        })
    }

    pub(super) fn flushing(&self) -> bool {
        self.offset == self.bytes.bytes().len()
    }

    pub(super) fn poll(&mut self, stream: &mut impl ByteStream) -> Poll<Result<(), ()>> {
        self.polled = true;
        if self.flushing() {
            return stream.flush();
        }
        let remaining = &self.bytes.bytes()[self.offset..];
        match stream.write(remaining) {
            Poll::Ready(Ok(count)) if (1..=remaining.len()).contains(&count) => {
                self.offset += count;
                Poll::Pending
            }
            Poll::Pending => Poll::Pending,
            Poll::Ready(_) => Poll::Ready(Err(())),
        }
    }
}
