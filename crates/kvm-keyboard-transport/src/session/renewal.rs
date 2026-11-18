use kvm_keyboard_route::Timestamp;

use crate::codec::{Challenge, Nonce};

use super::{deadline, next, Fault, ACTIVE_CAP, CHALLENGE_INTERVAL, LEASE, REPLY_BUDGET};

#[derive(Clone, Copy)]
struct Pending {
    challenge: Challenge,
    extend_until: Timestamp,
    reply_by: Timestamp,
    written: bool,
    flushed: bool,
    reply_received: bool,
}

pub(super) struct Renewal {
    cap: Timestamp,
    lease: Timestamp,
    tick: Timestamp,
    last_local: u64,
    last_peer: u64,
    pending: Option<Pending>,
    peer_reply_pending: bool,
}

impl Renewal {
    pub(super) fn new(now: Timestamp) -> Result<Self, Fault> {
        Ok(Self {
            cap: deadline(now, ACTIVE_CAP)?,
            lease: deadline(now, LEASE)?,
            tick: deadline(now, CHALLENGE_INTERVAL)?,
            last_local: 0,
            last_peer: 0,
            pending: None,
            peer_reply_pending: false,
        })
    }

    pub(super) fn cutoff(&self) -> Timestamp {
        let lease_end = self.lease.min(self.cap);
        self.pending
            .map_or(lease_end, |pending| lease_end.min(pending.reply_by))
    }

    pub(super) fn tick_due(&mut self, now: Timestamp) -> Result<bool, Fault> {
        if now < self.tick {
            return Ok(false);
        }
        // Keep cadence after a forward jump without issuing catch-up challenges.
        let elapsed = now.as_nanos() - self.tick.as_nanos();
        self.tick = deadline(now, CHALLENGE_INTERVAL - elapsed % CHALLENGE_INTERVAL)?;
        Ok(self.pending.is_none())
    }

    pub(super) fn issue(&mut self, now: Timestamp, nonce: Nonce) -> Result<Challenge, Fault> {
        let seq = next(self.last_local)?;
        let challenge = Challenge { seq, nonce };
        self.pending = Some(Pending {
            challenge,
            extend_until: deadline(now, LEASE)?.min(self.cap),
            reply_by: deadline(now, REPLY_BUDGET)?,
            written: false,
            flushed: false,
            reply_received: false,
        });
        self.last_local = seq;
        Ok(challenge)
    }

    pub(super) fn reply(&mut self, now: Timestamp, reply: Challenge) -> Result<(), Fault> {
        if now >= self.cutoff() {
            return Err(Fault::Lease);
        }
        let pending = self
            .pending
            .as_mut()
            .filter(|pending| {
                pending.challenge == reply && pending.written && !pending.reply_received
            })
            .ok_or(Fault::Reply)?;
        pending.reply_received = true;
        if pending.flushed {
            self.lease = pending.extend_until;
            self.pending = None;
        }
        Ok(())
    }

    pub(super) fn written(&mut self, challenge: Challenge) -> Result<(), Fault> {
        let pending = self
            .pending
            .as_mut()
            .filter(|pending| pending.challenge == challenge)
            .ok_or(Fault::Reply)?;
        pending.written = true;
        Ok(())
    }

    pub(super) fn flushed(&mut self, challenge: Challenge) -> Result<(), Fault> {
        let pending = self
            .pending
            .as_mut()
            .filter(|pending| pending.challenge == challenge && pending.written)
            .ok_or(Fault::Reply)?;
        pending.flushed = true;
        if pending.reply_received {
            self.lease = pending.extend_until;
            self.pending = None;
        }
        Ok(())
    }

    pub(super) fn discard_reply(&mut self, reply: Challenge) -> Result<(), Fault> {
        self.pending
            .take_if(|pending| {
                pending.challenge == reply && pending.written && !pending.reply_received
            })
            .map(|_| ())
            .ok_or(Fault::Reply)
    }

    pub(super) fn challenge(&mut self, challenge: Challenge) -> Result<(), Fault> {
        if challenge.seq != next(self.last_peer)? {
            return Err(Fault::Sequence);
        }
        if self.peer_reply_pending {
            return Err(Fault::Reply);
        }
        self.last_peer = challenge.seq;
        self.peer_reply_pending = true;
        Ok(())
    }

    pub(super) fn reply_flushed(&mut self) {
        self.peer_reply_pending = false;
    }

    #[cfg(test)]
    pub(super) const fn lease(&self) -> Timestamp {
        self.lease
    }

    #[cfg(test)]
    pub(super) fn set_last_local(&mut self, seq: u64) {
        self.last_local = seq;
    }

    #[cfg(test)]
    pub(super) fn pending(&self) -> Option<Challenge> {
        self.pending.map(|pending| pending.challenge)
    }
}
