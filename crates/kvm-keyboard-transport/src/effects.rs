//! Serialized fixture outcomes for the protocol owner. The worker endpoint
//! and its effect-entry checks are separate work under ADR 0024 step 2.

use std::sync::Arc;

use kvm_keyboard_route::{Epoch, Gate, HidKey, Published, Reservation, Timestamp, HELD_CAPACITY};

// Match the accepted worker's attempt budget in the fixture.
const RELEASE_ATTEMPTS: u8 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EffectToken(Epoch, u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ReleaseToken(Epoch, u64);

pub(crate) struct Event {
    pub(crate) seq: u64,
    pub(crate) published: Published,
}

struct InFlight {
    event: Event,
    cutoff: Timestamp,
    entered: bool,
}

struct Release {
    token: ReleaseToken,
    key: HidKey,
    _reservation: Reservation,
}

pub(crate) struct Effects {
    held: Vec<HidKey>,
    effect: Option<InFlight>,
    last_inserted: u64,
    cleanup: Cleanup,
}

enum Cleanup {
    AwaitBarrier,
    Releasing {
        gate: Arc<Gate>,
        epoch: Epoch,
        release: Option<Release>,
        sequence: u64,
        failed_attempts: u8,
    },
    Settled {
        confirmed: bool,
        // Keep a blocked release and its reservation reachable after timeout.
        release: Option<Release>,
    },
}

impl Effects {
    pub(crate) fn new(receiver: bool) -> Self {
        Self {
            held: Vec::with_capacity(if receiver { HELD_CAPACITY } else { 0 }),
            effect: None,
            last_inserted: 0,
            cleanup: Cleanup::AwaitBarrier,
        }
    }

    pub(crate) const fn busy(&self) -> bool {
        self.effect.is_some()
    }

    #[cfg(test)]
    pub(crate) fn held_count(&self) -> usize {
        self.held.len()
    }

    pub(crate) fn dispatch(&mut self, event: Event, cutoff: Timestamp) -> EffectToken {
        debug_assert!(!self.busy());
        let token = EffectToken(event.published.epoch(), event.seq);
        self.effect = Some(InFlight {
            event,
            cutoff,
            entered: false,
        });
        token
    }

    pub(crate) fn enter(&mut self, token: EffectToken, now: Timestamp) -> Result<bool, ()> {
        let Some(effect) = self.effect.as_mut().filter(|effect| {
            !effect.entered
                && token == EffectToken(effect.event.published.epoch(), effect.event.seq)
        }) else {
            return Ok(false);
        };
        let published = &effect.event.published;
        if !published.reservation().is_current() {
            self.effect = None;
            return Ok(false);
        }
        let known = self.held.contains(&published.key());
        if now >= effect.cutoff
            || (published.is_up() && !known)
            || (!known && self.held.len() == HELD_CAPACITY)
        {
            self.effect = None;
            return Err(());
        }
        if !published.is_up() && !known {
            // A failed Down may have partially taken effect.
            self.held.push(published.key());
        }
        effect.entered = true;
        Ok(true)
    }

    pub(crate) fn discard_unentered(&mut self) {
        if self.effect.as_ref().is_some_and(|effect| !effect.entered) {
            self.effect = None;
        }
    }

    // The same serialized step observes success, updates the held ledger
    // and advances the watermark before releasing the route reservation.
    pub(crate) fn complete(&mut self, token: EffectToken, inserted: bool) -> Option<bool> {
        if !self.effect.as_ref().is_some_and(|effect| {
            effect.entered && token == EffectToken(effect.event.published.epoch(), effect.event.seq)
        }) {
            return None;
        }
        let effect = self.effect.take()?;
        if inserted {
            if effect.event.published.is_up() {
                self.held.retain(|key| *key != effect.event.published.key());
            }
            if self.last_inserted.checked_add(1) == Some(effect.event.seq) {
                self.last_inserted = effect.event.seq;
            }
        }
        Some(inserted)
    }

    pub(crate) fn barrier(&mut self, route: &Gate, epoch: Epoch) -> Result<bool, ()> {
        if self.busy() || !route.is_drained(epoch) || !matches!(self.cleanup, Cleanup::AwaitBarrier)
        {
            return Ok(false);
        }
        let gate = Gate::new().map_err(|_| ())?;
        let epoch = gate.open().map_err(|_| ())?;
        self.cleanup = Cleanup::Releasing {
            gate,
            epoch,
            release: None,
            sequence: 0,
            failed_attempts: 0,
        };
        self.confirm_if_drained();
        Ok(true)
    }

    pub(crate) fn begin_release(&mut self) -> Result<Option<ReleaseToken>, ()> {
        let Cleanup::Releasing {
            gate,
            epoch,
            release,
            sequence,
            ..
        } = &mut self.cleanup
        else {
            return Ok(None);
        };
        // Match the accepted worker's oldest-held-first cleanup order.
        let Some(key) = self.held.first().copied().filter(|_| release.is_none()) else {
            return Ok(None);
        };
        *sequence = sequence.checked_add(1).ok_or(())?;
        let token = ReleaseToken(*epoch, *sequence);
        let reservation = gate.reserve(*epoch).map_err(|_| ())?;
        *release = Some(Release {
            token,
            key,
            _reservation: reservation,
        });
        Ok(Some(token))
    }

    pub(crate) fn complete_release(&mut self, token: ReleaseToken, released: bool) -> bool {
        match &mut self.cleanup {
            Cleanup::Releasing {
                release,
                failed_attempts,
                ..
            } => {
                let Some(current) = release.take_if(|current| current.token == token) else {
                    return false;
                };
                if released {
                    self.held.retain(|key| *key != current.key);
                    *failed_attempts = 0;
                } else {
                    *failed_attempts += 1;
                }
                let exhausted = *failed_attempts == RELEASE_ATTEMPTS;
                drop(current);
                if exhausted {
                    self.expire_cleanup();
                } else {
                    self.confirm_if_drained();
                }
                true
            }
            Cleanup::Settled { release, .. } => {
                // A tardy outcome can drop the retired reservation.
                release.take_if(|current| current.token == token);
                false
            }
            Cleanup::AwaitBarrier => false,
        }
    }

    fn confirm_if_drained(&mut self) {
        if !self.held.is_empty() {
            return;
        }
        if let Cleanup::Releasing { gate, epoch, .. } = &self.cleanup {
            if gate.close(*epoch).is_ok() && gate.is_drained(*epoch) {
                self.cleanup = Cleanup::Settled {
                    confirmed: true,
                    release: None,
                };
            }
        }
    }

    /// Returns whether a close barrier supplied the frozen watermark.
    pub(crate) fn expire_cleanup(&mut self) -> bool {
        match &mut self.cleanup {
            Cleanup::AwaitBarrier => false,
            Cleanup::Releasing {
                gate,
                epoch,
                release,
                ..
            } => {
                let _ = gate.fault(*epoch);
                self.cleanup = Cleanup::Settled {
                    confirmed: false,
                    release: release.take(),
                };
                true
            }
            Cleanup::Settled { .. } => true,
        }
    }

    pub(crate) fn distrust_time(&mut self) {
        if self.expire_cleanup() {
            if let Cleanup::Settled { confirmed, .. } = &mut self.cleanup {
                *confirmed = false;
            }
        }
    }

    pub(crate) const fn terminal(&self) -> Option<(u64, bool)> {
        if let Cleanup::Settled { confirmed, .. } = self.cleanup {
            Some((self.last_inserted, confirmed))
        } else {
            None
        }
    }
}
