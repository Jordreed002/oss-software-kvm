//! Sharing permissions are negotiated after authentication, and can change
//! while connected. Disabling a capability also revokes pending clipboard work.
use super::*;

fn clipboard_for(local: ClipboardMode, peer: u32) -> ClipboardMode {
    if local == ClipboardMode::Off
        || peer & FEATURE_CLIPBOARD == 0
        || peer & FEATURE_PREFERENCES == 0
    {
        ClipboardMode::Off
    } else if local == ClipboardMode::TextAndImages && peer & FEATURE_IMAGES != 0 {
        ClipboardMode::TextAndImages
    } else {
        ClipboardMode::Text
    }
}

impl Engine {
    pub(super) fn features(&self) -> u32 {
        let mut bits = FEATURE_PREFERENCES | FEATURE_DIAGNOSTICS;
        if self.snapshot.lock_supported && self.snapshot.permitted {
            bits |= FEATURE_LOCK;
            if self.settings.lock_together {
                bits |= FEATURE_LOCK_ENABLED;
            }
        }
        if self.screen_locked {
            bits |= FEATURE_LOCKED;
        }
        // Advertise the preference independently of either screen's lock.
        // Effective transfer permission is revoked on lock at both ends.
        bits |= match self.settings.clipboard {
            ClipboardMode::Off => 0,
            ClipboardMode::Text => FEATURE_CLIPBOARD,
            ClipboardMode::TextAndImages => FEATURE_CLIPBOARD | FEATURE_IMAGES,
        };
        bits
    }

    pub(super) fn preferences_changed(&mut self) {
        self.save();
        self.dirty = true;
        if self.paired() {
            if let Err(reason) = self.send(Message::Features(self.features())) {
                self.disconnect(reason, Tone::Danger);
            }
        }
    }

    pub(super) fn peer_preferences(&mut self, bits: u32) -> Result<(), &'static str> {
        let was_locked = self.snapshot.peer_locked;
        let change = self.peer_features ^ bits;
        self.peer_features = bits;
        self.snapshot.peer_locked = bits & FEATURE_LOCKED != 0;
        self.snapshot.peer_lock_supported =
            bits & FEATURE_LOCK != 0 && bits & FEATURE_PREFERENCES != 0;
        self.snapshot.peer_lock_enabled =
            self.snapshot.peer_lock_supported && bits & FEATURE_LOCK_ENABLED != 0;
        self.update_sharing(
            change & (FEATURE_CLIPBOARD | FEATURE_IMAGES | FEATURE_PREFERENCES) != 0,
        );
        if was_locked != self.snapshot.peer_locked {
            if self.snapshot.peer_locked {
                self.stop_handoff()?;
            }
            self.armed = false;
            self.edge = EdgeGuard::default();
            self.ready_status();
        }
        self.dirty = true;
        Ok(())
    }

    pub(super) fn blocked_by_lock(&self) -> bool {
        self.screen_locked || self.locked_by_peer.is_some() || self.snapshot.peer_locked
    }

    fn locks_together(&self) -> bool {
        self.settings.lock_together
            && self.snapshot.lock_supported
            && self.snapshot.permitted
            && self.snapshot.peer_lock_enabled
            && self.paired()
    }

    /// Do not trust a possibly stale reading from just before an unlock. A
    /// failed network write must never prevent local release or an agreed lock.
    pub(super) fn lock_requested(&mut self) -> Result<(), &'static str> {
        if !self.locks_together() {
            return Ok(());
        }
        match self.platform.locked() {
            Some(true) => return self.poll_lock(),
            None => {
                self.snapshot.lock_supported = false;
                self.status("Couldn’t verify the local lock state.", Tone::Attention);
                self.send(Message::LockFailed)?;
                return self.send(Message::Features(self.features()));
            }
            Some(false) => (),
        }
        if self.locked_by_peer.is_some() {
            return Ok(());
        }
        self.screen_locked = false;
        self.locked_by_peer = Some(Instant::now());
        self.update_sharing(false);
        let stopped = self.stop_handoff();
        if !self.platform.lock_screen() {
            self.locked_by_peer = None;
            self.update_sharing(false);
            self.status(
                "The operating system couldn’t lock this computer.",
                Tone::Attention,
            );
            self.send(Message::LockFailed)?;
        } else {
            self.ready_status();
        }
        stopped
    }

    pub(super) fn poll_lock(&mut self) -> Result<(), &'static str> {
        let old_features = self.features();
        let reading = self.platform.locked();
        let locked = reading.unwrap_or(self.screen_locked);
        let was = std::mem::replace(&mut self.screen_locked, locked);
        let mut failed = false;
        if locked && !was {
            // Consume exactly one expected transition. A rapid subsequent
            // unlock and manual lock must still reach the other computer.
            let echo = self.locked_by_peer.take().is_some();
            let notification = if !echo && self.locks_together() {
                self.send(Message::Lock)
            } else {
                Ok(())
            };
            self.update_sharing(false);
            self.armed = false;
            self.edge = EdgeGuard::default();
            let stopped = self.stop_handoff();
            notification?;
            stopped?;
        } else if !locked
            && self
                .locked_by_peer
                .is_some_and(|t| t.elapsed() > LOCK_TIMEOUT)
        {
            self.locked_by_peer = None;
            failed = true;
            if self.paired() {
                self.send(Message::LockFailed)?;
            }
            self.status(
                "The operating system did not confirm the lock.",
                Tone::Attention,
            );
        }
        let changed = self.snapshot.lock_supported != reading.is_some();
        self.snapshot.lock_supported = reading.is_some();
        if changed || locked != was || failed {
            self.dirty = true;
            self.update_sharing(false);
            if self.paired() {
                if self.features() != old_features {
                    self.send(Message::Features(self.features()))?;
                }
                if !failed && matches!(self.handoff, Handoff::None) {
                    self.ready_status();
                }
            }
        }
        Ok(())
    }

    pub(super) fn update_sharing(&mut self, force: bool) {
        let next = if self.paired() && !self.blocked_by_lock() {
            clipboard_for(self.settings.clipboard, self.peer_features)
        } else {
            ClipboardMode::Off
        };
        if force || self.snapshot.sharing != next {
            if let Some(s) = &self.session {
                s.set_clipboard(next);
            }
            self.snapshot.sharing = next;
            self.dirty = true;
        }
    }

    pub(super) fn clipboard_notice(&mut self, reason: &'static str) {
        if self.snapshot.sharing != ClipboardMode::Off {
            self.snapshot.clipboard_notice = Some(reason);
            self.dirty = true;
        }
    }

    pub(super) fn offer_clipboard(&self) {
        if !self.blocked_by_lock() && self.snapshot.sharing != ClipboardMode::Off {
            if let Some(s) = &self.session {
                self.clipboard.offer(s);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_uses_the_more_private_preference() {
        let enabled = FEATURE_PREFERENCES | FEATURE_CLIPBOARD;
        let images = enabled | FEATURE_IMAGES;
        assert_eq!(
            clipboard_for(ClipboardMode::TextAndImages, enabled),
            ClipboardMode::Text
        );
        assert_eq!(
            clipboard_for(ClipboardMode::Text, images),
            ClipboardMode::Text
        );
        assert_eq!(
            clipboard_for(ClipboardMode::TextAndImages, images),
            ClipboardMode::TextAndImages
        );
        assert_eq!(
            clipboard_for(ClipboardMode::Off, images),
            ClipboardMode::Off
        );
        assert_eq!(
            clipboard_for(ClipboardMode::Text, FEATURE_PREFERENCES),
            ClipboardMode::Off
        );
        assert_eq!(
            clipboard_for(ClipboardMode::Text, FEATURE_CLIPBOARD),
            ClipboardMode::Off
        );
        assert_eq!(clipboard_for(ClipboardMode::Text, 1), ClipboardMode::Off);
        assert_eq!((FEATURE_CLIPBOARD | FEATURE_LOCK | images) & 3, 0);
    }
}
