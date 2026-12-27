//! The picker is local. Only Apply enters the normal shared layout path.

use super::*;
use crate::core::settings::presets::{group, valid_group, SavedLayout};

#[derive(Debug, Clone)]
pub struct InterruptedLayout {
    pub draft: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LayoutPreset {
    pub name: String,
    /// Repaired for the live displays, without changing the saved placements.
    pub doc: Doc,
    pub matches: bool,
}

impl LayoutPreset {
    /// The shared coordinate origin and placement order may differ even
    /// when the two machines have the same relative position and scales.
    pub fn is_current(&self, current: &Doc) -> bool {
        let [a, b] = self.doc.placements.as_slice() else {
            return false;
        };
        let (Some(x), Some(y)) = (current.placement(a.machine), current.placement(b.machine))
        else {
            return false;
        };
        a.scale == x.scale
            && b.scale == y.scale
            && ((b.x - a.x) - (y.x - x.x)).abs() < 0.001
            && ((b.y - a.y) - (y.y - x.y)).abs() < 0.001
    }
}

pub(super) fn displays_differ(current: &[Display], next: &[Display]) -> bool {
    current != next && group(next).is_none_or(|new| Some(new) != group(current))
}

impl Engine {
    /// Invalidate even between commands drained in the same engine tick.
    pub(super) fn invalidate_layouts(&mut self) {
        self.snapshot.layout_epoch = self.snapshot.layout_epoch.wrapping_add(1);
        self.dirty = true;
    }

    pub(super) fn layout_displays_changed(&mut self) {
        self.displays_settle_at = Some(Instant::now() + DISPLAY_POLL);
        self.refresh_presets();
    }

    fn display_groups(&self) -> Option<[Vec<Display>; 2]> {
        Some([
            group(&self.local.displays)?,
            group(&self.peer.as_ref()?.displays)?,
        ])
    }

    /// Repair can involve snapping all monitors against each other. Cache the
    /// previews until a group or saved preset changes, even while resizing.
    fn refresh_presets(&mut self) {
        self.invalidate_layouts();
        self.snapshot.layout_presets.clear();
        let (Some(peer), Some(groups)) = (&self.peer, self.display_groups()) else {
            return;
        };
        let Some(saved) = self.settings.presets.get(&(self.local.id, peer.id)) else {
            return;
        };
        for (name, preset) in saved {
            let mut doc = Doc {
                placements: preset.placements.to_vec(),
                version: 0,
                author: self.local.id,
            };
            arrangement::repair(&mut doc, &self.local, peer);
            self.snapshot.layout_presets.push(LayoutPreset {
                name: name.clone(),
                doc,
                matches: preset.displays == groups,
            });
        }
    }

    pub(super) fn layouts_available(&self) -> bool {
        self.paired()
            && matches!(self.handoff, Handoff::None)
            && self.collision.is_none()
            && !self.blocked_by_lock()
            && self.doc.is_some()
            && valid_group(&self.local.displays)
            && self
                .peer
                .as_ref()
                .is_some_and(|peer| peer.id != self.local.id && valid_group(&peer.displays))
    }

    pub(super) fn publish_layouts(&mut self) {
        if self.peer.is_none() {
            self.snapshot.layout_presets.clear();
        }
        self.snapshot.layouts_available = self.layouts_available();
        self.snapshot.suggested_layout = None;
        if !self.snapshot.layouts_available || self.displays_settle_at.is_some() || self.dragging {
            return;
        }
        let mut matches = self.snapshot.layout_presets.iter().filter(|p| p.matches);
        if let (Some(preset), None, Some(current)) = (matches.next(), matches.next(), &self.doc) {
            if !preset.is_current(current) {
                self.snapshot.suggested_layout = Some(preset.name.clone());
            }
        }
    }

    pub(super) fn interrupt_layout(&mut self, draft: Option<String>) {
        if self.paired() && self.peer.is_some() {
            self.snapshot.interrupted_layout = Some(InterruptedLayout { draft });
            self.dirty = true;
        }
    }

    fn preset_pair(&mut self, name: &str, epoch: u64) -> Option<(u64, u64)> {
        if epoch != self.snapshot.layout_epoch
            || !valid_layout_name(name)
            || !self.layouts_available()
        {
            return None;
        }
        // A dock can be unplugged after the preview but before the next poll.
        let displays = self.platform.displays();
        if displays_differ(&self.local.displays, &displays) {
            self.next_display_poll = Instant::now();
            self.invalidate_layouts();
            return None;
        }
        Some((self.local.id, self.peer.as_ref()?.id))
    }

    pub(super) fn save_layout(&mut self, name: String, epoch: u64, overwrite: bool) {
        let Some(pair) = self
            .preset_pair(&name, epoch)
            .filter(|_| self.settings.writable_config())
        else {
            return self.interrupt_layout(Some(name));
        };
        let (Some(doc), Some(groups)) = (&self.doc, self.display_groups()) else {
            return self.interrupt_layout(Some(name));
        };
        let Some(preset) = SavedLayout::capture(doc, pair.0, pair.1, groups) else {
            return self.interrupt_layout(Some(name));
        };
        let saved = self.settings.presets.entry(pair).or_default();
        let allowed = match saved.get(&name) {
            Some(old) => overwrite && old.displays == preset.displays,
            None => !overwrite && saved.len() < MAX_LAYOUT_PRESETS,
        };
        if !allowed {
            return self.interrupt_layout(Some(name));
        }
        saved.insert(name, preset);
        self.snapshot.interrupted_layout = None;
        self.refresh_presets();
        self.save();
    }

    pub(super) fn delete_layout(&mut self, name: String, epoch: u64) {
        let Some(pair) = self
            .preset_pair(&name, epoch)
            .filter(|_| self.settings.writable_config())
        else {
            return self.interrupt_layout(None);
        };
        if self
            .settings
            .presets
            .get_mut(&pair)
            .and_then(|saved| saved.remove(&name))
            .is_none()
        {
            return self.interrupt_layout(None);
        }
        self.snapshot.interrupted_layout = None;
        self.refresh_presets();
        self.save();
    }

    pub(super) fn apply_layout(&mut self, name: String, epoch: u64) {
        if self.preset_pair(&name, epoch).is_none() {
            return self.interrupt_layout(None);
        }
        let Some(preset) = self.snapshot.layout_presets.iter().find(|p| p.name == name) else {
            return self.interrupt_layout(None);
        };
        self.snapshot.interrupted_layout = None;
        if !self.doc.as_ref().is_some_and(|doc| preset.is_current(doc)) {
            self.replace_layout(preset.doc.clone(), true);
        }
    }
}
