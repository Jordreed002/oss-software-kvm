//! Local layout snapshots. A preset has no shared version or author.

use crate::core::proto::{Display, Doc, Placement};
use std::{collections::BTreeMap, fmt::Write, str::SplitWhitespace};

pub const MAX_LAYOUT_PRESETS: usize = 16;
pub const MAX_LAYOUT_NAME: usize = 40;

pub fn valid_layout_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_LAYOUT_NAME * 4
        && name == name.trim()
        && name.chars().count() <= MAX_LAYOUT_NAME
        && !name
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

pub(crate) type Presets = BTreeMap<(u64, u64), BTreeMap<String, SavedLayout>>;

#[derive(Debug, Clone)]
pub(crate) struct SavedLayout {
    pub placements: [Placement; 2],
    pub displays: [Vec<Display>; 2],
}

/// Use the protocol's display bounds.
pub(crate) fn valid_group(displays: &[Display]) -> bool {
    (1..=32).contains(&displays.len())
        && displays.iter().all(|d| {
            (1..=65536).contains(&d.w)
                && (1..=65536).contains(&d.h)
                && d.x.unsigned_abs() <= 1 << 24
                && d.y.unsigned_abs() <= 1 << 24
        })
}

/// Monitor enumeration order can change without changing either desktop.
pub(crate) fn group(displays: &[Display]) -> Option<Vec<Display>> {
    if !valid_group(displays) {
        return None;
    }
    let mut sorted = displays.to_vec();
    sorted.sort_unstable_by_key(|d| (d.x, d.y, d.w, d.h, d.primary));
    Some(sorted)
}

fn valid_placement(p: &Placement) -> bool {
    (0.05..=20.0).contains(&p.scale) && p.x.abs() <= 1e9 && p.y.abs() <= 1e9
}

impl SavedLayout {
    pub(crate) fn capture(
        doc: &Doc,
        local: u64,
        peer: u64,
        displays: [Vec<Display>; 2],
    ) -> Option<Self> {
        let placements = [*doc.placement(local)?, *doc.placement(peer)?];
        (local != peer && placements.iter().all(valid_placement)).then_some(Self {
            placements,
            displays,
        })
    }
}

fn read_group(fields: &mut SplitWhitespace<'_>) -> Option<(Placement, Vec<Display>)> {
    let p = Placement {
        machine: fields.next()?.parse().ok()?,
        scale: fields.next()?.parse().ok()?,
        x: fields.next()?.parse().ok()?,
        y: fields.next()?.parse().ok()?,
    };
    let count = fields.next()?.parse::<usize>().ok()?;
    if !valid_placement(&p) || !(1..=32).contains(&count) {
        return None;
    }
    let mut displays = Vec::with_capacity(count);
    for _ in 0..count {
        displays.push(Display {
            x: fields.next()?.parse().ok()?,
            y: fields.next()?.parse().ok()?,
            w: fields.next()?.parse().ok()?,
            h: fields.next()?.parse().ok()?,
            primary: fields.next()?.parse().ok()?,
        });
    }
    Some((p, group(&displays)?))
}

pub(super) fn read(presets: &mut Presets, value: &str) {
    if value.len() > 4096 {
        return;
    }
    let Some((name, data)) = value.split_once('\t') else {
        return;
    };
    let mut fields = data.split_whitespace();
    let Some((local, local_displays)) = read_group(&mut fields) else {
        return;
    };
    let Some((peer, peer_displays)) = read_group(&mut fields) else {
        return;
    };
    let pair = (local.machine, peer.machine);
    if fields.next().is_some() || !valid_layout_name(name) || pair.0 == pair.1 {
        return;
    }
    if presets.len() >= 16 && !presets.contains_key(&pair) {
        return;
    }
    let entries = presets.entry(pair).or_default();
    if entries.len() < MAX_LAYOUT_PRESETS {
        entries.entry(name.to_owned()).or_insert(SavedLayout {
            placements: [local, peer],
            displays: [local_displays, peer_displays],
        });
    }
}

pub(super) fn write(presets: &Presets, text: &mut String) {
    for entries in presets.values() {
        for (name, saved) in entries {
            // Names cannot contain the tab delimiter or start another line.
            write!(text, "preset {name}\t").unwrap();
            for (p, displays) in saved.placements.iter().zip(&saved.displays) {
                write!(
                    text,
                    " {} {} {} {} {}",
                    p.machine,
                    p.scale,
                    p.x,
                    p.y,
                    displays.len()
                )
                .unwrap();
                for d in displays {
                    write!(text, " {} {} {} {} {}", d.x, d.y, d.w, d.h, d.primary).unwrap();
                }
            }
            text.push('\n');
        }
    }
}
