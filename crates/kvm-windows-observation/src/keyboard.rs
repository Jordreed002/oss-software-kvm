use std::cell::Cell;
use std::mem;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use kvm_keyboard_route::{
    RawChord, WinScan, LLKHF_EXTENDED, LLKHF_INJECTED, LLKHF_LOWER_IL_INJECTED, LLKHF_UP,
};

use crate::lifecycle::Control;
use crate::{Counters, StopReason};

const F12: WinScan = WinScan::Plain(0x58);

#[derive(Clone, Copy)]
pub(crate) struct Input {
    pub(crate) scan: u32,
    pub(crate) vk: u32,
    pub(crate) flags: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct Arguments {
    pub(crate) code: i32,
    pub(crate) message: usize,
    pub(crate) address: isize,
}

impl Arguments {
    fn can_decode(self, alignment: usize) -> bool {
        self.code == 0 // HC_ACTION
            && matches!(self.message, 0x0100 | 0x0101 | 0x0104 | 0x0105)
            && self.address != 0
            && self.address.cast_unsigned().is_multiple_of(alignment)
    }
}

#[derive(Default)]
pub(crate) struct Tallies {
    eligible: AtomicU64,
    injected: AtomicU64,
    lower_integrity: AtomicU64,
    unidentified: AtomicU64,
    reentries: AtomicU64,
    emergency_chord: AtomicU64,
}

impl Tallies {
    pub(crate) fn snapshot(&self) -> Counters {
        Counters {
            eligible: self.eligible.load(Relaxed),
            injected: self.injected.load(Relaxed),
            lower_integrity: self.lower_integrity.load(Relaxed),
            unidentified: self.unidentified.load(Relaxed),
            reentries: self.reentries.load(Relaxed),
            emergency_chord: self.emergency_chord.load(Relaxed),
        }
    }

    #[cfg(test)]
    pub(crate) fn saturate_eligible(&self) {
        self.eligible.store(u64::MAX, Relaxed);
    }
}

fn increment(counter: &AtomicU64) {
    // H is the only writer. There is no callout between the load and store.
    counter.store(counter.load(Relaxed).saturating_add(1), Relaxed);
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum EntryState {
    #[default]
    Outside,
    Idle,
    Active,
}

#[derive(Default)]
pub(crate) struct Keyboard {
    chord: Cell<RawChord>,
    entered: Cell<EntryState>,
}

struct Entry<'a>(&'a Cell<EntryState>);

impl Drop for Entry<'_> {
    fn drop(&mut self) {
        self.0.set(EntryState::Outside);
    }
}

/// Contains Rust bookkeeping only. The panic payload can itself have a
/// panicking destructor, so a contained panic deliberately discards it.
pub(crate) fn guarded<T>(control: Option<&Control>, body: impl FnOnce() -> T) -> Option<T> {
    match panic::catch_unwind(AssertUnwindSafe(body)) {
        Ok(value) => Some(value),
        Err(payload) => {
            mem::forget(payload);
            if let Some(control) = control {
                control.stop(StopReason::Panic);
            }
            None
        }
    }
}

/// The downstream call has exactly one call site per path. It is outside the
/// catch, with the entry guard live and no chord borrow across it.
pub(crate) fn dispatch<R>(
    attached: Option<(&Keyboard, &Control, &Tallies)>,
    args: Arguments,
    alignment: usize,
    decode: impl FnOnce(isize) -> Input,
    chain: impl FnOnce(Arguments) -> R,
) -> R {
    if args.code < 0 {
        return chain(args);
    }
    let Some((keyboard, control, tallies)) = attached else {
        return chain(args);
    };
    let entered = keyboard.entered.get();
    let active = control.is_collecting();
    if entered != EntryState::Outside {
        if active || entered == EntryState::Active {
            increment(&tallies.reentries);
            control.stop(StopReason::Reentry);
        }
        return chain(args);
    }
    keyboard.entered.set(if active {
        EntryState::Active
    } else {
        EntryState::Idle
    });
    let _entry = Entry(&keyboard.entered);
    guarded(Some(control), || {
        if active && control.is_collecting() && args.can_decode(alignment) {
            keyboard.count(control, tallies, decode(args.address));
        }
    });
    chain(args)
}

impl Keyboard {
    fn count(&self, control: &Control, tallies: &Tallies, input: Input) {
        increment(&tallies.eligible);
        let lower = input.flags & LLKHF_LOWER_IL_INJECTED != 0;
        if lower || input.flags & LLKHF_INJECTED != 0 {
            increment(&tallies.injected);
            if lower {
                increment(&tallies.lower_integrity);
            }
            return;
        }

        let e0 = input.flags & LLKHF_EXTENDED != 0;
        let e1 = input.vk == 0x13 && input.scan == 0x45; // VK_PAUSE
        let Some(scan) = WinScan::from_raw_parts(input.scan, e0, e1) else {
            increment(&tallies.unidentified);
            return;
        };

        let mut chord = self.chord.get();
        let up = input.flags & LLKHF_UP != 0;
        let first_f12 = scan == F12 && !up && !chord.is_down(F12);
        chord.observe(scan, up);
        self.chord.set(chord);
        if first_f12 && chord.emergency_ready() {
            increment(&tallies.emergency_chord);
            control.stop(StopReason::EmergencyChord);
        }
    }
}

pub(crate) fn warm() {
    let control = Control::default();
    let tallies = Tallies::default();
    let keyboard = Keyboard::default();
    control.prepared();
    control.accept();
    let args = Arguments {
        code: 0,
        message: 0x100,
        address: 4,
    };
    dispatch(
        Some((&keyboard, &control, &tallies)),
        args,
        4,
        |_| Input {
            scan: 0x1d,
            vk: 0,
            flags: 0,
        },
        |_| (),
    );
    // Keep release builds from removing the fixture. Its state stays local.
    std::hint::black_box(tallies.snapshot());
}
