//! Canonical codec, write planner, outcome classifiers and recovery planner
//! for committed layout storage (ADR 0018, Stage 1).
//!
//! This crate is the pure half of ADR 0018: the durable write protocol
//! itself is pure data, so tests can enumerate every interruption point
//! against a model filesystem with two rename-durability profiles. It owns
//! one document — the committed layout record from ADR 0017, its revision,
//! the persisted reservation high-water mark and a store identity. Keyboard,
//! failsafe, clipboard, startup, network, peer, trust, identity and legacy
//! settings are out of scope, and there is no migration from legacy files.
//!
//! # What this crate is
//!
//! * [`codec`]: the `software-kvm-committed-layout` version 1 format — a
//!   bounded canonical ASCII grammar with exact IEEE-754 bit patterns,
//!   strict decoding in a fixed order, CRC-32, and one byte encoding per
//!   image.
//! * [`plan`]: the reserve-before-content write planner
//!   ([`reservation_image`], [`content_image`]) and the truthful outcome
//!   classifiers ([`classify_reserve`], [`classify_content`]).
//! * [`recovery`]: [`recover`] maps the observed files to fresh, restorable
//!   or blocked — never to guessed state.
//!
//! [`assess`] describes blocked observations for diagnostics (ADR 0021,
//! Stage A). Recovery remains the authority for the verdict. Assessment
//! grants no write authority and establishes no commit history.
//!
//! # What this crate never does
//!
//! It performs no I/O, spawns nothing, reads no clock, allocates nothing and
//! contains no `unsafe`. It never opens, creates, renames or deletes a file:
//! that is the Stage 2 std adapter (ADR 0018 §14), which is **forbidden
//! until Stage 1 is accepted** and lives in a separate crate. No method here
//! confirms readiness, identity, peers or durability: `Reserved` and
//! `Applied` are call-completed claims about documented calls and a
//! read-back, and power-loss durability is only ever recorded physical
//! evidence (ADR 0018 §16 B-D2).
//!
//! # Publication and reuse rules (integration obligations)
//!
//! A pending revision is internal until the reserve phase returns
//! [`ReserveOutcome::Reserved`]; no peer or durable external reference may
//! receive it earlier, and no type here enforces that. A revision prepared
//! but never successfully reserved is internal only and **may be reused**
//! after a crash. A revision that was successfully reserved is not reissued
//! for another layout — for process restarts that retain the OS-accepted
//! image, and for the `DirSynced` modeled crash profile. The weaker
//! `RenameMayRevert` power-loss profile (the Windows model) does not
//! preserve that guarantee: even a `Reserved` or `Applied` result can roll
//! back to the pre-reservation image, and externally visible revision reuse
//! on that profile cannot be prevented by this protocol alone (§16 B-D1).
//! Production acceptance stays blocked on B-D1/B-D2.
//!
//! # Example
//!
//! Build a first reservation's expected image, encode and decode it:
//!
//! ```
//! use kvm_layout_store::{
//!     decode, encode, max_encoded_len, reservation_image, StoreId,
//! };
//!
//! # fn main() {
//! let store = StoreId::new(0x0123).expect("nonzero store");
//! let revision = 1u64.try_into().expect("nonzero");
//! let image = reservation_image::<16, 64>(None, store, revision).expect("ahead");
//! assert_eq!(image.reserved(), 1);
//! assert!(image.committed().is_none());
//!
//! let mut buffer = [0u8; max_encoded_len::<16, 64>()];
//! let len = encode(&image, &mut buffer).expect("fits the bound");
//! let decoded = decode::<16, 64>(&buffer[..len]).expect("canonical");
//! assert_eq!(decoded.store().get(), 0x0123);
//! assert_eq!(decoded.reserved(), 1);
//! # }
//! ```

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod assess;
mod codec;
mod crc;
mod plan;
mod recovery;

pub use assess::{assess, Assessment, BlockedClass};
pub use codec::{
    decode, encode, max_encoded_len, DecodeError, EncodeError, StoreId, StoreImage, FORMAT_VERSION,
};
pub use plan::{
    classify_content, classify_reserve, content_image, reservation_image, PlanError,
    ReserveOutcome, Step,
};
pub use recovery::{recover, BlockReason, Observation, Recovery};

#[cfg(test)]
mod crash;
#[cfg(test)]
mod tests;
