//! Opt-in std file adapter for committed layout storage (ADR 0018, Stage 2).
//!
//! This crate binds the pure Stage 1 protocol ([`kvm_layout_store`]) to
//! exactly one std call per step, over exactly three owned names in one
//! caller-supplied existing directory: `committed-layout` (the primary, the
//! only authoritative content), `committed-layout.tmp` (staging, never
//! authoritative) and `committed-layout.lock` (a lock file that is opened,
//! locked and never deleted, because deleting lock files races with other
//! openers). Every public outcome comes from the accepted pure planners and
//! classifiers. The adapter additionally enforces one content attempt per
//! fresh successful reservation on that handle, preventing revision rewrites.
//!
//! # What this crate is
//!
//! * [`FsLayoutStore::open`] takes the directory, takes the single-writer
//!   lock through `File::try_lock` before reading anything, and classifies
//!   the directory through the accepted [`kvm_layout_store::recover`].
//! * [`FsLayoutStore::reserve`] and [`FsLayoutStore::write_content`] run the
//!   two-phase reserve-before-content protocol of ADR 0018 §6, classify the
//!   read-back truthfully, and fence themselves after `Indeterminate` or on a
//!   blocked store until [`FsLayoutStore::recover`] re-reads under the lock
//!   the instance still holds.
//! * [`FsLayoutStore::directory_sync`] reports the platform's directory-sync
//!   mapping: `Performed` on Unix, `NotAvailable` on Windows, where std
//!   cannot open a directory handle (ADR 0018 O8).
//!
//! # Caller directory requirements
//!
//! The directory and its three names must be trusted regular-file locations.
//! Symlinks are followed, and a FIFO can block despite the byte-count bound.
//! If a relative directory is supplied, the process must not change its current
//! directory during the store's lifetime. Unsupported network/synced/FUSE
//! filesystems are not detected. Production path policy remains out of scope.
//!
//! [`FsLayoutStore::inspect`] reads under the held lock for diagnostics
//! (ADR 0021, Stage A). It leaves the cached state and content grant intact.
//! Its metadata check covers names that remain stable through the read's
//! open. The trusted-directory requirements apply before inspection is
//! available.
//!
//! # What this crate never does
//!
//! It resolves no default, per-user, legacy or production path, creates no
//! directory, performs no legacy migration, stores no credentials, identity
//! or trust material, confirms no readiness, and contains no `unsafe`, no
//! external dependency, no feature and no caller in any binary or agent. A
//! blocked store is never reset, repaired or auto-deleted: future-version
//! and corrupt primaries are preserved byte for byte and block every write.
//!
//! # Truth levels (unchanged from Stage 1)
//!
//! `Reserved` and `Applied` are **call-completed** claims: every documented
//! step of the §6 sequence returned success on this platform and the
//! read-back matched the expected bytes exactly. The read-back reads through
//! the OS cache, so it proves what the OS returns now, not what the media
//! holds. **Power-loss acceptance** is only ever recorded physical evidence
//! (ADR 0018 §16 B-D2); on Windows the replace has no documented
//! write-through or directory flush (B-D1), and the Apple directory
//! `sync_all` (an `F_FULLFSYNC` on the directory descriptor) is unverified
//! until measured on a Mac runner (B-D3) — this crate performs it and claims
//! nothing about it.
//!
//! # Integration obligations recorded, not enforced
//!
//! A pending revision is **internal** until the reserve phase returns
//! [`kvm_layout_store::ReserveOutcome::Reserved`]; no peer, UI success result
//! or durable external reference may receive it earlier, and no type here
//! enforces that. Revisions are namespaced by the caller-supplied
//! [`kvm_layout_store::StoreId`]: a future consumer must pair
//! `(store, revision)`, and the adapter cannot detect reuse of a
//! caller-supplied identity. Within the supported **process-interruption**
//! model every revision whose content phase was issued is covered by the
//! persisted high-water mark; power loss under the weaker rename profile can
//! roll that back (§16 B-D1), and this crate makes no claim either way.
//!
//! # Unsupported environments
//!
//! Network, cloud-synced and FUSE directories are unsupported and not
//! detected (ADR 0018 §16 B-D6). Symlinks inside the caller-supplied
//! directory are neither resolved nor rejected: the directory itself is
//! trusted as given. On Unix the adapter creates its files with mode
//! `0o600`; on Windows they inherit the directory's ACL.
//!
//! # Example
//!
//! One commit through a caller-owned directory, then a reopen:
//!
//! ```
//! use kvm_committed_config::WriteReport;
//! use kvm_layout::{DisplayId, DisplayKey, HostId, Rect, StandardDraft};
//! use kvm_layout_store::{Recovery, ReserveOutcome, StoreId};
//! use kvm_layout_store_fs::FsLayoutStore;
//!
//! # fn main() -> std::io::Result<()> {
//! // A caller-supplied existing directory; this doctest owns and removes it.
//! let dir = std::env::temp_dir().join(format!(
//!     "kvm-layout-store-fs-doc-{}",
//!     std::process::id()
//! ));
//! std::fs::create_dir(&dir)?;
//! let run = (|| {
//!     let (mut store, recovery) =
//!         FsLayoutStore::<16, 64>::open(&dir).expect("fresh store opens");
//!     assert!(matches!(recovery, Recovery::Fresh { stale_temp: false }));
//!
//!     let store_id = StoreId::new(0x0042).expect("caller-supplied nonzero identity");
//!     let revision = 1u64.try_into().expect("nonzero");
//!     assert_eq!(
//!         store.reserve(revision, store_id),
//!         ReserveOutcome::Reserved
//!     );
//!
//!     let mut draft = StandardDraft::new();
//!     let west = DisplayKey::new(
//!         HostId::new(1).expect("nonzero host"),
//!         DisplayId::new(1).expect("nonzero display"),
//!     );
//!     draft
//!         .add_display(west, Rect::new(0.0, 0.0, 1920.0, 1080.0).expect("rect"))
//!         .expect("display");
//!     let layout = draft.build();
//!     assert_eq!(
//!         store.write_content(revision, None, &layout),
//!         WriteReport::Applied
//!     );
//!     drop(store);
//!
//!     let (_, recovery) = FsLayoutStore::<16, 64>::open(&dir).expect("reopen");
//!     assert!(matches!(recovery, Recovery::Restorable { .. }));
//!     Ok(())
//! })();
//! // The lock file is never deleted by the store; the owner of the
//! // directory removes the names it allowed the store to own.
//! std::fs::remove_file(dir.join("committed-layout"))?;
//! std::fs::remove_file(dir.join("committed-layout.lock"))?;
//! std::fs::remove_dir(&dir)?;
//! run
//! # }
//! ```

#![forbid(unsafe_code)]

mod store;

pub use store::{DirectorySync, FsLayoutStore, Inspection, OpenError};

#[cfg(test)]
mod tests;
