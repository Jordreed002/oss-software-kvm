//! The std file adapter behind [`FsLayoutStore`] (ADR 0018 §5-§8, §14).
//!
//! Each protocol step is exactly one std call: `CreateTemp` is
//! `OpenOptions` write + create + truncate (`0o600` on Unix), `WriteTemp` is
//! `write_all`, `SyncTemp` is `sync_all` followed by dropping the handle
//! before the replace, `ReplacePrimary` is `fs::rename`, and `SyncDirectory`
//! is `File::open(dir)?.sync_all()` on Unix and skipped on Windows, where
//! std cannot open a directory handle (O8). After the sequence, or after the
//! first step that fails, the primary is always read back through one
//! bounded read of `max_encoded_len + 1` bytes, and the accepted pure
//! classifiers decide the outcome. Errors carry `io::ErrorKind` only, with
//! no path and no bytes.

use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::num::NonZeroU64;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use kvm_committed_config::WriteReport;
use kvm_layout::Layout;
use kvm_layout_store::{
    assess, classify_content, classify_reserve, content_image, encode, max_encoded_len, recover,
    reservation_image, Assessment, Observation, PlanError, Recovery, ReserveOutcome, Step, StoreId,
    StoreImage,
};

/// The primary name: the only authoritative content (ADR 0018 §5).
const PRIMARY_NAME: &str = "committed-layout";

/// The staging name: never authoritative (ADR 0018 §5).
const TEMP_NAME: &str = "committed-layout.tmp";

/// The lock name: content unused, never deleted (ADR 0018 §5).
const LOCK_NAME: &str = "committed-layout.lock";

/// The platform's `SyncDirectory` mapping for this instance (ADR 0018 §14).
#[cfg(unix)]
const DIRECTORY_SYNC: DirectorySync = DirectorySync::Performed;

/// The platform's `SyncDirectory` mapping for this instance (ADR 0018 §14).
///
/// Only Unix and Windows are specified by the ADR; every other target
/// reports `NotAvailable` and skips the step rather than silently
/// strengthening or weakening the protocol.
#[cfg(not(unix))]
const DIRECTORY_SYNC: DirectorySync = DirectorySync::NotAvailable;

/// Whether this platform's step sequence performs the directory sync
/// (ADR 0018 §14).
///
/// `Performed` on Unix: the sequence ends with `File::open(dir)?.sync_all()`.
/// `NotAvailable` on Windows: std cannot open a directory handle there (O8),
/// the step is skipped, and the platform's weaker guarantee is recorded in
/// §16 B-D1. On Apple targets the directory `sync_all` is an `F_FULLFSYNC`
/// on the directory descriptor whose success is unverified until measured
/// (B-D3); this value claims only the mapping, never the durability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectorySync {
    /// The directory sync is performed after the replace.
    Performed,
    /// The directory sync does not exist on this platform and is skipped.
    NotAvailable,
}

/// Why [`FsLayoutStore::open`] refused (ADR 0018 §14).
///
/// Categories and `io::ErrorKind` only: no path and no bytes are carried.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenError {
    /// A cooperating writer holds the lock. Nothing was read or written.
    Busy,
    /// The lock could not be taken (`Unsupported` or any other lock
    /// failure). No store was opened.
    LockUnavailable,
    /// The lock file could not be opened; only the error kind is kept.
    Io(io::ErrorKind),
}

/// A diagnostic observation made under the store's held lock (ADR 0021).
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Inspection {
    /// The pure assessment of the observations made by inspection.
    Assessed(Assessment),
    /// A name selected for reading was non-regular, or its metadata check
    /// failed with an error other than `NotFound`.
    NonRegularName,
}

impl fmt::Debug for Inspection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Assessed(assessment) => f.debug_tuple("Assessed").field(assessment).finish(),
            Self::NonRegularName => f.write_str("NonRegularName"),
        }
    }
}

/// The adapter's write state (ADR 0018 §7-§8).
enum State {
    /// Writes may proceed against the last classified image.
    Ready,
    /// An `Indeterminate` outcome fenced this instance until
    /// [`FsLayoutStore::recover`] re-reads under the held lock.
    NeedsRecovery,
    /// Recovery classified the directory as blocked; every write is refused
    /// and the bytes are preserved as they are.
    Blocked,
}

/// The opt-in std file adapter over the three owned names of one
/// caller-supplied existing directory (ADR 0018 §5, §14).
///
/// The single-writer lock is taken before anything is read and held for the
/// instance's lifetime; it is released when the handle closes, so a crashed
/// process leaves no stale lock. The lock is advisory on Unix and excludes
/// only cooperating holders. No binary or agent depends on this crate.
pub struct FsLayoutStore<const DISPLAYS: usize, const LINKS: usize> {
    /// The locked lock-file handle, held for the instance's lifetime.
    _lock: File,
    /// The caller-supplied existing directory. Never created, never
    /// resolved, never printed.
    dir: PathBuf,
    /// The last classified primary image, if any.
    image: Option<StoreImage<DISPLAYS, LINKS>>,
    /// One content attempt authorized by a successful reserve on this handle.
    content_reservation: Option<NonZeroU64>,
    /// The write state.
    state: State,
    /// The platform directory-sync mapping (§14).
    directory_sync: DirectorySync,
}

impl<const DISPLAYS: usize, const LINKS: usize> FsLayoutStore<DISPLAYS, LINKS> {
    /// Opens the store in `dir`, taking the single-writer lock before
    /// reading anything, and classifies the directory through the accepted
    /// recovery planner (ADR 0018 §5, §8, §14).
    ///
    /// A blocked directory still opens: the recovery value carries the
    /// reason, the instance refuses every write, and nothing is reset,
    /// repaired or deleted.
    ///
    /// # Errors
    ///
    /// Returns [`OpenError::Busy`] when a cooperating writer holds the lock
    /// (nothing was read or written), [`OpenError::LockUnavailable`] when
    /// the lock cannot be taken for any other reason (no store is opened),
    /// and [`OpenError::Io`] with the `io::ErrorKind` of the lock-file open
    /// failure. No error carries a path or bytes.
    pub fn open(dir: &Path) -> Result<(Self, Recovery<DISPLAYS, LINKS>), OpenError> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        options.mode(0o600);
        let lock = options
            .open(dir.join(LOCK_NAME))
            .map_err(|error| OpenError::Io(error.kind()))?;
        match lock.try_lock() {
            Ok(()) => {}
            // A cooperating holder exists: nothing is read or written (§5).
            Err(TryLockError::WouldBlock) => return Err(OpenError::Busy),
            // `Error` carries the underlying error: `Unsupported` on targets
            // without file locking, and every other lock failure. No store
            // is opened (§5).
            Err(TryLockError::Error(_)) => return Err(OpenError::LockUnavailable),
        }
        let mut store = Self {
            _lock: lock,
            dir: dir.to_path_buf(),
            image: None,
            content_reservation: None,
            state: State::Ready,
            directory_sync: DIRECTORY_SYNC,
        };
        let recovery = store.classify_current();
        Ok((store, recovery))
    }

    /// Re-reads the primary under the held lock, reading staging content only
    /// if the primary is absent, and
    /// re-classifies them (ADR 0018 §14).
    ///
    /// This is the only way out of `NeedsRecovery`, and it never un-blocks a
    /// blocked store by itself: the bytes decide, exactly as at `open`.
    pub fn recover(&mut self) -> Recovery<DISPLAYS, LINKS> {
        self.classify_current()
    }

    /// Assesses the current files under the held lock without changing the
    /// cached recovery verdict or an outstanding content grant (ADR 0021).
    /// A non-cooperating writer can cause the observations to differ from
    /// the cached state.
    ///
    /// Reads at most `max_encoded_len + 1` bytes per name and reads staging
    /// content only when the primary name is absent. The metadata check
    /// skips non-regular entries when names remain stable through the open.
    /// The caller's directory and names must already be trusted for
    /// [`Self::open`]. The lock excludes only cooperating writers.
    #[must_use]
    pub fn inspect(&self) -> Inspection {
        let bound = max_encoded_len::<DISPLAYS, LINKS>();
        let primary_path = self.dir.join(PRIMARY_NAME);
        let temp_path = self.dir.join(TEMP_NAME);
        let (primary, temp) = match fs::symlink_metadata(&primary_path) {
            Ok(metadata) if metadata.is_file() => {
                let primary = FileRead::bounded(&primary_path, bound);
                let temp = match fs::symlink_metadata(&temp_path) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => FileRead::Absent,
                    _ => FileRead::Unreadable,
                };
                (primary, temp)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let temp = match fs::symlink_metadata(&temp_path) {
                    Ok(metadata) if metadata.is_file() => FileRead::bounded(&temp_path, bound),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => FileRead::Absent,
                    _ => return Inspection::NonRegularName,
                };
                (FileRead::Absent, temp)
            }
            _ => return Inspection::NonRegularName,
        };
        Inspection::Assessed(assess::<DISPLAYS, LINKS>(
            primary.observation(),
            temp.observation(),
        ))
    }

    /// Runs the reserve phase for `revision` (ADR 0018 §6, §14).
    ///
    /// Refuses with [`ReserveOutcome::NotReserved`] without any I/O when the
    /// state is `Blocked` or `NeedsRecovery`, or when the pure planner
    /// refuses because the revision is not ahead of the persisted mark.
    /// Otherwise the phase runs through the fixed step sequence, the primary
    /// is read back, and the accepted classifier decides between
    /// `Reserved`, `NotReserved` and `Indeterminate`. An `Indeterminate`
    /// fences this instance until [`Self::recover`].
    pub fn reserve(&mut self, revision: NonZeroU64, fresh_store: StoreId) -> ReserveOutcome {
        self.content_reservation = None;
        let prior = match self.state {
            State::Blocked | State::NeedsRecovery => {
                // Fenced without any I/O (§7, §8, §14).
                return ReserveOutcome::NotReserved;
            }
            State::Ready => self.image.as_ref(),
        };
        let expected = match reservation_image(prior, fresh_store, revision) {
            Ok(expected) => expected,
            // A refusing planner writes nothing (§6). Only
            // `ReservationNotAhead` is reachable here; the other arms keep
            // the match exhaustive without claiming they occur.
            Err(
                PlanError::ReservationNotAhead | PlanError::NotReserved | PlanError::PriorMismatch,
            ) => {
                return ReserveOutcome::NotReserved;
            }
        };
        let expected_bytes = encoded(&expected);
        let prior_bytes = prior.map(encoded);
        let (failed_at, readback) = self.run_protocol(&expected_bytes);
        let outcome = classify_reserve(
            failed_at,
            readback.observation(),
            prior_bytes.as_deref(),
            &expected_bytes,
        );
        match outcome {
            ReserveOutcome::Reserved => {
                self.image = Some(expected);
                self.content_reservation = Some(revision);
            }
            ReserveOutcome::NotReserved => {
                // The mark may be on disk, which is harmless because it only
                // increases (§7): a read-back identical to the expected
                // bytes updates the in-memory image truthfully while the
                // outcome — and the revision's non-publication — stands.
                if readback.matches_bytes(&expected_bytes) {
                    self.image = Some(expected);
                }
            }
            ReserveOutcome::Indeterminate => self.state = State::NeedsRecovery,
        }
        outcome
    }

    /// Runs the content phase for `revision` over `layout` (ADR 0018 §6,
    /// §14).
    ///
    /// Refuses with [`WriteReport::Indeterminate`] without any I/O when the
    /// state is `Blocked` or `NeedsRecovery`, and with
    /// [`WriteReport::NotApplied`] without any I/O when the pure planner
    /// refuses (`NotReserved`, `PriorMismatch`) or when nothing was ever
    /// reserved on this instance. Otherwise the phase runs through the fixed
    /// step sequence, the primary is read back, and the accepted classifier
    /// decides. An `Indeterminate` fences this instance until
    /// [`Self::recover`].
    /// A successful reserve on this handle authorizes one content attempt.
    /// Open, recover, another reserve or any content attempt clears that grant.
    /// A recovered high-water mark alone never authorizes rewriting a revision.
    ///
    pub fn write_content(
        &mut self,
        revision: NonZeroU64,
        owner_committed: Option<NonZeroU64>,
        layout: &Layout<DISPLAYS, LINKS>,
    ) -> WriteReport {
        let reserved = match self.state {
            State::Blocked | State::NeedsRecovery => {
                // Fenced without any I/O (§7, §8, §14).
                return WriteReport::Indeterminate;
            }
            State::Ready => {
                if self.content_reservation.take() != Some(revision) {
                    return WriteReport::NotApplied;
                }
                match self.image.as_ref() {
                    Some(reserved) => reserved,
                    // The content phase runs only after a successful
                    // reservation; with no image there is nothing to write over.
                    None => return WriteReport::NotApplied,
                }
            }
        };
        let expected = match content_image(reserved, owner_committed, revision, layout) {
            Ok(expected) => expected,
            // A refusing planner writes nothing (§6, §14). Only `NotReserved`
            // and `PriorMismatch` are reachable here; the third arm keeps
            // the match exhaustive without claiming it occurs.
            Err(
                PlanError::NotReserved | PlanError::PriorMismatch | PlanError::ReservationNotAhead,
            ) => {
                return WriteReport::NotApplied;
            }
        };
        let expected_bytes = encoded(&expected);
        let prior_bytes = encoded(reserved);
        let (failed_at, readback) = self.run_protocol(&expected_bytes);
        let report = classify_content(
            failed_at,
            readback.observation(),
            &prior_bytes,
            &expected_bytes,
        );
        match report {
            WriteReport::Applied => self.image = Some(expected),
            WriteReport::NotApplied => {}
            WriteReport::Indeterminate => self.state = State::NeedsRecovery,
        }
        report
    }

    /// The platform's directory-sync mapping for this instance (§14).
    #[must_use]
    pub const fn directory_sync(&self) -> DirectorySync {
        self.directory_sync
    }

    /// Runs one phase's fixed step sequence (§6, §14): each step is exactly
    /// one std call, the sequence stops at the first failure, and the
    /// primary is read back through one bounded read either way.
    fn run_protocol(&self, expected: &[u8]) -> (Option<Step>, FileRead) {
        let temp_path = self.dir.join(TEMP_NAME);
        let primary_path = self.dir.join(PRIMARY_NAME);

        // CreateTemp: write + create + truncate, `0o600` on Unix (§14).
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        options.mode(0o600);
        let Ok(mut temp) = options.open(&temp_path) else {
            return (Some(Step::CreateTemp), self.read_primary());
        };
        // WriteTemp: one write_all.
        if temp.write_all(expected).is_err() {
            return (Some(Step::WriteTemp), self.read_primary());
        }
        // SyncTemp: sync_all, after which the handle is dropped before the
        // replace (§14).
        if temp.sync_all().is_err() {
            return (Some(Step::SyncTemp), self.read_primary());
        }
        drop(temp);
        // ReplacePrimary: fs::rename.
        if fs::rename(&temp_path, &primary_path).is_err() {
            return (Some(Step::ReplacePrimary), self.read_primary());
        }
        // SyncDirectory: the directory's own sync on Unix; skipped on
        // Windows, where std cannot open a directory handle (O8). Nothing
        // else is synced anywhere: no silent strengthening (B-D3).
        #[cfg(unix)]
        {
            let failed = match File::open(&self.dir) {
                Ok(directory) => directory.sync_all().is_err(),
                Err(_) => true,
            };
            if failed {
                return (Some(Step::SyncDirectory), self.read_primary());
            }
        }
        (None, self.read_primary())
    }

    /// One bounded read of the primary: at most `max_encoded_len + 1` bytes.
    fn read_primary(&self) -> FileRead {
        FileRead::bounded(
            &self.dir.join(PRIMARY_NAME),
            max_encoded_len::<DISPLAYS, LINKS>(),
        )
    }

    /// Reads the primary and re-classifies the directory through
    /// the accepted recovery planner, updating the image and state.
    fn classify_current(&mut self) -> Recovery<DISPLAYS, LINKS> {
        self.content_reservation = None;
        let bound = max_encoded_len::<DISPLAYS, LINKS>();
        let primary = FileRead::bounded(&self.dir.join(PRIMARY_NAME), bound);
        // A missing primary requires staging bytes; otherwise only existence
        // matters and the temp must never be opened for reading.
        let temp = if matches!(primary, FileRead::Absent) {
            FileRead::bounded(&self.dir.join(TEMP_NAME), bound)
        } else {
            match fs::symlink_metadata(self.dir.join(TEMP_NAME)) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => FileRead::Absent,
                _ => FileRead::Unreadable,
            }
        };
        let recovery = recover::<DISPLAYS, LINKS>(primary.observation(), temp.observation());
        match &recovery {
            Recovery::Fresh { .. } => {
                self.image = None;
                self.state = State::Ready;
            }
            Recovery::Restorable { image, .. } => {
                self.image = Some(*image);
                self.state = State::Ready;
            }
            Recovery::Blocked(_) => {
                self.image = None;
                self.state = State::Blocked;
            }
        }
        recovery
    }
}

// Redacted by design (ADR 0018 §4 culture, §14's no-path rule): the omitted
// fields are the directory path, the lock handle and the image values.
#[allow(clippy::missing_fields_in_debug)]
impl<const DISPLAYS: usize, const LINKS: usize> fmt::Debug for FsLayoutStore<DISPLAYS, LINKS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Categories only: no path, no store, revision or layout value.
        let state = match self.state {
            State::Ready => "Ready",
            State::NeedsRecovery => "NeedsRecovery",
            State::Blocked => "Blocked",
        };
        f.debug_struct("FsLayoutStore")
            .field("state", &state)
            .field("has_image", &self.image.is_some())
            .field("directory_sync", &self.directory_sync)
            .finish()
    }
}

/// A bounded read of one store name (ADR 0018 §5).
enum FileRead {
    /// The name is not bound; the file does not exist.
    Absent,
    /// The file exists but could not be read.
    Unreadable,
    /// The file was read; `complete` says whether the whole file fit in the
    /// bound.
    Present { bytes: Vec<u8>, complete: bool },
}

impl FileRead {
    /// Reads at most `bound + 1` bytes of `path`, reporting absence,
    /// unreadability, and whether the whole file was seen (§5).
    fn bounded(path: &Path, bound: usize) -> Self {
        let mut file = match File::open(path) {
            Ok(file) => file,
            // The name is not bound (§8 `Absent`).
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Self::Absent,
            Err(_) => return Self::Unreadable,
        };
        let mut buffer = vec![0u8; bound + 1];
        let mut filled = 0usize;
        while filled < buffer.len() {
            match file.read(&mut buffer[filled..]) {
                Ok(0) => break,
                Ok(count) => filled += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Self::Unreadable,
            }
        }
        // Reading `bound + 1` bytes without seeing end-of-file means the
        // file is longer than the bound.
        buffer.truncate(filled);
        Self::Present {
            bytes: buffer,
            complete: filled <= bound,
        }
    }

    /// The pure planner's observation of this read.
    fn observation(&self) -> Observation<'_> {
        match self {
            Self::Absent => Observation::Absent,
            Self::Unreadable => Observation::Unreadable,
            Self::Present { bytes, complete } => Observation::Present {
                bytes,
                complete: *complete,
            },
        }
    }

    /// Whether this read showed exactly `expected`, complete and
    /// byte-identical.
    fn matches_bytes(&self, expected: &[u8]) -> bool {
        match self {
            Self::Present {
                bytes,
                complete: true,
            } => bytes == expected,
            _ => false,
        }
    }
}

/// The canonical encoding of `image` as owned bytes. The bound always
/// suffices by construction (ADR 0018 §2).
fn encoded<const DISPLAYS: usize, const LINKS: usize>(
    image: &StoreImage<DISPLAYS, LINKS>,
) -> Vec<u8> {
    let mut buffer = vec![0u8; max_encoded_len::<DISPLAYS, LINKS>()];
    let len = encode(image, &mut buffer).expect("the bound always suffices");
    buffer.truncate(len);
    buffer
}
