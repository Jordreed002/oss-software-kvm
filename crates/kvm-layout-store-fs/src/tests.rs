//! Deterministic temp-directory tests (ADR 0018 §14): a round-trip, `Busy`
//! from a second open in the same process, future-version and corrupt
//! primaries preserved byte for byte, a stale temp ignored and then
//! overwritten, error and bound behavior, and the `NeedsRecovery`/`Blocked`
//! fences. The bounded own-child process-kill loop lives in
//! `tests/kill_loop.rs`.
//!
//! Every test creates its own unique directories with `create_dir`, which
//! fails if the name exists, so ownership is guaranteed and no preexisting
//! directory is ever deleted. Cleanup validates that each removal stays
//! under the base this test created before any recursive removal. No real
//! user path is touched.

use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use kvm_committed_config::WriteReport;
use kvm_layout::{
    DisplayId, DisplayKey, Edge, HostId, Layout, Rect, StandardDraft, DEFAULT_DISPLAY_CAPACITY,
    DEFAULT_LINK_CAPACITY,
};
use kvm_layout_store::{max_encoded_len, BlockReason, Recovery, ReserveOutcome, StoreId};

use crate::{DirectorySync, FsLayoutStore, OpenError};

type Store = FsLayoutStore<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>;
type StandardLayout = Layout<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>;
const BOUND: usize = max_encoded_len::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>();

const PRIMARY: &str = "committed-layout";
const TEMP: &str = "committed-layout.tmp";
const LOCK: &str = "committed-layout.lock";

const STORE_VALUE: u128 = 0x0abc_def0_1234_5678_feed_face_bead_0111;

#[cfg(unix)]
struct PermissionRestore {
    path: PathBuf,
    permissions: fs::Permissions,
}

#[cfg(unix)]
impl Drop for PermissionRestore {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.path, self.permissions.clone());
    }
}

/// An owned unique directory under a per-process base in the temp dir.
struct TestDir {
    base: PathBuf,
    dir: PathBuf,
}

impl TestDir {
    /// Creates the base and one uniquely named directory in it. `create_dir`
    /// failing on an existing name guarantees ownership: a preexisting
    /// directory is never adopted or deleted.
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "kvm-layout-store-fs-tests-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&base).expect("a fresh owned base directory");
        let dir = base.join(name);
        fs::create_dir(&dir).expect("a fresh owned test directory");
        Self { base, dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }

    fn primary(&self) -> PathBuf {
        self.dir.join(PRIMARY)
    }

    fn temp(&self) -> PathBuf {
        self.dir.join(TEMP)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        // Cleanup stays under the base this test created (never a
        // preexisting directory): containment is validated before any
        // recursive removal.
        let temp_root = std::env::temp_dir();
        assert!(
            self.dir.starts_with(&self.base) && self.base.starts_with(&temp_root),
            "cleanup must stay under the owned base"
        );
        let _ = fs::remove_dir_all(&self.dir);
        let _ = fs::remove_dir(&self.base);
    }
}

fn store_id() -> StoreId {
    StoreId::new(STORE_VALUE).expect("nonzero store value")
}

fn nonzero(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).expect("nonzero revision")
}

#[test]
fn content_requires_one_fresh_successful_reservation_on_this_handle() {
    let dir = TestDir::new("single-content-attempt");
    let layout = two_host_layout(1920.0);
    let changed = two_host_layout(2400.0);
    let (mut store, _) = Store::open(dir.path()).unwrap();
    commit(&mut store, 1, None, &layout);
    let original = fs::read(dir.primary()).unwrap();
    assert_eq!(
        store.write_content(nonzero(1), Some(nonzero(1)), &changed),
        WriteReport::NotApplied
    );
    assert_eq!(fs::read(dir.primary()).unwrap(), original);
    drop(store);
    let (mut store, _) = Store::open(dir.path()).unwrap();
    assert_eq!(
        store.write_content(nonzero(1), Some(nonzero(1)), &changed),
        WriteReport::NotApplied
    );
    assert_eq!(
        store.reserve(nonzero(2), store_id()),
        ReserveOutcome::Reserved
    );
    let reserved = fs::read(dir.primary()).unwrap();
    let _ = store.recover();
    assert_eq!(
        store.write_content(nonzero(2), Some(nonzero(1)), &changed),
        WriteReport::NotApplied
    );
    assert_eq!(fs::read(dir.primary()).unwrap(), reserved);
    assert_eq!(
        store.reserve(nonzero(3), store_id()),
        ReserveOutcome::Reserved
    );
    assert_eq!(
        store.write_content(nonzero(4), Some(nonzero(1)), &changed),
        WriteReport::NotApplied
    );
    // Even a refused content attempt consumes authorization.
    assert_eq!(
        store.write_content(nonzero(3), Some(nonzero(1)), &changed),
        WriteReport::NotApplied
    );
}

fn key(host_value: u128, display_value: u64) -> DisplayKey {
    DisplayKey::new(
        HostId::new(host_value).expect("nonzero host"),
        DisplayId::new(display_value).expect("nonzero display"),
    )
}

/// A two-host layout with the east display at `east_x`.
fn two_host_layout(east_x: f64) -> StandardLayout {
    let mut draft = StandardDraft::new();
    let west = key(0x11, 1);
    let east = key(0x22, 2);
    draft
        .add_display(west, Rect::new(0.0, 0.0, 1920.0, 1080.0).expect("rect"))
        .expect("west display");
    draft
        .add_display(east, Rect::new(east_x, 0.0, 1920.0, 1080.0).expect("rect"))
        .expect("east display");
    draft
        .add_link(west, Edge::Right, east, Edge::Left)
        .expect("west to east");
    draft
        .add_link(east, Edge::Left, west, Edge::Right)
        .expect("east to west");
    draft.build()
}

/// Full standard capacity: 16 displays and 64 links.
fn full_capacity_layout() -> StandardLayout {
    let mut draft = StandardDraft::new();
    for slot in 0..8u32 {
        let first = key(0x101, u64::from(slot) + 1);
        let second = key(0x202, u64::from(slot) + 1);
        draft
            .add_display(
                first,
                Rect::new(f64::from(slot), 0.0, 1.0, 1.0).expect("rect"),
            )
            .expect("host one display");
        draft
            .add_display(
                second,
                Rect::new(f64::from(slot), 5.0, 1.0, 1.0).expect("rect"),
            )
            .expect("host two display");
    }
    for host_value in [0x101u128, 0x202u128] {
        for slot in 0..8u32 {
            let source = key(host_value, u64::from(slot) + 1);
            let other_host = if host_value == 0x101 { 0x202 } else { 0x101 };
            let destination = key(other_host, u64::from(slot % 8) + 1);
            for edge in Edge::ALL {
                draft
                    .add_link(source, edge, destination, edge.opposite())
                    .expect("full-capacity link");
            }
        }
    }
    let layout = draft.build();
    assert_eq!(layout.display_count(), 16);
    assert_eq!(layout.link_count(), 64);
    layout
}

/// Layout equality display by display and edge by edge (ADR 0017 §12).
fn layouts_equal(a: &StandardLayout, b: &StandardLayout) -> bool {
    a.display_count() == b.display_count()
        && a.link_count() == b.link_count()
        && a.displays().all(|(display_key, rect)| {
            b.display(display_key) == Some(rect)
                && Edge::ALL
                    .iter()
                    .all(|&edge| a.edge_link(display_key, edge) == b.edge_link(display_key, edge))
        })
        && b.displays()
            .all(|(display_key, rect)| a.display(display_key) == Some(rect))
}

/// One full commit at `revision` over `layout`, mirroring the §6 caller
/// sequence without an owner: reserve, then content.
fn commit(store: &mut Store, revision: u64, owner_committed: Option<u64>, layout: &StandardLayout) {
    let revision = nonzero(revision);
    assert_eq!(
        store.reserve(revision, store_id()),
        ReserveOutcome::Reserved,
        "the reserve phase must succeed"
    );
    assert_eq!(
        store.write_content(revision, owner_committed.map(nonzero), layout),
        WriteReport::Applied,
        "the content phase must succeed"
    );
}

/// Reads the primary bytes, asserting the file exists.
fn primary_bytes(dir: &TestDir) -> Vec<u8> {
    fs::read(dir.primary()).expect("primary exists")
}

/// Asserts a blocked verdict with a typed reason. `Recovery` deliberately
/// has no `PartialEq`, so verdicts are matched by variant and reason.
fn assert_blocked(
    recovery: &Recovery<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>,
    reason: BlockReason,
    context: &str,
) {
    assert!(
        matches!(recovery, Recovery::Blocked(found) if *found == reason),
        "{context}: expected Blocked({reason:?}), got {recovery:?}"
    );
}

// A round-trip through open, reserve, content and reopen, comparing layouts.
#[test]
fn round_trip_through_open_reserve_content_and_reopen() {
    let dir = TestDir::new("roundtrip");

    let (mut store, recovery) = Store::open(dir.path()).expect("fresh store opens");
    assert!(matches!(recovery, Recovery::Fresh { stale_temp: false }));
    commit(&mut store, 1, None, &two_host_layout(1920.0));
    drop(store);

    let (_, recovery) = Store::open(dir.path()).expect("reopen");
    let Recovery::Restorable {
        image,
        stale_temp: false,
    } = recovery
    else {
        panic!("a committed primary is restorable: {recovery:?}");
    };
    assert_eq!(image.store().get(), STORE_VALUE);
    assert_eq!(image.reserved(), 1);
    let (committed, layout) = image.committed().expect("committed at revision 1");
    assert_eq!(committed.get(), 1);
    assert!(layouts_equal(layout, &two_host_layout(1920.0)));

    // A second commit over the restored state, then a reopen: the full
    // standard capacity also fits the bound on a real filesystem.
    let (mut store, _) = Store::open(dir.path()).expect("reopen for the second commit");
    commit(&mut store, 2, Some(1), &full_capacity_layout());
    drop(store);

    let (_, recovery) = Store::open(dir.path()).expect("second reopen");
    let Recovery::Restorable { image, .. } = recovery else {
        panic!("the full-capacity commit is restorable: {recovery:?}");
    };
    assert_eq!(image.reserved(), 2);
    let (committed, layout) = image.committed().expect("committed at revision 2");
    assert_eq!(committed.get(), 2);
    assert!(layouts_equal(layout, &full_capacity_layout()));

    // After a complete commit the staging name is gone (renamed away) and
    // the lock name survives: the store never deletes it (§5).
    assert!(!dir.temp().exists());
    assert!(dir.dir.join(LOCK).exists());
}

// `Busy` from a second `open` in the same process; the lock is released when
// the first handle closes.
#[test]
fn busy_from_a_second_open_in_the_same_process() {
    let dir = TestDir::new("busy");
    let (mut store, _) = Store::open(dir.path()).expect("first open");
    assert_eq!(
        Store::open(dir.path()).err(),
        Some(OpenError::Busy),
        "a cooperating holder in the same process is busy"
    );
    // The holder stays usable.
    commit(&mut store, 1, None, &two_host_layout(1920.0));
    drop(store);

    let (store, _) = Store::open(dir.path()).expect("open after the holder dropped");
    drop(store);
}

// A future-version primary is preserved byte for byte, blocks every write,
// and survives reopen and recover unchanged.
#[test]
fn future_version_primary_is_preserved_byte_for_byte() {
    let dir = TestDir::new("future");
    let future = b"software-kvm-committed-layout 9\nnot our business\n".to_vec();
    fs::write(dir.primary(), &future).expect("write future primary");

    let (mut store, recovery) = Store::open(dir.path()).expect("a blocked store still opens");
    assert_blocked(
        &recovery,
        BlockReason::FutureVersion(9),
        "a future-version primary",
    );
    // Both writes refuse without I/O; the bytes never change.
    assert_eq!(
        store.reserve(nonzero(1), store_id()),
        ReserveOutcome::NotReserved
    );
    assert_eq!(
        store.write_content(nonzero(1), None, &two_host_layout(1920.0)),
        WriteReport::Indeterminate
    );
    assert_eq!(primary_bytes(&dir), future);
    assert_blocked(
        &store.recover(),
        BlockReason::FutureVersion(9),
        "recover is observational only",
    );
    assert_eq!(primary_bytes(&dir), future);
    drop(store);

    let (_, recovery) = Store::open(dir.path()).expect("reopen");
    assert_blocked(&recovery, BlockReason::FutureVersion(9), "reopen");
    assert_eq!(primary_bytes(&dir), future);
}

// A corrupt primary is preserved byte for byte and blocks every write; an
// empty primary is foreign and blocks the same way.
#[test]
fn corrupt_primary_is_preserved_byte_for_byte() {
    let dir = TestDir::new("corrupt");
    let (mut store, _) = Store::open(dir.path()).expect("fresh store");
    commit(&mut store, 1, None, &two_host_layout(1920.0));
    drop(store);

    let mut corrupt = primary_bytes(&dir);
    let last = corrupt.len() - 2;
    corrupt[last] = if corrupt[last] == b'0' { b'1' } else { b'0' };
    fs::write(dir.primary(), &corrupt).expect("write corrupt primary");

    let (mut store, recovery) = Store::open(dir.path()).expect("a blocked store still opens");
    assert_blocked(&recovery, BlockReason::Checksum, "a corrupt primary");
    assert_eq!(
        store.reserve(nonzero(2), store_id()),
        ReserveOutcome::NotReserved
    );
    assert_eq!(primary_bytes(&dir), corrupt);
    drop(store);

    // An empty primary decodes as foreign and is preserved too.
    let dir = TestDir::new("empty-primary");
    fs::write(dir.primary(), b"").expect("write empty primary");
    let (mut store, recovery) = Store::open(dir.path()).expect("opens");
    assert_blocked(&recovery, BlockReason::Foreign, "an empty primary");
    assert_eq!(
        store.reserve(nonzero(1), store_id()),
        ReserveOutcome::NotReserved
    );
    assert_eq!(primary_bytes(&dir), Vec::new());
}

// A stale temp file is ignored while a valid primary exists, then truncated
// by the next CreateTemp; a first reservation's stale temp on a fresh store
// is likewise overwritten.
#[test]
fn stale_temp_is_ignored_then_overwritten() {
    let dir = TestDir::new("stale");
    let (mut store, _) = Store::open(dir.path()).expect("fresh store");
    commit(&mut store, 1, None, &two_host_layout(1920.0));
    drop(store);

    fs::write(dir.temp(), b"garbage from an interrupted phase").expect("write stale temp");
    let (mut store, recovery) = Store::open(dir.path()).expect("reopen with a stale temp");
    assert!(matches!(
        recovery,
        Recovery::Restorable {
            stale_temp: true,
            ..
        }
    ));
    // The next CreateTemp truncates the stale temp and the commit succeeds.
    commit(&mut store, 2, Some(1), &two_host_layout(3840.0));
    assert!(!dir.temp().exists(), "the replace moved the temp away");
    drop(store);

    // On a fresh store, a stale temp that decodes to a committed-none image
    // is a first reservation interrupted before the replace: Fresh, and the
    // next reservation reuses the never-exposed revision (§8, §7).
    let dir = TestDir::new("stale-first");
    let (mut store, _) = Store::open(dir.path()).expect("build a committed-none image");
    assert_eq!(
        store.reserve(nonzero(1), store_id()),
        ReserveOutcome::Reserved
    );
    drop(store);
    // The reserve renamed its temp away; recreate the interrupted state by
    // keeping a copy of the reserved image as the temp with no primary.
    let reserved_bytes = primary_bytes(&dir);
    fs::remove_file(dir.primary()).expect("drop the primary");
    fs::write(dir.temp(), &reserved_bytes).expect("stage the interrupted temp");

    let (mut store, recovery) = Store::open(dir.path()).expect("reopen the interrupted store");
    assert!(matches!(recovery, Recovery::Fresh { stale_temp: true }));
    commit(&mut store, 1, None, &two_host_layout(1920.0));
    drop(store);

    let (_, recovery) = Store::open(dir.path()).expect("reopen");
    let Recovery::Restorable { image, .. } = recovery else {
        panic!("committed after reusing the never-reserved revision: {recovery:?}")
    };
    assert_eq!(image.reserved(), 1);
    assert_eq!(image.committed().expect("committed").0.get(), 1);
}

// An absent primary with an ambiguous temp (garbage, or empty) blocks: the
// bytes are preserved, nothing is reset or auto-deleted, and no further
// write is permitted (§8, amended: this includes an interrupted first
// write).
#[test]
fn absent_primary_with_ambiguous_temp_blocks_and_preserves() {
    for (name, temp_bytes) in [
        ("garbage", b"not a store file at all".to_vec()),
        ("empty", Vec::new()),
    ] {
        let dir = TestDir::new(name);
        fs::write(dir.temp(), &temp_bytes).expect("write ambiguous temp");

        let (mut store, recovery) = Store::open(dir.path()).expect("opens");
        assert_blocked(
            &recovery,
            BlockReason::PrimaryMissingWithAmbiguousTemp,
            &format!("{name}: an ambiguous temp with no primary blocks"),
        );
        assert_eq!(
            store.reserve(nonzero(1), store_id()),
            ReserveOutcome::NotReserved,
            "{name}: a blocked store refuses without I/O"
        );
        assert_eq!(
            store.write_content(nonzero(1), None, &two_host_layout(1920.0)),
            WriteReport::Indeterminate,
            "{name}: a blocked store refuses without I/O"
        );
        assert_eq!(
            fs::read(dir.temp()).expect("temp preserved"),
            temp_bytes,
            "{name}: blocked bytes remain unchanged"
        );
        assert!(!dir.primary().exists(), "{name}: no primary is invented");
        drop(store);
    }
}

// A directory that does not exist is an I/O error naming only the kind.
#[test]
fn nonexistent_directory_is_rejected() {
    let dir = TestDir::new("missing");
    let absent = dir.path().join("does-not-exist");
    assert_eq!(
        Store::open(&absent).err(),
        Some(OpenError::Io(std::io::ErrorKind::NotFound))
    );
}

// A CreateTemp failure (the staging name is unusable) with a valid primary
// reads back the prior image: NotReserved, and the primary never moved.
#[test]
fn create_temp_failure_gives_not_reserved() {
    let dir = TestDir::new("createtemp");
    let (mut store, _) = Store::open(dir.path()).expect("fresh store");
    commit(&mut store, 1, None, &two_host_layout(1920.0));
    drop(store);
    let prior = primary_bytes(&dir);

    // Occupy the staging name with a directory on both platforms: opening
    // it for write fails at CreateTemp.
    fs::create_dir(dir.temp()).expect("block the staging name");
    let (mut store, recovery) = Store::open(dir.path()).expect("reopen");
    assert!(matches!(
        recovery,
        Recovery::Restorable {
            stale_temp: true,
            ..
        }
    ));
    assert_eq!(
        store.reserve(nonzero(2), store_id()),
        ReserveOutcome::NotReserved,
        "a CreateTemp failure with the prior bytes visible is NotReserved"
    );
    assert_eq!(primary_bytes(&dir), prior, "the primary never moved");
    drop(store);
    fs::remove_dir(dir.temp()).expect("free the staging name");
}

// A read-only directory where the platform enforces it (Unix) refuses
// CreateTemp with NotReserved. The lock file already exists, so `open`
// succeeds; the caller created it while the directory was writable.
#[cfg(unix)]
#[test]
fn read_only_directory_gives_not_reserved() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestDir::new("readonly");
    let (store, _) = Store::open(dir.path()).expect("create the lock file");
    drop(store);
    let prior = {
        let (mut store, _) = Store::open(dir.path()).expect("commit once");
        commit(&mut store, 1, None, &two_host_layout(1920.0));
        drop(store);
        primary_bytes(&dir)
    };

    let mut permissions = fs::metadata(dir.path()).expect("metadata").permissions();
    let _restore = PermissionRestore {
        path: dir.path().to_path_buf(),
        permissions: permissions.clone(),
    };
    permissions.set_mode(0o500);
    fs::set_permissions(dir.path(), permissions).expect("make the directory read-only");
    let probe = dir.path().join("permission-probe");
    if fs::write(&probe, b"probe").is_ok() {
        fs::remove_file(probe).expect("remove the owned probe");
        eprintln!("skipping permission assertion: privileges bypass directory mode");
        return;
    }

    let (mut store, recovery) = Store::open(dir.path()).expect("open over an existing lock file");
    assert!(matches!(recovery, Recovery::Restorable { .. }));
    assert_eq!(
        store.reserve(nonzero(2), store_id()),
        ReserveOutcome::NotReserved,
        "CreateTemp cannot create in a read-only directory"
    );
    assert_eq!(primary_bytes(&dir), prior);
    drop(store);

    let mut permissions = fs::metadata(dir.path()).expect("metadata").permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(dir.path(), permissions).expect("restore for cleanup");
}

// The bounded read: an oversized version-1 primary is TooLarge and an
// oversized future-version primary is FutureVersion, both preserved.
#[test]
fn bounded_read_reports_oversized_primaries() {
    let dir = TestDir::new("oversized");
    let mut long_v1 = b"software-kvm-committed-layout 1\n".to_vec();
    long_v1.resize(BOUND + 5, b'x');
    fs::write(dir.primary(), &long_v1).expect("write oversized v1");
    let (mut store, recovery) = Store::open(dir.path()).expect("opens");
    assert_blocked(
        &recovery,
        BlockReason::TooLarge,
        "an oversized version-1 primary",
    );
    assert_eq!(
        store.reserve(nonzero(1), store_id()),
        ReserveOutcome::NotReserved
    );
    assert_eq!(primary_bytes(&dir), long_v1);
    drop(store);

    let dir = TestDir::new("oversized-future");
    let mut long_future = b"software-kvm-committed-layout 2\n".to_vec();
    long_future.resize(BOUND + 5, b'x');
    fs::write(dir.primary(), &long_future).expect("write oversized future version");
    let (_, recovery) = Store::open(dir.path()).expect("opens");
    assert_blocked(
        &recovery,
        BlockReason::FutureVersion(2),
        "the header is classified before the size (§8)",
    );
}

// An Indeterminate outcome fences the instance: reserve and write_content
// refuse without I/O until recover() re-reads under the held lock, and a
// later repair re-enables writes through a fresh classification only.
#[test]
fn indeterminate_outcome_fences_until_recovery() {
    let dir = TestDir::new("fence");
    let (mut store, _) = Store::open(dir.path()).expect("fresh store");
    commit(&mut store, 1, None, &two_host_layout(1920.0));
    drop(store);
    let prior = primary_bytes(&dir);

    let (mut store, _) = Store::open(dir.path()).expect("reopen for the fault");
    // Make the replace fail and the read-back unreadable: the primary name
    // becomes a directory between open and reserve.
    fs::remove_file(dir.primary()).expect("remove the primary");
    fs::create_dir(dir.primary()).expect("occupy the primary name");
    assert_eq!(
        store.reserve(nonzero(2), store_id()),
        ReserveOutcome::Indeterminate,
        "a ReplacePrimary failure with an unreadable read-back is Indeterminate"
    );
    // Fenced: both refuse without any I/O, so the temp left by the failed
    // phase survives untouched.
    let temp_after_failure = fs::read(dir.temp()).expect("the synced temp survived");
    assert_eq!(
        store.reserve(nonzero(3), store_id()),
        ReserveOutcome::NotReserved
    );
    assert_eq!(
        store.write_content(nonzero(3), None, &two_host_layout(1920.0)),
        WriteReport::Indeterminate
    );
    assert_eq!(fs::read(dir.temp()).expect("unchanged"), temp_after_failure);

    // recover() re-reads: the occupied primary name is Unreadable, so the
    // store is Blocked — recovery is observational only.
    assert_blocked(
        &store.recover(),
        BlockReason::Unreadable,
        "the occupied primary name",
    );
    assert_eq!(
        store.reserve(nonzero(3), store_id()),
        ReserveOutcome::NotReserved
    );

    // An operator-style repair (outside the store: it has no repair
    // operation) restores the original primary bytes; recover() then
    // classifies Restorable and writes proceed again.
    fs::remove_dir(dir.primary()).expect("free the primary name");
    fs::write(dir.primary(), &prior).expect("restore the primary");
    assert!(matches!(store.recover(), Recovery::Restorable { .. }));
    commit(&mut store, 2, Some(1), &two_host_layout(3840.0));
    drop(store);

    let (_, recovery) = Store::open(dir.path()).expect("final reopen");
    let Recovery::Restorable { image, .. } = recovery else {
        panic!("restored and re-committed: {recovery:?}")
    };
    assert_eq!(image.reserved(), 2);
    assert_eq!(image.committed().expect("committed").0.get(), 2);
}

// Planner refusals do no I/O: a non-ahead revision leaves no temp file, and
// content without a matching reservation or prior is NotApplied.
#[test]
fn planner_refusals_do_no_io() {
    let dir = TestDir::new("planner");
    let (mut store, recovery) = Store::open(dir.path()).expect("fresh store");
    assert!(matches!(recovery, Recovery::Fresh { stale_temp: false }));

    // Content before any reservation: nothing to write over.
    assert_eq!(
        store.write_content(nonzero(1), None, &two_host_layout(1920.0)),
        WriteReport::NotApplied
    );
    assert!(!dir.temp().exists(), "no I/O happened");

    commit(&mut store, 1, None, &two_host_layout(1920.0));
    assert!(!dir.temp().exists(), "a complete commit leaves no temp");

    // A revision at or below the mark is refused without any I/O.
    assert_eq!(
        store.reserve(nonzero(1), store_id()),
        ReserveOutcome::NotReserved
    );
    assert!(!dir.temp().exists(), "no I/O happened");

    // Reserve ahead, then refuse content on planner grounds only.
    assert_eq!(
        store.reserve(nonzero(2), store_id()),
        ReserveOutcome::Reserved
    );
    // The reservation guard refuses a mismatched content revision.
    assert_eq!(
        store.write_content(nonzero(3), None, &two_host_layout(1920.0)),
        WriteReport::NotApplied
    );
    // Re-arm after the consumed token so this reaches the planner.
    assert_eq!(
        store.reserve(nonzero(3), store_id()),
        ReserveOutcome::Reserved
    );
    // PriorMismatch: the reserved image's committed revision is 1.
    assert_eq!(
        store.write_content(nonzero(3), Some(nonzero(7)), &two_host_layout(1920.0)),
        WriteReport::NotApplied
    );
    assert!(!dir.temp().exists(), "no I/O happened");
    drop(store);
}

// The directory-sync accessor reports the platform mapping, and the store's
// Debug output carries no path and no values.
#[test]
fn accessor_and_debug_redaction() {
    let dir = TestDir::new("redaction");
    let (store, _) = Store::open(dir.path()).expect("fresh store");

    #[cfg(unix)]
    assert_eq!(store.directory_sync(), DirectorySync::Performed);
    #[cfg(windows)]
    assert_eq!(store.directory_sync(), DirectorySync::NotAvailable);

    let rendered = format!("{store:?}");
    assert!(rendered.contains("FsLayoutStore"), "{rendered}");
    let path = dir.dir.to_string_lossy();
    assert!(
        !rendered.contains(&*path),
        "the Debug output must not carry the directory path: {rendered}"
    );
    assert!(
        !rendered.contains(&format!("{STORE_VALUE:x}")),
        "the Debug output must not carry the store identity: {rendered}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn observe_apple_directory_sync_result_without_durability_claim() {
    let dir = TestDir::new("apple-directory-sync-observation");
    let result = fs::File::open(dir.path()).and_then(|file| file.sync_all());
    eprintln!(
        "Apple directory sync observation: {:?}",
        result.map_err(|e| e.kind())
    );
}

mod inspection {
    use super::*;
    use crate::Inspection;
    use kvm_layout_store::{content_image, encode, reservation_image, Assessment, BlockedClass};

    const SYMLINK_TARGET: &str = "symlink-target";

    struct OwnedDir(PathBuf);

    impl OwnedDir {
        fn new(test: &str) -> Self {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "kvm-store-inspect-{}-{test}-{unique}",
                std::process::id()
            ));
            fs::create_dir(&dir).expect("create a new test-owned directory");
            Self(dir)
        }

        fn name(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        fn open(
            &self,
        ) -> (
            Store,
            Recovery<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>,
        ) {
            Store::open(&self.0).expect("open the test-owned directory")
        }

        fn snapshot(&self) -> [NameView; 3] {
            [PRIMARY, TEMP, LOCK].map(|name| {
                let path = self.name(name);
                match fs::symlink_metadata(&path) {
                    Ok(metadata) if metadata.is_dir() => NameView::Directory,
                    Ok(metadata) if metadata.is_symlink() => {
                        NameView::Symlink(fs::read_link(path).expect("read the test-owned link"))
                    }
                    Ok(metadata) => match fs::read(path) {
                        Ok(bytes) => NameView::Bytes(bytes),
                        // Windows can prevent reads of the held lock's bytes.
                        Err(_) if name == LOCK => NameView::Locked(metadata.len()),
                        Err(error) => panic!("read the test-owned data file: {error:?}"),
                    },
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => NameView::Absent,
                    Err(error) => panic!("read metadata of a test-owned name: {error:?}"),
                }
            })
        }

        fn expect_inspection(&self, store: &Store, expected: Inspection) {
            let before = self.snapshot();
            assert_eq!(store.inspect(), expected);
            assert_eq!(self.snapshot(), before);
        }
    }

    impl Drop for OwnedDir {
        fn drop(&mut self) {
            for name in [PRIMARY, TEMP, LOCK, SYMLINK_TARGET] {
                let path = self.name(name);
                match fs::symlink_metadata(&path) {
                    Ok(metadata) if metadata.is_dir() => fs::remove_dir(path).unwrap(),
                    Ok(_) => fs::remove_file(path).unwrap(),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                    Err(error) => panic!("check an owned name before cleanup: {error:?}"),
                }
            }
            fs::remove_dir(&self.0).expect("the owned directory holds only test fixture names");
        }
    }

    #[derive(Debug, Eq, PartialEq)]
    enum NameView {
        Absent,
        Directory,
        Symlink(PathBuf),
        Bytes(Vec<u8>),
        Locked(u64),
    }

    fn blocked(class: BlockedClass) -> Inspection {
        Inspection::Assessed(Assessment::Blocked(class))
    }

    fn expect_blocked_open(dir: &OwnedDir, reason: BlockReason, expected: Inspection) {
        let before = dir.snapshot();
        let (store, recovery) = dir.open();
        assert_blocked(&recovery, reason, "blocked inspection fixture");
        dir.expect_inspection(&store, expected);
        drop(store);
        let [primary, temp, lock] = dir.snapshot();
        let [prior_primary, prior_temp, prior_lock] = before;
        assert_eq!(primary, prior_primary);
        assert_eq!(temp, prior_temp);
        assert_eq!(
            lock,
            if prior_lock == NameView::Absent {
                NameView::Bytes(Vec::new())
            } else {
                prior_lock
            }
        );
    }

    #[test]
    fn f1_blocked_classes_preserve_owned_names() {
        let reserved = reservation_image(None, store_id(), nonzero(1)).unwrap();
        let content = content_image(&reserved, None, nonzero(1), &two_host_layout(1920.0)).unwrap();
        let mut reserved_buffer = vec![0; BOUND];
        let reserved_len = encode(&reserved, &mut reserved_buffer).unwrap();
        let mut content_buffer = vec![0; BOUND];
        let content_len = encode(&content, &mut content_buffer).unwrap();
        let marker = b"\ncommitted ";
        let committed_value = reserved_buffer[..reserved_len]
            .windows(marker.len())
            .position(|bytes| bytes == marker)
            .unwrap()
            + marker.len();

        let cases = [
            (
                "reservation",
                TEMP,
                &reserved_buffer[..=committed_value],
                BlockedClass::StagedReservationOnly,
            ),
            ("empty", TEMP, b"", BlockedClass::StagedLayoutless),
            (
                "layoutless",
                TEMP,
                &reserved_buffer[..committed_value],
                BlockedClass::StagedLayoutless,
            ),
            (
                "full-content",
                TEMP,
                &content_buffer[..content_len],
                BlockedClass::StagedContent,
            ),
            (
                "partial-content",
                TEMP,
                &content_buffer[..=committed_value],
                BlockedClass::StagedContent,
            ),
            (
                "future-staging",
                TEMP,
                b"software-kvm-committed-layout 2\n",
                BlockedClass::StagedFutureVersion(2),
            ),
            (
                "unrecognized",
                TEMP,
                b"foreign",
                BlockedClass::StagedUnrecognized,
            ),
            (
                "future-primary",
                PRIMARY,
                b"software-kvm-committed-layout 2\n",
                BlockedClass::PrimaryFutureVersion(2),
            ),
        ];
        for (label, name, bytes, class) in cases {
            let dir = OwnedDir::new(label);
            fs::write(dir.name(name), bytes).unwrap();
            let reason = if name == TEMP {
                BlockReason::PrimaryMissingWithAmbiguousTemp
            } else {
                BlockReason::FutureVersion(2)
            };
            expect_blocked_open(&dir, reason, blocked(class));
        }

        let dir = OwnedDir::new("corrupt-primary");
        let digit = &mut content_buffer[content_len - 2];
        *digit = if *digit == b'0' { b'1' } else { b'0' };
        fs::write(dir.name(PRIMARY), &content_buffer[..content_len]).unwrap();
        expect_blocked_open(
            &dir,
            BlockReason::Checksum,
            blocked(BlockedClass::PrimaryInvalid(BlockReason::Checksum)),
        );
    }

    #[test]
    fn f2_blocked_inspection_is_repeatable_and_the_handle_stays_fenced() {
        let dir = OwnedDir::new("repeatable");
        fs::write(dir.name(TEMP), b"").unwrap();
        let before = dir.snapshot();
        let (mut store, recovery) = dir.open();
        assert_blocked(
            &recovery,
            BlockReason::PrimaryMissingWithAmbiguousTemp,
            "empty staging",
        );
        let opened = dir.snapshot();
        for _ in 0..3 {
            dir.expect_inspection(&store, blocked(BlockedClass::StagedLayoutless));
        }
        assert_eq!(
            store.reserve(nonzero(1), store_id()),
            ReserveOutcome::NotReserved
        );
        assert_eq!(dir.snapshot(), opened);
        assert_eq!(
            store.write_content(nonzero(1), None, &two_host_layout(1920.0)),
            WriteReport::Indeterminate
        );
        assert_eq!(dir.snapshot(), opened);
        drop(store);
        assert_eq!(dir.snapshot()[..2], before[..2]);
        assert_eq!(fs::read(dir.name(LOCK)).unwrap(), b"");
    }

    #[test]
    fn f3_inspection_preserves_the_content_grant() {
        let dir = OwnedDir::new("content-grant");
        let layout = two_host_layout(1920.0);
        let revision = nonzero(1);
        let (mut store, recovery) = dir.open();
        assert!(matches!(recovery, Recovery::Fresh { stale_temp: false }));
        let expected = Inspection::Assessed(Assessment::NotBlocked);
        dir.expect_inspection(&store, expected);
        let before_refused = dir.snapshot();
        assert_eq!(
            store.write_content(revision, None, &layout),
            WriteReport::NotApplied
        );
        assert_eq!(dir.snapshot(), before_refused);
        assert_eq!(
            store.reserve(revision, store_id()),
            ReserveOutcome::Reserved
        );
        dir.expect_inspection(&store, expected);
        assert_eq!(
            store.write_content(revision, None, &layout),
            WriteReport::Applied
        );
    }

    #[test]
    fn f4_inspection_gates_selected_names_before_opening() {
        let dir = OwnedDir::new("directories");
        let (mut store, recovery) = dir.open();
        assert!(matches!(recovery, Recovery::Fresh { stale_temp: false }));
        for name in [PRIMARY, TEMP] {
            let obstacle = dir.name(name);
            fs::create_dir(&obstacle).unwrap();
            dir.expect_inspection(&store, Inspection::NonRegularName);
            fs::remove_dir(obstacle).unwrap();
        }

        assert_eq!(
            store.reserve(nonzero(1), store_id()),
            ReserveOutcome::Reserved
        );
        fs::create_dir(dir.name(TEMP)).unwrap();
        // A regular primary means staging only gets an existence check.
        dir.expect_inspection(&store, Inspection::Assessed(Assessment::NotBlocked));
    }

    #[cfg(unix)]
    #[test]
    fn f4_staging_symlink_is_gated_after_open() {
        let dir = OwnedDir::new("symlink");
        let (store, recovery) = dir.open();
        assert!(matches!(recovery, Recovery::Fresh { stale_temp: false }));
        let target = dir.name(SYMLINK_TARGET);
        fs::write(&target, b"test-owned target").unwrap();
        std::os::unix::fs::symlink(&target, dir.name(TEMP)).unwrap();
        dir.expect_inspection(&store, Inspection::NonRegularName);
        assert_eq!(fs::read(target).unwrap(), b"test-owned target");
    }

    #[test]
    fn f5_content_indeterminate_then_blocked_reopen() {
        let dir = OwnedDir::new("content-indeterminate");
        let (mut store, _) = dir.open();
        commit(&mut store, 1, None, &two_host_layout(1920.0));
        assert_eq!(
            store.reserve(nonzero(2), store_id()),
            ReserveOutcome::Reserved
        );
        fs::remove_file(dir.name(PRIMARY)).unwrap();
        fs::create_dir(dir.name(PRIMARY)).unwrap();
        assert_eq!(
            store.write_content(nonzero(2), Some(nonzero(1)), &two_host_layout(2400.0)),
            WriteReport::Indeterminate,
            "content replacement onto a directory must fail"
        );
        dir.expect_inspection(&store, Inspection::NonRegularName);
        drop(store);

        expect_blocked_open(&dir, BlockReason::Unreadable, Inspection::NonRegularName);
        let staged = fs::read(dir.name(TEMP)).expect("synced staging survives the failed replace");
        let reservation = reservation_image(None, store_id(), nonzero(2)).unwrap();
        let expected =
            content_image(&reservation, None, nonzero(2), &two_host_layout(2400.0)).unwrap();
        let mut expected_bytes = vec![0; BOUND];
        let expected_len = encode(&expected, &mut expected_bytes).unwrap();
        assert_eq!(staged, expected_bytes[..expected_len]);
        fs::remove_dir(dir.name(PRIMARY)).unwrap();
        expect_blocked_open(
            &dir,
            BlockReason::PrimaryMissingWithAmbiguousTemp,
            blocked(BlockedClass::StagedContent),
        );
        assert_eq!(fs::read(dir.name(TEMP)).unwrap(), staged);
    }

    #[test]
    fn f6_busy_and_inspection_debug_redaction() {
        let path_segment = "f6-private-path";
        let dir = OwnedDir::new(path_segment);
        let lock_bytes = b"test-owned lock bytes";
        fs::write(dir.name(LOCK), lock_bytes).unwrap();
        fs::write(dir.name(TEMP), b"").unwrap();
        let initial = dir.snapshot();
        let (store, recovery) = dir.open();
        assert_blocked(
            &recovery,
            BlockReason::PrimaryMissingWithAmbiguousTemp,
            "empty staging",
        );
        let opened = dir.snapshot();
        assert_eq!(Store::open(&dir.0).err(), Some(OpenError::Busy));
        assert_eq!(dir.snapshot(), opened);
        let rendered = format!("{:?}", store.inspect());
        assert!(!rendered.contains(path_segment));
        assert_eq!(rendered, "Assessed(Blocked(StagedLayoutless))");
        assert_eq!(dir.snapshot(), opened);
        drop(store);
        assert_eq!(dir.snapshot(), initial);
    }
}
