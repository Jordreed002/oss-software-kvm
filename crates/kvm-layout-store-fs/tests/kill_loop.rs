//! Bounded own-child process-kill loop (ADR 0018 §14, amended).
//!
//! The test binary re-runs **itself** as the child — never an application
//! binary, never a GUI — confined to a test-owned temporary directory, and
//! the parent kills only the [`Child`] it spawned, under bounded deadlines
//! and validated cleanup. Every reopen must classify exactly as the §8
//! table allows: a valid primary gives `Restorable` with an image the child
//! wrote; an interrupted **first** write may give `Fresh` **or**
//! `Blocked(PrimaryMissingWithAmbiguousTemp)` — the loop accepts all three
//! per the table and never assumes `Restorable`. Blocked bytes must remain
//! unchanged with no further write permitted. Applied revisions must
//! increase within the supported **process-interruption** model; restored
//! observations need not, so no monotonicity is asserted over every visible
//! state. This is process-interruption evidence only, never power-loss
//! evidence (§16 B-D1/B-D2).

use std::env;
use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use kvm_committed_config::WriteReport;
use kvm_layout::{
    DisplayId, DisplayKey, Edge, HostId, Layout, Rect, StandardDraft, DEFAULT_DISPLAY_CAPACITY,
    DEFAULT_LINK_CAPACITY,
};
use kvm_layout_store::{BlockReason, Recovery, ReserveOutcome, StoreId};

use kvm_layout_store_fs::FsLayoutStore;

type Store = FsLayoutStore<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>;
type StandardLayout = Layout<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>;

const PRIMARY: &str = "committed-layout";
const TEMP: &str = "committed-layout.tmp";

/// The environment variable that marks the child mode.
const ENV_MODE: &str = "KVM_LAYOUT_STORE_FS_KILL_CHILD";
/// The child's test-owned directory.
const ENV_DIR: &str = "KVM_LAYOUT_STORE_FS_KILL_DIR";

/// One fixed caller-supplied store identity for the whole loop, so the
/// parent can check `(store, revision)` pairing on every observation.
const STORE_VALUE: u128 = 0x5eed_0000_0000_0000_0000_0000_0000_0f11;

/// The child stops on its own after this many commits, so a missed kill
/// cannot run away.
const CHILD_MAX_COMMITS: u32 = 20_000;
/// The child gives up after this many open attempts, so a persistent
/// failure cannot loop forever.
const CHILD_MAX_ATTEMPTS: u32 = 100_000;

/// The child's exit code after it saw a blocked store and proved the fence.
const EXIT_SAW_BLOCKED: i32 = 3;

/// The whole loop's wall budget.
const LOOP_DEADLINE: Duration = Duration::from_mins(3);
/// One wait's wall budget.
const WAIT_BUDGET: Duration = Duration::from_secs(15);

const HOST_WEST: u128 = 0x11;
const HOST_EAST: u128 = 0x22;

/// The deterministic layout committed at `revision`: two hosts with the
/// east display's `x` a pure function of the revision.
fn layout_for(revision: u64) -> StandardLayout {
    two_host_layout(east_x(revision))
}

fn east_x(revision: u64) -> f64 {
    1920.0 + f64::from(u32::try_from(revision % 900).unwrap_or(0)) * 4.0
}

fn two_host_layout(east_x: f64) -> StandardLayout {
    let mut draft = StandardDraft::new();
    let west = DisplayKey::new(
        HostId::new(HOST_WEST).expect("nonzero host"),
        DisplayId::new(1).expect("nonzero display"),
    );
    let east = DisplayKey::new(
        HostId::new(HOST_EAST).expect("nonzero host"),
        DisplayId::new(2).expect("nonzero display"),
    );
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

/// A fixed-seed xorshift generator: the kill points are spread without a
/// clock or a real random source, so failures reproduce from the seed.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next(&mut self) -> u64 {
        let mut state = self.0;
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        self.0 = state;
        state
    }
}

// ---------------------------------------------------------------------------
// Child mode: commit in a loop in the test-owned directory until killed.
// ---------------------------------------------------------------------------

/// The child half of the loop. Spawned by [`process_kill_loop`] through the
/// test-binary self re-invocation; without the environment marker it returns
/// immediately, so a plain `cargo test` run executes nothing here.
#[test]
fn child_loop() {
    let Some(dir) = env::var_os(ENV_DIR) else {
        return;
    };
    assert!(env::var_os(ENV_MODE).is_some(), "child mode is explicit");
    let dir = PathBuf::from(dir);
    let store_id = StoreId::new(STORE_VALUE).expect("nonzero store value");
    let first = NonZeroU64::new(1).expect("nonzero");

    let mut commits = 0u32;
    let mut attempts = 0u32;
    while commits < CHILD_MAX_COMMITS && attempts < CHILD_MAX_ATTEMPTS {
        attempts += 1;
        let Ok((mut store, recovery)) = Store::open(&dir) else {
            break;
        };
        let (next, owner_committed) = match recovery {
            Recovery::Fresh { .. } => (1, None),
            Recovery::Restorable { image, .. } => {
                // The next revision is above the persisted high-water mark;
                // the owner's committed record is the image's.
                let committed = image.committed().map(|(revision, _)| revision);
                (image.reserved().saturating_add(1), committed)
            }
            Recovery::Blocked(_) => {
                // No reset path exists (§8): prove the fence once — both
                // writes refuse without I/O — then never touch the bytes
                // again.
                assert_eq!(store.reserve(first, store_id), ReserveOutcome::NotReserved);
                assert_eq!(
                    store.write_content(first, None, &two_host_layout(0.0)),
                    WriteReport::Indeterminate
                );
                std::process::exit(EXIT_SAW_BLOCKED);
            }
        };
        let Some(revision) = NonZeroU64::new(next) else {
            break;
        };
        if store.reserve(revision, store_id) != ReserveOutcome::Reserved {
            continue;
        }
        if store.write_content(revision, owner_committed, &layout_for(revision.get()))
            == WriteReport::Applied
        {
            commits += 1;
        }
        // A short pause spreads kill points across and between phases.
        thread::sleep(Duration::from_micros(200));
    }
}

// ---------------------------------------------------------------------------
// Parent mode: spawn, kill at a seeded point, classify per §8, repeat.
// ---------------------------------------------------------------------------

#[test]
fn process_kill_loop() {
    let mut rng = Rng::new(0x0123_4567_89ab_cdef);
    let base = owned_base();
    let deadline = Instant::now() + LOOP_DEADLINE;
    let mut observations = [0usize; 3];
    let mut saw_committed = false;

    let mut round = 0usize;
    while round < 12 {
        assert!(
            Instant::now() < deadline,
            "the loop stays within its budget"
        );
        let dir = iteration_dir(&base, round);
        let mut max_reserved = 0u64;
        let mut max_committed = 0u64;
        let mut saw_primary = false;

        // Up to three kills against the same directory, so later-stage
        // interruptions are sampled too; a blocked store ends the directory.
        for kill in 0..3 {
            assert!(
                Instant::now() < deadline,
                "the loop stays within its budget"
            );
            // The first kill of a fresh directory waits long enough for at
            // least one commit; later kills land mid-loop.
            let millis = if kill == 0 && round.is_multiple_of(2) {
                250
            } else {
                3 + rng.next() % 50
            };
            let mut child = spawn_child(&dir);
            thread::sleep(Duration::from_millis(millis));
            // Only the owned child is killed. The child's own 20 000-commit
            // bound makes an early natural exit implausible, and the
            // classification below is what the loop asserts either way.
            child.kill().expect("kill the owned child");
            wait_bounded(&mut child, &deadline);

            let recovery = {
                let (store, recovery) = Store::open(&dir).expect("reopen after the kill");
                drop(store);
                recovery
            };
            match recovery {
                Recovery::Fresh { .. } => {
                    observations[0] += 1;
                    assert!(
                        !saw_primary,
                        "a primary that once existed cannot vanish (§8)"
                    );
                }
                Recovery::Restorable { image, .. } => {
                    observations[1] += 1;
                    saw_primary = true;
                    assert_eq!(image.store().get(), STORE_VALUE, "one identity per store");
                    let reserved = image.reserved();
                    assert!(
                        reserved >= max_reserved,
                        "the high-water mark never falls in the process-interruption model"
                    );
                    max_reserved = reserved;
                    if let Some((committed, layout)) = image.committed() {
                        saw_committed = true;
                        let value = committed.get();
                        assert!(
                            value >= max_committed,
                            "Applied revisions increase within the supported model"
                        );
                        assert!(reserved >= value, "reserved covers every content phase");
                        assert_layout_matches(layout, value);
                        max_committed = value;
                    }
                }
                Recovery::Blocked(reason) => {
                    observations[2] += 1;
                    // Only an interrupted first write can block here: the
                    // loop corrupts nothing and renames atomically in this
                    // model. Fresh and Blocked are both table-allowed
                    // outcomes of it (amended §14); Restorable never applies.
                    assert_eq!(
                        reason,
                        BlockReason::PrimaryMissingWithAmbiguousTemp,
                        "an absent primary with an ambiguous empty or torn temp blocks; \
                         no reset and no auto-delete"
                    );
                    assert!(
                        !saw_primary,
                        "a primary that once existed cannot vanish (§8)"
                    );
                    blocked_bytes_stay_preserved(&dir, &deadline);
                    // The directory is permanently blocked at this stage:
                    // continue the loop in a fresh one.
                    break;
                }
            }
        }
        round += 1;
    }

    assert!(
        observations[1] > 0 && saw_committed,
        "kill loop must observe committed content"
    );
    eprintln!(
        "kill-loop observations: Fresh={} Restorable={} Blocked={}",
        observations[0], observations[1], observations[2]
    );
    guarded_cleanup(&base);
}

/// Spawns the test binary itself in child mode against `dir`. The child is
/// only this test binary in a test-owned directory — no application binary,
/// no GUI — with silenced output.
fn spawn_child(dir: &Path) -> Child {
    Command::new(env::current_exe().expect("the test binary path"))
        .arg("--exact")
        .arg("child_loop")
        .env(ENV_MODE, "1")
        .env(ENV_DIR, dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the owned child")
}

/// Waits for a killed child under a bounded deadline, polling so no wait
/// can hang forever.
fn wait_bounded(child: &mut Child, deadline: &Instant) -> ExitStatus {
    let until = Instant::now() + WAIT_BUDGET;
    loop {
        if let Some(status) = child.try_wait().expect("the child is ours") {
            return status;
        }
        assert!(
            Instant::now() < until && Instant::now() < *deadline,
            "bounded wait"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

/// A blocked directory must stay byte-identical with no further write: a
/// fresh child sees the block, proves the fence and exits with the marker,
/// and the bytes are compared before and after.
fn blocked_bytes_stay_preserved(dir: &Path, deadline: &Instant) {
    let before = snapshot(dir);

    let mut child = spawn_child(dir);
    let status = wait_bounded(&mut child, deadline);
    assert_eq!(
        status.code(),
        Some(EXIT_SAW_BLOCKED),
        "the probe child must see the block and refuse"
    );

    let recovery = {
        let (store, recovery) = Store::open(dir).expect("reopen the blocked directory");
        drop(store);
        recovery
    };
    assert!(
        matches!(
            recovery,
            Recovery::Blocked(BlockReason::PrimaryMissingWithAmbiguousTemp)
        ),
        "still blocked: {recovery:?}"
    );
    assert_eq!(snapshot(dir), before, "blocked bytes remain unchanged");
}

/// The bytes of the two content names, for preservation comparisons.
fn snapshot(dir: &Path) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    (
        fs::read(dir.join(PRIMARY)).ok(),
        fs::read(dir.join(TEMP)).ok(),
    )
}

/// The east `x` is compared for exact equality: both sides run the same
/// deterministic arithmetic on the revision, and the codec round-trips the
/// bit pattern, so any difference is a real mismatch.
#[allow(clippy::float_cmp)]
fn assert_layout_matches(layout: &StandardLayout, revision: u64) {
    let (_, east) = layout
        .displays()
        .find(|(key, _)| key.host.get() == HOST_EAST)
        .expect("the east display");
    assert_eq!(east.x(), east_x(revision), "the layout the child wrote");
}

/// The loop's owned base under the temp directory: created fresh with
/// `create_dir`, so a preexisting directory is never adopted or deleted.
fn owned_base() -> PathBuf {
    let base = env::temp_dir().join(format!("kvm-layout-store-fs-kill-{}", std::process::id()));
    fs::create_dir(&base).expect("a fresh owned base directory");
    base
}

/// One test-owned iteration directory under `base`.
fn iteration_dir(base: &Path, round: usize) -> PathBuf {
    let dir = base.join(format!("round-{round}"));
    fs::create_dir(&dir).expect("a fresh owned round directory");
    dir
}

/// Removes the base only after validating that it is the loop's own fresh
/// directory under the temp directory, and that every child path stays
/// inside it, before any recursive removal.
fn guarded_cleanup(base: &Path) {
    let temp_root = env::temp_dir();
    let name = base
        .file_name()
        .and_then(|name| name.to_str())
        .expect("a named base");
    assert!(
        base.starts_with(&temp_root) && name.starts_with("kvm-layout-store-fs-kill-"),
        "cleanup stays under the owned base"
    );
    for entry in fs::read_dir(base).expect("the owned base is readable") {
        let entry = entry.expect("the owned base is readable");
        let path = entry.path();
        assert!(path.starts_with(base), "cleanup stays under the owned base");
        if path.is_dir() {
            fs::remove_dir_all(&path).expect("remove an owned round directory");
        } else {
            fs::remove_file(&path).expect("remove an owned file");
        }
    }
    fs::remove_dir(base).expect("remove the owned base");
}
