//! ADR 0020 §10 acceptance rows V1–V21 (V22's tree/lockfile/source checks
//! and V23's unchanged adjacent suites run as validation commands outside
//! this file). Every public call goes through the stored rig wrappers,
//! which run the shared state checker. Commit wrappers check K4, session
//! wrappers check K8, and rejection wrappers check K9/K12. K1 is checked
//! in its dedicated rows, K3 by source review, K10/K13 by outcome checks
//! and source review, and K14 in the abandonment rows. Restored refusal
//! uses the labelled readiness fixture in V4.
//!
//! Every test owns unique directories directly under the process temp root:
//! the name is the process id, the test name and an in-test counter, and
//! `create_dir` failing on an existing name is a failure, never a reuse. A
//! guard holds the wrapper and drops it **before** cleanup; cleanup removes
//! only the three store names — a file at a name, or a directory obstacle
//! the test itself created — and then one non-recursive `remove_dir`, which
//! fails loudly if anything else is left. `remove_dir_all` is never used,
//! and no test uses a path it did not create. No test spawns a thread or
//! process, sleeps, reads a clock (the fake clock only advances its own
//! counter), opens IPC, enables `native-injection` or `test-support`, or
//! touches `kvm-agent`.

use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use kvm_agent_model::Phase;
use kvm_committed_config::{Base, InventoryGeneration, Rejected};
use kvm_layout::{DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY};
use kvm_layout_store::{
    decode, encode, max_encoded_len, reservation_image, BlockReason, StoreId, StoreImage,
};
use kvm_layout_store_fs::OpenError;

use super::{
    active_epoch, assert_configured_unchanged, check_configured, clock_of, east_key, generation,
    layout_signature, route_gate, simulated_factory, snapshot_configured, stage_draft,
    staged_signature, west_key, window_probe_draft, ConfiguredRejection, ConfiguredSnapshot, Edge,
    FactoryFlaw, LeaseView, Rect, TestDraft, DRAIN_BUDGET, TEST_READINESS_FIXTURE,
};
use crate::stored::{
    AbandonPoint, Origin, StorePhase, StoredCommit, StoredCoordinator, StoredOpenError,
    StoredRejection, WriteView,
};
use crate::{Progress, Rejection};

// ---------------------------------------------------------------------------
// Constants, types and the directory guard.
// ---------------------------------------------------------------------------

/// The primary name (ADR 0018 §5): the only authoritative content.
const PRIMARY: &str = "committed-layout";
/// The staging name (ADR 0018 §5): never authoritative.
const TEMP: &str = "committed-layout.tmp";
/// The lock name (ADR 0018 §5): content unused, never deleted by the store.
const LOCK: &str = "committed-layout.lock";

/// The candidate identity for the first wrapper of a directory.
const STORE_A: u128 = 0x0abc_def0_1234_5678_feed_face_bead_0111;
/// A different candidate, to prove a restorable open ignores it (V4).
const STORE_B: u128 = STORE_A.wrapping_add(1);

/// Distinct instance epochs for the cross-instance rows.
const INSTANCE_A: u128 = 0x00a1_ce00_0000_0000_0000_0000_0000_0001;
const INSTANCE_B: u128 = 0x00b0_b000_0000_0000_0000_0000_0000_0002;

/// The stored coordinator under test, at the default `kvm-layout` capacities.
type TestStored =
    StoredCoordinator<super::SimulatedFactory, DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>;

/// The image shape the rig decodes and encodes.
type StandardImage = StoreImage<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>;

/// A store identity from a nonzero value.
fn store_id(value: u128) -> StoreId {
    StoreId::new(value).expect("nonzero store value")
}

/// A nonzero revision or generation.
fn nonzero(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).expect("nonzero value")
}

/// The in-test counter for unique directory names.
static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// One owned store directory (§10): the name is the process id, the test
/// name and an in-test counter, and an existing name is a failure, never a
/// reuse. The guard holds the wrapper so the drop order is enforced: the
/// wrapper — and its lock — is dropped before any name is removed. Cleanup
/// removes only the three names (a file, or a directory obstacle the test
/// created) and then one non-recursive `remove_dir`, which fails loudly if
/// anything else is left. `remove_dir_all` is never used.
struct OwnedDir {
    dir: PathBuf,
    wrapper: Option<TestStored>,
}

impl OwnedDir {
    /// Creates the uniquely named directory. `create_dir` failing on an
    /// existing name guarantees ownership: a preexisting directory is never
    /// adopted or deleted.
    fn new(test: &str) -> Self {
        let unique = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kvm-keyboard-coordinator-stored-tests-{}-{test}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&dir).expect("a fresh owned test directory");
        Self { dir, wrapper: None }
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

    /// Holds one wrapper. Releasing it first is the test's job (`release`).
    fn hold(&mut self, wrapper: TestStored) {
        assert!(self.wrapper.is_none(), "one wrapper at a time");
        self.wrapper = Some(wrapper);
    }

    /// The held wrapper, exclusively.
    fn stored(&mut self) -> &mut TestStored {
        self.wrapper.as_mut().expect("a held wrapper")
    }

    /// Drops the held wrapper, releasing the lock.
    fn release(&mut self) {
        drop(self.wrapper.take());
    }
}

impl Drop for OwnedDir {
    fn drop(&mut self) {
        // The wrapper drops first, releasing the lock before any name is
        // touched (§10's guard-before-cleanup rule).
        drop(self.wrapper.take());
        if std::thread::panicking() {
            // A failed test keeps its bytes for inspection; nothing outside
            // this owned directory was ever touched.
            return;
        }
        for name in [PRIMARY, TEMP, LOCK] {
            let path = self.dir.join(name);
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_dir() => {
                    fs::remove_dir(&path).expect("remove a directory obstacle this test created");
                }
                Ok(_) => fs::remove_file(&path).expect("remove an owned name"),
                Err(_) => {}
            }
        }
        fs::remove_dir(&self.dir).expect("the owned directory holds nothing else");
    }
}

/// The held wrapper, shared.
fn shared(env: &OwnedDir) -> &TestStored {
    env.wrapper.as_ref().expect("a held wrapper")
}

// ---------------------------------------------------------------------------
// The §10 snapshot helper and the decoding evidence.
// ---------------------------------------------------------------------------

/// What one owned name showed: absent, a directory obstacle, the bytes, or a
/// file whose bytes this process may not read because the live wrapper
/// holds the lock over them (Windows locks the byte range; the primary and
/// temp names are never locked, so their bytes always read).
#[derive(Clone, Debug, PartialEq, Eq)]
enum NameView {
    /// The name is not bound.
    Absent,
    /// A directory occupies the name (a test-owned obstacle).
    Directory,
    /// A file exists whose bytes cannot be read while the lock is held.
    Locked,
    /// The file's bytes.
    Bytes(Vec<u8>),
}

/// The §10 snapshot: presence and bytes of the three names. It only reads;
/// it never writes.
fn snapshot(dir: &Path) -> [NameView; 3] {
    let mut views = [NameView::Absent, NameView::Absent, NameView::Absent];
    for (index, name) in [PRIMARY, TEMP, LOCK].into_iter().enumerate() {
        views[index] = match fs::symlink_metadata(dir.join(name)) {
            Ok(meta) if meta.is_dir() => NameView::Directory,
            Ok(_) => match fs::read(dir.join(name)) {
                Ok(bytes) => NameView::Bytes(bytes),
                // A regular file that cannot be read while this process
                // holds the lock: present, with the bytes unavailable.
                Err(_) => NameView::Locked,
            },
            Err(_) => NameView::Absent,
        };
    }
    views
}

/// Decodes the primary file, asserting a strict decode (K2, K5, K6).
fn decode_primary(env: &OwnedDir) -> StandardImage {
    let bytes = fs::read(env.primary()).expect("the primary exists");
    let image: StandardImage = decode(&bytes).expect("a strictly decodable primary");
    image
}

/// The canonical bytes of `image`, through the public encoder, for files the
/// test writes itself (V2's stale temp, V5 and V10's hand-built primaries).
fn encoded(image: &StandardImage) -> Vec<u8> {
    let mut buffer =
        vec![0u8; max_encoded_len::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>()];
    let len = encode(image, &mut buffer).expect("the bound always suffices");
    buffer.truncate(len);
    buffer
}

// ---------------------------------------------------------------------------
// The K-checker, the K7 capture and the call wrappers.
// ---------------------------------------------------------------------------

/// Per-test state the K-checker needs: the expected store binding and every
/// revision returned as `Committed` (for K6).
struct StoredCtx {
    binding: u128,
    committed: Vec<u64>,
    pinned_bytes: Option<Vec<u8>>,
}

impl StoredCtx {
    fn fresh(binding: u128) -> Self {
        Self {
            binding,
            committed: Vec::new(),
            pinned_bytes: None,
        }
    }
}

/// The K1–K11 checker (§10), run in addition to I1–I8 and J1–J8 through the
/// inner configured coordinator after every public call. K1 is per-row;
/// K3 is source review
/// plus the V22 commands, not a runtime check; K10's publication rule is
/// enforced by construction and by the per-row assertions on outcomes.
fn check_stored(env: &OwnedDir, ctx: &StoredCtx) {
    let stored = shared(env);
    check_configured(stored.test_configured());
    let owner = stored.config();
    let status = stored.status();
    let breached = status.writes == WriteView::Breached;
    // K2, K5 and K6, evidenced by decoding the test-owned primary. A name a
    // test obstacle occupies or a file that does not decode skips the
    // decode-based checks; the rows that create such states assert their
    // exact outcomes themselves.
    if let Ok(bytes) = fs::read(env.primary()) {
        if let Ok(image) = decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&bytes) {
            // K2: the file's identity is the binding, which never changes in
            // a wrapper's lifetime or across reopens of the directory.
            assert_eq!(
                image.store().get(),
                ctx.binding,
                "K2: the primary's identity left the binding"
            );
            // K6: the decoded high-water mark covers every committed
            // revision.
            for revision in &ctx.committed {
                assert!(
                    image.reserved() >= *revision,
                    "K6: the high-water mark fell below a committed revision"
                );
            }
            // K5: for a settled, unbreached wrapper at rest — no pending
            // slot, so no abandonment switch fired — memory and disk agree.
            // An abandonment leaves the disk legitimately ahead of memory
            // (§6), exactly the state K4 carves out.
            if !breached && owner.is_settled() && !owner.has_pending_commit() {
                match owner.committed() {
                    None => assert!(
                        image.committed().is_none(),
                        "K5: memory holds no record, the disk does"
                    ),
                    Some(record) => {
                        let (revision, layout) = image.committed().expect("K5: a disk record");
                        assert_eq!(revision.get(), record.revision().get(), "K5: revision");
                        assert_eq!(
                            layout_signature(layout),
                            layout_signature(record.layout()),
                            "K5: the layouts differ, display by display and edge by edge"
                        );
                    }
                }
            }
        }
    }
    // K6: committed revisions strictly increase within a test run.
    for pair in ctx.committed.windows(2) {
        assert!(
            pair[1] > pair[0],
            "K6: a Committed revision did not strictly increase"
        );
    }
    // K7: while a lease is held, the primary's bytes equal those captured
    // when the lease was taken. Skipped only when the primary is unreadable
    // because a test-owned obstacle occupies the name — the wrapper cannot
    // be the writer then, and V18 asserts K7 strictly with no obstacles.
    if let (Some(pinned), Ok(bytes)) = (&ctx.pinned_bytes, fs::read(env.primary())) {
        assert!(
            stored.pinned().is_some(),
            "K7: captured pinned bytes without a held lease"
        );
        assert_eq!(&bytes, pinned, "K7: the primary moved under a held lease");
    }
    // K11: a restored record carries no generation until this wrapper has
    // returned a `Committed` of its own.
    if status.origin == Origin::Restored && ctx.committed.is_empty() {
        if let Some(record) = owner.committed() {
            assert!(
                record.inventory().is_none(),
                "K11: a restored record carries a generation"
            );
        }
    }
}

/// Maintains the K7 capture: bytes are captured when a lease appears and
/// dropped when it ends.
fn capture_pinned(env: &OwnedDir, ctx: &mut StoredCtx) {
    if shared(env).pinned().is_some() {
        if ctx.pinned_bytes.is_none() {
            ctx.pinned_bytes = Some(fs::read(env.primary()).expect("a primary under a held lease"));
        }
    } else {
        ctx.pinned_bytes = None;
    }
}

/// Opens a wrapper over `dir` with a fresh simulated factory.
fn open_stored(dir: &Path, instance: u128, candidate: u128) -> Result<TestStored, StoredOpenError> {
    StoredCoordinator::open(dir, instance, simulated_factory(), store_id(candidate))
}

/// Opens a wrapper over `dir` around a factory carrying `flaw`.
fn open_stored_with(
    dir: &Path,
    instance: u128,
    candidate: u128,
    flaw: FactoryFlaw,
) -> Result<TestStored, StoredOpenError> {
    let mut factory = simulated_factory();
    factory.flaw = flaw;
    StoredCoordinator::open(dir, instance, factory, store_id(candidate))
}

/// Drops the held wrapper and reopens with `instance` and `candidate`,
/// updating the K2 binding to the file's identity when the primary decodes,
/// and re-running the checker.
fn reopen(
    env: &mut OwnedDir,
    ctx: &mut StoredCtx,
    instance: u128,
    candidate: u128,
) -> Result<(), StoredOpenError> {
    let prior_binding = fs::read(env.primary()).ok().and_then(|bytes| {
        decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&bytes)
            .ok()
            .map(|image| image.store().get())
    });
    env.release();
    let wrapper = open_stored(env.path(), instance, candidate)?;
    env.hold(wrapper);
    ctx.binding = match fs::read(env.primary()) {
        Ok(bytes) => match decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&bytes) {
            Ok(image) => image.store().get(),
            Err(_) => candidate,
        },
        Err(_) => candidate,
    };
    ctx.pinned_bytes = None;
    if let Some(previous) = prior_binding {
        assert_eq!(
            ctx.binding, previous,
            "K2: reopen changed the store identity"
        );
    }
    check_stored(env, ctx);
    Ok(())
}

/// The shared post-call bookkeeping for forwarded session operations: the
/// three names never moved (K8), a rejection left everything unchanged
/// unless this very call ran the §6 breach detection (K9), the K7 capture is
/// maintained, and I1–I8, J1–J8 and K1–K11 hold.
fn post_session(
    env: &mut OwnedDir,
    ctx: &mut StoredCtx,
    before: &[NameView; 3],
    configured_before: &ConfiguredSnapshot,
    writes_before: WriteView,
    rejected: bool,
    what: &str,
) {
    assert_eq!(
        &snapshot(env.path()),
        before,
        "K8: {what} touched the three names"
    );
    let writes = shared(env).status().writes;
    let breached_during = writes == WriteView::Breached && writes_before != WriteView::Breached;
    if rejected && !breached_during {
        assert_configured_unchanged(shared(env).test_configured(), configured_before, what);
        assert_eq!(writes, writes_before, "K9: {what} moved the write view");
    }
    capture_pinned(env, ctx);
    check_stored(env, ctx);
}

/// Wraps `resume`.
fn scall_resume(env: &mut OwnedDir, ctx: &mut StoredCtx) -> Result<Progress, ConfiguredRejection> {
    let before = snapshot(env.path());
    let configured_before = snapshot_configured(shared(env).test_configured());
    let writes_before = shared(env).status().writes;
    let out = env.stored().resume(TEST_READINESS_FIXTURE);
    post_session(
        env,
        ctx,
        &before,
        &configured_before,
        writes_before,
        out.is_err(),
        "resume",
    );
    out
}

/// Wraps `step`.
fn scall_step(env: &mut OwnedDir, ctx: &mut StoredCtx) -> Progress {
    let before = snapshot(env.path());
    let configured_before = snapshot_configured(shared(env).test_configured());
    let writes_before = shared(env).status().writes;
    let out = env.stored().step(TEST_READINESS_FIXTURE);
    post_session(
        env,
        ctx,
        &before,
        &configured_before,
        writes_before,
        false,
        "step",
    );
    out
}

/// Wraps `pause`.
fn scall_pause(env: &mut OwnedDir, ctx: &mut StoredCtx) -> Progress {
    let before = snapshot(env.path());
    let configured_before = snapshot_configured(shared(env).test_configured());
    let writes_before = shared(env).status().writes;
    let out = env.stored().pause();
    post_session(
        env,
        ctx,
        &before,
        &configured_before,
        writes_before,
        false,
        "pause",
    );
    out
}

/// Wraps `failsafe`.
fn scall_failsafe(env: &mut OwnedDir, ctx: &mut StoredCtx) -> Progress {
    let before = snapshot(env.path());
    let configured_before = snapshot_configured(shared(env).test_configured());
    let writes_before = shared(env).status().writes;
    let out = env.stored().failsafe();
    post_session(
        env,
        ctx,
        &before,
        &configured_before,
        writes_before,
        false,
        "failsafe",
    );
    out
}

/// Wraps `retry_cleanup`.
fn scall_retry(env: &mut OwnedDir, ctx: &mut StoredCtx) -> Result<Progress, ConfiguredRejection> {
    let before = snapshot(env.path());
    let configured_before = snapshot_configured(shared(env).test_configured());
    let writes_before = shared(env).status().writes;
    let out = env.stored().retry_cleanup();
    post_session(
        env,
        ctx,
        &before,
        &configured_before,
        writes_before,
        out.is_err(),
        "retry_cleanup",
    );
    out
}

/// Wraps `record_observation_loss`.
fn scall_observation_loss(env: &mut OwnedDir, ctx: &mut StoredCtx) -> Progress {
    let before = snapshot(env.path());
    let configured_before = snapshot_configured(shared(env).test_configured());
    let writes_before = shared(env).status().writes;
    let out = env.stored().record_observation_loss();
    post_session(
        env,
        ctx,
        &before,
        &configured_before,
        writes_before,
        false,
        "record_observation_loss",
    );
    out
}

/// Wraps `advance_inventory_generation`.
fn scall_advance(
    env: &mut OwnedDir,
    ctx: &mut StoredCtx,
    next: InventoryGeneration,
) -> Result<(), Rejected> {
    let before = snapshot(env.path());
    let configured_before = snapshot_configured(shared(env).test_configured());
    let writes_before = shared(env).status().writes;
    let out = env.stored().advance_inventory_generation(next);
    post_session(
        env,
        ctx,
        &before,
        &configured_before,
        writes_before,
        out.is_err(),
        "advance_inventory_generation",
    );
    out
}

/// Wraps `commit`: records the revision of every `Committed` (K6), asserts
/// K4 (no pending slot survives a returned commit, except after a breach or
/// an armed abandonment) and K9 (an ordinary refusal — a `Configured(_)` one,
/// or `Breached` on a wrapper that was already breached — changes nothing),
/// then runs the checker.
fn scall_commit(
    env: &mut OwnedDir,
    ctx: &mut StoredCtx,
    draft: &TestDraft,
) -> Result<StoredCommit, StoredRejection> {
    let before = snapshot(env.path());
    let configured_before = snapshot_configured(shared(env).test_configured());
    let writes_before = shared(env).status().writes;
    let out = env.stored().commit(draft);
    if let Ok(StoredCommit::Committed(revision)) = &out {
        ctx.committed.push(revision.get());
    }
    let writes = shared(env).status().writes;
    // K4: a pending slot may survive only a `Breached` return.
    if shared(env).test_configured().config().has_pending_commit() {
        assert!(
            matches!(out, Err(StoredRejection::Breached)),
            "K4: a pending slot survived {out:?}"
        );
    }
    // K9: only an ordinary refusal is immutable. An abandonment's
    // `Err(Breached)` mutated the owner on purpose, and an in-call breach is
    // a transition, not a rejection.
    let ordinary_refusal = match &out {
        Err(StoredRejection::Configured(_)) => true,
        Err(StoredRejection::Breached) => writes_before == WriteView::Breached,
        Ok(_) => false,
    };
    if ordinary_refusal {
        assert_configured_unchanged(
            shared(env).test_configured(),
            &configured_before,
            "an ordinary refused commit",
        );
        assert_eq!(
            snapshot(env.path()),
            before,
            "K9: an ordinary refused commit touched the three names"
        );
        assert_eq!(
            writes, writes_before,
            "K9: an ordinary refused commit moved the write view"
        );
    }
    capture_pinned(env, ctx);
    check_stored(env, ctx);
    out
}

/// Stages the standard two-display draft over `base`.
fn stage(env: &OwnedDir, base: Base, inventory: InventoryGeneration, origin_x: f64) -> TestDraft {
    stage_draft(shared(env).config(), base, inventory, origin_x)
}

/// The `Base` a new draft on this wrapper would replace.
fn current_base(env: &OwnedDir) -> Base {
    match shared(env).config().committed() {
        None => Base::Uncommitted,
        Some(record) => Base::Revision(record.revision()),
    }
}

/// Advances generation 1 and commits the first revision, returning it.
fn first_commit(env: &mut OwnedDir, ctx: &mut StoredCtx, origin_x: f64) -> u64 {
    scall_advance(env, ctx, generation(1)).expect("generation 1");
    let draft = stage(env, Base::Uncommitted, generation(1), origin_x);
    match scall_commit(env, ctx, &draft) {
        Ok(StoredCommit::Committed(revision)) => revision.get(),
        other => panic!("the first commit must succeed: {other:?}"),
    }
}

/// Drives the held wrapper from a committed, released state to `Sharing`.
fn sreached_sharing(env: &mut OwnedDir, ctx: &mut StoredCtx) {
    assert_eq!(scall_resume(env, ctx), Ok(Progress::Preparing));
    assert_eq!(scall_step(env, ctx), Progress::SessionReady);
    assert_eq!(scall_step(env, ctx), Progress::Sharing);
}

/// Runs a closing slot to completion through the stored wrappers.
fn sdrain_to_completion(env: &mut OwnedDir, ctx: &mut StoredCtx) -> Progress {
    for _ in 0..16 {
        let progress = scall_step(env, ctx);
        if matches!(
            progress,
            Progress::DrainedConfirmed | Progress::DrainedUnconfirmed
        ) {
            return progress;
        }
    }
    panic!("the stored drain did not complete in 16 steps");
}

/// Asserts the §5 commit window is closed on the stored wrapper, with no
/// mutation and no I/O (the wrapper asserts K9).
fn assert_window_closed_stored(env: &mut OwnedDir, ctx: &mut StoredCtx) {
    let probe = window_probe_draft();
    assert_eq!(
        scall_commit(env, ctx, &probe),
        Err(StoredRejection::Configured(
            ConfiguredRejection::CommitWindowClosed
        )),
        "the commit window must be closed"
    );
}

/// The C17 recipe on a stored wrapper: hold one route reservation across the
/// close, let the fake clock pass the drain budget, and drain to an
/// unconfirmed completion with failed cleanup.
fn c17_drain_timeout(env: &mut OwnedDir, ctx: &mut StoredCtx) {
    let inner = shared(env).test_configured().inner();
    let epoch = active_epoch(inner);
    let gate = route_gate(inner);
    let reservation = gate.reserve(epoch).expect("reserve under the open epoch");
    assert_eq!(scall_pause(env, ctx), Progress::Closing);
    clock_of(shared(env).test_configured().inner()).advance(DRAIN_BUDGET + 1);
    assert_eq!(scall_step(env, ctx), Progress::DrainAdvanced);
    assert_eq!(sdrain_to_completion(env, ctx), Progress::DrainedUnconfirmed);
    assert!(
        shared(env)
            .test_configured()
            .inner()
            .lifecycle
            .cleanup_failed(),
        "the drain timed out unconfirmed"
    );
    drop(reservation);
}

/// The V18 retained-teardown reopen: drop the retained wrapper, reopen, and
/// assert `Restored` at the pinned revision with the identical map,
/// unlatched, unpoisoned, no lease, `inventory() == None`.
fn reopen_retained(env: &mut OwnedDir, ctx: &mut StoredCtx) {
    let pinned = shared(env)
        .pinned()
        .expect("the retained lease pins a record");
    let (revision, signature) = (pinned.revision().get(), layout_signature(pinned.layout()));
    env.release();
    reopen(env, ctx, 2, STORE_B).expect("reopen after the retained teardown");
    assert_eq!(shared(env).status().origin, Origin::Restored);
    let inner = shared(env).test_configured().inner();
    assert_eq!(inner.lifecycle.phase(), Phase::Paused);
    assert!(!inner.lifecycle.is_latched());
    assert!(!inner.poisoned);
    assert!(!shared(env).config().has_use_lease());
    let record = shared(env)
        .config()
        .committed()
        .expect("the restored record");
    assert_eq!(record.revision().get(), revision);
    assert!(
        record.inventory().is_none(),
        "a restored record carries no generation"
    );
    assert_eq!(
        layout_signature(record.layout()),
        signature,
        "the restored map is the map the dropped session used"
    );
}

// ---------------------------------------------------------------------------
// V1: fresh open.
// ---------------------------------------------------------------------------

#[test]
fn v01_fresh_open() {
    let mut env = OwnedDir::new("v01");
    let mut ctx = StoredCtx::fresh(STORE_A);
    let wrapper = open_stored(env.path(), 1, STORE_A).expect("a fresh store opens");
    env.hold(wrapper);
    assert_eq!(shared(&env).status().origin, Origin::Fresh);
    assert_eq!(shared(&env).status().writes, WriteView::Open);
    assert_eq!(
        scall_resume(&mut env, &mut ctx),
        Err(ConfiguredRejection::Config(Rejected::NothingCommitted))
    );
    // The directory contains only the (empty) lock name, and the factory was
    // never invoked.
    let names = snapshot(env.path());
    assert_eq!(names[0], NameView::Absent, "no primary");
    assert_eq!(names[1], NameView::Absent, "no temp");
    let lock_present_and_empty = match &names[2] {
        NameView::Locked => true,
        NameView::Bytes(bytes) => bytes.is_empty(),
        other => panic!("only the lock name may exist: {names:?}, lock was {other:?}"),
    };
    assert!(
        lock_present_and_empty,
        "only the (empty) lock name: {names:?}"
    );
    assert_eq!(
        shared(&env).test_configured().inner().factory.assembles,
        0,
        "the factory is never invoked"
    );
}

// ---------------------------------------------------------------------------
// V2: fresh with a stale reservation-only temp.
// ---------------------------------------------------------------------------

#[test]
fn v02_fresh_with_stale_reservation_temp() {
    let mut env = OwnedDir::new("v02");
    // A stale reservation-only temp, written by the test through the public
    // encoder: a first reservation interrupted before the replace.
    let stale: StandardImage = reservation_image(None, store_id(STORE_A), nonzero(1))
        .expect("the first reservation image");
    fs::write(env.temp(), encoded(&stale)).expect("write the stale temp");
    let mut ctx = StoredCtx::fresh(STORE_A);
    let wrapper = open_stored(env.path(), 1, STORE_A).expect("open over the stale temp");
    env.hold(wrapper);
    assert_eq!(shared(&env).status().origin, Origin::Fresh);
    // The first commit is revision 1 under the candidate identity, and the
    // stale temp has been replaced away.
    let revision = first_commit(&mut env, &mut ctx, 0.0);
    assert_eq!(revision, 1);
    let image = decode_primary(&env);
    assert_eq!(image.store().get(), STORE_A);
    assert_eq!(image.reserved(), 1);
    assert_eq!(image.committed().expect("committed").0.get(), 1);
    assert!(!env.temp().exists(), "the stale temp was replaced");
}

// ---------------------------------------------------------------------------
// V3: first commit and the full session cycle.
// ---------------------------------------------------------------------------

#[test]
fn v03_first_commit_and_cycle() {
    let mut env = OwnedDir::new("v03");
    let mut ctx = StoredCtx::fresh(STORE_A);
    let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
    env.hold(wrapper);
    let revision = first_commit(&mut env, &mut ctx, 0.0);
    assert_eq!(revision, 1);
    let image = decode_primary(&env);
    assert_eq!(image.store().get(), STORE_A);
    assert_eq!(image.reserved(), 1);
    let (committed, layout) = image.committed().expect("committed");
    assert_eq!(committed.get(), 1);
    assert_eq!(layout_signature(layout), staged_signature(0.0));
    // resume pins r1, the session cycles to DrainedConfirmed, and the lease
    // is released.
    sreached_sharing(&mut env, &mut ctx);
    assert_eq!(scall_pause(&mut env, &mut ctx), Progress::Closing);
    assert_eq!(
        sdrain_to_completion(&mut env, &mut ctx),
        Progress::DrainedConfirmed
    );
    assert!(shared(&env).pinned().is_none(), "the lease was released");
    assert_eq!(
        shared(&env).status().configured.lease,
        LeaseView::Free,
        "the status shows a free lease"
    );
    // A second commit gives r2.
    let draft = stage(&env, current_base(&env), generation(1), 1920.0);
    match scall_commit(&mut env, &mut ctx, &draft) {
        Ok(StoredCommit::Committed(revision)) => assert_eq!(revision.get(), 2),
        other => panic!("the second commit must succeed: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// V4: restorable reopen.
// ---------------------------------------------------------------------------

#[test]
fn v04_restorable_reopen() {
    let mut env = OwnedDir::new("v04");
    let mut ctx = StoredCtx::fresh(STORE_A);
    let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
    env.hold(wrapper);
    first_commit(&mut env, &mut ctx, 0.0);
    let draft = stage(&env, current_base(&env), generation(1), 1920.0);
    match scall_commit(&mut env, &mut ctx, &draft) {
        Ok(StoredCommit::Committed(revision)) => assert_eq!(revision.get(), 2),
        other => panic!("the second commit must succeed: {other:?}"),
    }
    // Drop, then reopen with a new instance and a different candidate.
    reopen(&mut env, &mut ctx, 2, STORE_B).expect("reopen");
    assert_eq!(ctx.binding, STORE_A, "the candidate is ignored for a file");
    assert_eq!(shared(&env).status().origin, Origin::Restored);
    let record = shared(&env).config().committed().expect("restored record");
    assert_eq!(record.revision().get(), 2);
    assert!(record.inventory().is_none(), "K11: no generation");
    // resume gives InventoryNotCurrent before and after G1.
    assert_eq!(
        scall_resume(&mut env, &mut ctx),
        Err(ConfiguredRejection::InventoryNotCurrent)
    );
    scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
    assert_eq!(
        scall_resume(&mut env, &mut ctx),
        Err(ConfiguredRejection::InventoryNotCurrent)
    );
    // A draft on Revision(r2)/G1 commits r3, and resume then pins r3.
    let draft = stage(&env, current_base(&env), generation(1), 3840.0);
    match scall_commit(&mut env, &mut ctx, &draft) {
        Ok(StoredCommit::Committed(revision)) => assert_eq!(revision.get(), 3),
        other => panic!("the recommit must succeed: {other:?}"),
    }
    assert_eq!(scall_resume(&mut env, &mut ctx), Ok(Progress::Preparing));
    assert_eq!(
        shared(&env).pinned().expect("pinned").revision().get(),
        3,
        "resume pins r3"
    );
}

// ---------------------------------------------------------------------------
// V5: restorable, reservation only.
// ---------------------------------------------------------------------------

#[test]
fn v05_restorable_reservation_only() {
    let mut env = OwnedDir::new("v05");
    // A primary with committed none and reserved h = 7, test-encoded.
    let hand_built: StandardImage =
        reservation_image(None, store_id(STORE_A), nonzero(7)).expect("ahead");
    fs::write(env.primary(), encoded(&hand_built)).expect("write the hand-built primary");
    let mut ctx = StoredCtx::fresh(STORE_A);
    let wrapper = open_stored(env.path(), 1, STORE_B).expect("open");
    env.hold(wrapper);
    assert_eq!(shared(&env).status().origin, Origin::Restored);
    assert!(shared(&env).config().committed().is_none());
    assert_eq!(
        scall_resume(&mut env, &mut ctx),
        Err(ConfiguredRejection::Config(Rejected::NothingCommitted))
    );
    scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
    let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
    // Uncommitted/G commits at h + 1.
    match scall_commit(&mut env, &mut ctx, &draft) {
        Ok(StoredCommit::Committed(revision)) => assert_eq!(revision.get(), 8),
        other => panic!("the commit over the reservation-only image: {other:?}"),
    }
    let image = decode_primary(&env);
    assert_eq!(image.reserved(), 8);
    assert_eq!(image.committed().expect("committed").0.get(), 8);
    assert_eq!(image.store().get(), STORE_A);
}

// ---------------------------------------------------------------------------
// V6: blocked opens, one case each.
// ---------------------------------------------------------------------------

/// Asserts a blocked open: the typed reason, no coordinator, the primary and
/// temp bytes preserved (the lock name may be created by the first open and
/// then stays unchanged), and an immediate second open with the same Blocked
/// verdict — which proves the lock was released.
fn assert_blocked_open(env: &OwnedDir, reason: BlockReason) {
    let before = snapshot(env.path());
    assert_eq!(
        open_stored(env.path(), 1, STORE_A).err(),
        Some(StoredOpenError::Blocked(reason)),
        "the open refuses with the typed reason"
    );
    let after = snapshot(env.path());
    assert_eq!(after[0], before[0], "the primary is preserved");
    assert_eq!(after[1], before[1], "the temp is preserved");
    let locked = snapshot(env.path());
    assert_eq!(
        open_stored(env.path(), 1, STORE_A).err(),
        Some(StoredOpenError::Blocked(reason)),
        "the second open returns the same Blocked, not Busy"
    );
    assert_eq!(snapshot(env.path()), locked, "the lock name is unchanged");
}

/// Commits revision 1 through a fresh wrapper and drops it, leaving a valid
/// one-commit primary behind.
fn seed_one_commit(env: &mut OwnedDir) {
    let mut ctx = StoredCtx::fresh(STORE_A);
    let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
    env.hold(wrapper);
    first_commit(env, &mut ctx, 0.0);
    env.release();
}

#[test]
#[allow(clippy::too_many_lines)]
fn v06_blocked_opens() {
    // Future version.
    let env = OwnedDir::new("v06-future");
    fs::write(
        env.primary(),
        b"software-kvm-committed-layout 9\nnot our business\n",
    )
    .expect("write the future-version primary");
    assert_blocked_open(&env, BlockReason::FutureVersion(9));

    // CRC mismatch.
    let mut env = OwnedDir::new("v06-crc");
    seed_one_commit(&mut env);
    let mut corrupt = fs::read(env.primary()).expect("the primary");
    let last = corrupt.len() - 2;
    corrupt[last] = if corrupt[last] == b'0' { b'1' } else { b'0' };
    fs::write(env.primary(), &corrupt).expect("write the corrupt primary");
    assert_blocked_open(&env, BlockReason::Checksum);

    // Truncation.
    let mut env = OwnedDir::new("v06-truncated");
    seed_one_commit(&mut env);
    let mut truncated = fs::read(env.primary()).expect("the primary");
    truncated.truncate(truncated.len() - 5);
    fs::write(env.primary(), &truncated).expect("write the truncated primary");
    assert_blocked_open(&env, BlockReason::Malformed);

    // Zero length.
    let env = OwnedDir::new("v06-zero");
    fs::write(env.primary(), b"").expect("write the empty primary");
    assert_blocked_open(&env, BlockReason::Foreign);

    // Foreign magic.
    let env = OwnedDir::new("v06-foreign");
    fs::write(env.primary(), b"another store entirely\n").expect("write the foreign primary");
    assert_blocked_open(&env, BlockReason::Foreign);

    // Primary absent with a temp holding committed content.
    let mut env = OwnedDir::new("v06-ambiguous");
    seed_one_commit(&mut env);
    let committed_bytes = fs::read(env.primary()).expect("the primary");
    fs::remove_file(env.primary()).expect("drop the primary");
    fs::write(env.temp(), &committed_bytes).expect("stage the committed temp");
    assert_blocked_open(&env, BlockReason::PrimaryMissingWithAmbiguousTemp);

    // The primary name is a directory.
    let env = OwnedDir::new("v06-directory");
    fs::create_dir(env.primary()).expect("occupy the primary name");
    assert_blocked_open(&env, BlockReason::Unreadable);
}

// ---------------------------------------------------------------------------
// V7: busy.
// ---------------------------------------------------------------------------

#[test]
fn v07_busy() {
    let mut env = OwnedDir::new("v07");
    let ctx = StoredCtx::fresh(STORE_A);
    let wrapper = open_stored(env.path(), 1, STORE_A).expect("the first open");
    env.hold(wrapper);
    let before = snapshot(env.path());
    let status_before = shared(&env).status();
    assert_eq!(
        open_stored(env.path(), 2, STORE_B).err(),
        Some(StoredOpenError::Store(OpenError::Busy)),
        "a live wrapper fences a second open"
    );
    assert_eq!(
        shared(&env).status(),
        status_before,
        "the live wrapper is unchanged"
    );
    assert_eq!(snapshot(env.path()), before);
    env.release();
    let wrapper = open_stored(env.path(), 2, STORE_B).expect("open after the drop");
    env.hold(wrapper);
    check_stored(&env, &ctx);
}

// ---------------------------------------------------------------------------
// V8: missing directory.
// ---------------------------------------------------------------------------

#[test]
fn v08_missing_directory() {
    let env = OwnedDir::new("v08");
    let absent = env.path().join("does-not-exist");
    assert_eq!(
        open_stored(&absent, 1, STORE_A).err(),
        Some(StoredOpenError::Store(OpenError::Io(
            std::io::ErrorKind::NotFound
        )))
    );
    assert!(!absent.exists(), "no directory was created");
}

// ---------------------------------------------------------------------------
// V9: the commit window.
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn v09_commit_window() {
    // Preparing, Unstarted.
    {
        let mut env = OwnedDir::new("v09-unstarted");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        first_commit(&mut env, &mut ctx, 0.0);
        assert_eq!(scall_resume(&mut env, &mut ctx), Ok(Progress::Preparing));
        assert_window_closed_stored(&mut env, &mut ctx);
    }
    // Preparing, Assembled.
    {
        let mut env = OwnedDir::new("v09-assembled");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        first_commit(&mut env, &mut ctx, 0.0);
        assert_eq!(scall_resume(&mut env, &mut ctx), Ok(Progress::Preparing));
        assert_eq!(scall_step(&mut env, &mut ctx), Progress::SessionReady);
        assert_window_closed_stored(&mut env, &mut ctx);
    }
    // Sharing (K7 also holds while pinned: the checker compares the bytes).
    {
        let mut env = OwnedDir::new("v09-sharing");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        first_commit(&mut env, &mut ctx, 0.0);
        sreached_sharing(&mut env, &mut ctx);
        assert!(shared(&env).pinned().is_some());
        assert_window_closed_stored(&mut env, &mut ctx);
    }
    // Draining.
    {
        let mut env = OwnedDir::new("v09-draining");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        first_commit(&mut env, &mut ctx, 0.0);
        sreached_sharing(&mut env, &mut ctx);
        assert_eq!(scall_pause(&mut env, &mut ctx), Progress::Closing);
        assert_window_closed_stored(&mut env, &mut ctx);
    }
    // Retained cleanup_failed (C17).
    {
        let mut env = OwnedDir::new("v09-c17");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        first_commit(&mut env, &mut ctx, 0.0);
        sreached_sharing(&mut env, &mut ctx);
        c17_drain_timeout(&mut env, &mut ctx);
        assert_window_closed_stored(&mut env, &mut ctx);
    }
    // Latched (C11): failsafe at Sharing, confirmed drain, retained lease.
    {
        let mut env = OwnedDir::new("v09-c11");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        first_commit(&mut env, &mut ctx, 0.0);
        sreached_sharing(&mut env, &mut ctx);
        assert_eq!(scall_failsafe(&mut env, &mut ctx), Progress::Closing);
        assert_eq!(
            sdrain_to_completion(&mut env, &mut ctx),
            Progress::DrainedConfirmed
        );
        assert!(shared(&env)
            .test_configured()
            .inner()
            .lifecycle
            .is_latched());
        assert_window_closed_stored(&mut env, &mut ctx);
    }
    // Breached: the abandonment's next commit gives Breached with no I/O.
    {
        let mut env = OwnedDir::new("v09-breached");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
        let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
        env.stored().test_hooks().abandon_at = Some(AbandonPoint::AfterPrepare);
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &draft),
            Err(StoredRejection::Breached)
        );
        let after_abandon = snapshot(env.path());
        // The next mutating call breaches; the commit after it gives
        // Breached with no I/O.
        let _ = scall_step(&mut env, &mut ctx);
        assert_eq!(shared(&env).status().writes, WriteView::Breached);
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &draft),
            Err(StoredRejection::Breached)
        );
        assert_eq!(
            snapshot(env.path()),
            after_abandon,
            "no I/O after the breach"
        );
    }
}

// ---------------------------------------------------------------------------
// V10: config refusals.
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn v10_config_refusals() {
    // RevisionMismatch: a stale draft after a commit.
    {
        let mut env = OwnedDir::new("v10-revision");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
        let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
        match scall_commit(&mut env, &mut ctx, &draft) {
            Ok(StoredCommit::Committed(revision)) => assert_eq!(revision.get(), 1),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &draft),
            Err(StoredRejection::Configured(ConfiguredRejection::Config(
                Rejected::RevisionMismatch
            )))
        );
    }
    // InventoryMismatch: a draft at G1 after the generation advanced to G2.
    {
        let mut env = OwnedDir::new("v10-inventory");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
        let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
        scall_advance(&mut env, &mut ctx, generation(2)).expect("G2");
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &draft),
            Err(StoredRejection::Configured(ConfiguredRejection::Config(
                Rejected::InventoryMismatch
            )))
        );
    }
    // InventoryUnknown: a carried draft re-presented to a same-instance
    // reopen before any generation is set on the restored owner.
    {
        let mut env = OwnedDir::new("v10-unknown");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), INSTANCE_A, STORE_A).expect("open");
        env.hold(wrapper);
        first_commit(&mut env, &mut ctx, 0.0);
        let carried = stage(&env, current_base(&env), generation(1), 1920.0);
        env.release();
        reopen(&mut env, &mut ctx, INSTANCE_A, STORE_B).expect("reopen with the same instance");
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &carried),
            Err(StoredRejection::Configured(ConfiguredRejection::Config(
                Rejected::InventoryUnknown
            )))
        );
    }
    // WrongInstance (K1): a foreign draft, with the window open and no I/O.
    {
        let mut env = OwnedDir::new("v10-wrong-instance");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        let probe = window_probe_draft();
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &probe),
            Err(StoredRejection::Configured(ConfiguredRejection::Config(
                Rejected::WrongInstance
            ))),
            "K1: a draft from another instance is refused with no I/O"
        );
    }
    // Unsettled (after the V13 mechanism).
    {
        let mut env = OwnedDir::new("v10-unsettled");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
        let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
        fs::create_dir(env.primary()).expect("occupy the primary name");
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &draft),
            Ok(StoredCommit::Unsettled {
                phase: StorePhase::Reserve
            })
        );
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &draft),
            Err(StoredRejection::Configured(ConfiguredRejection::Config(
                Rejected::Unsettled
            )))
        );
        assert_eq!(
            scall_resume(&mut env, &mut ctx),
            Err(ConfiguredRejection::Config(Rejected::Unsettled))
        );
    }
    // RevisionExhausted: a restored primary with reserved = u64::MAX.
    {
        let mut env = OwnedDir::new("v10-exhausted");
        let exhausted: StandardImage =
            reservation_image(None, store_id(STORE_A), nonzero(u64::MAX)).expect("ahead");
        fs::write(env.primary(), encoded(&exhausted)).expect("write the exhausted primary");
        let bytes_before = fs::read(env.primary()).expect("the primary");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_B).expect("open");
        env.hold(wrapper);
        scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
        let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &draft),
            Err(StoredRejection::Configured(ConfiguredRejection::Config(
                Rejected::RevisionExhausted
            )))
        );
        assert_eq!(
            fs::read(env.primary()).expect("unchanged"),
            bytes_before,
            "the primary bytes are unchanged"
        );
    }
}

// ---------------------------------------------------------------------------
// V11: reserve NotReserved.
// ---------------------------------------------------------------------------

#[test]
fn v11_reserve_not_reserved() {
    // Same instance: the next commit is R + 1.
    {
        let mut env = OwnedDir::new("v11-same");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
        let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
        // A directory at the temp name makes CreateTemp fail.
        fs::create_dir(env.temp()).expect("block the staging name");
        let before = snapshot(env.path());
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &draft),
            Ok(StoredCommit::Preserved {
                reservation_confirmed: false
            })
        );
        let after = snapshot(env.path());
        assert_eq!(after[0], before[0], "the primary is unchanged");
        assert_eq!(after[2], before[2], "the lock is unchanged");
        assert_eq!(after[1], NameView::Directory, "only the obstacle differs");
        assert!(
            shared(&env).config().is_settled(),
            "the owner is still settled"
        );
        assert!(!shared(&env).test_configured().config().has_pending_commit());
        fs::remove_dir(env.temp()).expect("free the staging name");
        // The next commit in this instance commits at R + 1 = 2.
        match scall_commit(&mut env, &mut ctx, &draft) {
            Ok(StoredCommit::Committed(revision)) => assert_eq!(revision.get(), 2),
            other => panic!("the retry after the obstacle: {other:?}"),
        }
    }
    // A separate run: drop and reopen after the NotReserved; the next commit
    // is exactly R, which demonstrates that an unpublished revision may be
    // reused.
    {
        let mut env = OwnedDir::new("v11-reopen");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
        let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
        fs::create_dir(env.temp()).expect("block the staging name");
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &draft),
            Ok(StoredCommit::Preserved {
                reservation_confirmed: false
            })
        );
        env.release();
        fs::remove_dir(env.temp()).expect("free the staging name");
        reopen(&mut env, &mut ctx, 2, STORE_B).expect("reopen");
        assert_eq!(shared(&env).status().origin, Origin::Fresh);
        scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
        let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
        match scall_commit(&mut env, &mut ctx, &draft) {
            Ok(StoredCommit::Committed(revision)) => assert_eq!(
                revision.get(),
                1,
                "the unpublished revision R is reused after the reopen"
            ),
            other => panic!("{other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// V12: content NotApplied.
// ---------------------------------------------------------------------------

#[test]
fn v12_content_not_applied() {
    // Same instance: after removing the obstacle the next commit is R + 1.
    {
        let mut env = OwnedDir::new("v12-same");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
        let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
        // between_phases creates a directory at the temp name after the
        // reserve, so the content phase's CreateTemp fails.
        let temp = env.temp();
        env.stored().test_hooks().between_phases = Some(Box::new(move || {
            fs::create_dir(&temp).expect("block the staging name between phases");
        }));
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &draft),
            Ok(StoredCommit::Preserved {
                reservation_confirmed: true
            })
        );
        // The decoded primary has reserved R and the prior committed record
        // (none, for a first commit).
        let image = decode_primary(&env);
        assert_eq!(image.reserved(), 1);
        assert!(image.committed().is_none(), "the prior record stands");
        assert!(!shared(&env).test_configured().config().has_pending_commit());
        // Disarm the hook, remove the obstacle, and commit again: R + 1.
        env.stored().test_hooks().between_phases = None;
        fs::remove_dir(env.temp()).expect("free the staging name");
        let draft = stage(&env, Base::Uncommitted, generation(1), 1920.0);
        match scall_commit(&mut env, &mut ctx, &draft) {
            Ok(StoredCommit::Committed(revision)) => assert_eq!(revision.get(), 2),
            other => panic!("{other:?}"),
        }
    }
    // A separate run: after a reopen with a new instance the next commit is
    // also R + 1, never R.
    {
        let mut env = OwnedDir::new("v12-reopen");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
        let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
        let temp = env.temp();
        env.stored().test_hooks().between_phases = Some(Box::new(move || {
            fs::create_dir(&temp).expect("block the staging name between phases");
        }));
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &draft),
            Ok(StoredCommit::Preserved {
                reservation_confirmed: true
            })
        );
        env.release();
        fs::remove_dir(env.temp()).expect("free the staging name");
        reopen(&mut env, &mut ctx, 2, STORE_B).expect("reopen");
        scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
        let draft = stage(&env, current_base(&env), generation(1), 1920.0);
        match scall_commit(&mut env, &mut ctx, &draft) {
            Ok(StoredCommit::Committed(revision)) => assert_eq!(
                revision.get(),
                2,
                "the confirmed reservation burned R; the reopen never reissues it"
            ),
            other => panic!("{other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// V13: reserve Indeterminate.
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn v13_reserve_indeterminate() {
    // On a store opened Fresh.
    {
        let mut env = OwnedDir::new("v13-fresh");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
        let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
        // A directory at the primary name makes ReplacePrimary fail and the
        // read-back Unreadable.
        fs::create_dir(env.primary()).expect("occupy the primary name");
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &draft),
            Ok(StoredCommit::Unsettled {
                phase: StorePhase::Reserve
            })
        );
        assert_eq!(
            shared(&env).status().writes,
            WriteView::Unsettled,
            "the owner is unsettled, not breached"
        );
        // After that, commit and resume give Config(Unsettled), the
        // lifecycle is Paused and unlatched, and K8/K9 hold for later calls
        // (the wrappers check them).
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &draft),
            Err(StoredRejection::Configured(ConfiguredRejection::Config(
                Rejected::Unsettled
            )))
        );
        assert_eq!(
            scall_resume(&mut env, &mut ctx),
            Err(ConfiguredRejection::Config(Rejected::Unsettled))
        );
        let inner = shared(&env).test_configured().inner();
        assert_eq!(inner.lifecycle.phase(), Phase::Paused);
        assert!(!inner.lifecycle.is_latched());
        let _ = scall_pause(&mut env, &mut ctx);
        let _ = scall_step(&mut env, &mut ctx);
        let _ = scall_observation_loss(&mut env, &mut ctx);
        // Drop, remove the obstacle and reopen: Fresh with a stale temp
        // holding the reservation-only image.
        env.release();
        fs::remove_dir(env.primary()).expect("free the primary name");
        reopen(&mut env, &mut ctx, 2, STORE_B).expect("reopen");
        assert_eq!(shared(&env).status().origin, Origin::Fresh);
        let temp_bytes = fs::read(env.temp()).expect("the synced temp survived");
        let temp_image: StandardImage =
            decode(&temp_bytes).expect("the temp decodes to the reservation image");
        assert!(temp_image.committed().is_none());
        assert_eq!(temp_image.reserved(), 1);
    }
    // Repeat on a Restored store: the reopen with the obstacle present is
    // Blocked(Unreadable).
    {
        let mut env = OwnedDir::new("v13-restored");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        first_commit(&mut env, &mut ctx, 0.0);
        env.release();
        reopen(&mut env, &mut ctx, 2, STORE_B).expect("reopen");
        assert_eq!(shared(&env).status().origin, Origin::Restored);
        scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
        let draft = stage(&env, current_base(&env), generation(1), 1920.0);
        fs::remove_file(env.primary()).expect("drop the primary");
        fs::create_dir(env.primary()).expect("occupy the primary name");
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &draft),
            Ok(StoredCommit::Unsettled {
                phase: StorePhase::Reserve
            })
        );
        env.release();
        assert_eq!(
            open_stored(env.path(), 3, STORE_B).err(),
            Some(StoredOpenError::Blocked(BlockReason::Unreadable)),
            "the reopen with the obstacle present is blocked"
        );
    }
}

// ---------------------------------------------------------------------------
// V14: content Indeterminate.
// ---------------------------------------------------------------------------

#[test]
fn v14_content_indeterminate() {
    let mut env = OwnedDir::new("v14");
    let mut ctx = StoredCtx::fresh(STORE_A);
    let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
    env.hold(wrapper);
    scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
    let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
    // between_phases removes the primary file and creates a directory at
    // that name: the content replace fails and the read-back is unreadable.
    let primary = env.primary();
    env.stored().test_hooks().between_phases = Some(Box::new(move || {
        fs::remove_file(&primary).expect("drop the primary");
        fs::create_dir(&primary).expect("occupy the primary name");
    }));
    assert_eq!(
        scall_commit(&mut env, &mut ctx, &draft),
        Ok(StoredCommit::Unsettled {
            phase: StorePhase::Content
        })
    );
    assert_eq!(
        shared(&env).status().writes,
        WriteView::Unsettled,
        "no latch: refusals come from the owner"
    );
    let inner = shared(&env).test_configured().inner();
    assert_eq!(inner.lifecycle.phase(), Phase::Paused);
    assert!(!inner.lifecycle.is_latched());
    assert_eq!(
        scall_commit(&mut env, &mut ctx, &draft),
        Err(StoredRejection::Configured(ConfiguredRejection::Config(
            Rejected::Unsettled
        )))
    );
    assert_eq!(
        scall_resume(&mut env, &mut ctx),
        Err(ConfiguredRejection::Config(Rejected::Unsettled))
    );
    assert_eq!(
        open_stored(env.path(), 99, STORE_B).err(),
        Some(StoredOpenError::Store(OpenError::Busy)),
        "an unsettled wrapper retains the writer lock"
    );
    // Reopen with the obstacle present: Blocked(Unreadable).
    env.release();
    assert_eq!(
        open_stored(env.path(), 2, STORE_B).err(),
        Some(StoredOpenError::Blocked(BlockReason::Unreadable))
    );
    // After the test removes it, the primary is absent and the temp holds
    // content: Blocked(PrimaryMissingWithAmbiguousTemp), bytes preserved and
    // no owner. This records that a content Indeterminate can block startup
    // until B-D5.
    fs::remove_dir(env.primary()).expect("free the primary name");
    let temp_before = fs::read(env.temp()).expect("the temp holds content");
    assert_eq!(
        open_stored(env.path(), 3, STORE_B).err(),
        Some(StoredOpenError::Blocked(
            BlockReason::PrimaryMissingWithAmbiguousTemp
        ))
    );
    assert_eq!(
        fs::read(env.temp()).expect("preserved"),
        temp_before,
        "the blocked bytes are preserved"
    );
    assert!(!env.primary().exists(), "no primary is invented");
}

// ---------------------------------------------------------------------------
// V15: abandonment at each point.
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn v15_abandonment_detected_by_the_next_call() {
    for point in [
        AbandonPoint::AfterPrepare,
        AbandonPoint::AfterReserve,
        AbandonPoint::AfterClassification,
    ] {
        let name = match point {
            AbandonPoint::AfterPrepare => "v15-after-prepare",
            AbandonPoint::AfterReserve => "v15-after-reserve",
            AbandonPoint::AfterClassification => "v15-after-classification",
        };
        let mut env = OwnedDir::new(name);
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
        let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
        env.stored().test_hooks().abandon_at = Some(point);
        // The abandoning call returns Breached without breaching: the next
        // call must detect it.
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &draft),
            Err(StoredRejection::Breached)
        );
        assert!(
            shared(&env).test_configured().config().has_pending_commit(),
            "K14: the token was never finished"
        );
        assert_ne!(
            shared(&env).status().writes,
            WriteView::Breached,
            "the abandoning call itself did not breach"
        );
        let after_abandon = snapshot(env.path());
        // The next call of each kind breaches: the coordinator is poisoned
        // and latched, and resume gives Session(SafetyLatched).
        assert_eq!(
            scall_resume(&mut env, &mut ctx),
            Err(ConfiguredRejection::Session(Rejection::SafetyLatched))
        );
        let inner = shared(&env).test_configured().inner();
        assert!(inner.poisoned, "the coordinator is poisoned");
        assert!(inner.lifecycle.is_latched(), "the coordinator is latched");
        assert!(
            shared(&env).test_configured().config().has_pending_commit(),
            "the pending slot still fences"
        );
        assert_eq!(shared(&env).status().writes, WriteView::Breached);
        // Every later call leaves the names frozen (K14: no store I/O after
        // the breach), and commit gives Breached.
        let _ = scall_step(&mut env, &mut ctx);
        let _ = scall_pause(&mut env, &mut ctx);
        let _ = scall_failsafe(&mut env, &mut ctx);
        let _ = scall_retry(&mut env, &mut ctx);
        let _ = scall_observation_loss(&mut env, &mut ctx);
        scall_advance(&mut env, &mut ctx, generation(2)).expect("the generation is still recorded");
        assert_eq!(
            scall_commit(&mut env, &mut ctx, &draft),
            Err(StoredRejection::Breached)
        );
        assert_eq!(
            snapshot(env.path()),
            after_abandon,
            "no later call performs store I/O in this wrapper"
        );
        // Drop, then reopen with a new instance gives the disk truth.
        env.release();
        reopen(&mut env, &mut ctx, 2, STORE_B).expect("reopen");
        match point {
            AbandonPoint::AfterPrepare => {
                // The prior state: nothing landed, so the next commit is R.
                assert_eq!(shared(&env).status().origin, Origin::Fresh);
                assert!(!env.primary().exists(), "nothing landed");
                let revision = first_commit(&mut env, &mut ctx, 0.0);
                assert_eq!(revision, 1, "the next commit is R");
            }
            AbandonPoint::AfterReserve => {
                // A reservation-only image; the next commit is R + 1.
                assert_eq!(shared(&env).status().origin, Origin::Restored);
                let image = decode_primary(&env);
                assert_eq!(image.reserved(), 1);
                assert!(image.committed().is_none(), "a reservation-only image");
                let revision = first_commit(&mut env, &mut ctx, 0.0);
                assert_eq!(revision, 2, "the next commit is R + 1");
            }
            AbandonPoint::AfterClassification => {
                // The content phase already Applied: Restored at R with the
                // new map.
                assert_eq!(shared(&env).status().origin, Origin::Restored);
                let record = shared(&env).config().committed().expect("restored at R");
                assert_eq!(record.revision().get(), 1);
                assert_eq!(
                    layout_signature(record.layout()),
                    staged_signature(0.0),
                    "the new map"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// V16: finish failure in the same call.
// ---------------------------------------------------------------------------

#[test]
fn v16_finish_failure_in_the_same_call() {
    let mut env = OwnedDir::new("v16");
    let mut ctx = StoredCtx::fresh(STORE_A);
    let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
    env.hold(wrapper);
    scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
    let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
    env.stored().test_hooks().fail_finish = true;
    assert_eq!(
        scall_commit(&mut env, &mut ctx, &draft),
        Err(StoredRejection::Breached),
        "the injected finish failure breaches in the same call"
    );
    assert_eq!(shared(&env).status().writes, WriteView::Breached);
    let inner = shared(&env).test_configured().inner();
    assert!(inner.poisoned && inner.lifecycle.is_latched());
    // The decoded primary shows R committed; the owner's committed record is
    // still the prior one, and there is no Committed anywhere.
    let image = decode_primary(&env);
    assert_eq!(
        image
            .committed()
            .expect("the store holds the content")
            .0
            .get(),
        1
    );
    assert!(
        shared(&env).config().committed().is_none(),
        "no Committed anywhere in memory"
    );
    assert!(
        shared(&env).test_configured().config().has_pending_commit(),
        "the token was consumed without a finish"
    );
    // Reopen restores R.
    env.release();
    reopen(&mut env, &mut ctx, 2, STORE_B).expect("reopen");
    assert_eq!(
        shared(&env)
            .config()
            .committed()
            .expect("restored")
            .revision()
            .get(),
        1
    );
}

// ---------------------------------------------------------------------------
// V17: unwind.
// ---------------------------------------------------------------------------

#[test]
fn v17_unwind_detection() {
    let mut env = OwnedDir::new("v17");
    let mut ctx = StoredCtx::fresh(STORE_A);
    let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
    env.hold(wrapper);
    scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
    let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
    env.stored().test_hooks().panic_at = Some(AbandonPoint::AfterClassification);
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| env.stored().commit(&draft)));
    assert!(result.is_err(), "the hook panicked");
    let names_after_panic = snapshot(env.path());
    // The next call breaches, as in V15.
    assert_eq!(
        scall_resume(&mut env, &mut ctx),
        Err(ConfiguredRejection::Session(Rejection::SafetyLatched))
    );
    assert!(shared(&env).test_configured().inner().poisoned);
    assert!(shared(&env)
        .test_configured()
        .inner()
        .lifecycle
        .is_latched());
    assert!(
        shared(&env).test_configured().config().has_pending_commit(),
        "the unfinished commit fences the instance"
    );
    assert_eq!(shared(&env).status().writes, WriteView::Breached);
    assert_eq!(
        scall_commit(&mut env, &mut ctx, &draft),
        Err(StoredRejection::Breached)
    );
    assert_eq!(
        snapshot(env.path()),
        names_after_panic,
        "no store I/O after the breach"
    );
}

// ---------------------------------------------------------------------------
// V18: the lease freezes disk, and teardown with a retained lease.
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn v18_lease_freezes_disk_and_retained_teardowns() {
    // C17: a drain timeout with a held route reservation (retained
    // cleanup_failed).
    {
        let mut env = OwnedDir::new("v18-c17");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        first_commit(&mut env, &mut ctx, 0.0);
        sreached_sharing(&mut env, &mut ctx);
        assert!(shared(&env).pinned().is_some(), "the lease is pinned");
        c17_drain_timeout(&mut env, &mut ctx);
        assert_eq!(shared(&env).status().configured.lease, LeaseView::Retained);
        assert_window_closed_stored(&mut env, &mut ctx);
        reopen_retained(&mut env, &mut ctx);
    }
    // C12: a refused activation drains unconfirmed (retained).
    {
        let mut env = OwnedDir::new("v18-c12");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper =
            open_stored_with(env.path(), 1, STORE_A, FactoryFlaw::RefuseActivate).expect("open");
        env.hold(wrapper);
        first_commit(&mut env, &mut ctx, 0.0);
        assert_eq!(scall_resume(&mut env, &mut ctx), Ok(Progress::Preparing));
        assert_eq!(scall_step(&mut env, &mut ctx), Progress::SessionReady);
        assert_eq!(
            scall_step(&mut env, &mut ctx),
            Progress::FencedDrain,
            "activation refused"
        );
        assert_eq!(
            sdrain_to_completion(&mut env, &mut ctx),
            Progress::DrainedUnconfirmed
        );
        assert!(
            shared(&env)
                .test_configured()
                .inner()
                .lifecycle
                .cleanup_failed(),
            "retained with failed cleanup"
        );
        assert_eq!(shared(&env).status().configured.lease, LeaseView::Retained);
        assert_window_closed_stored(&mut env, &mut ctx);
        reopen_retained(&mut env, &mut ctx);
    }
    // C11: failsafe at Sharing, confirmed drain, retained under the latch.
    {
        let mut env = OwnedDir::new("v18-c11");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper = open_stored(env.path(), 1, STORE_A).expect("open");
        env.hold(wrapper);
        first_commit(&mut env, &mut ctx, 0.0);
        sreached_sharing(&mut env, &mut ctx);
        assert_eq!(scall_failsafe(&mut env, &mut ctx), Progress::Closing);
        assert_eq!(
            sdrain_to_completion(&mut env, &mut ctx),
            Progress::DrainedConfirmed
        );
        assert!(shared(&env)
            .test_configured()
            .inner()
            .lifecycle
            .is_latched());
        assert_eq!(
            shared(&env).status().configured.lease,
            LeaseView::Retained,
            "a latch retains the lease (§5b)"
        );
        assert_window_closed_stored(&mut env, &mut ctx);
        reopen_retained(&mut env, &mut ctx);
    }
    // C20: a TeardownIncomplete join gap poisons (retained).
    {
        let mut env = OwnedDir::new("v18-c20");
        let mut ctx = StoredCtx::fresh(STORE_A);
        let wrapper =
            open_stored_with(env.path(), 1, STORE_A, FactoryFlaw::HangHookJoin).expect("open");
        env.hold(wrapper);
        first_commit(&mut env, &mut ctx, 0.0);
        sreached_sharing(&mut env, &mut ctx);
        assert_eq!(scall_pause(&mut env, &mut ctx), Progress::Closing);
        assert_eq!(
            sdrain_to_completion(&mut env, &mut ctx),
            Progress::DrainedUnconfirmed,
            "the missed join deadline is reported, never hidden"
        );
        assert!(shared(&env).test_configured().inner().poisoned);
        assert_eq!(shared(&env).status().configured.lease, LeaseView::Retained);
        assert_window_closed_stored(&mut env, &mut ctx);
        reopen_retained(&mut env, &mut ctx);
    }
}

// ---------------------------------------------------------------------------
// V19: cross-instance draft, and the N1 negative control.
// ---------------------------------------------------------------------------

#[test]
fn v19_cross_instance_draft() {
    // A draft from instance A presented to instance B after a reopen:
    // WrongInstance.
    let mut env = OwnedDir::new("v19");
    let mut ctx = StoredCtx::fresh(STORE_A);
    let wrapper = open_stored(env.path(), INSTANCE_A, STORE_A).expect("open");
    env.hold(wrapper);
    scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
    let draft = stage(&env, Base::Uncommitted, generation(1), 0.0);
    match scall_commit(&mut env, &mut ctx, &draft) {
        Ok(StoredCommit::Committed(revision)) => assert_eq!(revision.get(), 1),
        other => panic!("{other:?}"),
    }
    env.release();
    reopen(&mut env, &mut ctx, INSTANCE_B, STORE_B).expect("reopen");
    scall_advance(&mut env, &mut ctx, generation(1)).expect("G1");
    assert_eq!(
        scall_commit(&mut env, &mut ctx, &draft),
        Err(StoredRejection::Configured(ConfiguredRejection::Config(
            Rejected::WrongInstance
        ))),
        "K1: the cross-instance draft is refused"
    );

    // Negative control N1 — the recorded ADR 0016 §3 hazard, labelled as
    // such, not a guarantee: reopen with the *same* instance A, and A's old
    // draft on Revision(r) is accepted after the generation is advanced
    // back to its value.
    let mut env = OwnedDir::new("v19-n1");
    let mut ctx = StoredCtx::fresh(STORE_A);
    let wrapper = open_stored(env.path(), INSTANCE_A, STORE_A).expect("open");
    env.hold(wrapper);
    first_commit(&mut env, &mut ctx, 0.0);
    let carried = stage(&env, current_base(&env), generation(1), 1920.0);
    env.release();
    reopen(&mut env, &mut ctx, INSTANCE_A, STORE_B).expect("reopen with the same instance");
    scall_advance(&mut env, &mut ctx, generation(1)).expect("G1 again");
    match scall_commit(&mut env, &mut ctx, &carried) {
        Ok(StoredCommit::Committed(revision)) => assert_eq!(
            revision.get(),
            2,
            "the hazard: the old draft is accepted after the reopen"
        ),
        other => panic!("N1 expected the accepted draft: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// V20: deterministic sequences.
// ---------------------------------------------------------------------------

/// An in-crate xorshift64* generator: deterministic, no clock, no `rand`.
struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

/// The V20 operation set: the W21 session operations plus begin-and-stage a
/// draft, commit, advance the generation, arm one V11/V12/V13 obstacle, and
/// drop and reopen with the next fresh instance.
enum SeedOp {
    Resume,
    Step,
    Pause,
    Failsafe,
    RetryCleanup,
    ObservationLoss,
    Advance,
    Draft,
    Commit,
    ObstacleTemp,
    ObstacleBetween,
    ObstaclePrimary,
    Reopen,
}

fn seed_op(rng: &mut Xorshift) -> SeedOp {
    match rng.below(64) {
        0..=9 => SeedOp::Resume,
        10..=29 => SeedOp::Step,
        30..=33 => SeedOp::Pause,
        34 => SeedOp::Failsafe,
        35 => SeedOp::RetryCleanup,
        36 => SeedOp::ObservationLoss,
        37..=39 => SeedOp::Advance,
        40..=47 => SeedOp::Draft,
        48..=55 => SeedOp::Commit,
        56..=58 => SeedOp::ObstacleTemp,
        59 => SeedOp::ObstacleBetween,
        60 => SeedOp::ObstaclePrimary,
        _ => SeedOp::Reopen,
    }
}

/// A fallible variant of the staging helper for the seed driver.
fn try_stage(
    env: &OwnedDir,
    base: Base,
    inventory: InventoryGeneration,
    origin_x: f64,
) -> Result<TestDraft, Rejected> {
    let mut draft = shared(env).config().begin_draft(base, inventory)?;
    let west = west_key();
    let east = east_key();
    draft
        .add_display(
            west,
            Rect::new(origin_x, 0.0, 1920.0, 1080.0).expect("finite rect"),
        )
        .expect("west display");
    draft
        .add_display(
            east,
            Rect::new(origin_x + 1920.0, 0.0, 1920.0, 1080.0).expect("finite rect"),
        )
        .expect("east display");
    draft
        .add_link(west, Edge::Right, east, Edge::Left)
        .expect("west link");
    draft
        .add_link(east, Edge::Left, west, Edge::Right)
        .expect("east link");
    Ok(draft)
}

#[test]
#[allow(clippy::too_many_lines)]
fn v20_sequences() {
    const SEEDS: u64 = 64;
    const OPS: u64 = 48;
    for seed in 0..SEEDS {
        let mut rng = Xorshift(0x9E37_79B9_7F4A_7C15 ^ seed.wrapping_mul(0xBF58_476D_1CE4_E5B9));
        let mut env = OwnedDir::new(&format!("v20-{seed}"));
        let mut ctx = StoredCtx::fresh(STORE_A);
        let mut instance = u128::from(seed) * 1000 + 1;
        let wrapper = open_stored(env.path(), instance, STORE_A).expect("the first open");
        env.hold(wrapper);
        check_stored(&env, &ctx);
        let mut draft: Option<TestDraft> = None;
        // 0 means no generation is set on the current owner.
        let mut generation_value = 0u64;
        'ops: for _ in 0..OPS {
            match seed_op(&mut rng) {
                SeedOp::Resume => {
                    let _ = scall_resume(&mut env, &mut ctx);
                }
                SeedOp::Step => {
                    let _ = scall_step(&mut env, &mut ctx);
                }
                SeedOp::Pause => {
                    let _ = scall_pause(&mut env, &mut ctx);
                }
                SeedOp::Failsafe => {
                    let _ = scall_failsafe(&mut env, &mut ctx);
                }
                SeedOp::RetryCleanup => {
                    let _ = scall_retry(&mut env, &mut ctx);
                }
                SeedOp::ObservationLoss => {
                    let _ = scall_observation_loss(&mut env, &mut ctx);
                }
                SeedOp::Advance => {
                    let next = rng.below(3) + generation_value + 1;
                    if let Some(next) = InventoryGeneration::new(next) {
                        if scall_advance(&mut env, &mut ctx, next).is_ok() {
                            generation_value = next.get();
                        }
                    }
                }
                SeedOp::Draft => {
                    if let Some(current) = InventoryGeneration::new(generation_value) {
                        draft = try_stage(
                            &env,
                            current_base(&env),
                            current,
                            f64::from(u32::try_from(rng.below(3840)).expect("a small origin")),
                        )
                        .ok();
                    }
                }
                SeedOp::Commit => {
                    if let Some(draft) = draft.take() {
                        let _ = scall_commit(&mut env, &mut ctx, &draft);
                    }
                }
                SeedOp::ObstacleTemp => {
                    // The V11 obstacle: a directory at the temp name.
                    let _ = fs::create_dir(env.temp());
                }
                SeedOp::ObstacleBetween => {
                    // The V12 obstacle: armed as the between-phases hook.
                    let temp = env.temp();
                    env.stored().test_hooks().between_phases = Some(Box::new(move || {
                        let _ = fs::create_dir(&temp);
                    }));
                }
                SeedOp::ObstaclePrimary => {
                    // The V13 obstacle: a directory at the primary name.
                    let _ = fs::create_dir(env.primary());
                }
                SeedOp::Reopen => {
                    env.release();
                    instance += 1;
                    match open_stored(env.path(), instance, STORE_B) {
                        Ok(wrapper) => {
                            env.hold(wrapper);
                            ctx.pinned_bytes = None;
                            // K2: a restorable reopen keeps the file's
                            // identity; a fresh one takes the candidate.
                            ctx.binding = match fs::read(env.primary()) {
                                Ok(bytes) => {
                                    match decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(
                                        &bytes,
                                    ) {
                                        Ok(image) => image.store().get(),
                                        Err(_) => STORE_B,
                                    }
                                }
                                Err(_) => STORE_B,
                            };
                            // A fresh instance knows no generation.
                            generation_value = 0;
                            draft = None;
                            check_stored(&env, &ctx);
                        }
                        // A blocked reopen ends the seed.
                        Err(StoredOpenError::Blocked(_)) => break 'ops,
                        Err(other) => {
                            panic!("v20 seed {seed}: unexpected reopen outcome {other:?}")
                        }
                    }
                }
            }
        }
        // The checker's K6 monotonicity covers every Committed in this seed,
        // across reopens of the same directory.
    }
}

// ---------------------------------------------------------------------------
// V21: redaction.
// ---------------------------------------------------------------------------

/// Asserts that `rendered` carries none of the forbidden values, the path,
/// or — except where a format-version number is accepted guidance text —
/// any digit at all.
fn assert_redacted(rendered: &str, forbidden: &[String], digit_free: bool, what: &str) {
    for value in forbidden {
        assert!(
            !rendered.contains(value.as_str()),
            "{what} leaks the value {value}: {rendered}"
        );
    }
    if digit_free {
        assert!(
            !rendered.chars().any(|c| c.is_ascii_digit()),
            "{what} prints a digit (a revision, generation or identity): {rendered}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn v21_redaction() {
    // A unique temp path segment, so a leaked path is detectable.
    let mut env = OwnedDir::new("v21");
    let forbidden = [
        u128::MAX.to_string(),
        (u128::MAX - 1).to_string(),
        u64::MAX.to_string(),
        env.path().to_string_lossy().to_string(),
    ];
    let mut ctx = StoredCtx::fresh(u128::MAX - 1);
    let wrapper = open_stored(env.path(), u128::MAX - 2, u128::MAX - 1).expect("open");
    env.hold(wrapper);
    assert_redacted(
        &format!("{:?}", shared(&env)),
        &forbidden,
        true,
        "the fresh StoredCoordinator Debug",
    );
    // Origin::Fresh and an Open write view.
    let status = shared(&env).status();
    assert_eq!(
        (status.origin, status.writes),
        (Origin::Fresh, WriteView::Open)
    );
    assert_redacted(
        &format!("{status:?}"),
        &forbidden,
        true,
        "the fresh StoredStatus Debug",
    );
    // A commit at generation u64::MAX: StoredCommit::Committed carries only
    // the redacted ConfigRevision.
    scall_advance(&mut env, &mut ctx, generation(u64::MAX)).expect("G max");
    let draft = stage(&env, Base::Uncommitted, generation(u64::MAX), 0.0);
    let committed = match scall_commit(&mut env, &mut ctx, &draft) {
        Ok(StoredCommit::Committed(revision)) => revision,
        other => panic!("{other:?}"),
    };
    assert_redacted(
        &format!("{committed:?}"),
        &forbidden,
        true,
        "the Committed revision Debug",
    );
    // The remaining StoredCommit variants, directly constructed for their
    // Debug shapes (plain data; nothing is injected into any wrapper).
    assert_redacted(
        &format!(
            "{:?}",
            StoredCommit::Preserved {
                reservation_confirmed: true
            }
        ),
        &forbidden,
        true,
        "the Preserved Debug",
    );
    assert_redacted(
        &format!(
            "{:?}",
            StoredCommit::Unsettled {
                phase: StorePhase::Reserve
            }
        ),
        &forbidden,
        true,
        "the Unsettled Debug",
    );
    // StoredRejection variants.
    assert_redacted(
        &format!(
            "{:?}",
            StoredRejection::Configured(ConfiguredRejection::CommitWindowClosed)
        ),
        &forbidden,
        true,
        "the Configured rejection Debug",
    );
    assert_redacted(
        &format!("{:?}", StoredRejection::Breached),
        &forbidden,
        true,
        "the Breached rejection Debug",
    );
    // Origin variants.
    assert_redacted(
        &format!("{:?}{:?}", Origin::Fresh, Origin::Restored),
        &forbidden,
        true,
        "the Origin Debug",
    );
    // StoredOpenError variants. BlockReason::FutureVersion carries the
    // format version as accepted guidance text, so only the values and the
    // path are checked there.
    assert_redacted(
        &format!(
            "{:?}{:?}{:?}",
            StoredOpenError::Store(OpenError::Busy),
            StoredOpenError::Blocked(BlockReason::Foreign),
            StoredOpenError::Restore(Rejected::RestoreInconsistent)
        ),
        &forbidden,
        true,
        "the StoredOpenError Debug",
    );
    // FutureVersion carries the format version as accepted guidance text,
    // so only the values and the path are checked here.
    assert_redacted(
        &format!(
            "{:?}",
            StoredOpenError::Blocked(BlockReason::FutureVersion(9))
        ),
        &forbidden,
        false,
        "the FutureVersion Debug",
    );
    // A restorable reopen: origin Restored.
    env.release();
    reopen(&mut env, &mut ctx, u128::MAX, u128::MAX - 1).expect("reopen");
    let status = shared(&env).status();
    assert_eq!(status.origin, Origin::Restored);
    assert_redacted(
        &format!("{status:?}"),
        &forbidden,
        true,
        "the restored StoredStatus Debug",
    );
    assert_redacted(
        &format!("{:?}", shared(&env)),
        &forbidden,
        true,
        "the restored StoredCoordinator Debug",
    );
    // An unsettled write view, through the V13 mechanism.
    scall_advance(&mut env, &mut ctx, generation(u64::MAX))
        .expect("the restored owner knows no generation");
    let draft = stage(&env, current_base(&env), generation(u64::MAX), 1920.0);
    fs::remove_file(env.primary()).expect("drop the primary");
    fs::create_dir(env.primary()).expect("occupy the primary name");
    assert_eq!(
        scall_commit(&mut env, &mut ctx, &draft),
        Ok(StoredCommit::Unsettled {
            phase: StorePhase::Reserve
        })
    );
    let status = shared(&env).status();
    assert_eq!(status.writes, WriteView::Unsettled);
    assert_redacted(
        &format!("{status:?}"),
        &forbidden,
        true,
        "the unsettled StoredStatus Debug",
    );
    // The reopen after removing the obstacle is blocked: the temp holds
    // content (the prior committed record at the new reservation) with no
    // primary — V14's record that an Indeterminate can block startup.
    env.release();
    fs::remove_dir(env.primary()).expect("free the primary name");
    assert_eq!(
        open_stored(env.path(), u128::MAX, u128::MAX - 1).err(),
        Some(StoredOpenError::Blocked(
            BlockReason::PrimaryMissingWithAmbiguousTemp
        ))
    );
    // A breached write view, through an abandonment on a fresh directory.
    let mut env = OwnedDir::new("v21-breached");
    let mut ctx = StoredCtx::fresh(u128::MAX - 1);
    let wrapper = open_stored(env.path(), u128::MAX, u128::MAX - 1).expect("open");
    env.hold(wrapper);
    scall_advance(&mut env, &mut ctx, generation(u64::MAX)).expect("G max");
    let draft = stage(&env, Base::Uncommitted, generation(u64::MAX), 0.0);
    env.stored().test_hooks().abandon_at = Some(AbandonPoint::AfterPrepare);
    assert_eq!(
        scall_commit(&mut env, &mut ctx, &draft),
        Err(StoredRejection::Breached)
    );
    let _ = scall_step(&mut env, &mut ctx);
    let status = shared(&env).status();
    assert_eq!(status.writes, WriteView::Breached);
    assert_redacted(
        &format!("{status:?}"),
        &forbidden,
        true,
        "the breached StoredStatus Debug",
    );
    assert_redacted(
        &format!("{:?}", shared(&env)),
        &forbidden,
        true,
        "the breached StoredCoordinator Debug",
    );
}
