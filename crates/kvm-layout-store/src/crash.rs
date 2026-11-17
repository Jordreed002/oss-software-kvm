//! Fake-filesystem crash matrix (ADR 0018 Â§12 C1-C9).
//!
//! The fake models the three store names with **visible** and **durable**
//! content and bindings. `SyncTemp` makes the temp content durable;
//! `ReplacePrimary` rebinds the visible primary name atomically (the fake's
//! explicit model assumption, **not** a Windows guarantee);
//! `SyncDirectory` makes the bindings durable under the `DirSynced`
//! profile. Under `RenameMayRevert` (the Windows model) an unsynced
//! rebinding may persist or revert, and the tests explore both branches. A
//! crash replaces the visible state with the durable state; content written
//! without a sync may survive as empty, as a prefix or in full.
//!
//! Every run goes through the real planner and classifiers and ends in
//! `recover` plus `ConfigOwner::restore`. No test here reads or writes a
//! file, spawns anything, sleeps or reads a clock.

use super::*;
use core::num::NonZeroU64;
use kvm_committed_config::{
    Base, ConfigDraft, ConfigOwner, Finished, InventoryGeneration, PendingCommit,
    StandardConfigOwner, WriteReport,
};
use kvm_layout::{
    DisplayId, DisplayKey, Edge, HostId, Rect, DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY,
};

type Image = StoreImage<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>;
type StandardLayout = kvm_layout::Layout<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>;
const BOUND: usize = max_encoded_len::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>();

const STORE_VALUE: u128 = 0x0fed_cba9_8765_4321_f00d_0000_1111_2222;

const HOST_WEST: u128 = 0x11;
const HOST_EAST: u128 = 0x22;

fn store_id() -> StoreId {
    StoreId::new(STORE_VALUE).expect("nonzero store value")
}

fn nonzero(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).expect("nonzero revision")
}

fn generation() -> InventoryGeneration {
    InventoryGeneration::new(1).expect("nonzero generation")
}

fn key(host_value: u128, display_value: u64) -> DisplayKey {
    DisplayKey::new(
        HostId::new(host_value).expect("nonzero host"),
        DisplayId::new(display_value).expect("nonzero display"),
    )
}

/// A two-host layout with the east display at `east_x`, so every commit in
/// the matrix is distinguishable by geometry alone.
fn two_host_layout(east_x: f64) -> StandardLayout {
    let mut draft = kvm_layout::StandardDraft::new();
    let west = key(HOST_WEST, 1);
    let east = key(HOST_EAST, 2);
    draft
        .add_display(west, Rect::new(0.0, 0.0, 1920.0, 1080.0).expect("rect"))
        .expect("west display");
    draft
        .add_display(east, Rect::new(east_x, 0.0, 1920.0, 1080.0).expect("rect"))
        .expect("east display");
    draft
        .add_link(west, Edge::Right, east, Edge::Left)
        .expect("link");
    draft
        .add_link(east, Edge::Left, west, Edge::Right)
        .expect("link");
    draft.build()
}

fn encoded(image: &Image) -> Vec<u8> {
    let mut buffer = [0u8; BOUND];
    let len = encode(image, &mut buffer).expect("image fits the bound");
    buffer[..len].to_vec()
}

/// The two rename-durability profiles (ADR 0018 Â§12).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Profile {
    /// A synced directory rebinding is durable (the POSIX-with-fsync model).
    DirSynced,
    /// An unsynced rebinding may persist or revert (the Windows model).
    RenameMayRevert,
}

const PROFILES: [Profile; 2] = [Profile::DirSynced, Profile::RenameMayRevert];

/// Where a power cut lands relative to one phase's steps and follow-up.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CrashPoint {
    Before,
    AfterCreateTemp,
    AfterWriteTemp,
    AfterSyncTemp,
    AfterReplacePrimary,
    AfterSyncDirectory,
    AfterReadback,
    AfterFinish,
}

const CRASH_POINTS: [CrashPoint; 8] = [
    CrashPoint::Before,
    CrashPoint::AfterCreateTemp,
    CrashPoint::AfterWriteTemp,
    CrashPoint::AfterSyncTemp,
    CrashPoint::AfterReplacePrimary,
    CrashPoint::AfterSyncDirectory,
    CrashPoint::AfterReadback,
    CrashPoint::AfterFinish,
];

impl CrashPoint {
    /// Position in the timeline: 0 before the first step, 1-5 after each
    /// step, 6 after the read-back, 7 after `finish_commit`.
    fn position(self) -> usize {
        match self {
            Self::Before => 0,
            Self::AfterCreateTemp => 1,
            Self::AfterWriteTemp => 2,
            Self::AfterSyncTemp => 3,
            Self::AfterReplacePrimary => 4,
            Self::AfterSyncDirectory => 5,
            Self::AfterReadback => 6,
            Self::AfterFinish => 7,
        }
    }
}

fn step_index(step: Step) -> usize {
    match step {
        Step::CreateTemp => 0,
        Step::WriteTemp => 1,
        Step::SyncTemp => 2,
        Step::ReplacePrimary => 3,
        Step::SyncDirectory => 4,
    }
}

const ALL_STEPS: [Step; 5] = [
    Step::CreateTemp,
    Step::WriteTemp,
    Step::SyncTemp,
    Step::ReplacePrimary,
    Step::SyncDirectory,
];

/// How unsynced temp content survives a crash.
#[derive(Clone, Copy)]
enum TempFate {
    Empty,
    Prefix,
    Full,
}

const TEMP_FATES: [TempFate; 3] = [TempFate::Empty, TempFate::Prefix, TempFate::Full];

/// The model filesystem: visible and durable state for the primary and temp
/// names, plus the rebinding history an unsynced directory may replay under
/// `RenameMayRevert`. The lock name exists in the directory but carries no
/// state; its content is unused (Â§5).
#[derive(Clone)]
struct FakeFs {
    primary_visible: Option<Vec<u8>>,
    primary_durable: Option<Vec<u8>>,
    temp_visible: Option<Vec<u8>>,
    temp_durable: Option<Vec<u8>>,
    /// Rebindings issued but not yet made durable, oldest first. Their
    /// contents are complete images, so any prefix of the history is a
    /// complete durable state: a crash never mixes images.
    unpersisted_rebinds: Vec<Vec<u8>>,
}

impl FakeFs {
    fn fresh() -> Self {
        Self {
            primary_visible: None,
            primary_durable: None,
            temp_visible: None,
            temp_durable: None,
            unpersisted_rebinds: Vec::new(),
        }
    }

    /// One step of the Â§6 sequence against the model.
    fn apply(&mut self, profile: Profile, step: Step, bytes: &[u8]) {
        match step {
            Step::CreateTemp => self.temp_visible = Some(Vec::new()),
            Step::WriteTemp => self.temp_visible = Some(bytes.to_vec()),
            Step::SyncTemp => self.temp_durable = self.temp_visible.clone(),
            Step::ReplacePrimary => {
                let content = self.temp_visible.clone().expect("temp was written");
                self.temp_visible = None;
                self.primary_visible = Some(content.clone());
                self.unpersisted_rebinds.push(content);
            }
            Step::SyncDirectory => {
                if profile == Profile::DirSynced {
                    self.primary_durable = self.primary_visible.clone();
                    self.temp_durable = self.temp_visible.clone();
                    self.unpersisted_rebinds.clear();
                }
                // RenameMayRevert: skipped, as on Windows (O8). The fate of
                // any unsynced rebinding is decided at the crash.
            }
        }
    }

    /// The bounded read-back observation of the primary.
    fn observe_primary(&self) -> Observation<'_> {
        match &self.primary_visible {
            None => Observation::Absent,
            Some(content) => {
                let complete = content.len() <= BOUND;
                let end = content.len().min(BOUND + 1);
                Observation::Present {
                    bytes: &content[..end],
                    complete,
                }
            }
        }
    }

    /// The bounded read-back observation of the temp name.
    fn observe_temp(&self) -> Observation<'_> {
        match &self.temp_visible {
            None => Observation::Absent,
            Some(content) => {
                let complete = content.len() <= BOUND;
                let end = content.len().min(BOUND + 1);
                Observation::Present {
                    bytes: &content[..end],
                    complete,
                }
            }
        }
    }
}

/// Every crash resolution the profile allows, as cloned post-crash states.
/// A `DirSynced` crash is deterministic apart from the torn-temp fate; a
/// `RenameMayRevert` crash additionally chooses how many unsynced rebindings
/// persisted, in order.
fn crashed_states(fs: &FakeFs, profile: Profile) -> Vec<FakeFs> {
    let torn = fs
        .temp_visible
        .as_ref()
        .is_some_and(|visible| fs.temp_durable.as_ref() != Some(visible));
    let fates: &[TempFate] = if torn { &TEMP_FATES } else { &[] };

    let mut states = Vec::new();
    match profile {
        Profile::DirSynced => {
            if fates.is_empty() {
                states.push(crashed_clone(fs, None, None));
            } else {
                for fate in fates {
                    states.push(crashed_clone(fs, None, Some(*fate)));
                }
            }
        }
        Profile::RenameMayRevert => {
            for depth in 0..=fs.unpersisted_rebinds.len() {
                if fates.is_empty() {
                    states.push(crashed_clone(fs, Some(depth), None));
                } else {
                    for fate in fates {
                        states.push(crashed_clone(fs, Some(depth), Some(*fate)));
                    }
                }
            }
        }
    }
    states
}

/// One crash resolution: `rebind_depth` unsynced rebindings persisted (in
/// order) and unsynced temp content survived as `fate`.
fn crashed_clone(fs: &FakeFs, rebind_depth: Option<usize>, fate: Option<TempFate>) -> FakeFs {
    let mut next = fs.clone();
    if let Some(depth) = rebind_depth {
        next.primary_durable = if depth == 0 {
            fs.primary_durable.clone()
        } else {
            Some(
                fs.unpersisted_rebinds
                    .get(depth - 1)
                    .expect("depth is within the history")
                    .clone(),
            )
        };
    }
    match fate {
        Some(TempFate::Empty) => next.temp_durable = Some(Vec::new()),
        Some(TempFate::Prefix) => {
            next.temp_durable = fs
                .temp_visible
                .as_ref()
                .map(|visible| visible[..visible.len() / 2].to_vec());
        }
        Some(TempFate::Full) => next.temp_durable = fs.temp_visible.clone(),
        None => {}
    }
    // The crash replaces visible state with durable state.
    next.primary_visible = next.primary_durable.clone();
    next.temp_visible = next.temp_durable.clone();
    next.unpersisted_rebinds.clear();
    next
}

/// One phase's run through the step sequence with an injected error and an
/// optional crash point.
struct StepRun {
    /// The process died at the crash point before the failing step and the
    /// read-back.
    died: bool,
    /// The first failed step, when the sequence reached it.
    failed_at: Option<Step>,
}

fn run_steps(
    fs: &mut FakeFs,
    profile: Profile,
    bytes: &[u8],
    fail_at: Option<Step>,
    fail_landed: bool,
    crash_at: Option<CrashPoint>,
) -> StepRun {
    if crash_at == Some(CrashPoint::Before) {
        return StepRun {
            died: true,
            failed_at: None,
        };
    }
    for step in ALL_STEPS {
        if fail_at == Some(step) {
            // A failing step's effect may or may not have landed before the
            // error surfaced (Â§10). CreateTemp has no effect to land.
            if fail_landed && step != Step::CreateTemp {
                fs.apply(profile, step, bytes);
            }
            return StepRun {
                died: false,
                failed_at: Some(step),
            };
        }
        fs.apply(profile, step, bytes);
        if crash_at.is_some_and(|point| point.position() == step_index(step) + 1) {
            return StepRun {
                died: true,
                failed_at: None,
            };
        }
    }
    StepRun {
        died: false,
        failed_at: None,
    }
}

/// The per-phase script for one commit attempt.
#[derive(Clone, Copy)]
struct PhaseScript {
    fail_at: Option<Step>,
    fail_landed: bool,
    crash_at: Option<CrashPoint>,
}

impl PhaseScript {
    const CLEAN: Self = Self {
        fail_at: None,
        fail_landed: false,
        crash_at: None,
    };

    /// Every script for one phase: no failure or a failure at each step,
    /// with the effect landed or not, and no crash or a crash at each point.
    fn enumerate() -> Vec<Self> {
        let mut scripts = Vec::new();
        for fail_at in [None].into_iter().chain(ALL_STEPS.map(Some)) {
            for fail_landed in [false, true] {
                for crash_at in [None].into_iter().chain(CRASH_POINTS.map(Some)) {
                    // CreateTemp has no effect to land and a clean run has
                    // no failing step.
                    if fail_landed && (fail_at.is_none() || fail_at == Some(Step::CreateTemp)) {
                        continue;
                    }
                    scripts.push(Self {
                        fail_at,
                        fail_landed,
                        crash_at,
                    });
                }
            }
        }
        scripts
    }
}

/// What one whole commit attempt did to the owner.
struct AttemptOutcome {
    /// The reserve phase classified, and what it said.
    reserve_report: Option<ReserveOutcome>,
    /// The content phase classified, and what it said.
    content_report: Option<WriteReport>,
    /// The process died at a crash point before a report.
    died: bool,
    /// `finish_commit` ran and returned this.
    finished: Option<Result<Finished, kvm_committed_config::Rejected>>,
    /// The reserve phase's expected image (also the content phase's prior).
    expected_reserve: Image,
    /// The content phase's expected image, when the phase ran.
    expected_content: Option<Image>,
}

/// Runs one whole commit attempt (reserve phase then, if reserved, content
/// phase) exactly as the Â§6 caller sequence does, with the injected scripts.
#[allow(clippy::too_many_arguments)]
fn run_commit_attempt(
    fs: &mut FakeFs,
    profile: Profile,
    prior: Option<&Image>,
    revision: NonZeroU64,
    layout: &StandardLayout,
    owner_committed: Option<NonZeroU64>,
    reserve: PhaseScript,
    content: PhaseScript,
    owner: &mut StandardConfigOwner,
    pending: PendingCommit,
) -> AttemptOutcome {
    let expected_reserve =
        reservation_image(prior, store_id(), revision).expect("revision is ahead");
    let prior_bytes = prior.map(encoded);
    let expected_reserve_bytes = encoded(&expected_reserve);

    let reserve_run = run_steps(
        fs,
        profile,
        &expected_reserve_bytes,
        reserve.fail_at,
        reserve.fail_landed,
        reserve.crash_at,
    );
    if reserve_run.died {
        return AttemptOutcome {
            reserve_report: None,
            content_report: None,
            died: true,
            finished: None,
            expected_reserve,
            expected_content: None,
        };
    }
    let readback = fs.observe_primary();
    let outcome = classify_reserve(
        reserve_run.failed_at,
        readback,
        prior_bytes.as_deref(),
        &expected_reserve_bytes,
    );
    if outcome != ReserveOutcome::Reserved {
        // NotReserved finishes with NotApplied; Indeterminate finishes with
        // Indeterminate. A crash at the read-back or after finish changes no
        // bytes, so the fs state at the later crash point is this one.
        let report = match outcome {
            ReserveOutcome::NotReserved => WriteReport::NotApplied,
            ReserveOutcome::Reserved | ReserveOutcome::Indeterminate => WriteReport::Indeterminate,
        };
        // A crash at the read-back point kills the process with the report
        // classified but the pending commit unconsumed; a crash after
        // finish_commit loses only the process.
        let died_at_readback = reserve.crash_at == Some(CrashPoint::AfterReadback);
        let finished = if died_at_readback {
            None
        } else {
            Some(owner.finish_commit(pending, report))
        };
        return AttemptOutcome {
            reserve_report: Some(outcome),
            content_report: None,
            died: died_at_readback,
            finished,
            expected_reserve,
            expected_content: None,
        };
    }

    // Reserved: the content phase runs against the reserved image.
    let expected_content = content_image(&expected_reserve, owner_committed, revision, layout)
        .expect("content plans after a real reservation");
    let expected_content_bytes = encoded(&expected_content);
    let content_run = run_steps(
        fs,
        profile,
        &expected_content_bytes,
        content.fail_at,
        content.fail_landed,
        content.crash_at,
    );
    if content_run.died {
        return AttemptOutcome {
            reserve_report: Some(ReserveOutcome::Reserved),
            content_report: None,
            died: true,
            finished: None,
            expected_reserve,
            expected_content: Some(expected_content),
        };
    }
    let readback = fs.observe_primary();
    let report = classify_content(
        content_run.failed_at,
        readback,
        &expected_reserve_bytes,
        &expected_content_bytes,
    );
    // Same crash-point semantics as the reserve phase above.
    let died_at_readback = content.crash_at == Some(CrashPoint::AfterReadback);
    let finished = if died_at_readback {
        None
    } else {
        Some(owner.finish_commit(pending, report))
    };
    AttemptOutcome {
        reserve_report: Some(ReserveOutcome::Reserved),
        content_report: Some(report),
        died: died_at_readback,
        finished,
        expected_reserve,
        expected_content: Some(expected_content),
    }
}

/// A fresh owner for one instance epoch with its generation recorded.
fn new_owner(instance: u128) -> StandardConfigOwner {
    let mut owner = ConfigOwner::new(instance);
    owner
        .advance_inventory_generation(generation())
        .expect("first generation");
    owner
}

/// A restored owner for one instance epoch. The by-value committed record
/// mirrors the ADR-mandated `ConfigOwner::restore` signature.
#[allow(clippy::large_types_passed_by_value)]
fn restored_owner(
    instance: u128,
    committed: Option<(NonZeroU64, StandardLayout)>,
    reserved: u64,
) -> StandardConfigOwner {
    let mut owner =
        ConfigOwner::restore(instance, committed, reserved).expect("recovered image is consistent");
    owner
        .advance_inventory_generation(generation())
        .expect("first generation");
    owner
}

/// Begins a two-host draft at `east_x` against the owner's current state.
fn begin_draft(owner: &StandardConfigOwner, east_x: f64) -> ConfigDraft<16, 64> {
    let base = match owner.committed() {
        None => Base::Uncommitted,
        Some(record) => Base::Revision(record.revision()),
    };
    let mut draft = owner.begin_draft(base, generation()).expect("draft begins");
    let west = key(HOST_WEST, 1);
    let east = key(HOST_EAST, 2);
    draft
        .add_display(west, Rect::new(0.0, 0.0, 1920.0, 1080.0).expect("rect"))
        .expect("west display");
    draft
        .add_display(east, Rect::new(east_x, 0.0, 1920.0, 1080.0).expect("rect"))
        .expect("east display");
    draft
        .add_link(west, Edge::Right, east, Edge::Left)
        .expect("link");
    draft
        .add_link(east, Edge::Left, west, Edge::Right)
        .expect("link");
    draft
}

/// The commit chain that leaves a store committed at `revision` with
/// distinct layouts per revision, built purely through the planner.
fn committed_image_at(revision: u64) -> Image {
    let mut current = None;
    for step in 1..=revision {
        let reserved = reservation_image(current.as_ref(), store_id(), nonzero(step))
            .expect("ahead in the chain");
        let owner_committed = current
            .as_ref()
            .and_then(|image| image.committed().map(|(committed, _)| committed));
        current = Some(
            content_image(
                &reserved,
                owner_committed,
                nonzero(step),
                &two_host_layout(1900.0 + f64::from(u32::try_from(step).expect("small"))),
            )
            .expect("content plans"),
        );
    }
    current.expect("at least one step")
}

/// Runs one scripted commit on `owner`, tracking the adapter's last-known
/// image exactly as the Â§7 model does: it advances on `Reserved` and on
/// `Applied`, and stays put on `NotReserved`, `NotApplied` and
/// `Indeterminate` (a stale adapter prior can then classify a later failure
/// as `Indeterminate`, which recovery on a new instance resolves).
fn attempt_one_commit(
    fs: &mut FakeFs,
    adapter: &mut Option<Image>,
    owner: &mut StandardConfigOwner,
    east_x: f64,
    reserve: PhaseScript,
    content: PhaseScript,
) -> (AttemptOutcome, u64) {
    let draft = begin_draft(owner, east_x);
    let pending = owner.prepare_commit(&draft).expect("commit prepares");
    let revision = pending.revision().get();
    let revision_value = nonzero(revision);
    let layout = *owner.pending_layout(&pending).expect("live pending token");
    let owner_committed = owner
        .committed()
        .map(|record| nonzero(record.revision().get()));
    let outcome = run_commit_attempt(
        fs,
        Profile::DirSynced,
        adapter.as_ref(),
        revision_value,
        &layout,
        owner_committed,
        reserve,
        content,
        owner,
        pending,
    );
    if outcome.reserve_report == Some(ReserveOutcome::Reserved) {
        *adapter = Some(outcome.expected_reserve);
    }
    if outcome.content_report == Some(WriteReport::Applied) {
        if let Some(content) = outcome.expected_content {
            *adapter = Some(content);
        }
    }
    (outcome, revision)
}

// C1: for every phase, every error step and every crash point, under both
// profiles, recovery lands inside the allowed set of complete images and
// never a mixed one.
#[test]
fn c1_exhaustive_phase_error_crash_matrix() {
    for profile in PROFILES {
        // Scenario A: a fresh store's first commit (R = 1). Scenario B: an
        // existing store committed at 3, committing 4.
        let scenarios: [(Option<Image>, u64, f64); 2] =
            [(None, 1, 2000.0), (Some(committed_image_at(3)), 4, 2100.0)];
        for (start, revision, east_x) in scenarios {
            let revision = nonzero(revision);
            let layout = two_host_layout(east_x);
            let start_bytes = start.as_ref().map(encoded);
            let owner_committed = start
                .as_ref()
                .and_then(|image| image.committed().map(|(r, _)| r));

            // Two loops cover "every phase": the reserve phase interrupted
            // (the content script is clean and only runs when the reserve
            // phase completes), then the content phase interrupted (a clean
            // reserve always classifies Reserved first).
            let mut combos: Vec<(PhaseScript, PhaseScript)> = Vec::new();
            for reserve in PhaseScript::enumerate() {
                combos.push((reserve, PhaseScript::CLEAN));
            }
            for content in PhaseScript::enumerate() {
                combos.push((PhaseScript::CLEAN, content));
            }
            for (reserve, content) in combos {
                let mut fs = FakeFs::fresh();
                if let Some(image) = &start {
                    let bytes = encoded(image);
                    fs.primary_visible = Some(bytes.clone());
                    fs.primary_durable = Some(bytes);
                }
                let mut owner = match &start {
                    None => new_owner(1),
                    Some(image) => {
                        let (committed_revision, committed_layout) =
                            image.committed().expect("scenario commits");
                        restored_owner(
                            1,
                            Some((committed_revision, *committed_layout)),
                            image.reserved(),
                        )
                    }
                };
                let draft = begin_draft(&owner, east_x);
                let pending = owner.prepare_commit(&draft).expect("prepare");
                let outcome = run_commit_attempt(
                    &mut fs,
                    profile,
                    start.as_ref(),
                    revision,
                    &layout,
                    owner_committed,
                    reserve,
                    content,
                    &mut owner,
                    pending,
                );

                // Which phase's bytes can the crash land between?
                let in_content = outcome.content_report.is_some()
                    || (outcome.died && outcome.reserve_report == Some(ReserveOutcome::Reserved));

                // The allowed sets (Â§12 C1, Â§10): under DirSynced the
                // prior or expected phase image; under RenameMayRevert
                // also the attempt's original durable pre-reservation
                // image.
                let mut allowed: Vec<Vec<u8>> = Vec::new();
                if in_content {
                    allowed.push(encoded(&outcome.expected_reserve));
                    if let Some(content_image_value) = &outcome.expected_content {
                        allowed.push(encoded(content_image_value));
                    }
                    if profile == Profile::RenameMayRevert {
                        if let Some(bytes) = &start_bytes {
                            allowed.push(bytes.clone());
                        }
                    }
                } else {
                    if let Some(bytes) = &start_bytes {
                        allowed.push(bytes.clone());
                    }
                    allowed.push(encoded(&outcome.expected_reserve));
                }
                let fresh_allowed = start.is_none();

                let context = format!(
                    "profile {profile:?} committed-start {} reserve \
                             {:?}/{:?}/{:?} content {:?}/{:?}/{:?}",
                    start.is_some(),
                    reserve.fail_at,
                    reserve.fail_landed,
                    reserve.crash_at,
                    content.fail_at,
                    content.fail_landed,
                    content.crash_at,
                );

                // Apply the scripted crash (a point at or after where
                // the attempt stopped) and check every branch.
                if reserve.crash_at.is_some() || content.crash_at.is_some() {
                    for state in crashed_states(&fs, profile) {
                        assert_recovery_allowed(&state, fresh_allowed, &allowed, &context);
                    }
                } else {
                    assert_recovery_allowed(&fs, fresh_allowed, &allowed, &context);
                }
            }
        }
    }
}

/// Asserts the recovery verdict is Fresh (when allowed) or a restorable
/// image whose canonical bytes are one of `allowed`.
fn assert_recovery_allowed(fs: &FakeFs, fresh_allowed: bool, allowed: &[Vec<u8>], context: &str) {
    let recovery = recover::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(
        fs.observe_primary(),
        fs.observe_temp(),
    );
    match recovery {
        Recovery::Fresh { .. } => assert!(
            fresh_allowed,
            "{context}: Fresh recovered but the store already had a primary"
        ),
        Recovery::Restorable { image, .. } => {
            let bytes = encoded(&image);
            assert!(
                allowed.contains(&bytes),
                "{context}: recovered image is outside the allowed set"
            );
        }
        Recovery::Blocked(BlockReason::PrimaryMissingWithAmbiguousTemp) => assert!(
            fresh_allowed && fs.primary_visible.is_none(),
            "{context}: a first write torn before the replace blocks as ambiguous"
        ),
        Recovery::Blocked(reason) => {
            panic!("{context}: unexpected Blocked({reason:?}) in the crash matrix")
        }
    }
}

// C2: reserve before content. Under DirSynced, after a successful
// reservation every content-phase crash recovers reserved >= R. Under
// RenameMayRevert a branch can recover below R (B-D1) and must never be
// asserted stronger. The negative control proves the matrix detects a
// skipped reserve phase.
#[test]
fn c2_reserve_before_content() {
    let start = committed_image_at(3);
    let start_bytes = encoded(&start);
    let revision = nonzero(4);
    let layout = two_host_layout(2100.0);
    let owner_committed = start.committed().map(|(committed, _)| committed);

    // DirSynced: reserve succeeds, then every content script and crash
    // branch recovers reserved >= 4.
    for content in PhaseScript::enumerate() {
        let mut fs = FakeFs::fresh();
        fs.primary_visible = Some(start_bytes.clone());
        fs.primary_durable = Some(start_bytes.clone());
        let mut owner =
            restored_owner(1, start.committed().map(|(r, l)| (r, *l)), start.reserved());
        let draft = begin_draft(&owner, 2100.0);
        let pending = owner.prepare_commit(&draft).expect("prepare");
        let outcome = run_commit_attempt(
            &mut fs,
            Profile::DirSynced,
            Some(&start),
            revision,
            &layout,
            owner_committed,
            PhaseScript::CLEAN,
            content,
            &mut owner,
            pending,
        );
        assert_eq!(outcome.reserve_report, Some(ReserveOutcome::Reserved));

        if content.crash_at.is_some() {
            for state in crashed_states(&fs, Profile::DirSynced) {
                let image = expect_restorable(&state, "DirSynced content crash");
                assert!(
                    image.reserved() >= 4,
                    "DirSynced content crash must recover reserved >= R"
                );
            }
        } else {
            let image = expect_restorable(&fs, "DirSynced without crash");
            assert!(image.reserved() >= 4);
        }
    }

    // RenameMayRevert: the same content attempts, and a branch exists that
    // recovers below R. That branch is the B-D1 rollback: never assert the
    // stronger guarantee on this profile.
    let mut saw_below = false;
    for content in PhaseScript::enumerate() {
        let mut fs = FakeFs::fresh();
        fs.primary_visible = Some(start_bytes.clone());
        fs.primary_durable = Some(start_bytes.clone());
        let mut owner =
            restored_owner(1, start.committed().map(|(r, l)| (r, *l)), start.reserved());
        let draft = begin_draft(&owner, 2100.0);
        let pending = owner.prepare_commit(&draft).expect("prepare");
        let outcome = run_commit_attempt(
            &mut fs,
            Profile::RenameMayRevert,
            Some(&start),
            revision,
            &layout,
            owner_committed,
            PhaseScript::CLEAN,
            content,
            &mut owner,
            pending,
        );
        assert_eq!(outcome.reserve_report, Some(ReserveOutcome::Reserved));

        if content.crash_at.is_some() {
            for state in crashed_states(&fs, Profile::RenameMayRevert) {
                let image = expect_restorable(&state, "RenameMayRevert content crash");
                let reserved = image.reserved();
                assert!(
                    reserved == 3 || reserved >= 4,
                    "recovered mark is the pre-reservation image or at R"
                );
                if reserved < 4 {
                    saw_below = true;
                }
            }
        }
    }
    assert!(
        saw_below,
        "B-D1: a RenameMayRevert branch must recover reserved < R after a \
         successful reservation"
    );

    // Negative control (test-only mutant): skip the reserve phase entirely
    // and write the content image straight away. A crash before the replace
    // recovers reserved < R, proving the matrix detects the hazard the
    // reserve phase exists to close.
    let expected_reserve = reservation_image(Some(&start), store_id(), revision).expect("ahead");
    let expected_content = content_image(&expected_reserve, owner_committed, revision, &layout)
        .expect("content plans");
    let mut fs = FakeFs::fresh();
    fs.primary_visible = Some(start_bytes.clone());
    fs.primary_durable = Some(start_bytes.clone());
    // Mutant: CreateTemp, WriteTemp(content), SyncTemp, then a crash.
    fs.apply(Profile::DirSynced, Step::CreateTemp, &[]);
    fs.apply(
        Profile::DirSynced,
        Step::WriteTemp,
        &encoded(&expected_content),
    );
    fs.apply(Profile::DirSynced, Step::SyncTemp, &[]);
    for state in crashed_states(&fs, Profile::DirSynced) {
        let image = expect_restorable(&state, "mutant crash");
        assert!(
            image.reserved() < 4,
            "the negative control must show reserved < R when reserve is skipped"
        );
    }
}

/// Recovers and requires a restorable image.
fn expect_restorable(fs: &FakeFs, context: &str) -> Image {
    let recovery = recover::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(
        fs.observe_primary(),
        fs.observe_temp(),
    );
    match recovery {
        Recovery::Restorable { image, .. } => image,
        other => panic!("{context}: expected Restorable, got {other:?}"),
    }
}

// C3: Applied then a crash. DirSynced recovers the expected content. Under
// RenameMayRevert the original durable pre-reservation image, the reserved
// image or the content image are all reachable, and nothing else (the fake
// assumes atomic visibility; absence of corruption in this model is not a
// Windows guarantee). The rollback branch is the B-D1 gap.
#[test]
fn c3_applied_then_crash() {
    let start = committed_image_at(3);
    let start_bytes = encoded(&start);
    let revision = nonzero(4);
    let layout = two_host_layout(2100.0);
    let owner_committed = start.committed().map(|(committed, _)| committed);
    let expected_reserve = reservation_image(Some(&start), store_id(), revision).expect("ahead");
    let expected_content = content_image(&expected_reserve, owner_committed, revision, &layout)
        .expect("content plans");

    let run_applied = |profile: Profile| {
        let mut fs = FakeFs::fresh();
        fs.primary_visible = Some(start_bytes.clone());
        fs.primary_durable = Some(start_bytes.clone());
        let mut owner =
            restored_owner(1, start.committed().map(|(r, l)| (r, *l)), start.reserved());
        let draft = begin_draft(&owner, 2100.0);
        let pending = owner.prepare_commit(&draft).expect("prepare");
        let outcome = run_commit_attempt(
            &mut fs,
            profile,
            Some(&start),
            revision,
            &layout,
            owner_committed,
            PhaseScript::CLEAN,
            PhaseScript::CLEAN,
            &mut owner,
            pending,
        );
        assert_eq!(outcome.reserve_report, Some(ReserveOutcome::Reserved));
        assert_eq!(outcome.content_report, Some(WriteReport::Applied));
        let finished = outcome.finished.expect("clean run finishes");
        assert!(matches!(finished, Ok(Finished::Committed(_))));
        fs
    };

    // DirSynced: the crash recovers exactly the expected content.
    let fs = run_applied(Profile::DirSynced);
    for state in crashed_states(&fs, Profile::DirSynced) {
        let image = expect_restorable(&state, "DirSynced after Applied");
        assert_eq!(image.reserved(), 4);
        assert!(image.committed().is_some());
    }

    // RenameMayRevert: the three complete images are exactly what the
    // branches produce, and the pre-reservation rollback (B-D1) and the
    // high-water loss are both demonstrated as reachable.
    let fs = run_applied(Profile::RenameMayRevert);
    let reserved_bytes = encoded(&expected_reserve);
    let content_bytes = encoded(&expected_content);
    let mut saw_start = false;
    let mut saw_reserved = false;
    let mut saw_content = false;
    for state in crashed_states(&fs, Profile::RenameMayRevert) {
        let image = expect_restorable(&state, "RenameMayRevert after Applied");
        let bytes = encoded(&image);
        if bytes == start_bytes {
            // B-D1: the whole commit, reservation mark included, rolled
            // back to the original durable pre-reservation image.
            saw_start = true;
        } else if bytes == reserved_bytes {
            // B-D1: the content replace reverted while the reservation
            // mark persisted.
            saw_reserved = true;
        } else if bytes == content_bytes {
            saw_content = true;
        } else {
            panic!("RenameMayRevert recovered a mixed or unexpected image");
        }
    }
    assert!(
        saw_start && saw_reserved && saw_content,
        "B-D1 demonstration needs all three branches: start {saw_start}, \
         reserved {saw_reserved}, content {saw_content}"
    );
}

// C4: NotReserved or NotApplied keeps the prior committed map; the attempted
// content never appears; the crash recovers the prior image or a
// reservation-only image allowed by the profile.
#[test]
fn c4_not_applied_preserves_the_prior_map() {
    let start = committed_image_at(3);
    let start_bytes = encoded(&start);
    let revision = nonzero(4);
    let layout = two_host_layout(2100.0);
    let owner_committed = start.committed().map(|(committed, _)| committed);
    let expected_reserve = reservation_image(Some(&start), store_id(), revision).expect("ahead");
    let content_bytes = encoded(
        &content_image(&expected_reserve, owner_committed, revision, &layout).expect("plans"),
    );

    // Content-phase failures before the replace are NotApplied.
    for step in [Step::CreateTemp, Step::WriteTemp, Step::SyncTemp] {
        for profile in PROFILES {
            let mut fs = FakeFs::fresh();
            fs.primary_visible = Some(start_bytes.clone());
            fs.primary_durable = Some(start_bytes.clone());
            let mut owner =
                restored_owner(1, start.committed().map(|(r, l)| (r, *l)), start.reserved());
            let draft = begin_draft(&owner, 2100.0);
            let pending = owner.prepare_commit(&draft).expect("prepare");
            let outcome = run_commit_attempt(
                &mut fs,
                profile,
                Some(&start),
                revision,
                &layout,
                owner_committed,
                PhaseScript::CLEAN,
                PhaseScript {
                    fail_at: Some(step),
                    fail_landed: false,
                    crash_at: Some(CrashPoint::AfterSyncDirectory),
                },
                &mut owner,
                pending,
            );
            assert_eq!(outcome.content_report, Some(WriteReport::NotApplied));
            // The owner kept the prior committed map.
            assert_eq!(
                owner.committed().expect("still committed").revision().get(),
                3
            );

            for state in crashed_states(&fs, profile) {
                let image = expect_restorable(&state, "NotApplied crash");
                let bytes = encoded(&image);
                assert_ne!(
                    bytes, content_bytes,
                    "the attempted content map never appears"
                );
                assert!(
                    bytes == start_bytes || bytes == encoded(&expected_reserve),
                    "recovered image is the prior map or a reservation-only image"
                );
                let (committed_revision, committed_layout) =
                    image.committed().expect("a committed map survived");
                assert_eq!(committed_revision.get(), 3);
                assert_eq!(
                    committed_layout.display(key(HOST_EAST, 2)).map(Rect::x),
                    start
                        .committed()
                        .and_then(|(_, l)| l.display(key(HOST_EAST, 2)))
                        .map(Rect::x),
                    "the prior committed geometry is preserved"
                );
            }
        }
    }

    // A reserve-phase failure before the replace is NotReserved and recovers
    // exactly the prior image (no rebinding was ever issued).
    for step in [Step::CreateTemp, Step::WriteTemp, Step::SyncTemp] {
        let mut fs = FakeFs::fresh();
        fs.primary_visible = Some(start_bytes.clone());
        fs.primary_durable = Some(start_bytes.clone());
        let mut owner =
            restored_owner(1, start.committed().map(|(r, l)| (r, *l)), start.reserved());
        let draft = begin_draft(&owner, 2100.0);
        let pending = owner.prepare_commit(&draft).expect("prepare");
        let outcome = run_commit_attempt(
            &mut fs,
            Profile::DirSynced,
            Some(&start),
            revision,
            &layout,
            owner_committed,
            PhaseScript {
                fail_at: Some(step),
                fail_landed: false,
                crash_at: Some(CrashPoint::AfterSyncDirectory),
            },
            PhaseScript::CLEAN,
            &mut owner,
            pending,
        );
        assert_eq!(outcome.reserve_report, Some(ReserveOutcome::NotReserved));
        for state in crashed_states(&fs, Profile::DirSynced) {
            let image = expect_restorable(&state, "NotReserved crash");
            assert_eq!(encoded(&image), start_bytes);
        }
    }
}

// C5: Indeterminate leaves the owner unsettled; recover plus restore gives a
// settled new instance at the prior or the expected committed state. Under
// DirSynced the next revision exceeds every successfully reserved revision;
// reuse of never-reserved internal revisions is allowed; RenameMayRevert
// exposes possible reuse after power loss as B-D1 instead of claiming global
// monotonicity.
#[test]
#[allow(clippy::too_many_lines)] // one scenario per C5 rule
fn c5_indeterminate_recovery_and_revision_reuse() {
    let start = committed_image_at(3);
    let start_bytes = encoded(&start);
    let revision = nonzero(4);
    let layout = two_host_layout(2100.0);
    let owner_committed = start.committed().map(|(committed, _)| committed);
    let expected_reserve = reservation_image(Some(&start), store_id(), revision).expect("ahead");
    let reserved_bytes = encoded(&expected_reserve);
    let expected_content =
        content_image(&expected_reserve, owner_committed, revision, &layout).expect("plans");
    let content_bytes = encoded(&expected_content);

    // A replace that issued and then failed leaves the read-back at the
    // prior bytes: Indeterminate, and the owner is unsettled.
    let unsettled = {
        let mut fs = FakeFs::fresh();
        fs.primary_visible = Some(start_bytes.clone());
        fs.primary_durable = Some(start_bytes.clone());
        let mut owner =
            restored_owner(1, start.committed().map(|(r, l)| (r, *l)), start.reserved());
        let draft = begin_draft(&owner, 2100.0);
        let pending = owner.prepare_commit(&draft).expect("prepare");
        let outcome = run_commit_attempt(
            &mut fs,
            Profile::DirSynced,
            Some(&start),
            revision,
            &layout,
            owner_committed,
            PhaseScript::CLEAN,
            PhaseScript {
                fail_at: Some(Step::ReplacePrimary),
                fail_landed: false,
                crash_at: None,
            },
            &mut owner,
            pending,
        );
        assert_eq!(outcome.content_report, Some(WriteReport::Indeterminate));
        assert!(matches!(outcome.finished, Some(Ok(Finished::Unsettled))));
        assert!(!owner.is_settled());
        fs
    };

    // Recover plus restore gives a settled new instance at the prior or the
    // expected committed state, and under DirSynced the next revision
    // exceeds every successfully reserved revision.
    let recovery = recover::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(
        unsettled.observe_primary(),
        unsettled.observe_temp(),
    );
    let Recovery::Restorable { image, .. } = recovery else {
        panic!("expected Restorable after Indeterminate, got {recovery:?}")
    };
    assert!(encoded(&image) == reserved_bytes || encoded(&image) == content_bytes);
    let committed = image
        .committed()
        .map(|(revision, layout)| (revision, *layout));
    let mut owner = restored_owner(2, committed, image.reserved());
    assert!(owner.is_settled());
    let draft = begin_draft(&owner, 2200.0);
    let pending = owner.prepare_commit(&draft).expect("prepare");
    assert!(
        pending.revision().get() > 4,
        "DirSynced: the next revision exceeds every successfully reserved revision"
    );

    // Reuse of never-reserved internal revisions is allowed: a NotReserved
    // attempt burns R in memory only, and after the crash the restored
    // owner reissues it.
    {
        let mut fs = FakeFs::fresh();
        fs.primary_visible = Some(start_bytes.clone());
        fs.primary_durable = Some(start_bytes.clone());
        let mut owner =
            restored_owner(1, start.committed().map(|(r, l)| (r, *l)), start.reserved());
        let draft = begin_draft(&owner, 2100.0);
        let pending = owner.prepare_commit(&draft).expect("prepare");
        assert_eq!(pending.revision().get(), 4);
        let outcome = run_commit_attempt(
            &mut fs,
            Profile::DirSynced,
            Some(&start),
            revision,
            &layout,
            owner_committed,
            PhaseScript {
                fail_at: Some(Step::CreateTemp),
                fail_landed: false,
                crash_at: None,
            },
            PhaseScript::CLEAN,
            &mut owner,
            pending,
        );
        assert_eq!(outcome.reserve_report, Some(ReserveOutcome::NotReserved));
        // Power cut, then a fresh instance: revision 4 was never
        // successfully reserved, so it may be issued again.
        for state in crashed_states(&fs, Profile::DirSynced) {
            let image = expect_restorable(&state, "NotReserved then crash");
            let mut owner =
                restored_owner(3, image.committed().map(|(r, l)| (r, *l)), image.reserved());
            let draft = begin_draft(&owner, 2200.0);
            let pending = owner.prepare_commit(&draft).expect("prepare");
            assert_eq!(pending.revision().get(), 4, "internal reuse is allowed");
        }
    }

    // RenameMayRevert: after an Indeterminate whose reserve rebind also
    // reverted, the restored owner reissues R even though the earlier
    // instance saw it Reserved and may have published it. That externally
    // visible reuse after power loss is the B-D1 gap; this protocol cannot
    // prevent it and must not claim global monotonicity.
    let mut fs = FakeFs::fresh();
    fs.primary_visible = Some(start_bytes.clone());
    fs.primary_durable = Some(start_bytes.clone());
    let mut owner = restored_owner(1, start.committed().map(|(r, l)| (r, *l)), start.reserved());
    let draft = begin_draft(&owner, 2100.0);
    let pending = owner.prepare_commit(&draft).expect("prepare");
    let outcome = run_commit_attempt(
        &mut fs,
        Profile::RenameMayRevert,
        Some(&start),
        revision,
        &layout,
        owner_committed,
        PhaseScript::CLEAN,
        PhaseScript {
            fail_at: Some(Step::SyncDirectory),
            fail_landed: false,
            crash_at: None,
        },
        &mut owner,
        pending,
    );
    assert_eq!(outcome.content_report, Some(WriteReport::Indeterminate));
    let states = crashed_states(&fs, Profile::RenameMayRevert);
    let rolled_back = states
        .iter()
        .find(|state| expect_restorable(state, "B-D1 branch").reserved() < 4)
        .expect("B-D1: a branch rolls back below R after power loss")
        .clone();
    let image = expect_restorable(&rolled_back, "B-D1 rollback");
    let mut owner = restored_owner(4, image.committed().map(|(r, l)| (r, *l)), image.reserved());
    let draft = begin_draft(&owner, 2200.0);
    let pending = owner.prepare_commit(&draft).expect("prepare");
    assert_eq!(
        pending.revision().get(),
        4,
        "B-D1: a published-then-rolled-back revision is reissued after power loss"
    );
}

// C6: a torn or garbage temp file is never authoritative when a primary is
// present; with the primary absent it is either Fresh (a committed-none
// image) or Blocked(PrimaryMissingWithAmbiguousTemp).
#[test]
fn c6_temp_is_never_authoritative_with_a_primary() {
    let content = committed_image_at(2);
    let content_bytes = encoded(&content);
    let reserved_only = encoded(&reservation_image(None, store_id(), nonzero(1)).expect("r"));

    let temp_variants: Vec<Option<Vec<u8>>> = vec![
        None,
        Some(Vec::new()),
        Some(b"garbage temp".to_vec()),
        Some(reserved_only.clone()),
        Some(content_bytes.clone()),
        Some(b"software-kvm-committed-layout 9\n".to_vec()),
    ];

    for temp in &temp_variants {
        // With a present primary, the temp is never read: the primary's
        // image comes back regardless of the temp's content.
        let mut fs = FakeFs::fresh();
        fs.primary_visible = Some(content_bytes.clone());
        fs.primary_durable = Some(content_bytes.clone());
        fs.temp_visible = temp.clone();
        fs.temp_durable = temp.clone();
        let image = expect_restorable(&fs, "present primary ignores the temp");
        assert_eq!(encoded(&image), content_bytes);

        // With the primary absent, the temp decides between Fresh and
        // Blocked(PrimaryMissingWithAmbiguousTemp).
        let mut fs = FakeFs::fresh();
        fs.temp_visible = temp.clone();
        fs.temp_durable = temp.clone();
        let recovery = recover::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(
            fs.observe_primary(),
            fs.observe_temp(),
        );
        match temp {
            None => assert!(matches!(recovery, Recovery::Fresh { stale_temp: false })),
            // A complete committed-none temp is a first reservation
            // interrupted before the replace.
            Some(bytes) if *bytes == reserved_only => {
                assert!(matches!(recovery, Recovery::Fresh { stale_temp: true }));
            }
            Some(_) => assert!(matches!(
                recovery,
                Recovery::Blocked(BlockReason::PrimaryMissingWithAmbiguousTemp)
            )),
        }
    }
}

// C7: a corrupted primary blocks, no write follows, and the bytes are
// unchanged.
#[test]
fn c7_corrupt_primary_blocks_without_writes() {
    let content = committed_image_at(2);
    let bytes = encoded(&content);

    let mutations: Vec<(&str, Vec<u8>)> = vec![
        ("bit flip", {
            let mut flipped = bytes.clone();
            let middle = flipped.len() / 2;
            flipped[middle] ^= 0x20;
            flipped
        }),
        ("truncation", bytes[..bytes.len() - 5].to_vec()),
        ("zero length", Vec::new()),
    ];

    for (name, corrupt) in mutations {
        let mut fs = FakeFs::fresh();
        fs.primary_visible = Some(corrupt.clone());
        fs.primary_durable = Some(corrupt.clone());
        fs.temp_visible = None;
        fs.temp_durable = None;

        let recovery = recover::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(
            fs.observe_primary(),
            fs.observe_temp(),
        );
        assert!(
            matches!(recovery, Recovery::Blocked(_)),
            "{name}: a corrupt primary blocks"
        );

        // No write follows: a blocked store has no image and no write plan,
        // so nothing runs and the fake's bytes are unchanged.
        assert_eq!(fs.primary_visible, Some(corrupt.clone()), "{name}");
        assert_eq!(fs.primary_durable, Some(corrupt), "{name}");
        // Recovering again is stable.
        let again = recover::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(
            fs.observe_primary(),
            fs.observe_temp(),
        );
        assert!(matches!(again, Recovery::Blocked(_)));
    }
}

// C8: a future-version primary blocks with the version named and is
// preserved byte for byte.
#[test]
fn c8_future_version_primary_is_preserved() {
    let future = b"software-kvm-committed-layout 9\nstore whatever\n".to_vec();
    let mut fs = FakeFs::fresh();
    fs.primary_visible = Some(future.clone());
    fs.primary_durable = Some(future.clone());

    let recovery = recover::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(
        fs.observe_primary(),
        fs.observe_temp(),
    );
    assert_eq!(
        recovery_matches_reason(&recovery),
        Some(BlockReason::FutureVersion(9))
    );

    // No write follows and the bytes are byte-identical.
    assert_eq!(fs.primary_visible, Some(future.clone()));
    assert_eq!(fs.primary_durable, Some(future));
}

/// Extracts the block reason of a recovery, if blocked.
fn recovery_matches_reason(
    recovery: &Recovery<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>,
) -> Option<BlockReason> {
    match recovery {
        Recovery::Blocked(reason) => Some(*reason),
        _ => None,
    }
}

/// A fixed-seed xorshift generator: no clock, no external crate.
struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    /// A pseudo-random choice from `len` options.
    fn pick(&mut self, len: usize) -> usize {
        let span = u64::try_from(len).expect("len fits u64");
        usize::try_from(self.next() % span).expect("index fits usize")
    }
}

// C9: a scripted run of 220 commits with random errors, crashes and
// restarts from a fixed seed. Under DirSynced, Applied committed revisions
// across all restarts strictly increase and never repeat, and every
// restored layout equals the last Applied one or a later in-flight one,
// never an earlier one. (A clean restart may surface an in-flight revision
// through the OS cache; a later power cut returns to the last Applied
// revision, which the invariant permits.)
#[test]
fn c9_scripted_220_commits() {
    let mut rng = Xorshift(0x2545_F491_4F6C_DD1D);
    let mut fs = FakeFs::fresh();
    // The adapter's last-known image, updated on Reserved and Applied and
    // re-read on every restart.
    let mut adapter: Option<Image> = None;
    let mut instance = 0u128;
    let mut owner: Option<StandardConfigOwner> = None;
    let mut need_restart = true;
    // The highest revision that ever finished Applied. Committed revisions
    // strictly increase against this mark and never repeat.
    let mut last_applied: Option<u64> = None;
    // Every revision that ever reached a prepare, with its east offset, so
    // a restored layout can be identified exactly.
    let mut layouts: Vec<(u64, f64)> = Vec::new();
    let mut successful_reservations = Vec::new();
    let mut commits = 0u32;

    while commits < 220 {
        if need_restart {
            instance += 1;
            // Half the restarts are power cuts resolving to a random crash
            // branch; the rest are clean process restarts keeping the
            // visible state.
            if rng.next().is_multiple_of(2) {
                let states = crashed_states(&fs, Profile::DirSynced);
                fs = states[rng.pick(states.len())].clone();
            }
            let recovery = recover::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(
                fs.observe_primary(),
                fs.observe_temp(),
            );
            match recovery {
                Recovery::Fresh { .. } => {
                    adapter = None;
                    owner = Some(new_owner(instance));
                    need_restart = false;
                }
                Recovery::Restorable { image, .. } => {
                    let committed = image
                        .committed()
                        .map(|(revision, layout)| (revision, *layout));
                    if let Some((revision, layout)) = committed {
                        let value = revision.get();
                        if let Some(applied) = last_applied {
                            // The restored committed revision is the last
                            // Applied one or a later in-flight one, never an
                            // earlier one.
                            assert!(
                                value >= applied,
                                "restored committed revision {value} below the \
                                 last Applied {applied}"
                            );
                        }
                        // The restored layout matches a layout prepared at
                        // exactly that revision (a revision number can be
                        // reissued after a crash only while it was never
                        // committed).
                        assert_latest_layout(&layouts, value, &layout);
                    }
                    adapter = Some(image);
                    owner = Some(restored_owner(instance, committed, image.reserved()));
                    need_restart = false;
                }
                Recovery::Blocked(reason) => {
                    panic!("a scripted DirSynced run never blocks: {reason:?}");
                }
            }
        }

        let east_x = 1900.0 + f64::from(commits);
        let reserve = random_phase(&mut rng);
        let content = random_phase(&mut rng);
        let (outcome, revision) = attempt_one_commit(
            &mut fs,
            &mut adapter,
            owner.as_mut().expect("an owner is open"),
            east_x,
            reserve,
            content,
        );
        layouts.push((revision, east_x));
        record_reservation(
            &mut successful_reservations,
            revision,
            outcome.reserve_report,
        );

        if outcome.died {
            need_restart = true;
        } else if let Some(finished) = outcome.finished {
            match finished {
                Ok(Finished::Committed(revision)) => {
                    let value = revision.get();
                    if let Some(applied) = last_applied {
                        assert!(
                            value > applied,
                            "Applied revision {value} after {applied} must strictly \
                             increase and never repeat"
                        );
                    }
                    last_applied = Some(value);
                }
                Ok(Finished::Preserved) => {}
                Ok(Finished::Unsettled) => need_restart = true,
                Err(reason) => panic!("finish_commit rejected a scripted commit: {reason}"),
            }
        }
        commits += 1;
    }

    // The run observed real committed revisions and survived restarts.
    assert!(
        last_applied.is_some_and(|value| value >= 10),
        "the script must exercise a substantial commit history"
    );
    assert!(layouts.len() >= 220);
}

fn record_reservation(seen: &mut Vec<u64>, revision: u64, outcome: Option<ReserveOutcome>) {
    assert!(
        !seen.contains(&revision),
        "DirSynced reissued a successfully reserved revision"
    );
    if outcome == Some(ReserveOutcome::Reserved) {
        seen.push(revision);
    }
}

fn assert_latest_layout(layouts: &[(u64, f64)], revision: u64, layout: &StandardLayout) {
    let expected = layouts
        .iter()
        .rev()
        .find(|(r, _)| *r == revision)
        .map(|(_, x)| *x);
    assert_eq!(
        layout.display(key(HOST_EAST, 2)).map(Rect::x),
        expected,
        "restored layout must match its revision's latest prepared value"
    );
}

/// A pseudo-random phase script for C9: mostly clean, sometimes a failing
/// step with a random landed flag, sometimes a crash at a random point.
fn random_phase(rng: &mut Xorshift) -> PhaseScript {
    let fail_at = if rng.next() % 100 < 12 {
        Some(ALL_STEPS[rng.pick(ALL_STEPS.len())])
    } else {
        None
    };
    let fail_landed = fail_at.is_some() && rng.next().is_multiple_of(2);
    let crash_at = if rng.next() % 100 < 18 {
        Some(CRASH_POINTS[rng.pick(CRASH_POINTS.len())])
    } else {
        None
    };
    PhaseScript {
        fail_at,
        fail_landed,
        crash_at,
    }
}

// ADR 0021 T1/T9: use the C1 scenarios and scripts. Crash after clean
// reports too, to test B-D1 where the model can lose an acknowledged binding.
#[test]
fn t9_assessment_of_c1_crash_states() {
    let scripts = PhaseScript::enumerate();
    let scripts_by_phase = scripts
        .iter()
        .map(|&reserve| (reserve, PhaseScript::CLEAN))
        .chain(scripts.iter().map(|&content| (PhaseScript::CLEAN, content)));
    let mut dir_synced_blocked = false;
    let mut b_d1_layoutless_after_reserved = false;
    let mut b_d1_content_after_applied = false;

    for profile in PROFILES {
        for (start, revision, east_x) in
            [(None, 1, 2000.0), (Some(committed_image_at(3)), 4, 2100.0)]
        {
            let layout = two_host_layout(east_x);
            let committed = start.as_ref().and_then(StoreImage::committed);
            for (reserve, content) in scripts_by_phase.clone() {
                let mut fs = FakeFs::fresh();
                let mut owner = match &start {
                    None => new_owner(1),
                    Some(image) => {
                        fs.primary_visible = Some(encoded(image));
                        fs.primary_durable = fs.primary_visible.clone();
                        restored_owner(1, committed.map(|(r, map)| (r, *map)), image.reserved())
                    }
                };
                let draft = begin_draft(&owner, east_x);
                let pending = owner.prepare_commit(&draft).expect("prepare");
                let outcome = run_commit_attempt(
                    &mut fs,
                    profile,
                    start.as_ref(),
                    nonzero(revision),
                    &layout,
                    committed.map(|(r, _)| r),
                    reserve,
                    content,
                    &mut owner,
                    pending,
                );

                for state in crashed_states(&fs, profile) {
                    let primary = state.observe_primary();
                    let temp = state.observe_temp();
                    let diagnosis =
                        assess::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(primary, temp);
                    let Recovery::Blocked(reason) =
                        recover::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(primary, temp)
                    else {
                        assert_eq!(diagnosis, Assessment::NotBlocked);
                        continue;
                    };
                    let Assessment::Blocked(class) = diagnosis else {
                        panic!("blocked crash state must have a diagnostic class");
                    };
                    assert_eq!(class.reason(), reason);
                    if profile == Profile::DirSynced {
                        dir_synced_blocked = true;
                        assert!(matches!(
                            class,
                            BlockedClass::StagedReservationOnly | BlockedClass::StagedLayoutless
                        ));
                        assert_ne!(outcome.reserve_report, Some(ReserveOutcome::Reserved));
                    } else {
                        b_d1_layoutless_after_reserved |= class == BlockedClass::StagedLayoutless
                            && outcome.reserve_report == Some(ReserveOutcome::Reserved);
                        b_d1_content_after_applied |= class == BlockedClass::StagedContent
                            && outcome.content_report == Some(WriteReport::Applied)
                            && !outcome.died;
                    }
                }
            }
        }
    }
    assert!(dir_synced_blocked, "DirSynced must exercise blocked states");
    assert!(
        b_d1_layoutless_after_reserved,
        "B-D1: layoutless after Reserved"
    );
    assert!(
        b_d1_content_after_applied,
        "B-D1: staged content after Applied"
    );
}
