//! ADR 0019 §7 acceptance rows W1–W22: the configured coordinator. Every
//! public call goes through the configured rig wrappers, which assert I1–I8
//! and J1–J8 after each call. Layouts are staged through `kvm-layout`'s
//! public API and scripted `WriteReport`s stand in for storage; no test
//! reads or writes a file, opens IPC, spawns a thread or process, sleeps,
//! reads a clock (the fake clock only advances its own counter), enables
//! `native-injection` or `test-support`, or touches `kvm-agent`.
//!
//! W23 (the tree and lockfile checks) and W24 (the unchanged existing
//! suites) are validation rows run outside this file; see the ADR §10
//! validation commands.

use core::num::NonZeroU64;

use kvm_agent_model::{Effect, Phase, Readiness};
use kvm_committed_config::{Base, Finished, Rejected, WriteReport};
use kvm_keyboard_route::{CloseCause, SessionState, SinkError};

use super::{
    assert_configured_unchanged, assert_window_closed, ccall_advance, ccall_failsafe, ccall_finish,
    ccall_observation_loss, ccall_pause, ccall_prepare, ccall_resume, ccall_retry, ccall_step,
    cdrain_to_completion, cdrive_to_settled, check_configured, clock_of, committed_configured,
    committed_configured_with, configured_sharing, configured_slot_ticket, configured_with,
    drop_cleanup_guard, exhausted_counter_refuses, feed, generation, journal, layout_signature,
    new_configured, phase_of, raw_drain_to_completion, retained_row_assertions,
    snapshot_configured, stage_draft, up, ConfiguredRejection, FactoryFlaw, HeldProbe, LeaseView,
    Slot, TestConfigured, TestRawDraft, DRAIN_BUDGET, TEST_READINESS_FIXTURE,
};
use crate::{Progress, Rejection};

// ---------------------------------------------------------------------------
// W1: a new owner refuses resume with NothingCommitted.
// ---------------------------------------------------------------------------

#[test]
fn w01_new_owner_refuses_nothing_committed() {
    let mut cc = new_configured(1);
    let before = snapshot_configured(&cc);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Err(ConfiguredRejection::Config(Rejected::NothingCommitted))
    );
    assert_configured_unchanged(&cc, &before, "W1");
    assert_eq!(cc.inner().factory.assembles, 0);
    assert_eq!(cc.status().lease, LeaseView::Free);
    assert_eq!(phase_of(cc.inner()), Phase::Paused);
}

// ---------------------------------------------------------------------------
// W2: rejection precedence is lifecycle, then config.
// ---------------------------------------------------------------------------

#[test]
fn w02_lifecycle_rejections_precede_config_refusals() {
    // Default readiness with nothing committed: NotReady, not
    // NothingCommitted.
    let mut cc = new_configured(1);
    let before = snapshot_configured(&cc);
    assert_eq!(
        ccall_resume(&mut cc, Readiness::default()),
        Err(ConfiguredRejection::Session(Rejection::NotReady))
    );
    assert_configured_unchanged(&cc, &before, "W2 not-ready");

    // Failsafe while Paused (Idle on an empty slot; only observation loss
    // reports Latched), then resume: SafetyLatched.
    let mut cc = new_configured(1);
    assert_eq!(ccall_failsafe(&mut cc), Progress::Idle);
    assert_eq!(phase_of(cc.inner()), Phase::SafetyLatched);
    let before = snapshot_configured(&cc);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Err(ConfiguredRejection::Session(Rejection::SafetyLatched))
    );
    assert_configured_unchanged(&cc, &before, "W2 latched");

    // An unsettled owner with default readiness still reports NotReady.
    let mut cc = new_configured(1);
    ccall_advance(&mut cc, generation(1)).expect("generation 1");
    let draft = stage_draft(cc.config(), Base::Uncommitted, generation(1), 0.0);
    let pending = ccall_prepare(&mut cc, &draft).expect("prepare");
    assert!(matches!(
        ccall_finish(&mut cc, pending, WriteReport::Indeterminate),
        Ok(Finished::Unsettled)
    ));
    let before = snapshot_configured(&cc);
    assert_eq!(
        ccall_resume(&mut cc, Readiness::default()),
        Err(ConfiguredRejection::Session(Rejection::NotReady))
    );
    assert_configured_unchanged(&cc, &before, "W2 unsettled default readiness");
    assert_eq!(cc.inner().factory.assembles, 0);
}

// ---------------------------------------------------------------------------
// W3: config refusals after a lifecycle-OK dry run.
// ---------------------------------------------------------------------------

#[test]
fn w03_config_refusals_after_a_lifecycle_ok() {
    // Indeterminate makes the owner unsettled: Config(Unsettled).
    let mut cc = new_configured(1);
    ccall_advance(&mut cc, generation(1)).expect("generation 1");
    let draft = stage_draft(cc.config(), Base::Uncommitted, generation(1), 0.0);
    let pending = ccall_prepare(&mut cc, &draft).expect("prepare");
    assert!(matches!(
        ccall_finish(&mut cc, pending, WriteReport::Indeterminate),
        Ok(Finished::Unsettled)
    ));
    let before = snapshot_configured(&cc);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Err(ConfiguredRejection::Config(Rejected::Unsettled))
    );
    assert_configured_unchanged(&cc, &before, "W3 unsettled");
    assert_eq!(cc.inner().factory.assembles, 0);
    assert_eq!(phase_of(cc.inner()), Phase::Paused);

    // A pending commit: Config(CommitPending).
    let mut cc = committed_configured(2, 0.0);
    let draft = stage_draft(
        cc.config(),
        Base::Revision(cc.config().committed().expect("r1").revision()),
        generation(1),
        32.0,
    );
    let pending = ccall_prepare(&mut cc, &draft).expect("prepare r2");
    let before = snapshot_configured(&cc);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Err(ConfiguredRejection::Config(Rejected::CommitPending))
    );
    assert_configured_unchanged(&cc, &before, "W3 commit-pending");
    assert_eq!(cc.inner().factory.assembles, 0);
    assert_eq!(phase_of(cc.inner()), Phase::Paused);
    assert!(
        cc.config().pending_layout(&pending).is_ok(),
        "the pending token still names the pending commit"
    );
}

// ---------------------------------------------------------------------------
// W4: the happy cycle, from commit to released.
// ---------------------------------------------------------------------------

#[test]
fn w04_happy_cycle_pins_and_releases() {
    let mut cc = committed_configured(1, 0.0);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    // The lease is held and bound to the slot's ticket, pinning r1/G1 with
    // the staged layout.
    let slot_ticket = configured_slot_ticket(&cc).expect("the preparing ticket");
    assert!(matches!(
        cc.held_probe(),
        Some(HeldProbe::Bound { ticket, .. }) if ticket == slot_ticket
    ));
    let pinned = cc.pinned().expect("pinned r1");
    assert_eq!(pinned.revision().get(), 1);
    assert_eq!(pinned.inventory(), Some(generation(1)));
    assert_eq!(
        layout_signature(pinned.layout()),
        super::staged_signature(0.0)
    );
    // S1, S2 give Sharing.
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::Sharing
    );
    assert!(cc.inner().lifecycle.permits_admission());
    // Pause, then steps to DrainedConfirmed: released in that same call.
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedConfirmed);
    assert!(
        !cc.config().has_use_lease(),
        "the lease is released in the reporting call"
    );
    assert_eq!(cc.status().lease, LeaseView::Free);
    assert_eq!(phase_of(cc.inner()), Phase::Paused);
    assert!(cc.pinned().is_none());
}

// ---------------------------------------------------------------------------
// W5: the commit window across phases; drafts still begin everywhere.
// ---------------------------------------------------------------------------

#[test]
fn w05_commit_window_closes_across_every_phase() {
    let mut cc = committed_configured(1, 0.0);
    let base = Base::Revision(cc.config().committed().expect("r1").revision());
    let draft = stage_draft(cc.config(), base, generation(1), 16.0);

    // Preparing (Unstarted).
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_window_closed(&mut cc);
    let begun = cc
        .config()
        .begin_draft(base, generation(1))
        .expect("begins");
    assert_eq!(begun.display_count(), 0, "the draft begins empty");
    // The cancel fence in place at Unstarted (C8's shape).
    assert_eq!(ccall_pause(&mut cc), Progress::CancelFenced);
    assert_window_closed(&mut cc);
    assert!(cc.config().begin_draft(base, generation(1)).is_ok());
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::DrainedConfirmed
    );

    // Preparing (Assembled).
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_window_closed(&mut cc);
    assert!(cc.config().begin_draft(base, generation(1)).is_ok());
    // The cancel fence in place at Assembled (C9's shape).
    assert_eq!(ccall_pause(&mut cc), Progress::CancelFenced);
    assert_window_closed(&mut cc);
    assert!(cc.config().begin_draft(base, generation(1)).is_ok());
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::FencedDrain
    );
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedConfirmed);

    // Sharing.
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    ccall_step(&mut cc, TEST_READINESS_FIXTURE);
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::Sharing
    );
    assert_window_closed(&mut cc);
    assert!(cc.config().begin_draft(base, generation(1)).is_ok());
    // Closing.
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    assert_window_closed(&mut cc);
    assert!(cc.config().begin_draft(base, generation(1)).is_ok());
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedConfirmed);

    // After release the same draft commits r2; the next resume pins r2.
    let pending = ccall_prepare(&mut cc, &draft).expect("prepare r2 after release");
    assert!(matches!(
        ccall_finish(&mut cc, pending, WriteReport::Applied),
        Ok(Finished::Committed(revision)) if revision.get() == 2
    ));
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(cc.pinned().expect("pins r2").revision().get(), 2);
}

// ---------------------------------------------------------------------------
// W6: a pending commit versus resume, both finish outcomes.
// ---------------------------------------------------------------------------

#[test]
fn w06_pending_commit_versus_resume() {
    // (a) Applied: the next resume pins r2.
    let mut cc = committed_configured(1, 0.0);
    let base = Base::Revision(cc.config().committed().expect("r1").revision());
    let draft = stage_draft(cc.config(), base, generation(1), 0.0);
    let pending = ccall_prepare(&mut cc, &draft).expect("prepare r2");
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Err(ConfiguredRejection::Config(Rejected::CommitPending))
    );
    assert!(matches!(
        ccall_finish(&mut cc, pending, WriteReport::Applied),
        Ok(Finished::Committed(revision)) if revision.get() == 2
    ));
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(cc.pinned().expect("pins r2").revision().get(), 2);

    // (b) NotApplied: Preserved, r1 with the identical map, next commit r3.
    let mut cc = committed_configured(2, 8.0);
    let committed_signature = cc.config().committed().expect("r1");
    let identical = layout_signature(committed_signature.layout());
    let base = Base::Revision(committed_signature.revision());
    let draft = stage_draft(cc.config(), base, generation(1), 64.0);
    let pending = ccall_prepare(&mut cc, &draft).expect("prepare r2");
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Err(ConfiguredRejection::Config(Rejected::CommitPending))
    );
    assert_eq!(
        ccall_finish(&mut cc, pending, WriteReport::NotApplied),
        Ok(Finished::Preserved)
    );
    let after = cc.config().committed().expect("still r1");
    assert_eq!(after.revision().get(), 1);
    assert_eq!(layout_signature(after.layout()), identical);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    let pinned = cc.pinned().expect("pins r1 with the identical map");
    assert_eq!(pinned.revision().get(), 1);
    assert_eq!(layout_signature(pinned.layout()), identical);
    // Release the pinned cycle before the next commit (C8's shape: the
    // preparation was never started, so the fenced drain confirms).
    assert_eq!(ccall_pause(&mut cc), Progress::CancelFenced);
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::DrainedConfirmed
    );
    let draft = stage_draft(cc.config(), base, generation(1), 128.0);
    let pending = ccall_prepare(&mut cc, &draft).expect("prepare r3");
    assert!(matches!(
        ccall_finish(&mut cc, pending, WriteReport::Applied),
        Ok(Finished::Committed(revision)) if revision.get() == 3
    ));
}

// ---------------------------------------------------------------------------
// W7: an indeterminate write unsettles; the token still finishes.
// ---------------------------------------------------------------------------

#[test]
fn w07_indeterminate_settles_and_finishes_under_a_latch() {
    // Without a latch: resume gives Config(Unsettled), every time.
    let mut cc = committed_configured(1, 0.0);
    let base = Base::Revision(cc.config().committed().expect("r1").revision());
    let draft = stage_draft(cc.config(), base, generation(1), 0.0);
    let pending = ccall_prepare(&mut cc, &draft).expect("prepare r2");
    assert!(matches!(
        ccall_finish(&mut cc, pending, WriteReport::Indeterminate),
        Ok(Finished::Unsettled)
    ));
    for _ in 0..2 {
        assert_eq!(
            ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
            Err(ConfiguredRejection::Config(Rejected::Unsettled))
        );
    }

    // With a latch during the pending window: finish_commit still completes.
    let mut cc = committed_configured(2, 0.0);
    let base = Base::Revision(cc.config().committed().expect("r1").revision());
    let draft = stage_draft(cc.config(), base, generation(1), 0.0);
    let pending = ccall_prepare(&mut cc, &draft).expect("prepare r2");
    assert_eq!(
        ccall_failsafe(&mut cc),
        Progress::Idle,
        "latch an empty slot"
    );
    assert!(cc.inner().lifecycle.is_latched());
    assert_eq!(phase_of(cc.inner()), Phase::SafetyLatched);
    assert!(cc.config().has_pending_commit());
    assert!(matches!(
        ccall_finish(&mut cc, pending, WriteReport::Indeterminate),
        Ok(Finished::Unsettled)
    ));
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Err(ConfiguredRejection::Session(Rejection::SafetyLatched))
    );
}

// ---------------------------------------------------------------------------
// W8: concurrent drafts on one base.
// ---------------------------------------------------------------------------

#[test]
fn w08_concurrent_drafts_and_replays_are_refused() {
    let mut cc = committed_configured(1, 0.0);
    let base = Base::Revision(cc.config().committed().expect("r1").revision());
    let draft_a = stage_draft(cc.config(), base, generation(1), 0.0);
    let draft_b = stage_draft(cc.config(), base, generation(1), 48.0);
    let replay_a = draft_a.clone();
    let pending = ccall_prepare(&mut cc, &draft_a).expect("A commits");
    assert!(matches!(
        ccall_finish(&mut cc, pending, WriteReport::Applied),
        Ok(Finished::Committed(revision)) if revision.get() == 2
    ));
    // B was based on r1: preparing it now is a revision mismatch (the window
    // is open: Paused, no lease).
    assert_eq!(
        ccall_prepare(&mut cc, &draft_b).unwrap_err(),
        ConfiguredRejection::Config(Rejected::RevisionMismatch)
    );
    // So is replaying a clone of A.
    assert_eq!(
        ccall_prepare(&mut cc, &replay_a).unwrap_err(),
        ConfiguredRejection::Config(Rejected::RevisionMismatch)
    );
    // The pinned map after resume is A's.
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    let pinned = cc.pinned().expect("pins r2");
    assert_eq!(pinned.revision().get(), 2);
    assert_eq!(
        layout_signature(pinned.layout()),
        super::staged_signature(0.0),
        "the committed map is A's, not B's"
    );
}

// ---------------------------------------------------------------------------
// W9: a stale draft begun while sharing.
// ---------------------------------------------------------------------------

#[test]
fn w09_stale_draft_begun_while_sharing() {
    let mut cc = committed_configured(1, 0.0);
    let base = Base::Revision(cc.config().committed().expect("r1").revision());
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    ccall_step(&mut cc, TEST_READINESS_FIXTURE);
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::Sharing
    );
    // Draft S is begun on r1 during Sharing; preparing it there is closed.
    let draft_s = stage_draft(cc.config(), base, generation(1), 240.0);
    assert_window_closed(&mut cc);
    // After the release, draft C on r1 commits r2.
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedConfirmed);
    let draft_c = stage_draft(cc.config(), base, generation(1), 96.0);
    let pending = ccall_prepare(&mut cc, &draft_c).expect("C commits r2");
    assert!(matches!(
        ccall_finish(&mut cc, pending, WriteReport::Applied),
        Ok(Finished::Committed(revision)) if revision.get() == 2
    ));
    // S is now a revision mismatch, and the committed map is C's.
    assert_eq!(
        ccall_prepare(&mut cc, &draft_s).unwrap_err(),
        ConfiguredRejection::Config(Rejected::RevisionMismatch)
    );
    let committed = cc.config().committed().expect("r2");
    assert_eq!(committed.revision().get(), 2);
    assert_eq!(
        layout_signature(committed.layout()),
        super::staged_signature(96.0),
        "the committed map is C's, not S's"
    );
}

// ---------------------------------------------------------------------------
// W10: the inventory advanced while sharing.
// ---------------------------------------------------------------------------

#[test]
fn w10_inventory_advanced_while_sharing() {
    let mut cc = committed_configured(1, 0.0);
    let base = Base::Revision(cc.config().committed().expect("r1").revision());
    // Draft S on r1/G1, begun while sharing.
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    ccall_step(&mut cc, TEST_READINESS_FIXTURE);
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::Sharing
    );
    let draft_s = stage_draft(cc.config(), base, generation(1), 0.0);
    // G1 -> G2 is accepted while sharing; the session stays Active.
    ccall_advance(&mut cc, generation(2)).expect("the advance is accepted");
    assert!(cc.inner().lifecycle.permits_admission(), "admission holds");
    assert!(matches!(
        super::session_state_of(cc.inner()),
        Some(SessionState::Active { .. })
    ));
    // pinned() is still r1/G1.
    let pinned = cc.pinned().expect("still pinned");
    assert_eq!(pinned.revision().get(), 1);
    assert_eq!(pinned.inventory(), Some(generation(1)));
    // After the confirmed pause, resume gives InventoryNotCurrent.
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedConfirmed);
    let before = snapshot_configured(&cc);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Err(ConfiguredRejection::InventoryNotCurrent)
    );
    assert_configured_unchanged(&cc, &before, "W10 inventory fence");
    // A draft on G1 gives InventoryMismatch (the window is open now).
    assert_eq!(
        ccall_prepare(&mut cc, &draft_s).unwrap_err(),
        ConfiguredRejection::Config(Rejected::InventoryMismatch)
    );
    // A draft on G2 commits r2, and resume pins r2.
    let draft = stage_draft(cc.config(), base, generation(2), 0.0);
    let pending = ccall_prepare(&mut cc, &draft).expect("prepare r2 on G2");
    assert!(matches!(
        ccall_finish(&mut cc, pending, WriteReport::Applied),
        Ok(Finished::Committed(revision)) if revision.get() == 2
    ));
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    let pinned = cc.pinned().expect("pins r2");
    assert_eq!(pinned.revision().get(), 2);
    assert_eq!(pinned.inventory(), Some(generation(2)));
}

// ---------------------------------------------------------------------------
// W11: inventory advanced while pending (T7), and the restored owner.
// ---------------------------------------------------------------------------

#[test]
fn w11_inventory_fence_for_stale_commits_and_restored_owners() {
    // (a) The T7 shape: the commit lands at G1 with G2 current.
    let mut cc = committed_configured(1, 0.0);
    let base = Base::Revision(cc.config().committed().expect("r1").revision());
    let draft = stage_draft(cc.config(), base, generation(1), 0.0);
    let pending = ccall_prepare(&mut cc, &draft).expect("prepare r2 on G1");
    ccall_advance(&mut cc, generation(2)).expect("the advance lands while pending");
    assert!(matches!(
        ccall_finish(&mut cc, pending, WriteReport::Applied),
        Ok(Finished::Committed(revision)) if revision.get() == 2
    ));
    assert_eq!(
        cc.config().committed().expect("r2").inventory(),
        Some(generation(1)),
        "the committed record keeps its prepared generation"
    );
    let before = snapshot_configured(&cc);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Err(ConfiguredRejection::InventoryNotCurrent)
    );
    assert_configured_unchanged(&cc, &before, "W11a inventory fence");

    // (b) A restored owner: inventory() is None, so resume refuses before
    // and after a generation is set, until a commit catches up.
    let instance = 2u128;
    let mut raw: TestRawDraft = TestRawDraft::default();
    let key = super::west_key();
    raw.add_display(
        key,
        kvm_layout::Rect::new(0.0, 0.0, 1024.0, 768.0).expect("finite rect"),
    )
    .expect("the restored display");
    let layout = raw.build();
    let mut cc: TestConfigured = TestConfigured::test_restored(
        instance,
        super::simulated_factory(),
        Some((NonZeroU64::new(7).expect("nonzero"), layout)),
        9,
    )
    .expect("restore");
    assert_eq!(
        cc.config()
            .committed()
            .expect("the restored record")
            .inventory(),
        None
    );
    let before = snapshot_configured(&cc);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Err(ConfiguredRejection::InventoryNotCurrent)
    );
    assert_configured_unchanged(&cc, &before, "W11b before a generation");
    ccall_advance(&mut cc, generation(5)).expect("a generation is set");
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Err(ConfiguredRejection::InventoryNotCurrent)
    );
    // A draft on Revision(r) and the new generation commits h + 1.
    let base = Base::Revision(cc.config().committed().expect("r").revision());
    let draft = stage_draft(cc.config(), base, generation(5), 0.0);
    let pending = ccall_prepare(&mut cc, &draft).expect("prepare h+1");
    assert_eq!(pending.revision().get(), 10, "the next commit is h + 1");
    assert!(matches!(
        ccall_finish(&mut cc, pending, WriteReport::Applied),
        Ok(Finished::Committed(revision)) if revision.get() == 10
    ));
    // Only then does resume succeed.
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        cc.pinned()
            .expect("pins the restored revision")
            .revision()
            .get(),
        10
    );
}

// ---------------------------------------------------------------------------
// W12: released outcomes — every confirmed Paused row of the §5 table.
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
#[test]
fn w12_released_outcomes_release_in_the_reporting_call() {
    // C6: a normal pause with nothing held.
    let mut cc = committed_configured(1, 0.0);
    configured_sharing(&mut cc);
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedConfirmed);
    assert!(!cc.config().has_use_lease());
    assert_eq!(cc.status().lease, LeaseView::Free);
    assert_eq!(cc.inner().factory.assembles, 1);

    // C7: one held remote key, released exactly once.
    let mut cc = committed_configured(2, 0.0);
    configured_sharing(&mut cc);
    assert_eq!(
        feed(cc.inner_mut(), super::down(super::SCAN_Q)),
        kvm_keyboard_route::Verdict::Suppress
    );
    ccall_step(&mut cc, TEST_READINESS_FIXTURE);
    assert_eq!(journal(cc.inner()).downs(), 1);
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedConfirmed);
    assert!(!cc.config().has_use_lease());
    assert_eq!(journal(cc.inner()).releases(), 1);
    assert_eq!(cc.inner().factory.assembles, 1);

    // C8: pause before S1; nothing was acquired, so the drain confirms in
    // the same step.
    let mut cc = committed_configured(3, 0.0);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(ccall_pause(&mut cc), Progress::CancelFenced);
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::DrainedConfirmed
    );
    assert!(!cc.config().has_use_lease());
    assert_eq!(cc.status().lease, LeaseView::Free);
    assert_eq!(cc.inner().factory.assembles, 0);

    // C9: pause after S1; teardown from Ready confirms.
    let mut cc = committed_configured(4, 0.0);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_eq!(ccall_pause(&mut cc), Progress::CancelFenced);
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::FencedDrain
    );
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedConfirmed);
    assert!(!cc.config().has_use_lease());
    assert_eq!(cc.inner().factory.assembles, 1);

    // C10: readiness lost at S2.
    let mut cc = committed_configured(5, 0.0);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_eq!(
        ccall_step(&mut cc, Readiness::default()),
        Progress::FencedDrain
    );
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedConfirmed);
    assert!(!cc.config().has_use_lease());

    // C13 confirmed factory failures (direct sides confirm teardown).
    for flaw in [
        FactoryFlaw::HookWarmup,
        FactoryFlaw::WorkerWarmup,
        FactoryFlaw::Miswired,
    ] {
        let mut factory = super::simulated_factory();
        factory.flaw = flaw;
        let mut cc = committed_configured_with(6, factory, 0.0);
        assert_eq!(
            ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
            Ok(Progress::Preparing)
        );
        assert_eq!(
            ccall_step(&mut cc, TEST_READINESS_FIXTURE),
            Progress::DrainedConfirmed,
            "{flaw:?}: released in the reporting step"
        );
        assert!(!cc.config().has_use_lease(), "{flaw:?}: released");
        assert_eq!(cc.status().lease, LeaseView::Free);
        assert_eq!(cc.inner().factory.assembles, 1);
        assert_eq!(phase_of(cc.inner()), Phase::Paused);
    }

    // Engine-id exhaustion (C25): the isolated allocator refuses and never
    // wraps; the release behaviour of the refusal is exactly C8's no-session
    // confirmed shape above (`fail_preparation_without_session(.., false)`).
    exhausted_counter_refuses();
}

// ---------------------------------------------------------------------------
// W13: retained, unconfirmed — every Draining/cleanup_failed row.
// ---------------------------------------------------------------------------

/// The common prologue: a committed coordinator at Sharing with a lease.
fn sharing_with_flaw(instance: u128, flaw: FactoryFlaw) -> TestConfigured {
    let mut factory = super::simulated_factory();
    factory.flaw = flaw;
    let mut cc = committed_configured_with(instance, factory, 0.0);
    configured_sharing(&mut cc);
    cc
}

/// The common prologue for scripted sinks.
fn sharing_with_script(instance: u128, script: Vec<Result<(), SinkError>>) -> TestConfigured {
    let mut factory = super::simulated_factory();
    factory.script = script;
    let mut cc = committed_configured_with(instance, factory, 0.0);
    configured_sharing(&mut cc);
    cc
}

/// The prologue for flaws that fail at S2: a committed coordinator with the
/// lease held, one step past assembly (never Sharing).
fn assembled_with_flaw(instance: u128, flaw: FactoryFlaw) -> TestConfigured {
    let mut factory = super::simulated_factory();
    factory.flaw = flaw;
    let mut cc = committed_configured_with(instance, factory, 0.0);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    cc
}

#[test]
fn w13_c12_preopened_gate_retains() {
    let mut cc = assembled_with_flaw(1, FactoryFlaw::PreopenedRoute);
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::FencedDrain
    );
    assert!(matches!(
        super::session_state_of(cc.inner()),
        Some(SessionState::Retired(
            kvm_keyboard_route::RetireReason::GateRejected
        ))
    ));
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedUnconfirmed);
    retained_row_assertions(&mut cc);
}

#[test]
fn w13_c12c32_refused_activation_retains() {
    // C12(b) and C32 share the RefuseActivate scenario.
    let mut cc = assembled_with_flaw(2, FactoryFlaw::RefuseActivate);
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::FencedDrain
    );
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedUnconfirmed);
    retained_row_assertions(&mut cc);
}

#[test]
fn w13_c13_unconfirmed_teardown_retains() {
    let mut factory = super::simulated_factory();
    factory.flaw = FactoryFlaw::UnconfirmedTeardown;
    let mut cc = committed_configured_with(3, factory, 0.0);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::DrainedUnconfirmed
    );
    retained_row_assertions(&mut cc);
}

#[test]
fn w13_c17_drain_timeout_retains() {
    let mut cc = committed_configured(4, 0.0);
    configured_sharing(&mut cc);
    let epoch = super::active_epoch(cc.inner());
    let gate = super::route_gate(cc.inner());
    let reservation = gate.reserve(epoch).expect("reserve under the open epoch");
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    clock_of(cc.inner()).advance(DRAIN_BUDGET + 1);
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::DrainAdvanced
    );
    assert!(matches!(
        super::session_state_of(cc.inner()),
        Some(SessionState::Retired(
            kvm_keyboard_route::RetireReason::DrainTimeout
        ))
    ));
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedUnconfirmed);
    drop(reservation);
    retained_row_assertions(&mut cc);
}

#[test]
fn w13_c18_incomplete_cleanup_retains() {
    let mut cc = sharing_with_script(
        5,
        vec![
            Ok(()),
            Err(SinkError::NativeRejected),
            Err(SinkError::NativeRejected),
            Err(SinkError::NativeRejected),
        ],
    );
    assert_eq!(
        feed(cc.inner_mut(), super::down(super::SCAN_Q)),
        kvm_keyboard_route::Verdict::Suppress
    );
    ccall_step(&mut cc, TEST_READINESS_FIXTURE);
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedUnconfirmed);
    retained_row_assertions(&mut cc);
}

#[test]
fn w13_c33_stale_id_after_preopen_retains() {
    let mut cc = assembled_with_flaw(6, FactoryFlaw::ReusedCleanRoute);
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::FencedDrain
    );
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedUnconfirmed);
    retained_row_assertions(&mut cc);
}

#[test]
fn w13_c34_unbound_route_retains() {
    let mut factory = super::simulated_factory();
    factory.flaw = FactoryFlaw::ReusedCleanRoute;
    let mut cc = committed_configured_with(7, factory, 0.0);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_eq!(ccall_pause(&mut cc), Progress::CancelFenced);
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::FencedDrain
    );
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedUnconfirmed);
    retained_row_assertions(&mut cc);
}

#[test]
fn w13_c39_unacknowledged_cleanup_retains() {
    let mut cc = sharing_with_flaw(8, FactoryFlaw::RefuseCleanup);
    assert_eq!(
        feed(cc.inner_mut(), super::down(super::SCAN_Q)),
        kvm_keyboard_route::Verdict::Suppress
    );
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::Idle,
        "the down is delivered and held"
    );
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedUnconfirmed);
    retained_row_assertions(&mut cc);
}

#[test]
fn w13_c40_fault_with_failed_releases_retains() {
    let mut cc = sharing_with_script(
        9,
        vec![
            Err(SinkError::NativeRejected),
            Err(SinkError::NativeRejected),
            Err(SinkError::NativeRejected),
            Err(SinkError::NativeRejected),
        ],
    );
    assert_eq!(
        feed(cc.inner_mut(), super::down(super::SCAN_Q)),
        kvm_keyboard_route::Verdict::Suppress
    );
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::Closing
    );
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedUnconfirmed);
    retained_row_assertions(&mut cc);
}

#[test]
fn w13_c41a_cleanup_drain_timeout_retains() {
    let mut cc = sharing_with_flaw(10, FactoryFlaw::HoldCleanupGuard);
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::DrainAdvanced
    );
    clock_of(cc.inner()).advance(DRAIN_BUDGET + 1);
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::DrainAdvanced
    );
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedUnconfirmed);
    drop_cleanup_guard(cc.inner());
    retained_row_assertions(&mut cc);
}

#[test]
fn w13_c41b_cleanup_drain_timeout_with_chord_retains() {
    let mut cc = sharing_with_flaw(11, FactoryFlaw::HoldCleanupGuard);
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    for scan in [super::SCAN_LCTRL, super::SCAN_LALT, super::SCAN_LSHIFT] {
        assert_eq!(
            feed(cc.inner_mut(), super::down(scan)),
            kvm_keyboard_route::Verdict::PassLocal
        );
    }
    assert_eq!(
        feed(cc.inner_mut(), super::down(super::SCAN_F12)),
        kvm_keyboard_route::Verdict::PassLocal
    );
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::DrainAdvanced
    );
    clock_of(cc.inner()).advance(DRAIN_BUDGET + 1);
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::DrainAdvanced
    );
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedUnconfirmed);
    assert!(cc.inner().lifecycle.is_latched(), "the latched C41b row");
    drop_cleanup_guard(cc.inner());
    retained_row_assertions(&mut cc);
}

// ---------------------------------------------------------------------------
// W14: retained, poisoned — C20, C27, C36, C37. The factory never runs
// again.
// ---------------------------------------------------------------------------

/// The frozen-factory assertions shared by every poisoned row: steps (which
/// may first complete a preserved drain, unconfirmed) never invoke the
/// factory again, the lease stays retained and the window stays closed.
fn frozen_factory(cc: &mut TestConfigured) {
    let assembles = cc.inner().factory.assembles;
    for _ in 0..4 {
        let _ = ccall_step(cc, TEST_READINESS_FIXTURE);
    }
    assert_eq!(
        cc.inner().factory.assembles,
        assembles,
        "the factory is never invoked again"
    );
    assert!(cc.config().has_use_lease(), "retained");
    assert!(cc.inner().poisoned);
    assert_window_closed(cc);
    check_configured(cc);
}

#[test]
fn w14_c20_teardown_gap_retains_and_freezes() {
    let mut cc = sharing_with_flaw(1, FactoryFlaw::HangHookJoin);
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedUnconfirmed);
    assert!(cc.inner().poisoned);
    frozen_factory(&mut cc);
}

#[test]
fn w14_c27_model_ahead_of_the_slot_retains_and_freezes() {
    // A forced drift (the C27 shape): the model advances to Sharing while
    // the slot still prepares, so the next pause is an unlisted pair.
    let mut cc = committed_configured(2, 0.0);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    let ticket = configured_slot_ticket(&cc).expect("the preparing ticket");
    let drift = cc
        .inner_mut()
        .lifecycle
        .prepared(ticket, true, TEST_READINESS_FIXTURE);
    assert!(
        matches!(drift, Ok(Effect::None)),
        "the model drifts to Sharing"
    );
    assert_eq!(ccall_pause(&mut cc), Progress::Idle, "breach, not a panic");
    assert!(cc.inner().poisoned);
    assert_eq!(phase_of(cc.inner()), Phase::Draining);
    frozen_factory(&mut cc);
}

#[test]
fn w14_c36_mismatched_bound_report_retains_and_freezes() {
    // Two configured coordinators; A's binding is drifted onto B's route.
    let mut a = committed_configured(0xA11CE, 0.0);
    configured_sharing(&mut a);
    let mut b = committed_configured(0xB0B, 0.0);
    configured_sharing(&mut b);
    assert_eq!(ccall_pause(&mut a), Progress::Closing);
    let own = super::bound_route_of(a.inner()).expect("A bound a route");
    let foreign = super::bound_route_of(b.inner()).expect("B bound a route");
    assert_ne!(own, foreign);
    {
        let session = a.inner_mut().live_session().expect("A's closing session");
        assert_eq!(session.close_report(foreign), None);
    }
    if let Slot::Closing { route, .. } = &mut a.inner_mut().slot {
        *route = Some(foreign);
    }
    // The raw drain: the drift breaks I8 until the slot leaves Closing.
    assert_eq!(
        raw_drain_to_completion(a.inner_mut()),
        Progress::DrainedUnconfirmed
    );
    assert!(a.inner().poisoned);
    // The wrapper settles on its next call: no record was set (poisoned).
    assert_eq!(ccall_step(&mut a, TEST_READINESS_FIXTURE), Progress::Idle);
    frozen_factory(&mut a);
    check_configured(&b);
    assert_eq!(phase_of(b.inner()), Phase::Sharing);
    assert!(b.config().has_use_lease(), "B is unaffected");
}

#[test]
fn w14_c37_poison_overrides_a_clean_report() {
    let mut cc = committed_configured(4, 0.0);
    configured_sharing(&mut cc);
    // A forced drift: the close begins out from under the owner.
    {
        let session = cc.inner_mut().live_session().expect("the sharing session");
        let closed = session
            .begin_close(CloseCause::Normal)
            .expect("still Active");
        assert!(matches!(closed, SessionState::Draining { .. }));
    }
    assert_eq!(ccall_step(&mut cc, TEST_READINESS_FIXTURE), Progress::Idle);
    assert!(cc.inner().poisoned);
    assert!(cc.inner().lifecycle.is_latched());
    assert_eq!(
        raw_drain_to_completion(cc.inner_mut()),
        Progress::DrainedUnconfirmed
    );
    assert_eq!(ccall_step(&mut cc, TEST_READINESS_FIXTURE), Progress::Idle);
    frozen_factory(&mut cc);
}

// ---------------------------------------------------------------------------
// W15: failsafe at Unstarted, Assembled and Sharing — latched, clean,
// retained.
// ---------------------------------------------------------------------------

fn latched_clean_retained(cc: &mut TestConfigured) {
    assert_eq!(phase_of(cc.inner()), Phase::SafetyLatched);
    assert!(cc.inner().lifecycle.is_latched());
    assert!(!cc.inner().lifecycle.cleanup_failed());
    assert!(!cc.inner().poisoned);
    assert!(cc.config().has_use_lease(), "retained");
    assert_eq!(cc.status().lease, LeaseView::Retained);
    assert_window_closed(cc);
}

#[test]
fn w15_failsafe_at_unstarted_latches_and_retains() {
    let mut cc = committed_configured(1, 0.0);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(ccall_failsafe(&mut cc), Progress::CancelFenced);
    assert!(cc.inner().lifecycle.is_latched());
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::DrainedConfirmed
    );
    latched_clean_retained(&mut cc);
    assert_eq!(cc.inner().factory.assembles, 0);
}

#[test]
fn w15_failsafe_at_assembled_latches_and_retains() {
    let mut cc = committed_configured(2, 0.0);
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::SessionReady
    );
    assert_eq!(ccall_failsafe(&mut cc), Progress::CancelFenced);
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::FencedDrain
    );
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedConfirmed);
    latched_clean_retained(&mut cc);
    assert_eq!(cc.inner().factory.assembles, 1);
}

#[test]
fn w15_failsafe_at_sharing_latches_and_retains() {
    let mut cc = committed_configured(3, 0.0);
    configured_sharing(&mut cc);
    assert_eq!(ccall_failsafe(&mut cc), Progress::Closing);
    assert!(cc.inner().lifecycle.is_latched());
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedConfirmed);
    latched_clean_retained(&mut cc);
}

// ---------------------------------------------------------------------------
// W16: retained, confirmed under a latch (§5b): C14 (each modifier side),
// C15, C16 Sharing, C24, C38.
// ---------------------------------------------------------------------------

/// Drives the closing slot to a raw confirmed completion, asserts the §5a
/// record equals the held ticket and that the only false term of E is the
/// phase (the latch), then lets the wrapper take the record: retained.
fn confirmed_under_latch(cc: &mut TestConfigured) {
    let Some(HeldProbe::Bound { ticket, .. }) = cc.held_probe() else {
        panic!("a bound lease before the drain");
    };
    let mut progress = Progress::Idle;
    for _ in 0..16 {
        progress = super::call_step(cc.inner_mut(), TEST_READINESS_FIXTURE);
        if matches!(
            progress,
            Progress::DrainedConfirmed | Progress::DrainedUnconfirmed
        ) {
            break;
        }
    }
    assert_eq!(
        progress,
        Progress::DrainedConfirmed,
        "confirmed under the latch"
    );
    assert_eq!(
        cc.inner().confirmed_drain,
        Some(ticket),
        "the §5a record equals the held ticket"
    );
    assert!(!cc.inner().poisoned);
    assert!(matches!(cc.inner().slot, Slot::Empty));
    assert!(cc.inner().breach_session.is_none());
    assert!(!cc.inner().lifecycle.cleanup_failed());
    assert!(cc.inner().lifecycle.is_latched());
    // The wrapper takes the record on its next mutating call and retains
    // the lease: the only false term of E was the phase.
    assert_eq!(ccall_step(cc, TEST_READINESS_FIXTURE), Progress::Idle);
    latched_clean_retained(cc);
}

#[allow(clippy::too_many_lines)]
#[test]
fn w16_c14_chord_confirms_under_the_latch_every_side() {
    let ctrl = [(super::SCAN_LCTRL, false), (super::SCAN_RCTRL, true)];
    let alt = [(super::SCAN_LALT, false), (super::SCAN_RALT, true)];
    let shift = [(super::SCAN_LSHIFT, false), (super::SCAN_RSHIFT, false)];
    for (ctrl_scan, ctrl_e0) in ctrl {
        for (alt_scan, alt_e0) in alt {
            for (shift_scan, shift_e0) in shift {
                let mut cc = committed_configured(1, 0.0);
                configured_sharing(&mut cc);
                let press = |cc: &mut TestConfigured, scan: u32, e0: bool| {
                    let raw = if e0 {
                        super::e0_down(scan)
                    } else {
                        super::down(scan)
                    };
                    feed(cc.inner_mut(), raw)
                };
                assert_eq!(
                    press(&mut cc, ctrl_scan, ctrl_e0),
                    kvm_keyboard_route::Verdict::Suppress
                );
                assert_eq!(
                    press(&mut cc, alt_scan, alt_e0),
                    kvm_keyboard_route::Verdict::Suppress
                );
                assert_eq!(
                    press(&mut cc, shift_scan, shift_e0),
                    kvm_keyboard_route::Verdict::Suppress
                );
                assert_eq!(
                    feed(cc.inner_mut(), super::down(super::SCAN_F12)),
                    kvm_keyboard_route::Verdict::Suppress
                );
                assert_eq!(
                    ccall_step(&mut cc, TEST_READINESS_FIXTURE),
                    Progress::Closing
                );
                assert!(cc.inner().lifecycle.is_latched());
                confirmed_under_latch(&mut cc);
            }
        }
    }
}

#[test]
fn w16_c15_worker_fault_confirms_under_the_latch() {
    let mut cc = sharing_with_script(2, vec![Err(SinkError::NativeRejected)]);
    assert_eq!(
        feed(cc.inner_mut(), super::down(super::SCAN_Q)),
        kvm_keyboard_route::Verdict::Suppress
    );
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::Closing
    );
    assert!(cc.inner().lifecycle.is_latched());
    confirmed_under_latch(&mut cc);
}

#[test]
fn w16_c16_sharing_observation_loss_confirms_under_the_latch() {
    let mut cc = committed_configured(3, 0.0);
    configured_sharing(&mut cc);
    assert_eq!(
        ccall_observation_loss(&mut cc),
        Progress::ObservationLossRecorded
    );
    assert!(cc.inner().lifecycle.is_latched());
    confirmed_under_latch(&mut cc);
}

#[test]
fn w16_c24_chord_during_pause_drain_confirms_under_the_latch() {
    let mut cc = committed_configured(4, 0.0);
    configured_sharing(&mut cc);
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    assert!(
        !cc.inner().lifecycle.is_latched(),
        "a user pause does not latch"
    );
    for scan in [super::SCAN_LCTRL, super::SCAN_LALT, super::SCAN_LSHIFT] {
        assert_eq!(
            feed(cc.inner_mut(), super::down(scan)),
            kvm_keyboard_route::Verdict::PassLocal
        );
    }
    assert_eq!(
        feed(cc.inner_mut(), super::down(super::SCAN_F12)),
        kvm_keyboard_route::Verdict::PassLocal
    );
    confirmed_under_latch(&mut cc);
    assert!(cc.inner().lifecycle.is_latched());
}

#[test]
fn w16_c38_retirement_after_settled_close_confirms_under_the_latch() {
    let mut cc = committed_configured(5, 0.0);
    configured_sharing(&mut cc);
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    cdrive_to_settled(&mut cc);
    assert_eq!(
        ccall_observation_loss(&mut cc),
        Progress::ObservationLossRecorded
    );
    assert!(cc.inner().lifecycle.is_latched());
    confirmed_under_latch(&mut cc);
}

// ---------------------------------------------------------------------------
// W17: a latch with no lease at all.
// ---------------------------------------------------------------------------

#[test]
fn w17_observation_loss_with_a_pending_commit_latches_without_a_lease() {
    let mut cc = committed_configured(1, 0.0);
    let base = Base::Revision(cc.config().committed().expect("r1").revision());
    let draft = stage_draft(cc.config(), base, generation(1), 0.0);
    let pending = ccall_prepare(&mut cc, &draft).expect("prepare r2");
    assert_eq!(ccall_observation_loss(&mut cc), Progress::Latched);
    assert_eq!(phase_of(cc.inner()), Phase::SafetyLatched);
    assert!(!cc.config().has_use_lease(), "no lease was ever acquired");
    assert!(cc.held_probe().is_none());
    assert_window_closed(&mut cc);
    // The token still finishes (J5 keeps holding under the latch).
    assert!(matches!(
        ccall_finish(&mut cc, pending, WriteReport::Applied),
        Ok(Finished::Committed(_))
    ));
}

// ---------------------------------------------------------------------------
// W18: stale and early completions set no record and change nothing.
// ---------------------------------------------------------------------------

#[test]
fn w18_stale_completions_set_no_record() {
    // Cycle 1 to completion, capturing its ticket and drain.
    let mut cc = committed_configured(1, 0.0);
    configured_sharing(&mut cc);
    let t1 = configured_slot_ticket(&cc).expect("cycle 1 ticket");
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    let d1 = (match &cc.inner().slot {
        Slot::Closing { drain, .. } => Some(*drain),
        _ => cc.inner().pending_drain,
    })
    .expect("cycle 1 drain");
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedConfirmed);
    assert!(!cc.config().has_use_lease(), "cycle 1 released");

    // Cycle 2 to a closing slot with a held lease.
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    ccall_step(&mut cc, TEST_READINESS_FIXTURE);
    ccall_step(&mut cc, TEST_READINESS_FIXTURE);
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    let held_before = cc.held_probe();
    let before = snapshot_configured(&cc);

    // The C21 sources: an old cycle's prepared ticket, an old cycle's drain
    // and a foreign-instance ticket are all stale.
    assert_eq!(
        cc.inner_mut()
            .complete_prepared(t1, true, TEST_READINESS_FIXTURE),
        Err(kvm_agent_model::Rejected::StaleCompletion)
    );
    assert_eq!(
        cc.inner_mut().complete_drained(d1, true),
        Err(kvm_agent_model::Rejected::StaleCompletion)
    );
    let mut other = kvm_agent_model::Lifecycle::new(0x5150);
    let Effect::Prepare(t_other) = other.resume(TEST_READINESS_FIXTURE).expect("prepare") else {
        panic!("expected a prepare effect");
    };
    assert_eq!(
        cc.inner_mut()
            .complete_prepared(t_other, true, TEST_READINESS_FIXTURE),
        Err(kvm_agent_model::Rejected::StaleCompletion)
    );
    assert_eq!(cc.inner().confirmed_drain, None, "no record is set");
    assert_eq!(cc.held_probe(), held_before, "held is unchanged");
    assert_configured_unchanged(&cc, &before, "W18 stale completions");

    // The C22 source: a drain completion while preparation is outstanding.
    assert_eq!(
        cdrain_to_completion(&mut cc),
        Progress::DrainedConfirmed,
        "finish cycle 2 first"
    );
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    assert_eq!(ccall_pause(&mut cc), Progress::CancelFenced);
    assert!(cc.inner().lifecycle.waiting_for_preparation());
    let held_before = cc.held_probe();
    let before = snapshot_configured(&cc);
    assert_eq!(
        cc.inner_mut().complete_drained(d1, true),
        Err(kvm_agent_model::Rejected::PreparationOutstanding)
    );
    assert_eq!(cc.inner().confirmed_drain, None, "still no record");
    assert_eq!(cc.held_probe(), held_before);
    assert_configured_unchanged(&cc, &before, "W18 preparation outstanding");
    check_configured(&cc);
    // The fence completes and releases normally afterwards.
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::DrainedConfirmed
    );
    assert!(!cc.config().has_use_lease());
}

// ---------------------------------------------------------------------------
// W19: binding across cycles, and the two drift breaches of predicate E.
// ---------------------------------------------------------------------------

#[test]
fn w19_binding_across_cycles_and_drift_breaches() {
    let mut cc = committed_configured(1, 0.0);
    // Cycle 1: t1 pins r1 and releases on a confirmed pause.
    configured_sharing(&mut cc);
    let t1 = configured_slot_ticket(&cc).expect("cycle 1 ticket");
    let first_revision = cc.pinned().expect("r1").revision().get();
    assert_eq!(first_revision, 1);
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedConfirmed);
    assert!(!cc.config().has_use_lease());
    // A commit between the cycles.
    let base = Base::Revision(cc.config().committed().expect("r1").revision());
    let draft = stage_draft(cc.config(), base, generation(1), 0.0);
    let pending = ccall_prepare(&mut cc, &draft).expect("prepare r2");
    assert!(matches!(
        ccall_finish(&mut cc, pending, WriteReport::Applied),
        Ok(Finished::Committed(revision)) if revision.get() == 2
    ));
    // Cycle 2: the second lease pins r2 and binds the second ticket.
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    let t2 = configured_slot_ticket(&cc).expect("cycle 2 ticket");
    assert_ne!(t2, t1);
    match cc.held_probe() {
        Some(HeldProbe::Bound { ticket, revision }) => {
            assert_eq!(ticket, t2);
            assert_eq!(revision.get(), 2, "the second lease pins r2");
        }
        other => panic!("a bound lease, got {other:?}"),
    }
    // A planted record for the first ticket is a breach: poisoned, latched,
    // retained.
    cc.drift_plant_confirmed_drain(t1);
    assert_eq!(ccall_pause(&mut cc), Progress::CancelFenced);
    assert!(cc.inner().poisoned, "the drift breached predicate E");
    assert!(cc.inner().lifecycle.is_latched());
    assert!(cc.config().has_use_lease(), "retained");
    assert!(matches!(cc.held_probe(), Some(HeldProbe::Bound { .. })));
    assert_window_closed(&mut cc);
    check_configured(&cc);

    // A record with no lease held is a breach too: poisoned and latched.
    let mut cc = committed_configured(2, 0.0);
    configured_sharing(&mut cc);
    let t1 = configured_slot_ticket(&cc).expect("the session ticket");
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedConfirmed);
    assert!(!cc.config().has_use_lease());
    assert_eq!(phase_of(cc.inner()), Phase::Paused);
    cc.drift_plant_confirmed_drain(t1);
    assert_eq!(ccall_pause(&mut cc), Progress::Idle);
    assert!(cc.inner().poisoned, "a record with no lease is a breach");
    assert!(cc.inner().lifecycle.is_latched());
    assert_window_closed(&mut cc);
    check_configured(&cc);
}

// ---------------------------------------------------------------------------
// W20: a release failure consumes the token; only the marker remains.
// ---------------------------------------------------------------------------

#[test]
fn w20_release_failure_consumes_the_token_and_fences() {
    let mut cc = committed_configured(1, 0.0);
    configured_sharing(&mut cc);
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    cdrive_to_settled(&mut cc);
    let bound = match cc.held_probe() {
        Some(HeldProbe::Bound { ticket, .. }) => ticket,
        other => panic!("a bound lease before the release, got {other:?}"),
    };
    // The switch makes the next predicate-E release fail without calling
    // `release_use`: the real token is consumed and dropped, and the same
    // lost-token branch runs.
    cc.test_fail_next_release();
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::DrainedConfirmed,
        "the drain still confirms"
    );
    assert!(cc.inner().poisoned, "the failed release breached");
    assert!(cc.inner().lifecycle.is_latched());
    assert!(
        cc.config().has_use_lease(),
        "the owner's outstanding lease remains the fence"
    );
    match cc.held_probe() {
        Some(HeldProbe::Lost { ticket, revision }) => {
            assert_eq!(ticket, bound, "the marker keeps the ticket");
            assert_eq!(revision.get(), 1, "the marker keeps the pinned revision");
        }
        other => panic!("a lost-token marker, got {other:?}"),
    }
    assert_eq!(cc.status().lease, LeaseView::Retained);
    assert_window_closed(&mut cc);
    check_configured(&cc);
}

// ---------------------------------------------------------------------------
// W21: sequences — the C28 generator extended with the commit operations.
// ---------------------------------------------------------------------------

/// An in-crate xorshift64* generator: deterministic, dependency-free.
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

/// The twelve W21 operations: the C28 set plus {stage a draft, prepare,
/// finish with a random report, advance the generation}. The commit chain
/// (advance, stage, prepare, finish) is weighted so most seeds commit early
/// enough to run sessions against pinned revisions.
fn w21_operation(rng: &mut Xorshift) -> u64 {
    match rng.below(100) {
        0..=14 => 0,   // resume
        15..=40 => 1,  // step
        41..=46 => 2,  // pause
        47..=48 => 3,  // failsafe
        49..=50 => 5,  // observation loss
        51..=52 => 4,  // retry
        53..=60 => 6,  // key down / e0 down
        61..=68 => 7,  // key down / e0 down; operation 6 also feeds plain ups
        69..=76 => 8,  // begin and stage a draft
        77..=84 => 9,  // prepare
        85..=95 => 10, // finish with a random report
        _ => 11,       // advance the generation
    }
}

/// The scans fed by the key operations.
const SCANS: [u32; 3] = [super::SCAN_Q, super::SCAN_LCTRL, super::SCAN_LSHIFT];

/// The staged-draft origins the sequence test draws from.
const ROW_X: [f64; 4] = [0.0, 640.0, 1280.0, 1920.0];

#[allow(clippy::too_many_lines)]
#[test]
fn w21_sequences_hold_every_invariant() {
    const SEEDS: u64 = 1000;
    const OPS: u64 = 64;
    let mut sharing_seeds = 0;
    for seed in 0..SEEDS {
        let mut rng = Xorshift(0x9E37_79B9_7F4A_7C15 ^ (seed.wrapping_mul(0xBF58_476D_1CE4_E5B9)));
        let mut cc = new_configured(u128::from(seed) + 1);
        // Every seed starts from a committed r1 on generation 1 (through the
        // public wrappers), so sessions against a pinned revision dominate
        // the mix; the in-loop {stage, prepare, finish(random), advance}
        // operations then drive every later commit and fence dance.
        super::commit_r1_at(&mut cc, 0.0);
        let mut staged: Option<super::TestDraft> = None;
        let mut pending_token = None;
        let mut next_generation = 1u64;
        let mut reached_sharing = false;
        for _ in 0..OPS {
            let op = w21_operation(&mut rng);
            match op {
                0 => {
                    let _ = ccall_resume(&mut cc, TEST_READINESS_FIXTURE);
                }
                1 => {
                    let _ = ccall_step(&mut cc, TEST_READINESS_FIXTURE);
                }
                2 => {
                    let _ = ccall_pause(&mut cc);
                }
                3 => {
                    let _ = ccall_failsafe(&mut cc);
                }
                4 => {
                    let _ = ccall_retry(&mut cc);
                }
                5 => {
                    let _ = ccall_observation_loss(&mut cc);
                }
                6 | 7 => {
                    // Simulated key events through the live session, then
                    // the invariants either way.
                    if let Some(session) = cc.inner_mut().live_session() {
                        let scan = SCANS[usize::try_from(rng.below(3)).expect("small index")];
                        let raw = if rng.below(2) == 0 {
                            super::down(scan)
                        } else if op == 6 {
                            up(scan)
                        } else {
                            super::e0_down(scan)
                        };
                        if matches!(session.state(), SessionState::Active { .. }) {
                            let _ = session.hook_side().inner.on_keyboard(raw);
                        }
                    }
                    check_configured(&cc);
                }
                8 => {
                    // Begin and stage a draft against the current base and
                    // generation, on a seed-varying host.
                    let base = match cc.config().committed() {
                        Some(record) => Base::Revision(record.revision()),
                        None => Base::Uncommitted,
                    };
                    if let Some(inventory) = cc.config().current_inventory() {
                        if let Ok(mut draft) = cc.config().begin_draft(base, inventory) {
                            let host =
                                u128::from(1u32 + u32::try_from(rng.below(6)).expect("small"));
                            if let (Ok(host), Ok(display)) =
                                (kvm_layout::HostId::new(host), kvm_layout::DisplayId::new(1))
                            {
                                let key = kvm_layout::DisplayKey::new(host, display);
                                let x = ROW_X[usize::try_from(rng.below(4)).expect("small")];
                                if let Ok(rect) = kvm_layout::Rect::new(x, 0.0, 640.0, 480.0) {
                                    let _ = draft.add_display(key, rect);
                                    staged = Some(draft);
                                }
                            }
                        }
                    }
                    check_configured(&cc);
                }
                9 => {
                    if let Some(draft) = &staged {
                        if let Ok(token) = ccall_prepare(&mut cc, draft) {
                            pending_token = Some(token);
                        }
                    }
                }
                10 => {
                    if let Some(token) = pending_token.take() {
                        let report = match rng.below(3) {
                            0 => WriteReport::Applied,
                            1 => WriteReport::NotApplied,
                            _ => WriteReport::Indeterminate,
                        };
                        let _ = ccall_finish(&mut cc, token, report);
                    }
                }
                _ => {
                    next_generation += 1;
                    if let Some(generation) =
                        kvm_committed_config::InventoryGeneration::new(next_generation)
                    {
                        let _ = ccall_advance(&mut cc, generation);
                    }
                }
            }
            if cc.inner().lifecycle.phase() == Phase::Sharing {
                reached_sharing = true;
            }
        }
        sharing_seeds += u64::from(reached_sharing);
        // A final pause plus up to 64 steps settles the machine.
        let _ = ccall_pause(&mut cc);
        for _ in 0..64 {
            let progress = ccall_step(&mut cc, TEST_READINESS_FIXTURE);
            if matches!(
                progress,
                Progress::DrainedConfirmed | Progress::DrainedUnconfirmed
            ) {
                continue;
            }
            if matches!(progress, Progress::Idle) {
                break;
            }
        }
        check_configured(&cc);
        let phase = cc.inner().lifecycle.phase();
        if phase == Phase::Paused && !cc.inner().poisoned {
            assert!(
                !cc.config().has_use_lease(),
                "seed {seed}: a settled Paused seed holds no lease"
            );
            assert!(cc.held_probe().is_none(), "seed {seed}: held at Paused");
        }
    }
    assert!(
        sharing_seeds >= 300,
        "only {sharing_seeds} seeds reached Sharing; the mix is broken"
    );
}

// ---------------------------------------------------------------------------
// W22: redaction of Debug and status() in every state, at the extremes.
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
#[test]
fn w22_debug_and_status_are_redacted_in_every_state() {
    const INSTANCE: u128 = u128::MAX;
    const GEN: u64 = u64::MAX;
    let mut renders: Vec<String> = Vec::new();

    // A committed extreme-value layout: host id u128::MAX, rect x = 12345.5,
    // current and committed generation u64::MAX.
    let build = |factory| {
        let mut cc = configured_with(INSTANCE, factory);
        ccall_advance(&mut cc, generation(GEN)).expect("generation u64::MAX");
        let mut draft = cc
            .config()
            .begin_draft(Base::Uncommitted, generation(GEN))
            .expect("the extreme draft");
        let key = kvm_layout::DisplayKey::new(
            kvm_layout::HostId::new(u128::MAX).expect("nonzero host"),
            kvm_layout::DisplayId::new(1).expect("nonzero display"),
        );
        draft
            .add_display(
                key,
                kvm_layout::Rect::new(12345.5, 0.0, 1920.0, 1080.0).expect("finite rect"),
            )
            .expect("the extreme display");
        let pending = ccall_prepare(&mut cc, &draft).expect("prepare");
        assert!(matches!(
            ccall_finish(&mut cc, pending, WriteReport::Applied),
            Ok(Finished::Committed(_))
        ));
        cc
    };

    // Fresh (Free).
    let fresh = new_configured(INSTANCE);
    renders.push(format!("{fresh:?}"));
    renders.push(format!("{:?}", fresh.status()));

    // Preparing (Pinned).
    let mut cc = build(super::simulated_factory());
    renders.push(format!("{cc:?}"));
    renders.push(format!("{:?}", cc.status()));
    assert_eq!(
        ccall_resume(&mut cc, TEST_READINESS_FIXTURE),
        Ok(Progress::Preparing)
    );
    renders.push(format!("{cc:?}"));
    renders.push(format!("{:?}", cc.status()));

    // Sharing (Pinned).
    ccall_step(&mut cc, TEST_READINESS_FIXTURE);
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::Sharing
    );
    renders.push(format!("{cc:?}"));
    renders.push(format!("{:?}", cc.status()));

    // Closing (Pinned).
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    renders.push(format!("{cc:?}"));
    renders.push(format!("{:?}", cc.status()));

    // Released (Free).
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedConfirmed);
    renders.push(format!("{cc:?}"));
    renders.push(format!("{:?}", cc.status()));

    // Retained, unconfirmed (Retained): the C18 shape.
    let mut factory = super::simulated_factory();
    factory.script = vec![
        Ok(()),
        Err(SinkError::NativeRejected),
        Err(SinkError::NativeRejected),
        Err(SinkError::NativeRejected),
    ];
    let mut cc = build(factory);
    configured_sharing(&mut cc);
    assert_eq!(
        feed(cc.inner_mut(), super::down(super::SCAN_Q)),
        kvm_keyboard_route::Verdict::Suppress
    );
    ccall_step(&mut cc, TEST_READINESS_FIXTURE);
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedUnconfirmed);
    renders.push(format!("{cc:?}"));
    renders.push(format!("{:?}", cc.status()));

    // Retained, latched (Retained): the C11-at-Sharing shape.
    let mut cc = build(super::simulated_factory());
    configured_sharing(&mut cc);
    assert_eq!(ccall_failsafe(&mut cc), Progress::Closing);
    assert_eq!(cdrain_to_completion(&mut cc), Progress::DrainedConfirmed);
    renders.push(format!("{cc:?}"));
    renders.push(format!("{:?}", cc.status()));

    // Retained, poisoned with the lost-token marker (Retained): the W20
    // shape.
    let mut cc = build(super::simulated_factory());
    configured_sharing(&mut cc);
    assert_eq!(ccall_pause(&mut cc), Progress::Closing);
    cdrive_to_settled(&mut cc);
    cc.test_fail_next_release();
    assert_eq!(
        ccall_step(&mut cc, TEST_READINESS_FIXTURE),
        Progress::DrainedConfirmed
    );
    assert!(matches!(cc.held_probe(), Some(HeldProbe::Lost { .. })));
    renders.push(format!("{cc:?}"));
    renders.push(format!("{:?}", cc.status()));

    // Every rejection category.
    for rejection in [
        ConfiguredRejection::Session(Rejection::NotReady),
        ConfiguredRejection::Session(Rejection::Busy),
        ConfiguredRejection::Session(Rejection::SafetyLatched),
        ConfiguredRejection::Session(Rejection::TicketExhausted),
        ConfiguredRejection::Session(Rejection::NoCleanupRetry),
        ConfiguredRejection::Session(Rejection::DrainAttemptExhausted),
        ConfiguredRejection::Session(Rejection::StaleCompletion),
        ConfiguredRejection::Session(Rejection::PreparationOutstanding),
        ConfiguredRejection::Config(Rejected::WrongInstance),
        ConfiguredRejection::Config(Rejected::RevisionMismatch),
        ConfiguredRejection::Config(Rejected::InventoryUnknown),
        ConfiguredRejection::Config(Rejected::InventoryMismatch),
        ConfiguredRejection::Config(Rejected::NotNewer),
        ConfiguredRejection::Config(Rejected::CommitPending),
        ConfiguredRejection::Config(Rejected::StalePending),
        ConfiguredRejection::Config(Rejected::InUse),
        ConfiguredRejection::Config(Rejected::NothingCommitted),
        ConfiguredRejection::Config(Rejected::LeaseMismatch),
        ConfiguredRejection::Config(Rejected::RevisionExhausted),
        ConfiguredRejection::Config(Rejected::LeaseExhausted),
        ConfiguredRejection::Config(Rejected::Unsettled),
        ConfiguredRejection::Config(Rejected::RestoreInconsistent),
        ConfiguredRejection::InventoryNotCurrent,
        ConfiguredRejection::CommitWindowClosed,
    ] {
        renders.push(format!("{rejection:?}"));
    }

    let secrets = [
        "12345.5",
        "ffffffffffffffffffffffffffffffff",
        "340282366920938463463374607431768211455",
        "ffffffffffffffff",
        "18446744073709551615",
    ];
    // Category names like `TicketExhausted` and `LeaseMismatch` are fine;
    // identifier-bearing renders are not.
    let tokens = ["UseLease", "RouteId", "ConfigRevision", "EngineId"];
    for text in &renders {
        for secret in secrets {
            assert!(
                !text.to_lowercase().contains(secret),
                "W22: a value leaked in {text}"
            );
        }
        for token in tokens {
            assert!(!text.contains(token), "W22: {token} leaked in {text}");
        }
        assert!(
            !text.contains(|ch: char| ch.is_ascii_digit()),
            "W22: a redacted category render carries a digit: {text}"
        );
    }
}
