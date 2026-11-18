//! Private software endpoints and the bounded owner-to-worker handoff.

use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::Arc;

use kvm_keyboard_route::worker_core::{ClockRegression, EventOutcome, EventRejection};
use kvm_keyboard_route::{
    Epoch, EventSlot, FakeClock, FakeSink, Gate, HookCore, HookSignals, InputEngine, InstanceId,
    MaxEventAge, PeerId, Published, StdPublisher, Timestamp, WorkerAck, WorkerCommand, WorkerCore,
    WorkerRoute, WorkerSignals,
};

pub(super) const KEY_SLOTS: usize = 64;

pub(super) struct Event {
    pub(super) seq: u64,
    pub(super) published: Published,
}

pub(super) struct SourceEndpoint {
    pub(super) hook: HookCore<StdPublisher, FakeClock>,
    inbox: Receiver<EventSlot>,
}

impl SourceEndpoint {
    pub(super) fn new(gate: Arc<Gate>, clock: FakeClock) -> Self {
        let (sender, inbox) = sync_channel(KEY_SLOTS);
        Self {
            hook: HookCore::new(
                gate,
                StdPublisher::new(sender),
                Arc::new(HookSignals::new()),
                clock,
            ),
            inbox,
        }
    }

    pub(super) fn publication(&self) -> Option<Published> {
        for _ in 0..KEY_SLOTS {
            match self.inbox.try_recv().ok()? {
                EventSlot::Published(publication) => return Some(publication),
                EventSlot::Warmup => {}
            }
        }
        None
    }

    pub(super) fn discard(&self) {
        for _ in 0..KEY_SLOTS {
            if self.inbox.try_recv().is_err() {
                break;
            }
        }
    }
}

pub(super) enum WorkerJob {
    Prepare(Epoch),
    Event {
        route: Epoch,
        event: Event,
        dispatched_at: Timestamp,
        cutoff: Timestamp,
    },
    Barrier {
        route: Epoch,
        last_dispatched: u64,
    },
    Cleanup {
        route: Epoch,
        cleanup: Epoch,
        issued_at: Timestamp,
        deadline: Timestamp,
    },
}

#[derive(Clone, Copy)]
pub(super) enum WorkerResult {
    Prepared(Epoch, WorkerAck),
    Event(Epoch, u64, EventOutcome),
    Barrier(Epoch, Option<u64>),
    Cleanup(Epoch, Epoch, Result<WorkerAck, ClockRegression>),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ResultKey {
    Prepare(Epoch),
    Event(Epoch, u64),
    Barrier(Epoch),
    Cleanup(Epoch, Epoch),
}

impl WorkerJob {
    fn result_key(&self) -> ResultKey {
        match self {
            Self::Prepare(route) => ResultKey::Prepare(*route),
            Self::Event { route, event, .. } => ResultKey::Event(*route, event.seq),
            Self::Barrier { route, .. } => ResultKey::Barrier(*route),
            Self::Cleanup { route, cleanup, .. } => ResultKey::Cleanup(*route, *cleanup),
        }
    }
}

impl WorkerResult {
    fn key(self) -> ResultKey {
        match self {
            Self::Prepared(route, _) => ResultKey::Prepare(route),
            Self::Event(route, seq, _) => ResultKey::Event(route, seq),
            Self::Barrier(route, _) => ResultKey::Barrier(route),
            Self::Cleanup(route, cleanup, _) => ResultKey::Cleanup(route, cleanup),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum ResultLoss {
    Reply = 1,
    ClockFault = 2,
}

pub(super) struct ReceiverHandoff {
    jobs: SyncSender<WorkerJob>,
    results: Receiver<WorkerResult>,
    lost_result: Arc<AtomicU8>,
    pub(super) cleanup_gate: Arc<Gate>,
}

impl ReceiverHandoff {
    pub(super) fn submit(&self, job: WorkerJob) -> Result<(), ()> {
        self.jobs.try_send(job).map_err(|_| ())
    }

    pub(super) fn poll(&self) -> Result<Option<WorkerResult>, ()> {
        match self.results.try_recv() {
            Ok(result) => Ok(Some(result)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(()),
        }
    }

    pub(super) fn take_result_loss(&self) -> Option<ResultLoss> {
        match self.lost_result.swap(0, Ordering::SeqCst) {
            1 => Some(ResultLoss::Reply),
            2 => Some(ResultLoss::ClockFault),
            _ => None,
        }
    }
}

pub(super) struct ReceiverEndpoint {
    worker: WorkerCore<FakeSink, FakeClock>,
    jobs: Receiver<WorkerJob>,
    results: SyncSender<WorkerResult>,
    lost_result: Arc<AtomicU8>,
    prepared: Option<Epoch>,
    last_handled: u64,
    last_inserted: u64,
    barrier_passed: bool,
    last_result_key: Option<ResultKey>,
}

impl ReceiverEndpoint {
    pub(super) fn new(
        gate: Arc<Gate>,
        clock: FakeClock,
        key_age: u64,
        cleanup_budget: u64,
        sink: FakeSink,
    ) -> Result<(ReceiverHandoff, Self), ()> {
        let fixture = fixture_identity()?;
        let instance = InstanceId::new(fixture).ok_or(())?;
        let peer = PeerId::new(fixture).ok_or(())?;
        let age = MaxEventAge::from_nanos(key_age).ok_or(())?;
        let cleanup_gate = Gate::new().map_err(|_| ())?;
        let (jobs, worker_jobs) = sync_channel(1);
        let (worker_results, results) = sync_channel(1);
        let lost_result = Arc::new(AtomicU8::new(0));
        let worker = WorkerCore::new(
            InputEngine::new(instance, peer, age),
            sink,
            gate,
            Arc::clone(&cleanup_gate),
            Arc::new(WorkerSignals::new()),
            clock,
            cleanup_budget,
        );
        Ok((
            ReceiverHandoff {
                jobs,
                results,
                lost_result: Arc::clone(&lost_result),
                cleanup_gate,
            },
            Self {
                worker,
                jobs: worker_jobs,
                results: worker_results,
                lost_result,
                prepared: None,
                last_handled: 0,
                last_inserted: 0,
                barrier_passed: false,
                last_result_key: None,
            },
        ))
    }

    /// Runs only on the worker's turn. A fake sink may block this turn.
    pub(super) fn service(&mut self) -> bool {
        let Ok(job) = self.jobs.try_recv() else {
            return false;
        };
        self.last_result_key = Some(job.result_key());
        let result = match job {
            WorkerJob::Prepare(route) => {
                let ack = self
                    .worker
                    .on_command(WorkerCommand::Activate { gate: route });
                if ack
                    == (WorkerAck::Activated {
                        applied: true,
                        held: 0,
                    })
                {
                    self.prepared = Some(route);
                }
                WorkerResult::Prepared(route, ack)
            }
            WorkerJob::Event {
                route,
                event,
                dispatched_at,
                cutoff,
            } => {
                let outcome = if self.prepared == Some(route)
                    && route == event.published.epoch()
                    && self.last_handled.checked_add(1) == Some(event.seq)
                {
                    let outcome =
                        self.worker
                            .on_remote_event(&event.published, dispatched_at, cutoff);
                    self.last_handled = event.seq;
                    if outcome == EventOutcome::Inserted
                        && self.last_inserted.checked_add(1) == Some(event.seq)
                    {
                        self.last_inserted = event.seq;
                    }
                    outcome
                } else {
                    EventOutcome::Revoked
                };
                self.publish(WorkerResult::Event(route, event.seq, outcome));
                // The result slot never owns the reservation. Barrier eligibility
                // starts after the result publication attempt, even if it failed.
                drop(event);
                return true;
            }
            WorkerJob::Barrier {
                route,
                last_dispatched,
            } => WorkerResult::Barrier(route, self.barrier(route, last_dispatched)),
            WorkerJob::Cleanup {
                route,
                cleanup,
                issued_at,
                deadline,
            } => {
                let ack = if self.prepared == Some(route) && self.barrier_passed {
                    self.worker.cleanup_until(cleanup, issued_at, deadline)
                } else {
                    Ok(WorkerAck::Cleanup {
                        outcome: kvm_keyboard_route::CleanupOutcome::Incomplete,
                        held: self.worker.held_len(),
                    })
                };
                WorkerResult::Cleanup(route, cleanup, ack)
            }
        };
        self.publish(result);
        true
    }

    pub(super) fn publish(&self, result: WorkerResult) {
        if let Err(TrySendError::Full(missed)) = self.results.try_send(result) {
            // Only a result for the job this endpoint actually serviced may
            // affect its loss signal. A foreign epoch, sequence, operation or
            // cleanup token cannot fault the current attempt via this channel.
            if Some(missed.key()) != self.last_result_key {
                return;
            }
            // The owner can recover a missing event's watermark via the barrier.
            // A worker-observed clock fault still invalidates the close budget.
            let loss = match missed {
                WorkerResult::Event(
                    _,
                    _,
                    EventOutcome::Rejected(EventRejection::ClockRegression),
                )
                | WorkerResult::Cleanup(_, _, Err(ClockRegression)) => ResultLoss::ClockFault,
                _ => ResultLoss::Reply,
            };
            self.lost_result.fetch_max(loss as u8, Ordering::SeqCst);
        }
    }

    fn barrier(&mut self, route: Epoch, last_dispatched: u64) -> Option<u64> {
        if self.prepared != Some(route)
            || self.last_handled != last_dispatched
            || !self.worker.route_gate().is_drained(route)
            || self.barrier_passed
        {
            return None;
        }
        if matches!(self.worker.route(), WorkerRoute::Active { gate, .. } if gate == route) {
            self.worker.on_command(WorkerCommand::Close(route));
        }
        if (self.worker.route() == (WorkerRoute::Closing { gate: route })
            || matches!(self.worker.route(), WorkerRoute::Faulted(_)))
            && self.worker.engine_snapshot().queued == 0
        {
            self.barrier_passed = true;
            return Some(self.last_inserted);
        }
        None
    }

    #[cfg(test)]
    pub(super) fn core(&self) -> &WorkerCore<FakeSink, FakeClock> {
        &self.worker
    }
}

fn fixture_identity() -> Result<u64, ()> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut current = NEXT.load(Ordering::Relaxed);
    loop {
        let next = current.checked_add(1).ok_or(())?;
        match NEXT.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Ok(current),
            Err(observed) => current = observed,
        }
    }
}
