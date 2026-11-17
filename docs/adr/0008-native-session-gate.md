# Native session gate and in-flight reservation fence

Status: Accepted standalone component after Opus review and coordinator
corrections, 2026-11-17. Pure concurrency groundwork only;
no hook, injection API, agent command or input sharing is enabled.

Add `kvm-session-gate`, a fresh safe Rust crate using std atomics and Arc. Gate
construction may allocate once; reservation/close/fence operations must allocate
nothing. No I/O, timers, threads created by library code, blocking waits, mutexes,
unsafe code or external dependencies. Threaded tests are allowed. This contract
does not promise hard real-time scheduling or replace future native measurements.

## Identity and state

Each Gate has a fresh process-local nonzero instance ID from a checked global
counter. Never recycle IDs or wrap on exhaustion. Epochs bind that identity and
a checked increasing generation. Encode generation and Closed/Open/Faulted mode
in one atomic u64 so a stale operation cannot modify a later route. A fresh Gate
starts Closed. Faulted is terminal. Use sequentially consistent atomics in this
first implementation; weaker ordering requires a separate proof and review.

Opening requires Closed and zero reservations. It allocates the next generation
without changing state on rejection or exhaustion. Close and fault require the
exact active epoch; old epochs cannot close or fault newer work. Close revokes
admission immediately, without blocking. Closed/faulted epochs may be inspected
for drain completion. Do not expose a way to reset a fault or change raw state.

## Reservations

An allocation-free reservation owns an Arc clone of the Gate and is neither
Clone nor Copy. Acquiring it validates the exact open epoch, increments a bounded
in-flight count without wrapping, then rechecks the epoch/mode. A failed recheck
decrements the count and returns rejection before any caller effect is allowed.
Dropping a successful reservation decrements exactly once, including unwinding.

Acquisition uses one wide-counter atomic increment rather than a load/CAS that
could reject a normal concurrent drop. At the u32 reservation ceiling it rolls
back the increment and rejects exhaustion. The u64 counter provides headroom
for simultaneous rejected attempts. Such transient increments may delay drain;
they never permit effects or confirm drain early.

Close and fault race on the exact Open state. Exactly one wins; a fault that
loses to close does not upgrade Closed to Faulted. The owner must preserve its
separate safety latch and retire the gate rather than reopen it after an
unconfirmed fault. Deliberately forgetting a guard leaks its count and prevents
drain permanently. Native workers must retain and drop their guards normally.

A consumer must check that the reservation is still current immediately before
attempting a native effect. That check does not make a later native call atomic
with closure. The reservation remains alive through that effect and its outcome,
so the owner's drain fence includes an effect racing with close. A worker must
not drop the reservation merely because it queued or began a native call.

No public release-by-ID API may decrement another operation's reservation.
Acquisition count exhaustion returns an explicit rejection. A reservation cannot
reopen a route, clear a latch or mutate the generation. Debug shows counts/mode
only, not event content or opaque identity values.

## Drain observation

Drain is confirmed only for an exact current epoch when admission is closed or
faulted and the in-flight count is zero. It cannot be confirmed for an active or
stale epoch. Before reopening, the owner must also complete native cleanup and
held-input reconciliation. Zero reservations alone does not prove released keys,
peer delivery, preparation fencing or stopped hooks.

A failed acquisition racing after closure can transiently increment/decrement
the count, but can perform no caller effect. Tests and review must distinguish
that harmless race from a successful reservation whose effect remains in flight.

## Tests and integration gate

Test exact epoch matching, concurrent opens, close/reopen generation changes,
terminal faults, old reservations after closure, dropped and unwound guards,
counter exhaustion, stale close/fault/drain checks and instance replacement.
Use barriers/channels rather than sleeps to prove closure cannot confirm drain
while a successful reservation is held. Repeat competing acquire/close cases;
after joining workers counts return to zero and no stale guard is current.

Run focused tests, format and strict host/Apple cross-clippy. Independent Opus
review of the interleaving argument is required before native integration.
Allocation/performance measurements and native release behavior remain separate
acceptance gates; do not infer them from atomic types or passing software tests.
