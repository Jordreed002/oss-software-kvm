# Physical press ownership before native callbacks

Status: Accepted standalone component after Opus review and coordinator
test/documentation corrections, 2026-11-17. This pure component
performs no capture, suppression, injection or agent mutation.

## Decision

Add a no_std `kvm-press-ledger` crate, depending
only on the accepted kvm-keymap crate. The callback owner serializes access.
Store one owner per Windows scan identity and five pointer buttons in fixed
inline arrays. Plain, E0 and E1 each have 256 distinct slots. Unknown HID
mappings still have scan identity, allowing unsupported presses and their ups
to receive consistent policy. Reject oversized raw scans before ledger access
through WinScan::from_raw_parts. No per-device suppression is promised.

Use an opaque generic epoch E: Copy + Eq. Owners are Local, Remote(E), or
Dropped. Never invent, truncate or increment epochs. All key-bearing and
epoch-bearing Debug output is fixed redacted text. No allocations, unsafe code,
I/O, synchronization, clocks or native dependencies belong here.

## Operations and ordering

An immutable lookup returns the recorded owner, if any. A down records the
proposed owner only for an empty slot, returning the retained owner on repeated
downs. An up removes and returns the recorded owner; an unmatched up returns
Local, preserving input held before capture started. Local ownership survives
route activation. Remote ownership survives closure and later generations.
Dropped ownership survives activation so its up cannot leak locally.

A pure policy function maps an owner plus optional active epoch to PassLocal,
Forward(E), or Suppress. Remote(E) forwards only if E equals the active epoch;
otherwise it suppresses. Dropped always suppresses. This decision grants no
authority and performs no caller effect.

The adapter must inspect existing ownership before admitting a repeated down.
For a new down it records Remote only after successful bounded admission;
failed admission faults the route and records Local for the pass-through event.
It must retain remote ownership on a failed repeated-down admission, fault the
route and suppress that repeat. A remote up is never passed locally just because
its queue admission failed; fault and reconcile held input instead. These
requirements supersede the research sketch's unconditional pass-through on
queue failure in native-input-slice.md. One visible destination and release
ordering take precedence over recovering an individual event.

No automatic clear/reset operation is exposed. Replacing the ledger while keys
are held would misclassify their ups. The future native owner must retain it
through closure and reconciliation; teardown and device loss need explicit
native policy. The injected-event filter precedes this ledger so synthetic
events cannot modify physical press ownership. The native emergency path may
need a separate local recovery policy and is not implemented by this component.

## Acceptance

Test local down then activation then local up; remote down then closure then
suppressed up; remote old epoch then new epoch; dropped unsupported scan across
activation; repeated downs with conflicting proposals; unmatched ups; all
keyboard prefix/byte slots and five buttons; redacted Debug; independent
controls and exact epoch equality. No state transition may allocate or search
an unbounded collection. Run tests, formatting and strict Windows/Apple
cross-clippy. Coordinator-owned Opus review is required before integration.
Native feedback, emergency release and physical behavior remain separate gates.
