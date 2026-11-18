# Architecture Decision Records

ADRs capture *why* a significant architectural choice was made, so future
changes can be evaluated against the original forces instead of re-deriving
them from the code. The full engineering designs live in
[../](..); an ADR is the short, stable summary plus the link.

## Process

1. Copy [0000-adr-template.md](0000-adr-template.md) to
   `NNNN-short-name.md` (next free number, zero-padded).
2. Fill in Status (`Proposed` until reviewed, then `Accepted`), the date, and
   the three sections.
3. Add the record to the index below.
4. If a decision is later reversed, do not delete the ADR — mark it
   `Superseded by ADR-XXXX` and link to the successor.

ADRs summarize and link to the detailed documents; they do not duplicate them.

## Index

| ADR | Title | Status | Date |
| --- | --- | --- | --- |
| [0001](0001-udp-pointer-datagram.md) | UDP pointer datagram fast path (transport v3) | Accepted | 2026-08-11 |
| [0002](0002-transport-latency-hardening.md) | Transport latency hardening (transport v4) | Accepted | 2026-08-11 |
| [0003](0003-ground-up-rebuild.md) | Ground-up Rust rebuild and implementation boundaries | Accepted direction | 2026-11-17 |
| [0004](0004-bounded-input-admission.md) | Bounded input admission and route generations | Accepted standalone component | 2026-11-17 |
| [0005](0005-native-identity-storage.md) | Native identity-key storage | Proposed, implementation cancelled | 2026-11-17 |
| [0006](0006-layout-and-edge-handoff.md) | Display layout and explicit edge handoff | Accepted standalone component | 2026-11-17 |
| [0007](0007-physical-key-normalization.md) | Physical HID key normalization | Accepted standalone component | 2026-11-17 |
| [0008](0008-native-session-gate.md) | Native session reservation and drain fence | Accepted standalone component | 2026-11-17 |
| [0009](0009-physical-press-ownership.md) | Physical press ownership across route changes | Accepted standalone component | 2026-11-17 |
| [0010](0010-windows-injection-boundary.md) | Opt-in Windows injection boundary | Accepted standalone library, no physical execution | 2026-11-17 |
| [0011](0011-windows-callback-worker.md) | Keyboard callback, worker and owner integration | Accepted for 0011a software cores; native 0011b blocked | 2026-11-17 |
| [0012](0012-release-only-native-cleanup.md) | Release-only native cleanup submission | Accepted standalone library amendment | 2026-11-17 |
| [0013](0013-agent-keyboard-coordination.md) | Software lifecycle and keyboard session coordination | Accepted software simulation; no agent wiring | 2026-11-17 |
| [0014](0014-keyboard-close-evidence.md) | Durable per-close keyboard cleanup evidence | Accepted additive software report; coordinator adoption pending | 2026-11-17 |
| [0015](0015-coordinator-close-evidence.md) | Coordinator adoption of close evidence | Accepted software-simulation amendment | 2026-11-17 |
| [0016](0016-readiness-and-authority-evidence.md) | Readiness and authority evidence mapping | Accepted standalone software component | 2026-11-17 |
| [0017](0017-committed-configuration-topology.md) | Committed configuration and topology ownership | Accepted pure in-memory component | 2026-11-17 |
| [0018](0018-configuration-storage-recovery.md) | Layout codec, storage protocol and recovery | Accepted model and isolated call-completed adapter | 2026-11-17 |
| [0019](0019-configured-session-ownership.md) | Configuration lease and session ownership | Accepted software-simulation integration | 2026-11-17 |
| [0020](0020-stored-configured-ownership.md) | Stored configuration and session ownership | Accepted software integration in test-owned directories | 2026-11-17 |
| [0021](0021-blocked-store-repair.md) | Blocked store assessment and explicit repair boundary | Stage A diagnostics accepted; Stage B blocked | 2026-11-17 |
| [0022](0022-windows-keyboard-milestone.md) | Two-machine Windows keyboard milestone | Synthetic slice accepted; native milestone proposed | 2026-11-17 |
| [0023](0023-windows-native-observation.md) | Windows native observation development probe | Source/fake tests accepted; native execution gated | 2026-11-18 |
| [0024](0024-keyboard-transport-session.md) | Keyboard transport session and route leases | Fake-stream Step 1 accepted; endpoints and TLS proposed | 2026-11-18 |
| [0025](0025-keyboard-worker-endpoints.md) | Real route cores behind software transport endpoints | Reviewed implementation contract; implementation pending | 2026-11-18 |
| [0026](0026-lab-keyboard-tls-adapter.md) | Lab TLS identity inputs and keyboard adapter | Proposed; worker endpoints and material authorization pending | 2026-11-18 |

Standalone component acceptance covers only the reviewed pure behavior recorded
in [implementation progress](../overhaul/implementation-progress.md). It does
not establish native integration, physical correctness or release acceptance.
