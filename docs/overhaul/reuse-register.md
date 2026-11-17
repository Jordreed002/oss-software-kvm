# Rust rebuild reuse register

Initial register, 2026-11-17. No legacy component is accepted for reuse yet. Candidates below are source-inspection leads; native behavior and performance remain unmeasured. Base reference: `9edb5ed`, with the current overhaul branch retaining the legacy build for comparison.

| Candidate | Source | Contract to preserve | Evidence and work before acceptance | Decision |
| --- | --- | --- | --- | --- |
| Functional modifier maps | `crates/kvm-windows/src/mapping.rs`, `crates/kvm-macos/src/native/mapping.rs` | Role mapping, left/right distinction, exact chord teardown | Pure test coverage plus physical shortcut/release matrix in both directions; audit dependencies before extraction | Candidate |
| Layout geometry | `crates/kvm-topology/src` | Finite coordinates, deterministic seams, explicit edges and epochs | Legacy library tests pass locally; new contract/differential cases, multi-monitor physical evidence and routing benchmark needed | Candidate |
| Physical key/semantic vocabulary | `crates/kvm-input/src` | Stable physical identity and explicit semantic behavior | Legacy library tests pass locally; decide new domain contract without pulling old orchestration; validate unsupported usages | Candidate |
| Local framing | `crates/kvm-protocol/src/control.rs` | Bounds before allocation and independent local protocol version | Existing queue acknowledgement is insufficient for new command semantics; endpoint authorization reviewed separately; new schema and parser tests required | Candidate, redesign DTOs |
| OS credential adapters | `crates/kvm-windows/src/credential_store.rs`, `crates/kvm-macos/src/keychain.rs` | Secret ownership, lifetime, store errors and redaction | Native store tests, interruption-safe migration, signed identity and rollback evaluation required | Candidate |
| TLS/session primitives | `crates/kvm-security/src`, `crates/kvm-network/src` | Authenticated peer identity, exact session, replay/order limits | Legacy security library tests pass locally; new transport boundaries, dependency audit, enrollment review and production-path performance tests required | Candidate |
| Legacy runtime composition | `crates/kvm-runtime/src/active.rs`, `apps/control-panel/src-tauri/src/setup.rs` | Behavioral requirements only | Monolithic composition is not a reuse target. Write new owners and contracts; use legacy behavior to build regression scenarios | Replace |

For every accepted component add source revision, exact retained files/symbols, license, reviewer, dependency impact, test commands/results and benchmark artifacts. Source-level tests are not physical latency, Windows/macOS permission or hardware acceptance evidence.

## Layout store reference decision, 2026-11-17

ADR0018 Stage 1 uses the accepted public kvm-layout and kvm-committed-config APIs, with the reviewed restore amendment, under this repository's MIT OR Apache-2.0 licence. The legacy kvm-config FileConfigStore is reviewed reference only; no implementation is copied and no dependency is added. Its primary-to-backup gap, default fallback and absence of persisted revision reservation are not retained. Temp/write/sync/replace as a general technique is not a source-code reuse claim. New pure codec/planner/recovery code has independent Opus model-level acceptance; tests and platform limits are in implementation progress. Actual filesystem and physical durability are not accepted by that review.

## Initial baseline check

Coordinator ran `cargo test -p kvm-router -p kvm-topology -p kvm-input -p kvm-security --lib` on Windows on 2026-11-17. All four library suites passed. This establishes a limited legacy regression reference; it does not cover the full workspace or native input stacks. No new capture engine was activated.

## Accepted Set-1 table adaptation, 2026-11-17

Only table values are adapted into kvm-keymap, under the repository's MIT OR Apache-2.0 licence. Sources are scan_code in crates/kvm-windows/src/mapping.rs at 5c343d2, blob 2cb1f43dd4f4960985e7937ef809356548b4f53b, and key_from_scan_code plus translate_low_level_keyboard in crates/kvm-windows/src/capture.rs at 173682b, blob 93d91ce0961157150282ca5d31b7b4e216d9ea79. The enum at crates/kvm-input/src/key.rs, 2afc958, blob 8d4967a057c6395f40b047ca1528cd18d86ee1dc, is only a coverage checklist.

Coordinator-owned Opus review independently compared all 129 legacy capture rows. All 121 shared injectable scan identities agree with their HID usage; seven media rows and Power are deliberately omitted. Pause remains capture-only in the new crate, with explicit E1 inference required before lookup. No legacy crate dependency is introduced. Automated round-trip and exhaustive usage/scan sweeps cover the new tables; the legacy differential comparison is reviewer evidence, not an automated regression test.

The coordinator addressed all three review conditions: explicit rejection tests for plain 0x54 and E0 0x46, corrected Pause/plain-0x45 adapter guidance, and documented unsupported system/extended-keypad ranges. The non-US usage 0x32 ambiguity with 0x31 is also documented. Windows 32 unit tests and two doctests, workspace formatting, and strict host/Apple cross-clippy pass after corrections. No benchmark or native input behavior is certified. Acceptance is for the standalone pure keymap only.

## Allocation-probe instrumentation reuse, 2026-11-17

scripts/probes/std-publication-allocations.rs adapts only the test counting-allocator helper from crates/kvm-foundation/tests/allocations.rs, blob ae228396e62f4b2f575f6aec7a95be0496e09534, MIT OR Apache-2.0. It is a standalone experiment compiled by rustc --test, not a runtime dependency. Every unsafe allocator operation delegates its unchanged contract to System; instrumentation uses const thread-local Cells. Windows and Linux positive-control allocations are detected on producer and receiver threads. The source foundation helper was previously accepted; the new probe's observations and limitations are recorded in performance-baseline.md and do not establish native publication readiness.
