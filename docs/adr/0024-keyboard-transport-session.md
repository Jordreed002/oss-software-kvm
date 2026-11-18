# ADR 0024: Bind a keyboard route to one transport session

- **Status:** Step 1 fake-stream codec and owner accepted; endpoints and TLS proposed
- **Date:** 2026-11-17

## Context and reuse review

[ADR 0022](0022-windows-keyboard-milestone.md) accepted the two-ended software tests at `f52a3d2`. `two_ended_tests.rs` drives `HookCore` and `StdPublisher` on the source. A `Published` owns its source `Gate` reservation through `try_send`. The receiver stamps its own clock, uses `Published::reserve_on` on a different gate and drives `WorkerCore<FakeSink, FakeClock>`. A synchronous `WorkerSignals::effects` delta stands in for an insertion outcome. That inference works in the fixture. The transport needs a result for the specific event. None of the fixture IDs, writes, counters or acknowledgements establishes peer authentication. [Two-ended tests](../../crates/kvm-keyboard-route/src/two_ended_tests.rs), [Publication](../../crates/kvm-keyboard-route/src/publish.rs), [Worker](../../crates/kvm-keyboard-route/src/worker_core.rs)

`Gate::close` and `Gate::fault` revoke an exact local `Epoch`. `Reservation::is_current` fences entry and `Gate::is_drained` fences outstanding work. A close can still race an effect that passed its last check. The worker owns the `HeldSet`, records a potentially inserted down before calling the sink and removes an entry after a successful up. `WorkerCommand::Close` and `Cleanup` manage local effects. The current cleanup starts a relative deadline, and the loopback `KeyboardSession` has separate drain, cleanup and cleanup-drain budgets. The transport needs one absolute receiver close budget. The coordinator's sealed `SessionFactory` assembles that loopback session. Its `teardown_and_report` consumes the exact local `RouteId` and `CloseReport` under ADR 0015. Keep that path intact in this slice. [Gate](../../crates/kvm-session-gate/src/lib.rs), [KeyboardSession](../../crates/kvm-keyboard-route/src/session.rs), [Coordinator](../../crates/kvm-keyboard-coordinator/src/lib.rs), [ADR 0015](0015-coordinator-close-evidence.md)

| Legacy code reviewed | Reuse decision |
| --- | --- |
| `RustlsTcpConnector` and `RustlsTcpAcceptor` | Follow their public rustls builder pattern with explicit roots, mandatory client certificates, TLS 1.3, full leaf SHA-256 comparison and a bounded handshake. The client can finish TLS locally before learning that the server refused it. Require application Ready. These wrappers fix `software-kvm/1` and legacy identities/resolution. Leave them out of the new dependency graph. [Connector](../../crates/kvm-network/src/rustls_connector.rs), [Acceptor](../../crates/kvm-network/src/rustls_acceptor.rs) |
| `GenerationBoundPeerSession` and `PairedSessionAdmission` | Follow their exact-connection fencing and ordered, role-specific exporter context. The legacy exchange carries `HelloV1`/`AuthenticateV1`, paired-store lookup and shared peer protocol traffic. Leave the codec, peer owner, heartbeat, reconnect, pairing and allowlist implementation in the legacy stack. [Peer session and transcript](../../crates/kvm-network/src/peer.rs), [Paired admission](../../crates/kvm-security/src/admission.rs), [Pairing](../../crates/kvm-security/src/pairing.rs) |
| `kvm-runtime::preparation` and `WindowsCredentialStore` | The former opens configured identity and trust files. The latter provides persistent credentials. This proposal defines a stream and receives trust inputs from a separately reviewed owner. [Preparation](../../crates/kvm-runtime/src/preparation.rs), [Credential store](../../crates/kvm-security/src/credential_store.rs), [ADR 0005, implementation cancelled](0005-native-identity-storage.md) |

Use `tokio-rustls` 0.26.4 with the existing `ring` provider and rustls public APIs for the later TLS adapter. The repository lock at `f52a3d2` records crates.io `tokio-rustls` 0.26.4, `rustls` 0.23.43 and `ring` 0.17.14. The locked rustls falls in the affected range of GHSA-2mjx-qc3c-rqvc. For adapter review, use a checked 0.23 patch at least 0.23.46, review upstream advisories and resolved features, and verify the resulting lock on Rust 1.91. Keep the dependency update out of the fake-stream change. Cure53's CNCF-sponsored 2020 review covered earlier rustls, ring and webpki code. It gives dependency provenance. Review the resolved versions and new adapter on their own merits. [Workspace lock](../../Cargo.lock), [Cure53 audit](https://cure53.de/pentest-report_rustls.pdf), [Rustls advisory](https://github.com/rustls/rustls/security/advisories/GHSA-2mjx-qc3c-rqvc), [Rustls 0.23.46 release](https://github.com/rustls/rustls/releases/tag/v%2F0.23.46)

[ADR 0003](0003-ground-up-rebuild.md) requires review before importing a legacy implementation. Its reuse register lists TLS/session code as a candidate. This proposal selects public dependency APIs and uses the legacy sources for comparison. Copying or depending on a legacy implementation would require a separate register entry and review. [Reuse register](../overhaul/reuse-register.md)

## Connection and admission

### Root review and first implementation boundary

This contract is reviewed for the first fake-stream source slice only. Implement the bounded
codec and protocol owner from step 1 below before amending the accepted worker or held set.
Step 2 endpoint integration needs a separate review of that implementation and its worker API
contract. No native, live network, TLS, credential, enrollment or readiness operation is
authorized here. The remaining milestone and trust approach remain Proposed.

- Validate frame shape, binding and sequence at ingress. Check whether an Up is owned on the
  serialized receiver effect path after preceding events have completed, before its sink call.
  Do not reject a valid queued Down/Up pair just because the Down has not reached the held set
  when its Up arrives. Fake-stream tests must include that ordering.
- Distinguish worker preparation from protocol activation. The receiver's active lease and cap
  start when it accepts Start, and the source's when Start is flushed and local admission is
  opened. Prepared worker state before Ready remains under the absolute admission deadline,
  cannot admit keys and cannot renew a lease.
- A write poll can make uncertain progress even when it returns Pending. Once a frame write
  or flush has been polled, cancellation closes the connection conservatively unless the
  adapter can prove no bytes entered its lower layer. A zero reported byte count alone is not
  that proof. A selected frame never polled can be discarded without corrupting framing.
- Fixture exporters, peer metadata and comparisons are simulation seams, never authenticated
  evidence. Do not claim constant-time or cryptographic properties for fixture comparisons.
  The real TLS adapter must use reviewed implementations for those requirements and cannot
  obtain authenticated evidence from a simulated result.
- Upstream lists rustls 0.23.45 as fixing the cited advisory. The proposed minimum of 0.23.46
  is an adapter selection target, not the advisory's reported patched version. Recheck the
  resolved version and advisories when that later slice is reviewed.

The first implementation may add only `crates/kvm-keyboard-transport/{Cargo.toml,src/**}` and
one additive lockfile package node with the `kvm-keyboard-route` path edge. No binary, example,
build script, feature, external dependency, network/native entry, accepted-crate amendment,
script or documentation edit is in the implementer's scope. Keep I/O/exporter fixtures private
and evidence explicitly simulated. Fake time and bounded in-memory streams drive the tests.
Stage a buildable crate outside the workspace wildcard before adding it. Frame and binding
Debug implementations must redact all key, nonce, proof, peer and route data.

One explicit TCP connection carries one route. Source is the TLS client and receiver is the TLS server. Role reversal needs fresh local opt-ins and a new connection. Use TLS 1.3 only and exact ALPN `software-kvm-keyboard/1`. The adapter builds both configs and accepts no caller-supplied verifier or TLS config. Use `ClientConfig` with explicit roots, the expected receiver `ServerName`, and a client certificate. Use `ServerConfig` with `WebPkiClientVerifier` requiring a client certificate. Check the negotiated version and ALPN, peer chain and exact SHA-256 of the peer leaf DER before passing any application plaintext to the session. Use standard chain, name where applicable, validity and usage checks plus the leaf pin. Disable client resumption, server tickets and session storage, early data, key logging and secret extraction. Use no fallback or reconnect. The later TCP adapter takes explicit addresses and limits each receiver opt-in to one accepted attempt. [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html), [ALPN](https://www.rfc-editor.org/rfc/rfc7301.html), [rustls config builder](https://docs.rs/rustls/latest/rustls/struct.ConfigBuilder.html), [Client certificate verifier](https://docs.rs/rustls/latest/rustls/server/struct.WebPkiClientVerifier.html)

`LeafFingerprint([u8; 32])` is the entire v1 peer identity. `WireRouteId([u8; 16])` is a fresh source nonce. `LinkId([u8; 32])` binds this route to the particular TLS connection. `SessionBinding` holds the ordered source and receiver fingerprints, `WireRouteId` and `LinkId` on the sole owner of that connection. The owner maps the exact peer/binding to a checked, nonzero, nonreused engine-local `PeerId` and supplies a fresh `InstanceId` for the receiver engine. Gate `Epoch`, engine `RouteEpoch`, local `RouteId`, `PeerId` and timestamps stay in their originating process. Avoid logging keys, bindings, pins, proofs or nonces.

Begin the 3 s absolute admission deadline on the source before dial and on the receiver at local Accept/arming, including the one bounded accept wait. Admission requires local Start or Accept for the exact pins and role. Check deadline, opt-in, local eligibility and stop before each transition. Partial progress or a late setup completion cannot reopen either side.

1. Source sends `Offer` with role-ordered fingerprints and `route`. Receiver compares these values with the actual local leaf and authenticated, pinned peer, checks consent, then prepares its distinct gate and worker. Its receive path still refuses keys. It sends `Ready` with `route`, a fresh receiver nonce and its proof only after the correct worker acknowledged activation with an empty ledger and the receiver's independent stop/expiry owner is running.
2. Source checks `Ready` against its offer and the exporter. It sends `Start` with the binding and the source proof. Only a complete local write and flush of `Start`, a still-current verified Ready and local prerequisites permit the source gate to open and `HookCommand::Activate` to apply. A failed hook activation revokes the source gate. Receiver enables key admission only after validating `Start` for the prepared binding. TCP orders it before each `Key`. An early key, wrong-role message or repeated negotiation faults the attempt.
3. Use the normal RFC 8446 §7.5 exporter after handshake completion. The context is the concatenation `0x01 | 0x01 | 0x02 | source_fp[32] | receiver_fp[32] | route[16] | receiver_nonce[16]`, with version, source role and receiver role in the first three bytes. Call `export_keying_material` for 32 bytes with that exact context and ASCII labels `EXPORTER-software-kvm-keyboard-v1-link`, `EXPORTER-software-kvm-keyboard-v1-ready`, and `EXPORTER-software-kvm-keyboard-v1-start`. Use the first result as `LinkId`, the other two as the respective one-shot proof fields. The two nonces come from a CSPRNG in an authenticated run and are nonzero. Synthetic tests inject fixture nonce sources and exporters. Compare binding/proof bytes in constant time. Export failure aborts. Never send raw TLS secrets or reuse exported values as credentials or for another protocol. TLS protects later frames. [TLS exporter specification](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5), [rustls exporter API](https://docs.rs/rustls/0.23.45/rustls/enum.Connection.html#method.export_keying_material)

## Wire format v1

Each frame has `body_len:u16 | version:u8 | kind:u8 | role:u8 | reserved:u8 | body[body_len]`. Integers are unsigned big-endian. `version=1`, `role=1` for source and `2` for receiver, `reserved=0`. `body_len` counts only the body and is at most 1024 bytes. Require the exact size for the kind. The decoder keeps a six-byte header and one fixed body buffer, validates the header before reading its body, and handles fragmented and coalesced input. A malformed header, size, enum, role or truncated EOF faults the connection with no resynchronization. A partial frame has 250 ms from its first plaintext byte to completion, subject to any earlier owner deadline.

In this table `binding` is `route[16] | link[32]`. `safety` is `0` for no reason observed through the frame's first-write cutoff, `1` for a safety latch observed through that cutoff. `cleanup` is `0` for confirmed releases, `1` for unconfirmed cleanup. Values in brackets are byte counts. Key usages are from the implicit HID Keyboard/Keypad page `0x07`.

| Kind | Sender | Body in byte order | Body bytes |
| --- | --- | --- | ---: |
| `01 Offer` | Source | `source_fp[32] receiver_fp[32] route[16]` | 80 |
| `02 Ready` | Receiver | `route[16] receiver_nonce[16] ready_proof[32]` | 64 |
| `03 Start` | Source | `binding[48] start_proof[32]` | 80 |
| `04 Key` | Source | `binding[48] seq:u64 usage:u16 transition:u8` | 59 |
| `05 Challenge` | Either | `binding[48] challenge_seq:u64 nonce[16]` | 72 |
| `06 Reply` | Either | `binding[48] challenge_seq:u64 nonce[16]` | 72 |
| `07 SourceStop` | Source | `binding[48] last_flushed:u64 safety:u8` | 57 |
| `08 ReceiverStop` | Receiver | `binding[48] safety:u8` | 49 |
| `09 Terminal` | Receiver | `binding[48] last_inserted:u64 cleanup:u8 safety:u8` | 58 |

Kind values are hexadecimal. `Key.transition` is `0` Down, including repeats, or `1` Up. Require `HidKey::from_usage` and `windows_from_hid` to succeed on both ends. The receiver rejects an Up for a key it does not own before any sink call. A repeated Down is an effect with its own number and reuses the existing held entry. Key numbers start at 1 and increase by one. Challenge numbers start at 1 in each direction and likewise increase by one. Check all increments for overflow. Reject duplicates, gaps, stale binding, invalid phase and wrong sender before queueing. A new route starts fresh on a fresh TLS connection. No retries, resends, per-key acknowledgements or cross-host timestamps.

## Queues, cancellation and deadlines

- Use one 64-entry source publication queue and one 64-entry receiver input queue, plus at most one active key write and one active receiver effect. The source queue carries `Published` and the writer retains it through the bounded write result. The receiver validates before queueing, stamps ingress with its clock and takes a receiver-local reservation that stays with the event through effect and outcome. Check local queue age under 250 ms at source write and receiver effect entry. Continue to use the receiver engine's age/future checks. These are local age bounds. Ordered bytes already in TCP/TLS can be delayed, and v1 has no end-to-end event-age guarantee.
- Process inbound control inline outside the effect path. The sole writer has up to eight pending control slots, six ordinary and two reserved for Stop and Terminal. Stop and expiry latch out of band, discard queued keys immediately and outrank every queue. Send Stop/Terminal first, then replies, then challenges, then input, in FIFO order within a priority. Check local stop and deadlines between frames and before each I/O poll or effect dispatch. Per turn decode at most eight frames before yielding. Queue overflow faults the route. TCP cannot move a control frame ahead of bytes already written, so control priority applies between frames. Local revocation and the lease do not wait on this ordering.
- One writer owns the buffer, offset and reservation through complete frame write **and TLS flush**. Its absolute deadline is 250 ms from selecting the frame, clipped to the applicable phase deadline. Partial progress never resets it. On Stop or fault, cancel pending key and renewal writes. Discard an unpolled selection. If any bytes of a cancelled frame could have entered TLS or TCP, or a write/flush times out or errors, drop both I/O halves and the reservation. Never truncate, resume or retry a frame on that stream. No control write is allowed past an aborted frame. Advance `last_flushed` only on in-budget key completion. It bounds a graceful close exchange and supplies zero insertion evidence. Read EOF, TLS `close_notify`, TCP half-close, resets and read errors revoke immediately even if writing remains possible. EOF before a complete valid Terminal supplies no terminal evidence. [Tokio write cancellation](https://docs.rs/tokio/latest/tokio/io/trait.AsyncWriteExt.html#method.write_all), [tokio-rustls flush contract](https://docs.rs/tokio-rustls/0.26.4/tokio_rustls/#why-do-i-need-to-call-poll_flush)
- Each host uses an independently runnable owner with one local monotonic `Clock` domain shared with its side. Start a 1 s lease at local activation and impose an absolute 15 min active cap. Schedule a fresh challenge every 250 ms, with at most one unanswered local challenge. If a tick finds one pending, skip the tick without a catch-up burst. A challenge's 16-byte nonce is fresh and nonzero. Record issue time when queued. The only renewal is a matching reply on this binding, with exact number and nonce, processed before `min(issued + 500 ms, lease_end, active_cap)`. Extend to `min(issued + 1 s, active_cap)`. Check deadline before processing replies, including at equality. A missing, late, unsolicited or mismatched reply faults. Reply only while locally eligible and active, and allow at most one peer challenge awaiting a reply flush. Inbound challenges, input, local write success and late replies cannot extend the lease. A blackholed connection or silent peer loses admission without requiring TCP keepalive or a write error.
- Check time and stop before activation, reserve/dispatch, completion handling and every timer wait. At dispatch the receiver owner passes the worker the earliest of the event's age deadline, lease end, pending reply deadline if any, and active cap. Immediately before effect entry, the worker checks that cutoff and the reservation. Crossing the cutoff before entry while the route is still active faults, even if renewal moved the owner's deadline in the meantime. A regressing reading or checked deadline overflow faults and revokes. Untrustworthy time cannot certify cleanup. Expiry latches before accepting work at that timestamp. The bounds describe owner decisions when scheduled. An already-started effect can finish after revocation, and blocked calls, scheduling or process loss can delay or prevent release.

## Revocation, terminal result and receiver ownership

### Safety snapshot cutoff amendment, 2026-11-18

Source review demonstrated that a peer can receive a complete frame before the sender's local
flush completes, including when a lower layer reports Pending. An abort cannot retract those
bytes. Each SourceStop, ReceiverStop and Terminal therefore freezes its wire safety bit at its
first write poll. A clear bit means no safety reason observed through that cutoff, not a claim
about the peer's later state. Later reasons remain sticky in the local owner and local evidence.
This snapshot must never be used as ongoing permission or readiness for another route.

Before the first poll, queued or selected frames may incorporate a newer local safety reason
without renewing their deadlines. After the cutoff, bytes are immutable. Finish an already
fully written SourceStop's bounded flush so a crossing Terminal can settle against it. Abort
an incomplete write with uncertain progress rather than re-encode or resume it after a safety
upgrade. A fully emitted old Terminal may remain valid across that abort and describes the
cutoff snapshot only. Future consumers requiring stronger remote-state knowledge need a
separately reviewed confirmation contract. This amendment authorizes only the fake-stream model.

Renewal progress is also explicit in this model. A merely queued challenge cannot accept a
reply. After the entire challenge has been counted as written, a valid reply crossing local
flush is staged and cannot extend the lease until that flush succeeds in budget. A lower layer
that emits the full challenge while reporting only Pending can cause a legitimate reply to be
rejected conservatively. A new peer challenge before the previous reply flush also faults under
the one-outstanding-reply rule. These are deliberate fail-closed liveness limits, not lossless
transport guarantees. The future TLS adapter must review its actual write/flush contract.

Renewal similarly distinguishes queued, completely written and flushed challenges. A reply to
an unwritten challenge faults. A matching reply that crosses the challenge's local flush is
staged and cannot extend the lease until that flush succeeds in budget. Hidden complete progress
reported as Pending may be rejected conservatively because complete local write is unproven.
A next peer challenge arriving before the previous reply's flush may also fault; neither case
extends the lease. They are fail-closed limitations for later adapter review.

The first Stop or fault wins revocation and freezes deadlines. Each owner closes or faults its local route gate and discards pending input. The source asks its hook to detach the exact route. The hook keeps its press ledger and prior release disposition. New presses pass locally after revocation. Before activation, Stop or fault aborts preparation and closes the stream. On an intact active stream, a source with no uncertain partial write sends one `SourceStop(last_flushed, safety)` after discarding queued keys. A receiver that initiates revocation sends one `ReceiverStop(safety)` immediately when the stream is usable. Seeing `ReceiverStop` starts source revocation and its `SourceStop`. Simultaneous stops converge on the same exchange. Source and receiver each bound the exchange to 1 s from their own revocation, independent of the cleanup deadline.

During closing, a receiver awaiting `SourceStop` validates the binding, sequence and usage of crossed keys in wire order and discards them without taking new reservations. `SourceStop.last_flushed` must equal the receiver's last validated wire key number, including keys discarded or refused by a full local queue after wire validation. Already-sent valid renewal traffic may cross Stop before the peer's Stop arrives. Discard it without renewal or reply once locally closing. After `SourceStop`, the source sends nothing further. After `ReceiverStop`, the receiver sends at most Terminal. Framing, binding, sequence, clock or I/O failure aborts the stream. Local cleanup proceeds independently wherever the owner can still enforce its deadlines.

Keep `last_inserted` at the receiver effect owner. It is the highest contiguous sequence whose sink submission returned success, initially zero. Consume keys in order, advance the watermark in the same serialized worker step as the outcome, and fault on a failed effect while active. A raced, already-started insertion may advance it. A discard, failed call or cleanup release cannot. The terminal path needs an ordered worker close barrier after route drain to freeze this value. A diagnostic count, delivery to an app, visual key state and worker liveness are different observations.

The receiver has 250 ms total from revocation for route drain, worker Close, release-only cleanup and cleanup-gate drain. Await the exact route drain before opening a separate cleanup gate, then use the same absolute deadline for `WorkerCore` cleanup, bounded release retries, correlating the worker result and final cleanup drain. Keep potentially inserted downs until their release is confirmed. Only the restricted `submit_release` path runs on that gate. When native effects are reviewed, require the original eligible desktop for cleanup. On timeout fence the cleanup gate, keep any still-live effect state reachable, and report uncertainty. A late drain or result never upgrades the report.

Receiver sends one `Terminal` only after observing matching `SourceStop`, freezing the insertion watermark and determining cleanup. `cleanup=0` requires both drains, an in-budget matching `Clean` with no held entries and no evidence gap. `cleanup=1` records uncertainty when the watermark is still known. If the worker is lost or never reaches the close barrier, the receiver cannot supply the watermark and closes without Terminal. The `safety` bit stays sticky independently of cleanup and includes peer snapshot bits and local safety reasons observed through the first-write cutoff. Later reasons remain sticky locally and cannot alter emitted bytes.

Source accepts Terminal only on the exact closing connection and binding, after its own Stop was flushed, before its close deadline and with `last_inserted <= last_flushed`. If the result arrives while that flush is pending, stage at most one complete frame and discard it on any flush failure or deadline. Retain a validated Terminal across EOF while the local drain and detachment settle within budget. A valid `cleanup=1`, a missing or mismatched Terminal, or an unconfirmed local close leaves cleanup unconfirmed. A duplicate cannot replace accepted evidence, and a late result cannot settle another attempt. A smaller watermark than `last_flushed` is valid and describes an incomplete insertion prefix even when cleanup is confirmed.

The eventual receiver worker **process** owns insertion, the held ledger and the route/cleanup gates. Its lifecycle owner runs independently of effect calls and transport I/O. A receiver-local Stop or controller-loss signal must reach that owner without the source hook, the peer socket or the input queues. If the controller exits and the effect owner survives, local revocation and release still run. If the effect owner dies, admission ends and the ledger may be lost. No other process guesses which keys to release. A blocked worker can also prevent drain. After an unconfirmed close or latch, require operator key-state verification and a fresh instance before a new Start. ADR 0023's observer is read-only. Its registration and samples do not establish desktop continuity, hook health, native effect eligibility or readiness for this stream. [ADR 0022](0022-windows-keyboard-milestone.md), [ADR 0023](0023-windows-native-observation.md)

## Next source change, in dependency order

1. After review of this Proposed ADR, add the library `crates/kvm-keyboard-transport` under the existing workspace glob, with only a path dependency on `kvm-keyboard-route` and its additive lockfile entry. Start with `codec.rs` and table-driven byte fixtures for `FrameDecoder`, `FrameV1` and exact binding serialization. Add `session.rs` with `KeyboardSessionV1`, `SessionBinding`, `Renewal`, and bounded reader/writer state driven by `Clock`. Keep byte I/O and exporter adapters private. Drive the owner first with paired, bounded in-memory byte streams, a scripted exporter/nonce source, `FakeClock` and scripted partial writes, pending flushes and EOF. Test the real codec and owner together.
2. Add `endpoint.rs` with `SourceEndpoint` over `HookCore`/`StdPublisher` and `ReceiverEndpoint` over `Published::reserve_on`/`WorkerCore`. Reuse the actual gates and held ledger. Preserve the accepted harness as a regression test. The minimal route API amendments are additive `WorkerCore::on_remote_event(Published, Timestamp) -> EventOutcome` with the absolute effect-entry cutoff and outcomes `Inserted`, `Revoked` and `Rejected`, plus `WorkerCore::cleanup_until(Epoch, Timestamp) -> WorkerAck` using the owner's absolute cleanup deadline. Share the internal effect/cleanup implementations with loopback `on_event` and `on_cleanup`, preserving their behavior. Add `HeldSet::contains(HeldControl)` for the remote-only unmatched Up check. The receiver processes each outcome and freezes the watermark on the same serialized worker path. Use existing gate and hook APIs and correlated commands for activation, close and detachment. Treat missing exact detachment acknowledgement as unconfirmed. Test the owners with `FakeSink`, including a blocked effect and an out-of-band receiver Stop, through the byte stream. Run focused locked tests, formatting and strict all-target clippy plus route regressions.
3. After review of the fake-stream change, add a confined TLS adapter around `tokio_rustls::{TlsConnector, TlsAcceptor}` over an already supplied byte stream. Repeat the acceptance cases over in-memory TLS when test material is separately available and authorized. Validate ALPN, full peer pin and exporter on the negotiated TLS connection, then let the same protocol owner consume bytes. Keep opaque `AuthenticatedTerminal` construction private to this path. A `SimulatedTerminal` from fake streams has no conversion to it. In-memory TLS with test-only identities proves the adapter path for those identities. Even authenticated terminal evidence is a report by the pinned receiver, with proof of message provenance and route binding. It cannot show that an application consumed a key or that a Windows desktop is safe.

The next source change ends after steps 1 and 2. A later ADR 0015 amendment must bind the source's local route and ticket to `AuthenticatedTerminal`, require settled local drain and correlated hook detachment plus receiver cleanup evidence, and keep the safety latch separate. Future capture shutdown also requires unhook and join evidence. Leave coordinator signatures and loopback decisions as they are. This slice adds no factory, runtime, agent, GUI, native process wiring, live socket entry point, trust loader or readiness promotion under [ADR 0016](0016-readiness-and-authority-evidence.md).

## Acceptance matrix

| Area | Required result |
| --- | --- |
| Framing | Split at each header/body boundary and coalesce frames. Header-only oversize, wrong fixed length, unknown version/kind, malformed value, partial deadline and truncated EOF fault without allocation from peer lengths or any effect for the rejected frame. |
| Admission and replay | Fake wrong pins on each side, missing/wrong ALPN, export error, swapped proof label or roles, wrong peer/connection/route, no consent, stale Ready/Start and key before Start. No admission for the rejected attempt. Replay keys, skip a number, inject a capture-only HID usage or unowned Up, and exercise checked exhaustion. Repeat pin, ALPN and exporter checks with the separately reviewed in-memory TLS adapter. |
| Writes and bounded work | Stall zero-, partial- and full-write-before-flush, race Stop, fill both key queues and ordinary control slots, and flood incoming frames. Verify reservations through outcomes, queue discard, clocks and local revocation while the writer is blocked, no resumed partial frame and control priority between complete writes. Successful local flush followed by receiver rejection yields no insertion claim. |
| Renewal | Blackhole either direction. With ongoing key traffic, test missing, duplicate, unsolicited, late and wrong-counter replies. Deliver a late challenge after Stop or expiry and verify that it gets no reply. Exercise exactly-at-deadline admission, renewal, effect entry and close, forward jumps, clock regression and the absolute cap. Neither gate reopens. |
| Stop and cleanup | Exercise either initiator and simultaneous Stop. Simulate EOF/half-close/reset, controller loss with surviving worker, worker loss and a blocked route or cleanup call. Require independent Stop, drain before releases, one held entry for repeats, no release of unowned controls and sticky uncertainty for lost or tardy evidence. |
| Terminal | Verify an exact smaller insertion prefix can accompany clean release, failed insertion cannot advance it, and uncertain cleanup and the safety bit survive transport. Wrong binding, out-of-range watermark, duplicate, missing or late result cannot satisfy close. A valid Terminal plus failed local drain/detachment still leaves close unconfirmed. |

## Decisions before live use

User selection, 2026-11-18: short-lived lab identities and manual fingerprint verification.
This replaces the open lab-versus-managed-PKI choice for the first trial. It does not authorize
generating, importing or storing credentials, using private test material or running native input.
The trust-input owner, provisioning procedure and physical test window remain separate gates.

### Step 1 acceptance record, 2026-11-18

Independent Sol reviews and the final recheck found no blocking code counterexample in
`efdff7d` under the explicitly amended first-write safety cutoff. Root clarified the wire table,
Terminal wording and public simulated-evidence getters to name that cutoff and distinguish the
source owner's sticky local latch from remote future state. A selected-frame deadline assertion
also pins that incorporating an unpolled safety reason cannot extend its write budget.

All 48 tests pass on Windows and native WSL with focused strict lint, formatting and Apple
cross-clippy. Full rebuild scripts passed at the preceding 45-test source; subsequent focused
checks cover the added crossing and snapshot regressions. Source scope is the new crate, its
one path-dependency lock node and root-owned scripts/docs. No existing worker, coordinator,
foundation or native behavior changed. Step 2 still needs its own reviewed API contract.

The fake transport can conservatively reject legitimate replies under hidden write progress
or an unflushed previous reply. It does not guarantee lossless delivery under arbitrary
buffering. Shared safety-refresh logic covers all Stop/Terminal kinds, but each partial-write
safety upgrade kind is not tested separately. Controller loss has no distinct process fixture,
and post-poll clock changes and receiver Stop during blocked renewal writes are not exhaustive.
No accepted evidence is authenticated or ongoing readiness, permission or input authority.

The next change needs approval of this protocol and its narrow worker API amendments. It can use fixture identities immediately after that review. The authenticated adapter additionally needs dependency and boundary review and an approved source of test material before any TLS tests with private material. Host names, addresses, certificate source and operator procedures do not block the fake-stream implementation.

Lab manual pinning remains a proposal. For a trial, choose short-lived, independently provisioned leaf identities under explicit lab roots or an existing managed PKI with the same exact leaf checks. Agree on how both operators verify the peer leaf fingerprint and approve the assigned role out of band, how a reviewed owner supplies private material in memory, who owns revocation and what to do after possible ledger loss. This ADR authorizes no generation, import, storage or enrollment of identity material. Choose the host pair, addresses/network and physical test window and explicitly authorize the applicable ADR 0022/0023 native steps before a live trial. The proposed timings need measurement on those hosts. Synthetic sessions and any test TLS results leave readiness and input authority gated.
