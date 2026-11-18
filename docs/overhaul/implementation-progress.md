# Rebuild implementation progress

Evidence checkpoint: 2026-11-18. This ledger records delivered work and acceptance evidence. It does not estimate completion percentages or close physical gates from software checks.

## Real worker software endpoints accepted, 2026-11-18

The final independent Sol recheck found no blockers in source abort ordering, correlated worker result loss or exact held-key ownership. Its independent Windows run passed all 78 transport tests and strict all-target lint. Root's focused Windows and native WSL runs and Apple cross-Clippy passed on the corrections, after full Windows/WSL rebuild checks passed on the implementation. ADR0025 is accepted for synthetic input, bounded memory streams and FakeSink only. TLS and native execution remain outside acceptance. No further test expansion is required; the user's minimal-core-test instruction governs subsequent pruning and development.

## User correction: minimal core tests, 2026-11-18

The user clarified that the project should keep minimal core tests rather than pursue high coverage. Root recorded this in AGENTS.md. Earlier exhaustive acceptance matrices are no longer a requirement to preserve overlapping tests. Future work should keep essential integration behavior, main failure paths and concrete bug regressions, with small fixtures and no coverage target. Supporting configuration and recovery work should expand only when the first usable Windows keyboard milestone requires it.

A physical-line audit of the 19 rebuild crates counted 62,638 Rust lines, including 34,562 lines in identifiable tests and test fixtures, about 55 percent. These figures include comments and blank lines and exclude some embedded test helpers. They measure size, not redundancy. The coordinator accounts for 7,975 test lines out of 10,955 total, and is a priority for removing repeated wrapper tests and fixture setup. The current endpoint recheck remains limited to the two concrete review blockers; no further coverage expansion is planned.

## Worker endpoint review corrections, 2026-11-18

Independent Sol review withheld ADR0025 acceptance for two ordering gaps. Revocation destroyed the writer's publication guard before dropping the stream, and a foreign reply overflowing the worker result slot could set an uncorrelated loss flag. Root now aborts I/O while the writer still holds its guard and permits loss signaling only for the exact operation, route, sequence and cleanup token of the job serviced by that endpoint.

The cancellation test now probes the stream destructor before either half closes and requires the exact reservation to remain held. New cases cover foreign-epoch and wrong-sequence clock replies, wrong-operation cleanup loss and a foreign barrier behind a valid result. A separate ownership regression holds one key while rejecting a different key's Up. All 78 transport tests pass on Windows, with strict host and Apple cross-Clippy. Native WSL validation and a fresh independent recheck follow. Acceptance remains withheld; no native effects, TLS or credentials were used.

## Real keyboard worker endpoints delivered, review pending, 2026-11-18

Sol delivered ADR0025 within its nine-file source whitelist. The real hook and publication channel now feed the accepted protocol and memory stream, with a separately serviced real worker and FakeSink at the receiver. Correlated event outcomes, serialized Up ownership checks, absolute effect cutoffs and the ordered close barrier replace scripted effect inference on this path. The scripted path remains test-only for the 48 prior protocol regressions.

Delivery reports 24 foundation unit tests and one integration test, 81 route library tests and its compile-fail doctest, ten allocation cases in each feature configuration, and 76 transport cases including 28 new endpoint tests. Focused Windows, native WSL and installed cross-target checks passed in the implementation lane. Root independently passed the full Windows rebuild script with WindowsInjection, WindowsObservation and MacOS options, and the native WSL rebuild script. WSL has no installed Apple target; Windows completed that cross-check. Independent Sol review is active, and acceptance remains withheld. Root clarified that `EventOutcome::Inserted` means sink submission success, not application delivery. No TLS, native input or credentials were used.

## Lab TLS adapter proposal recorded, 2026-11-18

ADR0026 records the selected short-lived lab identity design: per-attempt manual verification of both leaf fingerprints, mutual TLS, fixed roles and connection-bound protocol proofs. Its proposed authenticated Terminal remains a finite receiver snapshot and cannot supply readiness or input authority. It has no file loader, enrollment, listener or dialer.

This is a proposed design, not adapter acceptance. The worker endpoint slice must land and pass independent review first. Before TLS implementation, root must verify the exact dependency APIs, advisory status, feature graph and Rust 1.91 compatibility and define the final patch whitelist against those endpoints. Real in-memory TLS tests also need authorization for a named disposable material source and handoff. No credentials were generated, imported or stored, and no TLS or native execution occurred while recording this proposal.

## Real keyboard worker endpoint contract reviewed, 2026-11-18

ADR0025 specifies the next software slice: synthetic input through the real hook, accepted codec and bounded memory streams into a separate real worker with FakeSink. Per-event results replace fixture inferences, the receiver checks held ownership on the serialized effect path, and route drain, the ordered barrier and release-only cleanup share one absolute work deadline. Root clarified guard release after nonblocking result publication to avoid a drain/result cycle and required blocked worker service to remain separate from the protocol owner turn.

Implementation and independent acceptance are pending. The existing loopback path and 48 protocol regressions must remain intact. No TLS, credentials, native input, readiness or agent wiring is authorized by this source contract. The parallel lab TLS adapter design remains a separate proposal.

## Keyboard protocol fake-stream Step 1 accepted, 2026-11-18

Final independent Sol review found no blocking code counterexample at efdff7d under the explicit first-write safety snapshot amendment. Root aligned the wire table, Terminal description and simulated getters with that cutoff and added a deadline-preservation assertion. All 48 tests pass on Windows and native WSL, with strict host lint, formatting and prior Apple cross-clippy. Existing production worker/coordinator APIs remain unchanged. Scope is simulated protocol behavior only, not authenticated evidence or ongoing remote readiness.

The user selected short-lived lab identities with manual fingerprint verification for the first Windows trial. This is design selection only and grants no credential generation/import/storage or native execution authorization. Those gates remain closed. The next source dependency is the reviewed integration with real hook/worker cores and FakeSink, preserving loopback behavior and replacing fixture effect inferences with explicit per-event results.

## Keyboard fake-stream transport corrected under renewed review, 2026-11-18

Sol delivered the nine-frame codec and private protocol owner in kvm-keyboard-transport, using bounded fake streams, clocks, exporters and effect outcomes. Public evidence is explicitly Simulated. Root added it to rebuild scripts. Initial independent reviews found raw fixture-output assertions, early renewal of an unsent challenge and stale safety serialization. Root redacted assertion failures, pinned repeat held-count behavior and aligned fake cleanup with oldest-held-first order. Renewal now distinguishes queued, counted-written and flushed challenges; a crossing reply is staged until successful flush.

Further review demonstrated that abort cannot retract a complete Terminal already visible remotely. ADR0024 now explicitly freezes each Stop/Terminal safety snapshot at its first write poll. Later reasons stay sticky locally and the snapshot grants no future permission. Fully written SourceStop flushes may finish so a crossing safety-bearing Terminal can settle; incomplete uncertain writes abort rather than re-encode. Tests cover complete hidden-progress Terminal bytes, counted-full pending flush, crossing safety, unsent challenge replies and deferred renewal.

All 48 transport tests pass on Windows and native WSL Linux, with strict host clippy, formatting and Apple cross-clippy. Full Windows and WSL rebuild scripts passed at the earlier 45-test source, including the accepted 31-test observer; focused checks cover the latest amendments. A fresh independent Sol recheck is active, so transport acceptance is withheld. Conservative hidden-progress renewal rejection and unflushed-reply crossing limits are documented. Real worker endpoints, TLS, trust provisioning, readiness and native operation remain separate work.

## Windows observer source and fake tests accepted, 2026-11-18

Final independent Sol recheck found no remaining source blockers after the WTS ownership and lifecycle corrections. Peek now refuses a terminal phase observed after its initial check; stop recording samples time after terminal observation, so an old timestamp cannot shorten teardown. One authorizing timestamp sizes pump waits, and an expired preparation skips even zero-time receives. Four additional deterministic cases cover these paths, bringing the fake suite to 31 tests on Windows and native WSL.

Strict host lint, feature compilation and binary build on Windows, Apple cross-clippy and formatting pass. The native binary has never been executed. ADR0023 acceptance is limited to source and fake behavior; physical observation, registration form, desktop notification coverage, pass-through and native timing still need the manual gate. Remaining coverage limits are recorded in the ADR. The transport lane remains separate and under review.

## Observer preparation and pump guards corrected, 2026-11-17

Fresh Sol review confirms the WTS ownership, late desktop freshness and preparation-read fixes close the original cases. It identified two additional paths: setup/token-open/desktop-bind could start after stop during bookkeeping, and the pump's two clock readings could observe lease expiry yet still permit a peek. Root added a post-bookkeeping guard to each acquisition and uses one timestamp for the whole peek decision, latching expiry before any peek.

Two more deterministic tests assert skipped platform acquisition after stop and a single clock reading across the lease-boundary poll decision. The observer now has 27 passing fake tests on Windows and native WSL Linux, with strict host clippy, Windows feature compilation and binary build, Apple cross-clippy and formatting passing. Test-only helpers remain absent from normal builds. A fresh independent Sol recheck is active. Source acceptance and physical execution remain withheld; no native binary was executed.

## Windows observation probe source corrected under renewed review, 2026-11-17

Sol delivered the opt-in kvm-windows-observation crate, one additive lock node and no existing-crate edits. The default build has no native entry. Its driver requires native-observation, is excluded from test execution, and emits aggregate/categorical reports. Root added the package to both rebuild scripts and an explicit WindowsObservation lane that runs fake library tests, feature lint and a compile-only binary build. No probe mode was executed.

Independent Sol reviews identified three source blockers: WTS buffer ownership established before query success, worker desktop queries that could hide a freshness lapse when the owner was descheduled, and calls starting after an observed preparation deadline. Root corrected each. WTS ownership now follows success and precedes shape validation. Worker collection checks the previous sample's age before and after queries. Reads recheck their start timestamp/deadline before the platform call. Two deterministic regressions prove worker-only freshness failure and skipped calls at the preparation boundary.

All 25 fake tests pass on Windows and native WSL with native-observation enabled; Windows default tests also pass. Strict host feature lint, Windows compile-only binary build, focused formatting and default/opt-in Apple cross-clippy pass. Full Windows and WSL rebuild scripts passed on the earlier 23-test source after two newer-Linux-Clippy assertion fixes; focused checks cover the subsequent review corrections. The isolated feature graph does not enable native-injection. Newer WSL Cargo reports the route dependency unused in non-test configurations whose core is configured out; strict clippy passes.

A fresh independent Sol recheck is active. The probe is unaccepted pending that result. Remaining matrix gaps include broader failure-output/privacy fixtures, coupled owner/worker interleavings, a timed-out display retry and additional pre-held/missed-chord cases. Physical execution, API availability on a live desktop, hook survival, observed timing and native sharing remain gated. The accepted software tests do not prove those behaviors.

## Keyboard transport fake-stream contract reviewed, 2026-11-17

Sol's ADR0024 specifies nine bounded frames, exact connection/route negotiation, lease renewal, cancellation and receiver terminal evidence for the Windows keyboard milestone. Root reviewed only the first codec/protocol-owner source slice, driven by private fake streams, clocks, metadata and exporters. Existing worker/held-set amendments and endpoint integration follow a separate review. No TLS, live socket, trust provisioning or readiness evidence is introduced by this first slice.

Root clarified effect-order ownership checks for queued Down/Up pairs, activation versus preparation deadlines, conservative cancellation after a Pending write poll and the simulated nature of fixture comparisons. Upstream confirms locked rustls 0.23.43 is affected by GHSA-2mjx-qc3c-rqvc and reports 0.23.45 as patched; the proposed 0.23.46 minimum is a later adapter selection target. Dependency patching and trust choices remain outside the fake-stream change. The native observation implementation continues separately.

## Two-ended keyboard software ordering accepted, 2026-11-17

Sol delivered seven synthetic source/receiver tests with a cfg(test) module registration only. Independent Sol review found no blockers. The harness distinguishes successful bounded source writes from receiver insertion and cleanup, uses separate gates and receiver-held state, rejects stale fixture identities and sequences, and proves a blocked fake receiver effect fences drain. Root added peer/link mismatch checks to terminal acknowledgement tests. No production function, public API, dependency or existing test changed.

The full Windows rebuild passed. The first full WSL run found a test setup atomic method deprecated by its newer Rust toolchain; root replaced it with a checked setup-only mutex counter. The full WSL script then exited zero. After the final acknowledgement checks, the route's 78 unit tests, 10 allocation tests and one doctest pass on WSL, the seven focused cases pass on Windows, strict host clippy passes on both, and Apple cross-clippy and formatting pass. Source guard lifetime inside send is also reviewed by inspection; the channel interior is not instrumented.

ADR0022 slice 1 is accepted as software ordering with fixture identities and fake effects. Authenticated negotiation, production transport fault propagation, endpoint controls and native evidence remain unfinished. The native observation probe is a separate active source-only implementation lane.

## Read-only blocked-store diagnostics accepted, 2026-11-17

Independent Sol review found no blockers at fe82f63. Root closed its two minor coverage gaps: malformed future-version headers now have direct rejection checks and the content-Indeterminate fixture is compared with the complete expected R2 encoding. Focused Windows and native WSL suites, strict clippy, formatting, doctests and the process-kill loop pass after those test additions. The full Windows script also passed with the new keyboard harness. The full WSL script reached a separate deprecated-atomic lint in that harness, recorded for correction rather than misreported as a full pass.

ADR0021 Stage A is accepted for diagnostic software behavior. Existing recovery remains authoritative, cached state and content grants are unchanged, and no diagnostic category grants repair. Stage B quarantine/reset remains blocked on the stated decisions and identity sourcing. Configuration work stops here unless the Windows keyboard milestone needs more.

## Windows observation source contract reviewed, 2026-11-17

Sol's ADR0023 specifies a disabled-by-default development probe with explicit preflight and keyboard-observation modes. The callback always chains and retains only aggregate counters; the probe has no route, sink, suppression, agent registration or readiness completion. Read-only token/session/desktop/display observations have distinct limited meanings, and hook health remains Unknown despite registration or pump progress.

Root reviewed source work, fake tests and compile-only validation. Neither probe mode may be executed under this review. Root clarified exactly-once chaining across bookkeeping panics, callback state lifetime through uncertain removal and the instantaneous nature of desktop samples. The new crate and additive lock node are the implementation lane. Physical timing, desktop coverage, chord reachability and suppression remain separate gates. The existing two-ended keyboard software harness remains independent work.

## Read-only blocked-store diagnostics delivered under review, 2026-11-17

Sol delivered ADR0021 Stage A in the two store crates only. Assessment calls existing recovery before classifying blocked observations; adapter inspection checks metadata and performs bounded reads without changing cached state or the content grant. New pure, prefix, mutation and crash-model tests cover the expected modeled rename-rollback branches. There is no repair operation, coordinator integration, manifest change or new dependency.

Root independently ran focused tests and strict clippy on Windows and native WSL Linux, plus focused formatting and Apple Silicon cross-clippy. Both hosts pass 34 pure-store tests, adapter tests, the existing process-kill loop and doctests. WSL also executes the Unix symlink case. The workspace-wide run is deferred while the separate two-ended keyboard harness is being written. Independent Sol review is active; this is an unaccepted checkpoint.

Torn-prefix classifications are byte-pattern observations with no integrity or write-history guarantee. Inspection assumes stable trusted names; existing open can already follow links or block on a special file. FIFOs, devices and Windows symlinks are not exercised. Stage B reset/quarantine remains blocked, and no native input or readiness fact is enabled.

## Windows keyboard milestone direction reviewed, 2026-11-17

Sol's ADR0022 proposes the first two-machine Windows keyboard milestone with explicit endpoint consent, bounded authenticated transport, independent Stop and receiver-owned cleanup evidence. Root reviewed the direction and authorized only the initial two-ended synthetic harness. Source write success cannot stand for receiver insertion, and source/receiver reservations and held ledgers remain distinct. Fixture binding is not authentication. Existing loopback behavior, public APIs and dependencies must remain unchanged.

Manual lab identities, numeric timing targets, native ownership/readiness amendments and physical execution remain proposed. The cancelled identity-storage design is not revived. ADR0023 observation work is parallel. The next source step proves stale-route/late-ack rejection and failure fencing in software before any native or network activation.

## Read-only blocked-store assessment contract reviewed, 2026-11-17

ADR0021 separates diagnostic assessment from file-changing repair. Stage A adds a pure refinement of existing Blocked verdicts and read-only adapter inspection, preserving cached state and one-shot content grants. Root clarified that torn-prefix resemblance proves no write history, layoutless claims apply only to recognized format 1, and metadata-before-open checks assume stable names. Existing open may already follow links or block on special files; inspection does not remove that accepted trusted-directory limit.

Stage A is ready for scoped implementation and independent review, with test-owned directories only. Stage B quarantine/reset is not authorized, even as a prototype. Store identity sourcing, user choices, future-format preservation and physical durability remain open. No diagnostic category grants repair, readiness or input authority.

## Stored configured owner accepted within scope, 2026-11-17

Independent Opus review found no correctness blockers at 1a28ceb. Root corrected duplicate invariant identifiers and overstated checker/call-site-test claims, documented exact per-row versus source-review evidence, and corrected token-lifetime comments. Small test improvements pin content-Indeterminate commit/resume refusals, continued lock ownership while Unsettled, identity across helper reopens and fresh instances in the redaction reopen. ADR0020 records the remaining gaps rather than claiming every invariant runs after every call.

All 105 coordinator tests pass again on Windows and native WSL Linux after correction. Strict host clippy passes on both, Apple Silicon cross-clippy passes, and formatting is clean. Full rebuild scripts had already passed on both hosts at the reviewed checkpoint. Acceptance covers call-completed storage ownership in test-owned temporary directories with fake sessions. Production paths, physical durability, active-session drop policy, readiness owners, repair/reset and native input remain separate work. ADR0018 and ADR0019 now record the specific dependency and restore-caller amendments.

## Stored configured owner delivered under review, 2026-11-17

GLM delivered ADR0020 in the coordinator crate, adding its concrete store dependencies and two existing lockfile dependency names. The stored wrapper owns the lock and restores from that handle's recovery, then keeps prepare, reservation, content and owner finish inside one call. An unfinished commit is detected before the next mutation; real and simulated finish errors share the breach branch. The configured owner's lease rules remain unchanged and restored inventory remains None. No production factory or path exists.

Root independently ran the full Windows script with fake injection-record checks and installed Apple Silicon cross-clippy, and the full native WSL Linux script using this thread's isolated toolchain. Both exited zero. All 105 coordinator tests pass, including 21 new stored-owner cases and 84 existing cases; adjacent suites, explicit doctests, allocation checks and strict host clippy pass. The delivery's missing-system-cargo observation does not prevent the isolated WSL run. These are temporary-directory and software checks only. Independent Opus acceptance review is active.

Windows prevents reading the held lock file's bytes, so tests record presence as Locked and compare bytes between opens. Primary/temp preservation remains checked. The invariant helper excludes deliberately abandoned pending transactions from disk/memory equality because disk may already be ahead, and a not-yet-detected abandonment reports Unsettled until the next mutation poisons it. Revision publication, interruption and recovery limits remain under review. No native input, physical durability or running-agent integration is established.

## Stored configuration integration contract reviewed, 2026-11-17

ADR0020 joins the configured owner to its own concrete filesystem adapter and held lock. Restore consumes only that handle's recovery; one-call commits keep prepare, reserve, content and finish private. Interrupted finish poisons before the next mutation, and Indeterminate requires dropping and reopening with a fresh instance. Restored inventory remains unvalidated and sessions require a recommit. No production factory, path, agent command or readiness confirmation is introduced.

Root corrected the reservation flag to reservation_confirmed: false means unknown, not proof that the mark missed disk. Open may create a lock file, so blocked-store preservation compares content files separately. Pending revision publication is distinguished from shared reads of an earlier committed revision. Early reserve-phase finishes must clear in_flight too, and injected finish errors must use the real failure branch. The missing K9-K11 definitions are now explicit. The accepted adapter's unreadable-primary directory-obstacle test passes again on Windows and native WSL Linux. Full integrated tests and independent review remain pending.

## Configuration lease wrapper accepted within scope, 2026-11-17

Independent Opus review found no blockers at 392ca5e. Root unified simulated and actual release errors into one lost-token branch, corrected ADR0019's J3/J7 retention wording and documented the latched rejection precedence. A clean earlier release followed by a later latch does not recreate a lease. Lost-token and orphaned states remain commit fences. ADR0019 is accepted for software simulation only.

After correction, all 84 coordinator tests pass again on Windows and native WSL Linux. Strict host clippy passes on both, installed Apple Silicon cross-clippy passes, and workspace formatting is clean. The earlier complete rebuild scripts passed on both hosts. Review also confirms exact ticket-bound acceptance records, pre-acquisition rejection, private owner access, unchanged existing tests and agent isolation. Exhaustion, sequence, snapshot and draft-editing coverage limits are recorded in the ADR. No layout routing, readiness confirmation, native input, durable storage or agent command is accepted here.

## Configuration lease wrapper delivered under review, 2026-11-17

GLM delivered ADR0019 inside kvm-keyboard-coordinator with the two authorized dependency-list additions and no new lockfile node. The wrapper acquires a use lease before lifecycle preparation, binds it to the private ticket, and consumes a model-accepted confirmed-drain record before release. Latched confirmation retains the lease. Lost tokens retain a private revision/ticket marker and poison the coordinator while the owner's outstanding lease blocks commits. Inventory drift refuses the next start without changing the pinned map.

Root ran the full Windows rebuild script with fake injection tests and installed Apple Silicon cross-clippy, and the full native WSL Linux script. Both exited zero. The coordinator suite has 84 passing tests, including 43 existing tests and 41 configured tests. Existing component tests, explicit doctests, allocation checks and strict clippy pass. No application or native effect was executed. An independent Opus review is active; this checkpoint is not acceptance.

Coverage limits remain explicit. The config owner's private lease counter cannot be exhausted from this crate; engine exhaustion uses the existing isolated allocator test and the same no-session completion shape. The sequence generator starts with a scripted initial commit so at least 300 seeds exercise Sharing. Forced drift can inspect the private completion record before the wrapper consumes it. The wrapper pins a layout but no routing component consumes it, and no readiness fact or storage result is strengthened.

## Configuration lease integration contract reviewed, 2026-11-17

ADR0019 defines a configured wrapper inside the software keyboard coordinator. It binds a single committed-layout use lease to the private lifecycle ticket before preparation, rejects before acquisition, and releases only after a model-accepted confirmed drain for that ticket while Paused and unlatched. Latched, unconfirmed and poisoned outcomes retain the commit fence. Inventory changes remain recordable and refuse later activation on a stale committed generation.

Root clarified that a rejected release consumes its token. A private lost-token marker must preserve the ticket and pinned revision for status and invariant checks while the config owner's outstanding lease blocks commits. The forced release-failure test must consume the token too. The wrapper pins a map but the keyboard route has no layout consumer yet. The proposed implementation remains software only, with scripted persistence outcomes and labelled readiness fixtures. Readiness sources, storage wiring, commands and native input remain separate work. Implementation and independent review are pending.

## Isolated filesystem adapter accepted within scope, 2026-11-17

Independent Opus review accepts checkpoint8f35e87 for call-completed temporary-directory behavior, including root's temp-presence correction and one-shot content reservation guard, both re-read by the reviewer. It confirmed lock lifetime, bounded reads, protocol steps/classifier inputs, write fences, preservation, needed path dependencies, no unsafe code and no production caller. Physical durability, APFS runtime behavior and unsupported filesystems remain outside acceptance.

Root closed the selected non-blocking test findings: PriorMismatch now gets a fresh reservation; the kill loop counts its recovery categories and requires observed committed content; the Unix permission test detects bypass privileges and restores original permissions via a guard during unwinding. Focused Windows and native WSL Linux runs pass 13/14 unit tests, two integration functions including the kill loop, and one doctest, with strict host and Apple cross-clippy. The earlier full scripts passed on both hosts. A Mac-only directory-sync observation test is added for a future runner, without claiming it has run.

Remaining limits are documented: random kill samples need not hit first-write Fresh/Blocked outcomes, which deterministic tests cover; sync-failure expected-readback handling lacks an adapter-level injected failure test; Busy is same-process only; panic cleanup can leave the bounded child running to its own finite limit and temporary artifacts. Trusted relative paths require no current-directory changes, symlinks are followed and special-file opens can block. An ordinary first-write I/O failure can leave a blocked store with no reset path. These constraints prohibit any production-ready or power-loss durability claim. Native input remains disabled.

## Isolated filesystem adapter delivered under review, 2026-11-17

GLM delivered kvm-layout-store-fs with caller-supplied directories, a lifetime lock handle, bounded reads, std write/sync/replace steps, accepted outcome classifiers and blocked/recovery fences. The new crate has three existing path dependencies because the pure store does not re-export Layout or WriteReport; no accepted crate was edited for that dependency choice. The running agent has no caller or edge to it. Tests use only owned temporary directories and own-child test binaries.

Root corrected two protocol details during inspection. A present primary now causes only a metadata presence check for the temp, never a content read. A fresh successful reservation on the same handle now authorizes exactly one content attempt; open/recover/another reservation/any content attempt clears it, preventing reopened or already committed revisions from being rewritten with another layout. A regression covers consumed, recovered and mismatched grants without changing the primary bytes.

Full Windows and native WSL Linux rebuild scripts pass. After the reservation correction, focused adapter checks pass 13 Windows unit tests and 14 Linux unit tests, two integration test functions including the own-child kill loop, and one doctest. Strict host clippy and Apple Silicon cross-clippy pass. Independent Opus review is active, and the adapter remains unaccepted pending its final-state assessment. Symlinks and directory trust, unsupported filesystems, Apple directory sync and physical power-loss acceptance remain explicit limits. No real user configuration, GUI, screenshot capture, native input or production readiness was activated.

## Layout storage Stage 1 accepted at model level, 2026-11-17

Independent Opus review found no code blocker in checkpoint1d4c1d3 and recommends model-only acceptance after two ADR contradictions are resolved. Root amended C1, interruption handling and the future kill loop to allow Blocked when the primary is absent and staging content is ambiguous, including an interrupted first write. No reset path exists at this stage; blocked bytes remain preserved. C9 now requires monotonic Applied revisions and restores at or above the last Applied, rather than monotonicity of every visible Indeterminate recovery observation. It explicitly retains the stronger reserved-never-reissued rule under DirSynced.

Root added the C9 reservation-reissue assertion and changed restored-layout comparison to the latest prepared value at that revision. Recovery now checks an oversized future-version prefix even when the max+1 read is marked complete, with a regression. All 24 layout-store tests plus its doctest pass on Windows and native WSL Linux; 31 restore-owner tests and four doctests pass on Windows, and the earlier full rebuild scripts cover both hosts. Strict host clippy and Apple cross-clippy pass after corrections. No filesystem or power-loss claim follows.

Review coverage bounds remain explicit: the skip-reserve negative control is hand-built rather than injected through the full checker; DirSynced always reverts an unsynced rename, and temp fate coverage omits some old-content/missing-create outcomes. The loose ambiguous-temp acceptance was documented by phase/profile rather than claimed as a torn-before-first-replace case. Some count-precedence mutations lack dedicated tests. The fake models atomic complete-image replacement; it is not an OS proof. Stage 2 requires isolated-temp tests, truthful outcomes and separate review, with no production wiring or native input.

## Layout codec and recovery Stage 1 delivered under review, 2026-11-17

GLM delivered kvm-layout-store with canonical ASCII/bit-exact geometry encoding, CRC, strict decoding, planners/classifiers, recovery and a fake-filesystem crash matrix. The only accepted-component amendment is ConfigOwner restore, RestoreInconsistent and optional committed inventory, with five additional restore tests. No real I/O or Stage 2 adapter exists. One additive lockfile node depends on the layout and committed-config crates only.

Root added the package and doctest to both rebuild scripts. Full Windows and native WSL Linux scripts pass, including the 31 committed-config tests, existing route/coordinator/readiness/agent tests and strict host clippy; Windows also passes fake-effect/record injection tests and Apple Silicon cross-clippy. Root found and corrected DecodeError Debug delegation to embedded layout IDs: the typed payload stays intact, while wrapper rendering is redacted and covered by a max-ID regression. The resulting 23 layout-store tests and one doctest pass independently on both hosts, with strict host and Apple cross-clippy.

Independent Opus review remains active, especially for fake-FS coverage and the interpretation of C9. The implementation distinguishes monotonic Applied revisions from every visible Indeterminate recovery observation, which can later roll back in the fake; weak-profile high-water loss is an explicit expected counterexample. Ambiguous torn first-reservation temps may block recovery instead of returning an image, consistent with the recovery table. These bounds await acceptance and do not establish OS behavior or power-loss durability. Stage 2 remains gated.

## Layout storage and recovery Stage 1 contract, 2026-11-17

Opus proposed ADR0018 for a pure bounded layout codec, write/recovery planner and fake-filesystem crash matrix, plus a reviewed restore amendment to ConfigOwner. The file adapter is a later stage, and call-completed writes are explicitly separate from physical power-loss acceptance. No real user path, production storage wiring, migration, identity store or native input is authorized by the first stage.

Coordinator found and corrected contradictory crash guarantees before implementation: only the stronger DirSynced profile preserves a successfully reserved high-water mark. RenameMayRevert must demonstrate possible rollback and reuse, including the original durable pre-reservation image, rather than pass the stronger assertions. Revisions must remain internal until reservation succeeds; never-reserved internal numbers may be reused after restart. StoreId namespaces revisions only if a future caller actually supplies a fresh identity, and cannot itself detect deletion or identity reuse. The fake's atomic-visibility assumption is not a Windows guarantee.

Stage 1 is ready for scoped implementation and independent review. Physical durability and the actual filesystem adapter remain gated separately. The restored inventory accessor becomes optional only with that implementation; no accepted public signature changes in this documentation checkpoint.

## Committed layout transaction owner accepted, 2026-11-17

Independent Opus review found no blockers in kvm-committed-config and accepts ADR0017 as a pure in-memory transaction owner. It verified rejection order and immutability, exact drafts, immutable layout access, revision burning, single pending/use fences, permanent unsettled state, generation tagging and redaction. The owner has only the accepted layout dependency. Applied is a caller report, never durability, inventory or readiness evidence.

Coordinator corrected the two non-blocking test-fidelity findings: lost PendingCommit and UseLease values are now explicitly dropped, with narrowly documented test-only drop_non_drop allowances; the same-instance stale finish_commit branch now uses the full no-mutation comparator to verify the pending record is restored. Both hosts pass all 26 unit tests and four doctests, strict host clippy and Windows's Apple Silicon cross-clippy after these test-only corrections. The preceding full Windows and WSL rebuild scripts also passed. ADR text now explicitly permits inventory advancement while Unsettled without clearing it; the E0603 correction was already recorded in the checkpoint.

Cross-instance revision numbers can coincide, so the owner epoch remains a caller uniqueness obligation. Storage, restore, migration, peer revision agreement, observed inventories, lifecycle lease wiring and readiness confirmation remain separate work. No running agent depends on this owner, and no native input or authority claim is enabled.

## Committed layout transaction owner delivered under review, 2026-11-17

GLM delivered kvm-committed-config only as a new no_std crate plus one lockfile node depending on accepted kvm-layout. The owner implements exact-base drafts, two-phase pending commits, burned revisions, single use leases and permanent unsettled state after an indeterminate write. A pending inventory change stays visible and the applied record retains its older validation generation. Lost tokens remain fenced. There is no storage, observed inventory, readiness mapping, agent caller or authority output.

Root added the package and explicit doctests to both rebuild scripts. The independent native WSL Linux full script passes with exit zero; the Windows full script also passes, including strict host clippy, explicit new-crate doctests, 20 fake-effect/record injection tests and installed Apple Silicon cross-clippy. Separate Opus acceptance review remains active. Delivery reports 26 unit tests and four doctests. Source inspection confirms validation before reservation, exact pending lookup, failed/indeterminate map retention and lease rejection ordering. The first pending commit has no committed record, so acquire_use returns NothingCommitted before CommitPending, as the normative order specifies. This is an error-category clarification, not an eligibility change.

The compiler's private tuple-constructor guard uses E0603 rather than the ADR's original E0423 spelling. Inventory advancement while Unsettled is explicitly tested without clearing the unsettled flag. Those adjustments and the comparison helper/redaction/exhaustion cases remain subjects of review; no implementation acceptance is inferred from this checkpoint. Native input and durable configuration remain disabled or unimplemented.

## Committed layout ownership contract reviewed, 2026-11-17

Opus delivered ADR0017 for the in-memory portion of ADR0016 B2. It defines exact-base whole-layout drafts over accepted kvm-layout, checked revisions burned on failed writes, a single pending slot, use leases and terminal unsettled state after indeterminate persistence. Inventory changes during a pending write are recorded without denying an applied result; the committed record retains its older validation generation. This is no claim of observed inventory, durability, readiness or authority.

Coordinator clarified that losing PendingCommit leaves the slot permanently fenced, pending-layout lookup uses the same identity rejection order as finish, and an ordinary indeterminate finish cannot coexist with a lease because prepare/acquire rules exclude that state. The unsettled-release test must identify any forced state explicitly. Public caller-supplied generations permit pure use but are not observed evidence; the running agent has no caller. The proposed contract is ready for scoped GLM implementation, then independent acceptance review. No accepted code, native input, storage or migration changed in this step.

## Readiness evidence ledger accepted, 2026-11-17

Independent Opus review found no blockers in checkpoint10ca995 and accepts ADR0016 as a standalone software component. It verified both projections over all 78125 vectors, anchor dependencies and ABA invalidation, consumed check identity, rejected-call immutability, cross-fact expiry and monotonic time, exhaustion, redaction and the absence of production confirmation construction. Its scratch probes confirmed opaque PeerLink and absence of public Clone/met paths. Agent behavior remains unchanged.

Root added two regressions for successful completion expiring unrelated evidence without evaluation and rejected future-dated completions preserving both high-water time and unrelated confirmations. The met compile-fail doctest now names E0599 and has an explicit passing Expiry control; the crate example handles its Result. All 25 unit tests and three doctests pass on Windows and native WSL Linux, with strict all-target host clippy and Apple Silicon cross-clippy. The pre-correction full Windows/Linux rebuild scripts also passed, including route/coordinator regression and explicit readiness doctests. A repeated Linux run explicitly reported exit zero after the earlier redirected wrapper returned an ambiguous status despite a success log.

Review bounds retained: several older rejection rows omit their own clone comparison; sweeps against non-dependent tickets and non-confirmed states are supported by source review and reviewer scratch probes, without dedicated retained unit tests. PeerLink remains opaque and no external caller can confirm any fact. Native capture, production readiness sources, agent wiring, mutating commands, recovery and input authority remain unimplemented or disabled as documented.

## Readiness evidence ledger delivered under review, 2026-11-17

GLM delivered kvm-agent-readiness with the seven-fact ledger, anchor/check binding, eager invalidation, required finite expiries, monotonic time high-water mark and conservative projections to the existing model/API types. The only delivered changes are the new crate and one lockfile package node with two path dependencies. No running agent depends on the ledger, and the met-outcome constructor remains unit-test-only. There is no production source of confirmed readiness or input destination.

Root added the package to both rebuild scripts and an explicit readiness doctest run so the public fabrication guard is checked. Independent full Windows and native WSL Linux script runs are in progress; separate Opus review is active. The delivery reports 23 unit tests and three doctests, including exhaustive projection coverage of 78125 state vectors. Root relies on actual platform runs rather than the delivery's inconsistent dependent-crate test counts. Source inspection verifies validation precedes mutations, successful completion expires every entry, and config changes invalidate permission evidence as specified.

This is an unaccepted checkpoint until review resolves invalidation, rejected-call immutability, expiry, redaction and public construction boundaries. No native input, GUI, screenshot capture, command support or authority reporting is enabled.

## Readiness evidence implementation contract, 2026-11-17

Opus delivered ADR0016 to resolve K6 by mapping seven independently owned facts to the model's four readiness fields and the API's six. Coordinator review added config-dependent permission invalidation, clarified that equivalent readiness values never imply an active lifecycle or open route, and specified one ledger per instance epoch plus atomic rejection/time-sweep behavior. Confirmed outcomes are constructible only by unit-test fixtures; no production source is authorized.

The proposed kvm-agent-readiness crate is a pure bounded ledger with anchors, single-use check tickets, expiry and eager invalidation. A changed anchor cannot revive old evidence when its value returns. No agent or coordinator wiring is included, input destination remains independent, and existing agent mutations stay unsupported. The contract remains Proposed pending implementation and independent review. No source behavior or native activation changed here.

## Coordinator close-evidence adoption accepted, 2026-11-17

Independent Opus review found no blockers in checkpoint748350d and accepts ADR0015 within software simulation. It verified fresh route binding, retention, post-teardown report inspection, independent latch propagation, missing-report poison/latch, no-route cancellation and all failure exclusions. Its 43 tests, formatting and strict clippy pass; root's prior full Windows/Linux scripts and Apple cross-clippy provide the broader platform evidence.

Coordinator tightened non-blocking findings: C33 pins the deterministic PreconditionHeld result; C34 compares the stale id against its original value; C31 checks redaction while Sharing rather than relying on an empty-slot substring; C41 asserts the lifecycle is unlatched before report-sourced latching. The exhaustion-path comment now names the confirmed factory-failure helper. A defensive poison/latch guard again rejects unexpected pre/post teardown state pairs. All 43 tests and strict host clippy pass on Windows and native WSL Linux after these changes, along with Linux's 14 unchanged agent tests and Apple cross-clippy.

The accepted outcome now distinguishes a safety latch from failed cleanup: a confirmed clean emergency/fault close ends SafetyLatched with cleanup_failed false. No state gains recovery, native readiness, authority or a production factory. Random sequences still use the healthy factory; new flawed factories are covered by deterministic cases. Gate contention and impossible unchanged-id success retain their documented code-review bounds. Native capture and sharing remain disabled.

## Coordinator close-report adoption delivered under review, 2026-11-17

GLM delivered ADR0015 only in coordinator lib.rs, status.rs and tests, with a new evidence test module. No manifest, lockfile, route/model/agent or runtime integration changed. The binding compares route identity before/after activation and is retained across the slot transitions. Teardown reads the exact report before dropping the session, propagates safety facts independently, and fails closed with poison and a latch for missing/mismatched bound evidence. No-route cancellation retains its prior confirmed teardown behavior.

The suite now contains 43 tests, including revised clean fault-close outcomes and 12 added evidence cases. Independent full Windows and native WSL Linux scripts pass: all 43 coordinator tests, 71 route tests, allocation integration/default doctest checks and strict clippy. Windows also passes the 20 fake-effect/record injection tests and Apple Silicon cross-clippy. Root verified the agent dependency tree still contains neither route nor coordinator. A separate Opus acceptance review is active; delivery is not acceptance. The proposed amendment does not enable native input, agent commands, production factories, authority reporting or recovery from a latch.

Recorded delivery bounds: the reused-session pre-open case can retire PreconditionHeld before gate open; exhaustion still combines isolated allocator and common helper coverage; actual GateContended and impossible Ok-with-unchanged-id outcomes lack deterministic runtime probes. Review must assess these bounds and the exact route/lifecycle binding.

## Coordinator close-report adoption contract, 2026-11-17

Opus delivered ADR0015 against the accepted coordinator and close-report APIs. Coordinator review approved the implementation contract, adding explicit lifecycle latching when a bound route's report is missing or mismatched. Binding compares route_id before and after activation; an unchanged previous id cannot confirm a new attempt. Read the report after teardown and latch independently before reporting cleanup completion. Confirmed fault cleanup then reaches SafetyLatched, not a false cleanup failure, while remaining permanently gated.

No-route cancellation and confirmed factory teardown retain their current results. Rollback, missing/mismatched bound evidence, unacknowledged cleanup, failed drain/shutdown and poisoned state remain unconfirmed. Pre-open observation-loss retirement remains conservative, status does not gain authority or destination claims, and late fault-sampling limits remain documented. ADR0015 is Proposed until implementation and independent review; these documentation edits change no runtime behavior. GLM's next scope is only coordinator source/tests, with no manifest, lockfile, route/model/agent changes.

## Durable keyboard close evidence accepted, 2026-11-17

Independent Opus review found no blockers in checkpoint7f65d92 and accepts ADR0014 as an additive software report. It confirmed unchanged session behavior, independent sticky facts, route freshness, rollback exclusion, final Unacknowledged evidence, actual shutdown facts and the exact confirmation predicate. Its scratch-target tests, formatting and strict clippy pass. Root's previously recorded full Windows/Linux scripts, coordinator regression and Apple cross-clippy provide the platform checks. The progress documentation observed during review was root-owned.

Coordinator clarified documentation for pre-open activation failures: an unchanged route_id still names the previous route and must not certify the failed attempt. Retirement can be recorded after a settled close while Ready. Timeout/forced retirement can miss a final latch observation, but cannot confirm cleanup. The Clean-with-held contradiction and cleanup-gate refusal lack dedicated end-to-end tests; predicate/recorder coverage and source review are the stated bounds. Host type sizes are labelled GLM-reported measurement, not portable ABI facts.

ADR0013 adoption remains pending a separately reviewed contract and implementation. No cleanup rule, native input, agent capability or authority claim changed in this acceptance step.

## Durable close report delivered under independent review, 2026-11-17

GLM delivered ADR0014 within session.rs, lib.rs re-exports, added sim assertions and a new close_report_tests module. No manifest, lockfile, worker, transport or coordinator changes were delivered. RouteId scopes the latest-route snapshot; independent drain, cleanup, latch, fault, retirement and teardown facts survive retirement and shutdown. New activation invalidates the old report. Unacknowledged cleanup cannot be upgraded by late acknowledgements or counters.

Coordinator source inspection confirms the additive recording paths and unchanged close causes at refactored internal call sites. Independent Windows and native WSL Linux full rebuild scripts pass, including explicit allocation-test coverage, strict host clippy, 31 unchanged coordinator tests and, on Windows, 20 fake-effect/record injection tests plus Apple Silicon cross-clippy. Opus acceptance review remains active. Delivery's test counts are corrected here: the route suite has 71 library tests, ten allocation integration tests and one default compile-fail doctest. The unchanged coordinator suite has 31 tests. No acceptance is inferred from delivery or from passing tests.

Review explicitly covers observation-loss seeding at report creation, actual Stop/join evidence under forced retirement, late acknowledgements, first-write retention and stale-route rejection. ADR0013 continues using its conservative cleanup success rule. No native input, hook, GUI or screenshot capture is activated by this checkpoint.

## Software coordinator review accepted after corrections, 2026-11-17

Independent Opus review conditionally accepts ADR0013 after same-call breach revocation/latching and stronger sequence coverage. Coordinator corrected S2 preparation drift, fenced-drain failure and unexpected close outcomes to use the common breach path. Poisoned close requests also revoke an unexpectedly active preserved session and latch immediately. Poisoned cleanup never reports success. A new forced-drift regression asserts the route is no longer Open before S2 returns and remains gated through pause/failsafe and later teardown.

C28 weights now favor preparation and step operations over permanent latches, with explicit minimums of 300 seeds reaching Sharing and 1000 operations in Sharing. The exact pending drain is checked against both the coordinator and a cloned lifecycle. The C22 assertion now describes its conservative coordinator-side rejection rather than claiming the model returns the same category for an old ticket.

All 31 coordinator tests pass on Windows and native WSL Linux after corrections. Strict all-target clippy passes on both hosts, Apple Silicon cross-clippy passes, and Linux's 14 unchanged agent tests pass. The earlier full-script checkpoint remains scoped to its pre-correction revision; focused checks cover these changes. Acceptance is software simulation only. No production factory, agent wiring, native input, authority or readiness is established.

Recorded review bounds remain: the poisoned breach path preserves a fault-closed session while the lifecycle is already latched, refining I3 as documented in ADR0013; pending drain duplicates still receive the model's rejection; exhaustion is tested at the isolated allocator rather than an injected global counter; late chord covers the mid-close fault class; poisoned servicing can conservatively end by timeout. ADR0014 has not softened cleanup success. Native sharing remains disabled.

## Current software keyboard-route acceptance, 2026-11-17

This checkpoint supersedes earlier pending 0011a acceptance statements below. Independent Opus re-review accepts the callback, worker and owner cores against ADR0011 sections 3-5 and ADR0012 sections 3-5 as software only. It found no remaining acceptance blocker. Exact release construction, cleanup error handling, drain fences, gate wiring, terminal faults and correlated bounded acknowledgements are accepted. The isolated integration-test counting allocator is explicitly accepted as the A32 exception; library source still forbids unsafe code.

Coordinator closed the review's two medium follow-ups. `KeyboardSession::record_observation_loss` latches the hook and refuses reactivation even while Ready. Active routes fault-close, and existing route/cleanup drain fences remain in effect. Two regression tests cover Ready, Active, Draining and Cleaning. A30 now avoids repeated downs for the same key within one cycle, so its press/release accounting does not depend on thread timing; A11 separately covers repeats. The obsolete engine-fault placeholder comment is corrected.

The rebuild scripts now include kvm-keyboard-route, its default compile-fail doctest and an explicit test-support allocation-test/clippy lane. The synthetic re-entry setter stays absent from default builds. Native APIs are not enabled by test-support. The review's small cleanup acknowledgement timing margin remains a conservative retirement risk: a slow healthy cleanup can retire rather than report success. No additional wait budget is implied.

Windows `scripts/check-rebuild.ps1 -MacOS -WindowsInjection` and WSL Linux `scripts/check-rebuild.sh --macos` both pass after these corrections. Each runs 48 keyboard-route library tests, 10 default allocation tests, the absent-setter doctest and 10 explicit test-support allocation tests, along with the other selected rebuild packages, formatting and strict clippy. Windows additionally passes 20 fake-effect/record-construction injection tests and installed Apple Silicon cross-clippy. Linux skips Apple compilation because its toolchain has no Apple target. No native Mac execution is inferred.

Native 0011b remains blocked on the decisions and physical evidence in ADR0011. No hook, application GUI, screenshot capture or native input was run. The full rebuild remains incomplete. The separate publication timing experiment has now received limited acceptance as recorded below; it closes no native readiness gate.

## Software lifecycle/session coordination contract, 2026-11-17

Opus wrote ADR0013 against the actual accepted Lifecycle and KeyboardSession APIs. Coordinator review approved it as an implementation contract after correcting cross-coordinator engine identity allocation, sealing the factory against externally supplied real sinks under a simulation label, preserving absent-session teardown evidence, and correcting the pre-opened gate test outcome. Observation loss also latches when no session exists. Invariant failure revokes admission but preserves drain fences rather than immediately tearing down an active session.

The new kvm-keyboard-coordinator will depend only on the lifecycle model and keyboard-route crate, with a test-only simulated factory. No running crate will depend on it. Staged preparation, cancellation fencing, private completion checks, retired-session handling and fake-driven cleanup are the implementation scope. The agent remains read-only with unknown authority and unsupported mutations. ADR0013 stays Proposed until implementation and independent review pass. Native integration, recovery policy and truthful per-close cleanup reporting remain separate follow-ups.

GLM now owns the new crate implementation. A separate Opus design task addresses durable per-close cleanup evidence, ADR0013 K1; it changes no accepted code or coordinator contract. Coordinator closed the small K3 disclosure finding by replacing derived Debug for Ticket, DrainTicket and Lifecycle with fixed redacted output. Effect Debug also inherits ticket redaction. No lifecycle decisions or identities changed.

The redaction correction passes 15 lifecycle and 14 unchanged agent tests on both Windows and native WSL Linux, strict all-target model clippy on each host and Apple Silicon cross-clippy. Exact output assertions cover ticket, drain ticket, nested effects and lifecycle states. These checks activate no keyboard session or native input.

## Software keyboard coordinator delivered under review, 2026-11-17

GLM delivered kvm-keyboard-coordinator within the new-crate scope and one additive lockfile node. The factory is sealed with only test implementations. Staged assembly/activation, cancelled preparation, exact private completion checks, fresh engine identities, stepwise drain, retired-session refusal and redacted simulation status are implemented. No running agent depends on it and no native binding is present in its normal graph.

Coordinator independently passed all 30 tests on Windows and native WSL Linux, including the 1000-seed sequence test, strict all-target clippy on each host and Apple Silicon cross-clippy. The 14 unchanged agent tests also pass on Linux. Delivery adds a separate preserved session for poisoned invariant states and behaviorally checks otherwise-private lifecycle identities. These deviations remain subjects of the active independent Opus acceptance review; passing tests do not accept them.

Both rebuild scripts now select the new package for tests, formatting and clippy. Full Windows scripts/check-rebuild.ps1 -MacOS -WindowsInjection and native WSL Linux scripts/check-rebuild.sh --macos reruns pass for checkpoint c14314f, including the new coordinator. Apple compilation passes on Windows and is skipped on Linux because no Apple target is installed there. The crate and ADR0013 remain unaccepted until review findings are resolved. ADR0014 implementation is still sequenced after that acceptance. No GUI, screenshot capture, hook or native input was run.

## Durable keyboard cleanup evidence design, 2026-11-17

Opus delivered proposed ADR0014 for ADR0013 K1. The reviewed contract adds an opaque route identity and latest-route Copy report, preserving independent drain, cleanup, latch, fault, retirement and teardown facts. A new activation invalidates the old report; late cleanup acknowledgements never upgrade Unacknowledged. Confirmation means acknowledged sink acceptance and drained reservations plus confirmed shutdown, never delivery or input authority.

Coordinator clarified that teardown evidence records actual Stop/join outcomes rather than deriving them from the returned SessionState. A forced retirement can coexist with confirmed shutdown. The unmeasured memory-size estimate was removed. No source changed or tests ran for this documentation checkpoint. Implementation is deliberately sequenced after ADR0013 acceptance, preserving that active lane's accepted-crate baseline and conservative cleanup rule. Adoption by the coordinator requires a later reviewed amendment. Native integration remains disabled.

## Publication benchmark review evidence, 2026-11-17

Renewed independent Opus review found no blocker in the timing experiment at source blob b4af9b7b6d43240149bb3b6e7d84c5b553156182. Three scratch-target Windows benchmark runs pass all ordered-frame, current-reservation and final-drain assertions. Strict all-target clippy and focused formatting pass. The reviewer verified percentile arithmetic, timed operations, bounded handshakes and recorded source identity. No source logic changed for acceptance.

Coordinator added the review's occupancy and reporting limits to performance-baseline.md. The configured capacity is 128, but the completion handshake limits occupancy to one. The displayed result block is abridged; maxima vary across runs. Receive-ready timing includes wakeup work if the receiver has parked, without proving it has. Acceptance covers only this synthetic benchmark. ADR0011D5 remains open, with no lock-freedom, timing-budget or native acceptance inferred.

## Current superseding checkpoint at eefc899, 2026-11-17

This note governs current status where earlier checkpoints differ. Those checkpoints preserve the evidence and pending work at their recorded revisions. The full rebuild remains incomplete, and software checks and source inspection close no physical acceptance gate.

Opus delivered the UI redesign in `3651210`, changing only `AgentUtility.tsx`, `agent.css` and `AgentUtility.test.tsx`. Root passed TypeScript checking, all 122 frontend tests and the production build. Native Windows observation confirmed the connected redesigned view, unknown input authority, readiness at 0 of 6 and disabled controls. The view fit the native window without scrolling. Earlier statements that the UI had never been observed are historical, superseded only by the connected baseline and redesigned render evidence. Unavailable-state behavior, recovery and tray reopening remain unverified. Refresh after stopping the agent was not executed.

The user reported a yellow monitor border, likely the Windows capture-tool indicator. Root stopped screenshot inspection, reset the Node capture kernel and stopped its owned Vite, utility and agent processes. Screenshot inspection and native GUI tools remain stopped. This documentation update resumes neither. No KVM capture or sharing was enabled by the UI validation.

Benchmark commit `4c392ec` accepts the Opus-reviewed corrections. Documentation commit `7a401f2` preserves the original `eb40c9b` dirty-run identity and measurement scope. This does not close a physical gate or accept numerical release budgets.

Commit `eefc899` adds `docs/adr/0006-layout-and-edge-handoff.md`. GLM task `58e43242` owns the new `kvm-layout` implementation. Delivery and acceptance are still pending, and mandatory coordinator-owned Opus review must follow delivery. The ADR defines the implementation contract; it is not implementation or runtime proof.

Windows is available now. Mac physical validation waits for later availability; earlier native Mac software evidence remains scoped to its recorded source. The separate identity-storage delegation remains cancelled and has not resumed. Native capture/injection, authenticated two-host sharing, installed lifecycle and physical performance/release acceptance remain open. This update uses read-only git inspection and supplied evidence, with no new tests, builds, app launches or GUI validation.

## Current acceptance checkpoint, 2026-11-17

The benchmark review and its corrections are complete. Commit `4c392ec` accepts the bounded input microbenchmark implementation after coordinator-owned Opus review. The corrected optimized run and strict all-target clippy passed. Best-case occupancy and head-stage-only engine scope are labelled, short fault batches carry a timer-quantization caveat, and the wraparound assertion uses the total warmup-plus-sample count. The measurements documented below retain their original `eb40c9b` dirty-run identity; no physical gate or numerical release budget is accepted. The development utility remains accepted at `eb40c9b` with live desktop validation outstanding. Windows is available now; Mac physical validation waits for later availability.

## Pre-review checkpoint at eb40c9b, 2026-11-17

This checkpoint supersedes earlier cancelled or pending-clarification status for UI integration and queue benchmarking only. The user explicitly resumed both lanes. Windows is available now; Mac access is planned later for physical validation. Earlier native Mac software tests and process smoke remain valid historical evidence for their recorded revisions. They do not establish current Mac availability or access to two physical hosts.

Git inspection for this update found branch `overhaul/widget-app-planning` and HEAD `eb40c9bc5c4faa4d61090060aecd815ba6a7fd11`. Before these documentation edits, only `crates/kvm-input-engine/Cargo.toml` was modified and `crates/kvm-input-engine/benches/` was untracked. The benchmark source is `benches/input_path.rs`; these benchmark changes remain unaccepted. Commit `207c911` accepted the standalone input engine; `eb40c9b` accepts the Opus development-only read-only utility-agent UI.

| Lane | Current status and scope | Remaining evidence |
| --- | --- | --- |
| Read-only agent UI integration | Accepted in `eb40c9b` as an opt-in development integration. Root independently passed TypeScript checking, 122 frontend tests, production build, 33 Tauri library tests and strict all-target Tauri clippy on Windows. | No browser, native GUI launch, live Tauri window roundtrip or Mac UI compilation/execution validation. Tray state, single instance and installed lifecycle remain unfinished. |
| Bounded queue microbenchmark | GLM delivery changes only the benchmark source and manifest. Root independently ran the locked offline input-path benchmark, 38 focused tests and strict all-target clippy successfully. | Coordinator-owned Opus review `62489094` is pending; delivery and successful checks do not accept the benchmark. |
| Bounded input admission | Accepted in `207c911`; focused tests pass 38 cases each on Windows and Linux. | No native Mac input-engine execution, running-agent integration or physical/performance certification. |
| Native identity storage | Separate delegation remains cancelled. Only `docs/adr/0005-native-identity-storage.md` defines the contract. | No identity-storage implementation or native credential access is delivered. The user's resumption does not include this lane. |

The root benchmark evidence is ignored local storage at `target/performance/input-path-65688360949d4d01871cbe3ea43018f6/{metadata.json,raw.txt}`. Metadata records the full HEAD above, dirty state and collection time `2026-11-17T09:24:44.419Z`. Exact identity, commands, operation units and unchanged raw summary are recorded in `performance-baseline.md`. Each scenario uses three warmup batches and 30 measured whole batches. Pair operations count both calls as one operation. The 512-operation fault batches have typical durations of only 7-10 QPC ticks and are coarse measurements. This is one unpinned Windows run, with no accepted numerical budgets, per-event tail evidence or speedup conclusion. Historical GLM-reported results are separate evidence and are not replaced by the root run.

Recorded coordinator checks for the accepted input-engine source remain `scripts/check-rebuild.ps1 -MacOS` with 147 Windows tests, focused formatting, strict host clippy and Apple Silicon cross-clippy, and `scripts/check-rebuild.sh` with 148 Linux tests, formatting and strict all-target clippy. Apple cross-clippy does not execute native Mac tests. This documentation task read git, artifacts and source and reran no tests, builds or benchmarks.

Windows is available now; Mac physical access is planned later. No physical gate is closed. Native capture/injection, authenticated two-host sharing, installed lifecycle and physical latency, release, resource and energy acceptance remain open.

## Historical checkpoints

The sections below preserve the earlier delivery sequence. Their then-current status, HEAD and dirty-state descriptions are historical; the checkpoint above governs current lane ownership and availability.

## Approval and base

The user approved a ground-up Rust rebuild with selective reuse and performance as a primary requirement. ADR `docs/adr/0003-ground-up-rebuild.md` records the accepted direction and ownership. Acceptance supersedes older proposed/planning status text in the recommendation and strategy documents.

Observed branch: `overhaul/widget-app-planning`. Current inspected HEAD: `b993c2d816b42cae7076545f57195dd59580074a`, which corrects the API bootstrap and safety-command contract. Planning comparison base remains `code-review-remediation` at `9edb5ed`. The earlier checkpoint inspected `5b1688cbc95af3b23b25fbe5dde48236555def35` and recorded only this ledger and `performance-baseline.md` as dirty then. Current git status has modified `Cargo.lock`, Unix IPC source and this ledger, plus untracked API, macOS ACL and agent code. This tracking task edits only this ledger and makes no commits or branch changes.

## Current work lanes

| Lane | Status | Evidence and remaining acceptance |
| --- | --- | --- |
| Sol baseline tooling and progress tracking | Tooling accepted in `7848029`; current lifecycle benchmark integrated in `84b974d` | Earlier collector verification passed seven tests and stdout/file smoke checks. One fresh optimized Cargo benchmark run passed here; exact identity, command and raw batch summary are in `performance-baseline.md`. Tracking edits remain uncommitted. |
| GLM 5.3 Rust foundation | Accepted in `f4ddbf3` after review and coordinator corrections | GLM delivery was conditionally accepted with one `unused_self` lint. Coordinator added the exact allow, redacted debug payloads, corrected the layout doc and added a counting allocator integration test with a positive control. Coordinator reports foundation 17 unit tests plus one integration test and clippy passing. This establishes bounded foundation evidence, not native fast-path acceptance. |
| Opus UI implementation | Development UI accepted in `ef7b213` | Coordinator reports `npm test` with 82 passing tests and `npm run build` passing. No browser or native validation. |
| Lifecycle model | Fixes accepted in `b660e2e`; Opus review `00e5c53c` accepted lifecycle | Fixes follow the Opus high cancellation finding. Current API includes `new(instance: u128)`, `CancelPrepare`, `DrainTicket` and `retry_cleanup`. Coordinator reports 12 tests and clippy passing. |
| GLM new API | Review candidate `214f83f0` complete; corrections `01afd013` active | Frozen GLM API review rejected B1, H1 and H2. HEAD `b993c2d` corrects the contract; implementation remains unaccepted and mandatory Opus delta review remains outstanding. See the dated coordinator checkpoint below. |
| Unix canonical paths and macOS ACLs | Uncommitted; Opus review `45236d86` active | Coordinator Windows/WSL checks passed as recorded below. Native macOS ACL execution and review acceptance remain outstanding. |
| Native agent and hardware performance | Uncommitted library-only idle read-only owner; physical metrics unmeasured | `crates/kvm-agent` is not a running agent or integrated UI. Its API dependency is unaccepted. No capture/injection adapters, installed lifecycle or physical latency, jitter, release, energy or native resource acceptance established by this evidence. |

Coordinator integration addendum: the lifecycle model now has 14 passing tests, including forged future cleanup attempts and retry during an outstanding preparation fence, plus a `waiting_for_preparation` status accessor. New `kvm-agent-ipc` provides bounded, caller-buffer framing only; its five tests cover fragmented reads, exact boundaries, rejected lengths before body reads, partial frames and rejected writes. Both packages pass actual-workspace strict clippy. The framing layer implements no native endpoint or authorization, so the native-agent gate stays open. These checks extend the earlier checkpoint; they do not retroactively change the recorded benchmark build identity.

Held-control implementation delivery, 2026-11-17: `crates/kvm-foundation/src/held.rs` and minimal `src/lib.rs` exports are delivered in the working tree, awaiting coordinator verification. No acceptance, commit or branch change is claimed. Accepted foundation remains `f4ddbf3`; lifecycle evidence remains 14 tests and IPC framing `453912b` remains five tests. Native transport and capture remain pending.

`HeldSet<T: Copy + Eq, N>` stores device-specific keys/buttons inline without allocation, unsafe code or synchronization. Duplicate presses consume no slot, full insertion preserves existing work, and cleanup freezes press/release mutation. Peek retains work until the owner confirms the exact current token and control. Finish requires an empty ledger. Debug output redacts controls and tokens. The owner must supply fresh tokens across owner/session cleanup generations. Confirmation records the owner's acknowledgement of exact work, not polling, queue admission, native delivery or transport proof. Motion and scroll have no ledger representation.

Actual-workspace checks passed for this delivery:

```text
cargo fmt --all -- --check
cargo test --locked --offline -p kvm-foundation
cargo clippy --locked --offline -p kvm-foundation --all-targets -- -D warnings
```

Tests passed: 23 foundation unit tests, including the six new tests below, one existing queue allocator integration test, and zero doc tests. The existing allocator test covers the queue only; held storage's allocation-free implementation follows directly from its inline array operations.

```text
held::tests::full_duplicate_and_release_are_lossless
held::tests::distinct_devices_and_control_families_have_distinct_slots
held::tests::zero_capacity_can_complete_empty_cleanup
held::tests::cleanup_freezes_mutations_and_failed_send_retains_head
held::tests::stale_acknowledgements_cannot_change_a_new_cleanup
held::tests::debug_redacts_controls_devices_and_opaque_tokens
```

## Phase gates

## Native and held-state integration checkpoint

- `08dac0e`: Sol's bounded held-input ledger accepted after coordinator source review, 23 foundation unit tests plus the allocation integration test, and strict workspace clippy. The ledger itself has six tests covering sealed cleanup, retained pending releases and stale acknowledgements. Native delivery is not established by ledger acknowledgement.
- `d850edf`: Opus native utility preview shell accepted as development-only groundwork. Coordinator reran six Tauri preview tests, all 85 frontend tests and the production build. Runtime flag selects a shell owning no legacy setup/discovery/capture. Native desktop behavior has not been launched/observed and macOS paths have not been compiled. Single-instance and real tray anchoring remain absent.
- `dcd1466`: Windows user-scoped named-pipe listener prototype. Seven IPC tests and strict clippy pass, including actual same-user Windows roundtrip, occupied-name rejection and sequential client rotation. A protected DACL is constructed for the process user and SYSTEM, remote clients are rejected, and listener admission is bounded. Opus native/security review is pending. Installed-agent identity, cross-user authorization tests, cross-session policy, Unix/macOS endpoint implementation and agent-command integration remain incomplete.

These are intermediate implementations, not physical input-path or release acceptance. The serialized API is still in its GLM implementation lane and requires Opus review before acceptance.

## Phase gates continued

| Phase | Actual state | Outstanding evidence |
| --- | --- | --- |
| 0. Baseline, architecture and experience | In progress. Accepted ADR, contracts and metadata tooling exist. | Physical legacy baseline, named machines/support matrix, numeric budgets, complete architecture/reuse register, visual variant approval and installed shell/permission/signing spike. |
| 1. Rust foundation and fast path | Bounded foundation accepted after review; native fast path incomplete. | Native adapters, authenticated two-host slice, both-direction ordered-state/emergency-release and measured budgets. Allocation test evidence covers the tested queue operations only. |
| 2. Agent and control plane | Reviewed pure lifecycle model accepted; API corrections active after rejected review. Uncommitted library-only idle owner exists; no running agent or UI integration. | Corrected API acceptance after mandatory Opus delta review, runtime status, authority, identity/enrollment, topology/configuration, confirmed native outcomes and contention evidence. |
| 3. Tray shell and daily UI | Development UI accepted; native shell incomplete. | Browser validation, reviewed design, native tray/single instance/supervision, accessible setup/settings, 100 open/dismiss cycles, DPI and visible/hidden resource gates. |
| 4. Security and migration | Pending. | Enrollment review, endpoint authorization, transactional settings, credential migration/rollback and release diagnostics validation. |
| 5. Lifecycle and physical acceptance | Pending; physical metrics unmeasured. | Both receiving OSes, 100 combined lifecycle/fault transitions each, no stuck input/duplicate owner, 24-hour soak and full performance matrix. |
| 6. Installed release and cutover | Pending. | Approved packages/signing, clean install/upgrade/interruption/uninstall/rollback and exclusive capture cutover after prior gates. |

## Verification and sources

Git inspection confirmed the branch, full HEAD, two dirty documentation paths and commit sequence through `5b1688c`. This lane read the current benchmark source and ran exactly once:

```text
cargo bench --locked --offline -p kvm-agent-model --bench lifecycle
```

The actual workspace optimized bench passed all batch state/effect assertions. It uses 100 warmup batches, 1,000 measured samples and 128 calls per sample. Output reports whole-batch min/median/p95, not individual-event latency. No benchmark or core code was changed here.

The coordinator supplied the acceptance/review evidence above and these successful actual-workspace checks. This tracking task did not rerun them:

```text
cargo test --locked --offline -p kvm-agent-model -p kvm-foundation
cargo clippy --locked --offline -p kvm-agent-model -p kvm-foundation --all-targets -- -D warnings
```

Reported test counts are 12 lifecycle tests, 17 foundation unit tests and one allocator integration test. UI test/build evidence and review/task identifiers are coordinator-supplied, not independent browser/native validation by this lane.

## Superseded lifecycle benchmark history

The previous bounded delivery inspected `f9f30b1d70a942646baae7e2ca4991829c01164e`. It added a benchmark and manifest entry while UI/foundation work was concurrent. Cargo bench/test/clippy then failed before compilation because the foundation manifest had no target. Direct rustc fallback passed eight lifecycle tests and benchmark assertions. Those blockers and counts are historical and superseded by the integrated Cargo evidence above.

That version used 2,000 warmup calls and 10,000 individually timed samples per operation. All ten operations reported 0/0/100 ns min/median/p95. The baseline retains the exact historical commands and table, labelled superseded. These timer-floor results apply only to the old build and provide no evidence of zero-cost calls. `84b974d` adapted the benchmark to the fenced lifecycle API and clock-resolvable batches. No performance comparison or hardware conclusion follows from these different methods.

Earlier collector verification passed seven tests covering arguments, missing tools, explicit toolchain selection, unmeasured fields, output protection, non-overwrite behavior, symlinked parent protection and CLI behavior without native tools on PATH. Collector smoke checks parsed stdout and a new ignored JSON file and confirmed overwrite rejection. Coordinator reran the seven tests before `7848029` acceptance. This remains historical tooling evidence.

Future updates must attach integrated SHA and actual review/check evidence. Delegation, fixtures and software microbenchmarks do not close native or physical phase gates.

## Windows IPC peer checks delivery, 2026-11-17

Bounded implementation delivered against inspected HEAD `ff80d16c4a3d5cbcb9fa24b4388787ab4a202b53`. Only `crates/kvm-agent-ipc/src/windows.rs`, its Windows dependency features and this ledger changed. No commits or branches were created. The independent GLM API lane remains in progress and was not edited.

Client and server query the named-pipe peer PID, open the process with limited query access, query its token user SID and Windows session, and require both to match the current process. Unknown PID, native query errors and mismatches fail closed. SYSTEM has no peer-validation exception for this per-user agent, although the existing creation DACL still includes SYSTEM. Owned process/token handles and LocalAlloc buffers have narrow RAII lifetimes and explicit unsafe safety comments. The first token-size query now requires ERROR_INSUFFICIENT_BUFFER and preserves other native errors.

Both sides use one deterministic endpoint-name helper containing account SID, Windows session ID and validated channel. The async client connector accepts a caller timeout, retries only ERROR_FILE_NOT_FOUND and ERROR_PIPE_BUSY, retains Tokio's default identification SQOS, and validates the server immediately after opening, before returning the stream. It sends no messages. Its deadline bounds retry waits and checks expiration around native calls; synchronous Windows identity/open calls cannot be preempted by the async timer. Server rejection disconnects the client and retains terminal poison behavior. Cancellation and existing connection admission/rotation behavior remain covered.

Actual native Windows validation passed 12 tests, strict all-target clippy, and the macOS cfg/type check below. The initial shared-workspace command `cargo test --locked --offline -p kvm-agent-ipc --all-targets` stopped before compilation because Cargo required a lockfile update with the concurrent untracked API member present. To preserve ownership and leave the shared lockfile untouched, validation copied the exact IPC crate, root workspace manifest/lints and starting lockfile to `C:\Users\jordr\AppData\Local\Temp\kvm-ipc-validation-66c31927a0394efe971f1cb602f5d184`. Its initial `cargo test --offline --manifest-path <copy>/Cargo.toml -p kvm-agent-ipc --all-targets` resolved that copy's lockfile and passed. Strict clippy initially found three numeric cast warnings; these were fixed before the final successful commands:

```powershell
cargo fmt -p kvm-agent-ipc
cargo test --locked --offline --manifest-path C:\Users\jordr\AppData\Local\Temp\kvm-ipc-validation-66c31927a0394efe971f1cb602f5d184/Cargo.toml -p kvm-agent-ipc --all-targets
cargo clippy --locked --offline --manifest-path C:\Users\jordr\AppData\Local\Temp\kvm-ipc-validation-66c31927a0394efe971f1cb602f5d184/Cargo.toml -p kvm-agent-ipc --all-targets -- -D warnings
cargo check --locked --offline --manifest-path C:\Users\jordr\AppData\Local\Temp\kvm-ipc-validation-66c31927a0394efe971f1cb602f5d184/Cargo.toml -p kvm-agent-ipc --target aarch64-apple-darwin --tests
```

Tests include real current-user/current-session client/server bidirectional frame exchange, collision rejection, missing/busy connector timeout and delayed availability, identity query error propagation, zero PID rejection, mismatched SID/session helpers, endpoint session separation, and native server-rejection disconnect/poison behavior using an intentionally mismatched expected session. Those mismatch cases do not establish second-user, other-session process or LowIL coverage. No users were created, privileges changed or capture launched. The macOS check compiled types/tests only; it did not run on macOS.

Review and integrated workspace rerun remain coordinator work. Signed application identity and exclusion of malicious same-user/same-session processes are not provided. Read-back owner/ACL/label checks, second-user/LowIL and remote adversarial tests, approved integrity/logon policy, protocol authorization/deadlines, installed agent lifecycle and all native capture/injection and physical performance acceptance remain open. No agent command, send success or native input delivery is claimed by this endpoint work.

## Rebuild check scripts checkpoint, 2026-11-17

This checkpoint supersedes the earlier pending delivery/review wording for code now accepted in `08dac0e`, `6ccda8d` and `19f54d8`. Earlier Sol ledger entries and benchmark identities above remain historical evidence. `6ccda8d` contains Windows client/server SID and session validation and endpoint namespacing. `19f54d8` contains the validated Unix client connector. The protected Unix directory and same-UID checks establish a user boundary, not signed application identity. Windows SID/session matching likewise does not exclude malicious processes in the same user/session.

New bounded tooling is delivered in `scripts/check-rebuild.ps1` and `scripts/check-rebuild.sh`. It needs existing Cargo/rustup, rustfmt and clippy, with no script dependencies. Default checks select only `kvm-foundation`, `kvm-agent-model` and `kvm-agent-ipc`: package-focused format checking, locked offline library/integration tests and strict all-target clippy. Tests deliberately omit custom benchmark targets. The scripts stop at the first failing command and reject unknown options. Rustup automatic installation is disabled for their duration. Missing tools/components or unavailable locked offline dependencies fail without installation.

Run from any directory, including paths with spaces:

```powershell
& 'C:\dev\oss-software-kvm\scripts\check-rebuild.ps1'
& 'C:\dev\oss-software-kvm\scripts\check-rebuild.ps1' -MacOS
```

```sh
sh /path/to/oss-software-kvm/scripts/check-rebuild.sh
sh /path/to/oss-software-kvm/scripts/check-rebuild.sh --macos
```

`-MacOS` / `--macos` runs strict all-target clippy for each installed Apple target, or reports an explicit skip. It never installs targets or executes macOS code. `-Panel` / `--panel` explicitly selects existing frontend test/build commands and requires prepared npm dependencies. `-Tauri` / `--tauri` independently selects fmt, locked offline library/integration tests and strict all-target clippy for `apps/control-panel/src-tauri/Cargo.toml`, which is outside the root workspace. Neither optional panel lane was run in this increment. No command launches capture, an application, a server or benchmarks, or changes configuration.

Actual root-workspace script verification in this increment:

- Windows `powershell -NoProfile -File scripts/check-rebuild.ps1 -MacOS` passed focused fmt, IPC 12, model 14, foundation 23 unit tests and one allocator integration test, strict host all-target clippy and strict Apple Silicon all-target cross-clippy. Cargo emitted a nonfatal incremental-cache access-denied note during test compilation; the checks completed successfully.
- Ubuntu WSL `sh /mnt/c/dev/oss-software-kvm/scripts/check-rebuild.sh --macos` passed focused fmt, IPC 9, model 14, foundation 23 unit tests and one allocator integration test, and strict Linux all-target clippy. This is a newly observed Linux clippy pass, independent of the rerun pending at assignment. No Apple target was installed, so that option reported a skip.
- Windows help and unknown-option rejection and POSIX unknown-option rejection were exercised. POSIX syntax and help were checked separately. Core checks resolve the repository from the script location, not the caller's directory.

WSL used only existing isolated `CARGO_HOME=target/wsl-tools/cargo`, `RUSTUP_HOME=target/wsl-tools/rustup` and `CARGO_TARGET_DIR=target/wsl-check`, with absolute `/mnt/c/dev/oss-software-kvm/` prefixes and its Cargo bin directory on PATH. Bootstrap/check helpers and toolchains under ignored `target` are local validation artifacts, not shipped tooling. Windows Rust 1.97.1 and Linux Rust 1.100.0 differ. These correctness checks are not controlled same-toolchain performance comparisons, and no benchmarks were run.

At that script checkpoint, GLM API task `214f83f0` was recorded as in progress and unaccepted, with Opus review required. That status is historical: the review candidate is now complete and corrections are underway, as recorded below. Its untracked crate and possible shared uncommitted `Cargo.lock` entry were not edited or staged by that lane. No commits, branches, manifests, lockfiles, application code or UI were changed by that increment.

Remaining gates include macOS execution, agent-command integration, native capture/injection, hardware latency/release/energy/resource measurement, adversarial endpoint policy tests, signed application identity, installed lifecycle and release acceptance. These scripts provide no physical or native input certification. Earlier metadata collector and lifecycle benchmark work remains delivered with its recorded scope and limitations.

## Unix ancestor and Darwin ACL delivery, 2026-11-17

Coordinator acceptance includes `d745128`, the asynchronous Unix bind with lifetime flock and confirmed stale recovery, and `035c768`, the rebuild scripts with actual root Windows and WSL checks passing. This bounded increment was checked at workspace HEAD `a9bf492de4130d7099974a5fd880e0db9ed890b6`. API work still requires Opus review and is not accepted by this delivery.

Only `crates/kvm-agent-ipc/src/unix.rs`, its new `unix/macos_acl.rs` module and this ledger were edited here. The pre-existing modified `Cargo.lock` and untracked API crate were left untouched. No commits, branches, users, system permissions or UI changes were made.

Bind and connect require an absolute directory, reject parent traversal and direct directory symlinks, including trailing-separator spellings, and canonicalize its parent once. They validate canonical ancestors from root before creating or using the runtime directory. Every ancestor must be owned by root or the effective UID; group/other write requires the sticky bit and that same trusted ownership. System ancestor aliases such as `/var` are resolved, then subsequent socket, lock and Drop operations use the canonical absolute path. The immediate directory must be user-owned mode 0700. Existing lifetime lock acquisition, stale-probe await, held-connection admission and cancellation ordering are preserved.

On macOS, the directory, socket and existing stale socket reject every extended ACL entry. The lock ACL is checked through its open file descriptor. Canonical ancestors permit empty or deny-only ACLs and reject every allow or unknown tag, including read-only or inherit-only allow entries. This conservative policy avoids guessing group membership and does not reject normal deny-only system ACLs. It may reject otherwise safe installations with ancestor allow entries. Retrieval failures, unsupported filesystems and unexpected iterator/tag errors fail closed. A non-null empty ACL is accepted by iterating entries, not by testing allocation presence. Darwin's documented iterator exhaustion is `-1/EINVAL`, including FIRST on an empty OS-returned ACL as confirmed in Apple's implementation. Owned ACL allocations are freed through RAII; narrow FFI declarations, constants and safety comments are confined to the macOS module because the current libc dependency lacks these declarations.

Apple primary sources used for the ABI, constants and behavior:

- [Libc sys/acl.h](https://github.com/apple-oss-distributions/Libc/blob/main/include/sys/acl.h)
- [ACL retrieval manual](https://github.com/apple-oss-distributions/Libc/blob/main/posix1e/acl_get.3)
- [ACL entry manual](https://github.com/apple-oss-distributions/Libc/blob/main/posix1e/acl_get_entry.3)
- [Darwin ACL iterator implementation](https://github.com/apple-oss-distributions/Libc/blob/main/posix1e/acl_entry.c)

Actual final root-workspace validation passed:

- `powershell -NoProfile -File scripts/check-rebuild.ps1 -MacOS`: focused format checks, Windows IPC 12 tests, model 14 tests, foundation 23 unit tests and one allocation integration test, strict host clippy and strict aarch64-apple-darwin all-target cross-clippy. Cargo again emitted a nonfatal Windows incremental-cache access-denied note.
- WSL `/bin/sh target/wsl-tools/check-runner.sh`: the root POSIX rebuild script passed focused format checks, Linux IPC 15 tests, model 14 tests, foundation 23 unit tests and one allocation integration test, and strict Linux all-target clippy. It used existing isolated CARGO_HOME/RUSTUP_HOME beneath ignored `target/wsl-tools` and CARGO_TARGET_DIR beneath `target/wsl-check`. No Apple target was installed in WSL, so its macOS option explicitly skipped.
- `cargo check --locked --offline -p kvm-agent-ipc --target aarch64-apple-darwin --tests` passed on Windows. This compiles the macOS private-fixture test but does not execute it.

Three new Linux-executed tests distinguish nonsticky world-writable ancestor rejection before directory creation, direct directory symlink refusal on bind/connect, and accepted trusted canonical paths with absolute socket cleanup after an ancestor alias is removed. Existing lock collision, stale recovery, replacement-file preservation and cancellation tests still pass. A macOS-gated fixture test removes/adds ACLs only on its own private temporary directory and covers empty, deny-only and allow-entry policy. It has not run on physical macOS. The first Linux clippy run rejected the no-op non-macOS ACL wrapper's Result type; a localized allowance documents its shared fallible macOS contract, and the final complete script passed.

These path and ACL checks are snapshots. They do not pin directory handles or prevent a malicious process with the same UID, or root, from renaming/replacing components between validation and use. Flock coordinates compliant owners only. UID authentication does not establish signed application/code identity. Remaining gates include independent security review, actual macOS ACL execution and adversarial filesystem tests, signed/installed agent identity, API Opus review and command integration, and native input, physical performance and release acceptance.

## Coordinator evidence and next milestone, 2026-11-17

This update preserves the earlier delivery and validation checkpoints above. Current source/git inspection confirms HEAD `b993c2d`, the uncommitted Unix canonical-path/macOS ACL changes, and untracked `crates/kvm-agent-api` and `crates/kvm-agent`. The review outcomes, active task identifiers and rerun results below are supplied coordinator evidence. This documentation task ran no builds or tests and claims no additional acceptance.

The original GLM API task `214f83f0` completed its review candidate. The frozen GLM API review rejected B1 for missing agent instance identity in Hello, H1 for missing explicit protocol errors, and H2 for revision-bound Pause/Failsafe. GLM correction task `01afd013` is active. HEAD `b993c2d` corrects the contract, including Hello bootstrap identity, explicit protocol errors and safety commands without revision preconditions. A contract correction does not accept the implementation. Mandatory Opus delta review remains outstanding.

Opus review `45236d86` is active for Sol's uncommitted Unix canonical-path and macOS ACL changes. The coordinator independently reran:

- `scripts/check-rebuild.ps1 -MacOS`: Windows IPC 14, model 14, foundation 23 unit tests and one allocator integration test passed, along with strict host clippy and strict Apple Silicon cross-clippy.
- `target/wsl-tools/check.sh`: Linux IPC 15, model 14, foundation 23 unit tests and one allocator integration test passed, along with strict Linux clippy.

These are later coordinator reruns, distinct from the earlier commands and Windows IPC counts retained above. Cross-clippy does not execute macOS code. Native macOS ACL checks have never been executed.

The new uncommitted `crates/kvm-agent` contains a library-only idle read-only owner. Source inspection shows process-owned lifecycle state and read-only snapshots with unconfirmed prerequisites and unsupported mutation capabilities. It is not a running agent and has no integrated UI. Its dependency on the draft API is not accepted, and this checkpoint claims no agent tests or runtime acceptance.

The next concrete milestone is runtime status after the corrected API passes mandatory Opus delta review. That requires adapting the idle owner to the accepted contract and demonstrating runtime Hello/bootstrap and read-only status before UI integration acceptance. Full rebuild completion, performance acceptance, native input acceptance, macOS execution and installed release acceptance remain open.

### Coordinator process-host draft, 2026-11-17

After Sol's progress refresh, the uncommitted `kvm-agent` crate gained a development `serve` binary. It owns a single-thread Tokio runtime, serves one verified native connection at a time with a two-second total connection budget, handles Ctrl+C, and bounds endpoint recovery attempts. Unix takes an explicit absolute runtime directory; Windows uses the session-scoped control channel. It starts no input capture, injection, discovery or legacy runtime. This is an unaccepted draft, not an observed running agent or UI integration.

Windows `cargo test --offline -p kvm-agent` passed six library tests. Strict all-target host clippy passed. Apple Silicon all-target cross-clippy passed after downloading the already locked signal dependencies, errno and signal-hook-registry. The first offline cross-check failed because those dependencies were not cached. No macOS binary executed. The API is still undergoing GLM correction and mandatory Opus delta review, so the owner and binary remain uncommitted and will need adaptation and renewed checks against the final contract. The earlier library-only description remains historical evidence of the preceding state.

## Opt-in development agent smoke scripts, 2026-11-17

This checkpoint supersedes the earlier statement that the process host has never run. The owner/API draft remains uncommitted and unaccepted. Mandatory Opus final review `466cb308` is pending. No acceptance or native input readiness follows from a development process smoke.

New `scripts/smoke-agent.ps1` and `scripts/smoke-agent.sh` require explicit `-Run` or `--run`. Both accept an optional existing binary path through `-Binary PATH` or `--binary PATH`; defaults are `target/debug/kvm-agent.exe` and `target/debug/kvm-agent`. They do not install, build, launch capture, launch UI, invoke the legacy runtime, change production configuration or change user permissions. Each starts only its own development `serve` child, waits at most ten seconds for that child's redirected readiness marker, checks child liveness before and after each bounded status invocation, and validates two JSON snapshots with the same non-nil instance UUID, idle lifecycle, paused user intent, unknown input destination and unsupported pause/resume/failsafe/quit capabilities. Snapshot capability must be supported. Nonzero status exits, malformed JSON, unexpected state and deadline expiry fail the smoke.

Windows launches hidden processes with redirected output under a unique ignored `target/smoke-agent-*` artifact directory. Its finally block forcibly terminates only its own live serve process and waits at most five seconds. This is process cleanup, not graceful shutdown evidence. Unix uses existing Python 3 for subprocess deadlines and JSON validation. A dedicated mode-0700 temporary directory supplies TMPDIR to both its server and status clients, isolating the default runtime endpoint. Signal handlers and finally cleanup target its own child PID. The success path sends SIGINT and requires exit zero within five seconds. Failure cleanup can forcibly stop that child and explicitly reports that graceful shutdown was not proved. Cleanup validates the created directory identity and ownership, rejects symlinks and unexpected file types, unlinks only named logs/socket/lock artifacts, and removes directories only when empty. It performs no recursive deletion.

Observed in this script increment:

- Windows `powershell -NoProfile -File scripts/smoke-agent.ps1 -Run` passed two queries against the already-built development binary. The successful instance was `7e1a756c-abc9-410b-be8f-e7a4b96611a3`. Own-process forced cleanup completed. Initial script attempts exposed redirected-log sharing and PowerShell process-handle/exit-code retrieval issues; both were corrected before the pass.
- Windows help and unknown-option rejection passed. WSL `sh -n`, help and unknown-option rejection passed for the POSIX script. No WSL agent binary has been built for this increment, so the POSIX process smoke and SIGINT behavior remain unexecuted. No macOS native execution is claimed.

Supplied coordinator evidence, separate from this script execution: an earlier actual Windows process smoke passed two queries after correcting an assertion that used `input_destination.state` instead of `input_destination.destination`. Windows 43 API tests and 10 agent tests plus strict clippy passed. Apple cross-clippy passed before the latest shape-check additions. WSL 43 API and 10 agent tests passed; Rust 1.100 clippy flagged `assert_is_empty` in an API test, and the coordinator has changed that assertion to `assert_eq`. The coordinator is also correcting array/numeric tag shape guards, a fixture's actual escape, duplicate fixtures and owner-policy wording. Those changes need renewed focused checks and the mandatory review. This script task ran no Cargo builds or Rust tests, and the smoke used the existing binary rather than proving it contains those latest source corrections.

Remaining gates include rebuilding and checking the final reviewed owner/API sources, rerunning the Windows smoke on that rebuilt binary, building and running the Unix smoke, final Opus review and acceptance, native macOS execution, UI integration, installed lifecycle, adversarial endpoint policy and native capture/injection plus physical performance/release acceptance. Earlier evidence remains scoped to its recorded source and platform.

## Accepted read-only agent and native Darwin evidence, 2026-11-17

This checkpoint supersedes the preceding pending API/owner review notes. Final Opus review accepted the API shape corrections and owner/client as a read-only prototype. The typed-first JSON-value equality check rejects serde sequence structs and numeric enum tags; removing the guard made the manifest test fail, and restoring it passed. The escaped fixture now contains a literal Unicode escape and its test checks that fact. Shared duplicate-key fixtures cover nested authority and outcome tags. Protocol error correlation presence is explicitly owner policy; decoded mutations use CommandResult, handshake/snapshot failures use Error.

Committed source is `f0a632102168d5f8203f92772f8b7832bb99565f`, pushed to origin/overhaul/widget-app-planning for version-exact Mac validation. It includes the reviewed GLM API, coordinator idle owner/client and development serve/status binary. Coordinator addressed review follow-ups: missing Windows endpoints return NotFound instead of busy timeout; connection setup has a separate 500 ms budget within the two-second query lifetime; successful accepts/rebinds reset recovery failures; malformed pipelining/repeated Hello close-without-reply behavior is documented. Input capture, injection, pairing, sharing and product UI integration remain unavailable.

The standard rebuild scripts now include foundation, model, IPC, API and agent. Coordinator verification against this committed Rust source plus the script/documentation working changes passed:

- Windows `scripts/check-rebuild.ps1 -MacOS`: 105 tests, focused formatting, strict host and Apple Silicon cross-clippy. `cargo build --locked --offline -p kvm-agent` followed by `scripts/smoke-agent.ps1 -Run` passed two matching-instance status queries, with idle/paused, unknown input and all mutations unsupported. Cleanup forcibly stopped only the script's own process; graceful Windows shutdown is unproved.
- Linux WSL `scripts/check-rebuild.sh`: 106 tests, focused formatting and strict all-target clippy. A locked offline agent build and `scripts/smoke-agent.sh --run --binary target/wsl-check/debug/kvm-agent` passed two matching-instance status queries. The owned serve child exited zero after SIGINT. The temporary endpoint and known artifacts were removed through the script's checked non-recursive cleanup. WSL used its existing isolated Cargo/Rustup homes and target directory; no native input was activated.
- Native Apple Silicon Mac, macOS 27.0.1, Rust/Cargo 1.97.1: 107 tests and strict all-target clippy passed with locked offline dependencies. This included `private_fixture_acl_policy` and `status_roundtrip_uses_verified_native_socket`. Source archive SHA-256 was `10a4db911e41b80759ce0ab903dbe992445ab9e2b5f3b102a4c4e08611ec2fd1`; all 413 source artifact files stayed identical. Canonical socket length was 90 bytes. No dependencies downloaded. The original Mac branch, HEAD, status and four dirty files remained byte-identical. No Mac application or serve binary was launched; native process smoke there is still pending.

The linked environment did not support tool-managed worktree isolation. Validation therefore used a Git archive as immutable scratch test input, without .git metadata or switching the Mac checkout. An initially created remote-tracking ref was removed with an expected-SHA guard before a fetch with ref mapping disabled. This changed no working files.

The software status milestone is now accepted within its stated user/session identity boundary. Remaining work includes the real compact UI connection, rebuilt native input and authenticated peer sessions, topology/enrollment/persistence, installed lifecycle and update/release behavior, stronger endpoint policy tests and physical performance acceptance. These test counts are correctness evidence, not latency, energy or memory measurements. No numeric performance budgets or physical-input certification are claimed.

### Native Mac process smoke, 2026-11-17

The exact `b5284d7ef799ad388d311cac185950c574bad9f6` source artifact also passed a locked offline native Mac agent build and `sh scripts/smoke-agent.sh --run --binary ...`. Readiness and two idle/paused snapshots from one instance passed, then the owned process exited zero after SIGINT. No runtime path or ACL failure occurred. The script was invoked through `sh` without changing its execute permission. Original Mac checkout identity and four dirty-file hashes, plus the immutable archive source, remained unchanged. This closes the development read-only process smoke on macOS; installed lifecycle and physical input/performance remain untested.

### Read-only connection boundary regressions, 2026-11-17

Coordinator added four framed-service regression tests for the limits recorded by Opus: EOF before Hello leaves the owner unchanged, repeated Hello closes with Protocol, exactly eight requests complete after client EOF, and a ninth valid request is rejected without changing the owner. The request-limit tests use real bounded duplex framing and an independent outer timeout; they consume each reply in lockstep before sending the next request. Focused `cargo test --locked --offline -p kvm-agent` now passes 14 tests on Windows, and strict all-target clippy passes. No production behavior changed, and these four new tests have not yet executed on macOS.

ADR 0005 defines a fresh native identity-key storage boundary, but its Sol implementation delegation was cancelled before a task started. No credential-store implementation, native credential access or integration is delivered by that contract. The GLM bounded-input admission task remains separate and unaccepted pending delivery and Opus review. Earlier cancelled UI and benchmark assignments remain stopped pending clarification; none of those contracts or pending tasks closes the full rebuild goal.

### Bounded input admission delivery under coordinator review, 2026-11-17

GLM delivered only `crates/kvm-input-engine/**` and the additive seven-line Cargo.lock package node. The crate has one foundation dependency, fixed-capacity inline storage, route epochs, admission/consumption age checks, finite-delta validation, explicit close/discard and terminal fault latching. No running-agent dependency or sharing capability was added.

Coordinator independently ran locked offline focused tests: 36 passed on Windows and 36 on Linux WSL. Strict all-target clippy passed on both hosts and for the installed Apple Silicon target. These are software checks; no new native Mac execution or physical latency evidence was gathered for this crate. The WSL helper is ignored local validation tooling under target/wsl-tools.

The delivery reported its own Opus reviews despite the task's no-subagents instruction. Coordinator acceptance does not rely on those reported verdicts. A new coordinator-owned Opus review is pending for the actual delivered source. Review includes stale epoch isolation, retained release events, zero/one capacity, expiry before dequeue, replacement-engine generation-floor preconditions and owner identity mapping. The engine's u64 instance identity must not be integrated through silent truncation of the agent's UUID. No source or lockfile acceptance commit has been made yet. Benchmark and native callback publication/suppression work remain outside this delivery.

### Bounded input admission accepted after coordinator review, 2026-11-17

Coordinator-owned Opus review conditionally accepted the delivered runtime behavior with one required documentation correction. Coordinator corrected that condition and the three other factual doc comments, added the two missing cases for zero-capacity consumption before admission and enqueue before activation, and compiled non-test crate code with no_std. Focused input-engine tests now pass 38 cases on Windows and Linux; strict all-target clippy passes on both and on the Apple Silicon cross-target.

The standard rebuild scripts now include kvm-input-engine. Expanded Windows checks pass 147 tests, focused formatting, strict host clippy and Apple Silicon cross-clippy. Expanded Linux checks pass 148 tests, formatting and strict all-target clippy. These checks cover the corrected source. Native macOS execution of the input-engine crate is not yet recorded. No benchmark or physical-input claim follows.

Acceptance is for the standalone bounded admission component only. It is not linked into the running agent and does not implement authentication, native suppression, cross-thread publication, held-input delivery or teardown fences. Owners must use fresh nonzero instance identities, preserve a predecessor generation floor on same-identity replacement, and prohibit concurrent engines with the same instance/peer. Agent UUIDs must not be silently truncated into this crate's u64 identity. At this acceptance checkpoint, the cancelled UI, benchmark and identity-storage assignments were stopped pending clarification. The dated superseding checkpoint above records the later resumption of UI integration and queue benchmarking; identity storage remains cancelled.

## Development utility connected to read-only agent, 2026-11-17

Opus delivered --utility-agent mode under apps/control-panel only. It has its own development route/window, registers only agent_status, rejects callers outside utility-agent, and uses the accepted verified native client once per mount/open or manual refresh. Legacy default and fixture-only --utility-preview remain separate. The DTO preserves unknown authority, emits u64 revisions as strings, uses closed error categories and keeps mutations disabled regardless of advertised capabilities. Request sequencing drops stale or unmounted completions; no polling is introduced.

Coordinator reviewed the native command/mode boundary and status projection, then independently reran TypeScript checking, 122 frontend tests, production build, 33 Tauri library tests and strict all-target Tauri clippy. All passed on Windows. This is acceptance as an opt-in development integration, not a production cutover. No browser, native tray/window launch or round-trip through a live Tauri window was performed; placement, opening/focus behavior and real IPC require desktop validation. Mac UI compilation/execution waits for later availability. Tray icon state, single-instance handling and installed lifecycle remain unfinished. GLM benchmark delivery is now recorded in the superseding checkpoint above; coordinator-owned Opus review `62489094` remains pending and the benchmark is unaccepted.

## Windows native utility baseline observed before redesign, 2026-11-17

Coordinator launched only owned Vite, development readonly agent and --utility-agent processes at source7a401f2. Native window inspection confirmed a real agent-connected view, unknown input location, paused intent, idle session, clear safety,0of6 readiness confirmed and disabled Resume/Quit controls with visible reasons. Initial Vite dependency optimization briefly left the page blank before it rendered. This establishes the first live Windows Tauri-window status round trip for the baseline design, not physical input behavior.

The owned agent was then stopped for an unavailable-state check. The attempted Refresh input was rejected by the automation helper because window bounds changed; after reacquiring bounds the state was observed, but no successful Refresh or disconnected-state transition was verified. No tray reopen, native focus return or unavailable/recovery claim follows. All owned development processes were stopped. No capture/injection or legacy runtime started.

The user supplied a screenshot and requested a Linear-inspired redesign. Opus taskc178e808 owns the presentation redesign, retaining the real status/disabled-action behavior. The current baseline visual acceptance is superseded by that request; new appearance and live behavior require validation after delivery.

## Linear-inspired agent utility redesign, 2026-11-17

Opus redesigned only AgentUtility.tsx, agent.css and AgentUtility.test.tsx. The page now uses neutral layered dark surfaces, a quiet readonly label, a connection dot, a restrained primary action, segmented readiness and compact status facts. Status projection, fetching and disabled mutation behavior are unchanged. Coordinator TypeScript checking,122frontendtests and production build passed. Native Windows inspection confirmed the redesigned connected view fits the native window without a scrollbar, with unknown input authority and readiness0of6 preserved.

The user reported a yellow border around the monitor during visual inspection, consistent with Windows capture indication from the inspection tool. Coordinator stopped visual inspection, reset its capture session and stopped only owned Vite/utility/agent validation processes. No KVM capture or sharing was enabled. Refresh-after-agent-stop was not executed, so unavailable/recovery and tray reopening remain unverified. No further screenshots were taken after that report. Mac physical/UI validation remains pending availability.

## Reference workspace CI compilation cleanup, 2026-11-17

Coordinator reproduced the previously reported Windows compilation failure in legacy kvm-macos tests: unsupported_watcher_fails_explicitly referenced MacBackendError without importing it on non-macOS. Added a test-only cfg-gated import. All33legacyMac library tests pass on Windows, and focused strict clippy passes. No native Mac capture or watcher was launched.

A full locked offline Windows workspace all-target check then exposed Unix-only imports and a timeout constant used only by Unix control-service tests. Those declarations are now cfg(unix), preserving test behavior. Windows cargo check --locked --offline --workspace --all-targets and cargo clippy --locked --offline --workspace --all-targets -- -D warnings pass. Two affected non-Unix control-service tests pass. These fixes preserve the legacy reference build; they do not import its orchestration into the replacement.

A legacy kvm-macos Apple test cross-check was attempted but its ring native dependency requires an unavailable C cross-compiler named cc, so that check did not complete. This is distinct from the successful pure-Rust rebuild Apple cross-checks recorded earlier. No new native Mac validation or full workspace test execution is claimed. Pending layout work and native-input boundary review remain separate.

## Recovery and keymap verification, 2026-11-17

After the provider-start failures, the coordinator recovered the unfinished HID keymap and partial layout sources. The partial layout directory had no Cargo manifest and prevented every workspace Cargo invocation. A temporary workspace exclusion preserves that draft while restoring builds. GLM has a new scoped assignment to complete only the layout crate; independent Opus review remains required afterward.

The coordinator corrected keymap lint failures, including modifier accessor receivers, identical match arms and documentation formatting. Windows passed 32 unit tests and two documentation tests. Strict all-target keymap clippy passed on Windows and the installed aarch64-apple-darwin cross-target. Workspace formatting passed. The existing rebuild script with -MacOS also passed its core tests and strict host/Apple cross-clippy. This does not add native Mac execution or physical-input evidence. Coordinator-owned Opus acceptance review of the keymap is running; the draft remains unaccepted and is not connected to the agent.

The session-gate draft and its lockfile node are separate pending work. No capture, injection, sharing or screenshot inspection was started. The overall rebuild remains active and incomplete.

## Session reservation draft verification, 2026-11-17

Coordinator inspected the session-gate draft, corrected one test lint, and added a two-reservation regression. Dropping one guard after close must leave drain false and reopening rejected until the second guard drops. Windows now passes ten tests, focused formatting and strict all-target clippy; strict Apple Silicon cross-clippy passes. No native execution or timing claim follows.

An independent Opus session-gate review request returned "user cancelled". That assignment did not start and has not been retried. Session-gate implementation is retained as an unaccepted draft, with review of the separate atomic state/count interleavings required before integration. The keymap Opus review and GLM layout completion remain separate assignments. Committing these draft sources preserves work and does not mark either component accepted.

## Pure keymap accepted after Opus review, 2026-11-17

Opus independently accepted the mapping implementation subject to three small documentation/test corrections. Coordinator completed them and documented the legacy comparison in reuse-register.md. Alt+PrintScreen/SysRq and Ctrl+Pause/Break special scans explicitly return None in tests. Plain 0x45 remains unmapped so missing E1 inference for Pause fails closed. Unsupported system and extended-keypad usages, including keypad parentheses, are documented along with the non-US 0x32 reverse ambiguity.

Windows 32 unit tests and two doctests, workspace formatting and strict Windows/Apple Silicon cross-clippy passed on the corrected source. The standard rebuild scripts now include kvm-keymap. Acceptance is limited to the pure mapping and physical-side modifier component. Native behavior, functional modifier-role remapping, Mac tables and physical validation remain unfinished. Session gate remains unaccepted and layout completion remains in progress.

## Physical press ownership draft, 2026-11-17

Coordinator committed ADR 0009 and implemented kvm-press-ledger after the GLM implementation call returned "user cancelled". The crate depends only on kvm-keymap, uses no_std and forbids unsafe code. It stores one disposition per Plain/E0/E1 scan byte and five buttons with direct fixed-array indexing. Unsupported HID mappings retain raw scan identity. Repeated downs preserve their first owner, unmatched ups return Local, and remote forwarding requires exact caller-supplied epoch equality. The single callback owner must inspect stored disposition before effects and record a first down only after its disposition is known. This is aggregated scan/button ownership, not per-device suppression.

Eight focused Windows tests, workspace formatting and strict all-target Windows/Apple Silicon cross-clippy pass. The exhaustive slot test gives every scan/button a different epoch before reading/removing entries, detecting indexing collisions. Tests also cover local presses across activation, stale remote epochs, dropped unsupported keys, conflicting repeat proposals, unmatched ups and Debug redaction without requiring epochs to implement Debug.

The research native-input sketch now explicitly defers to the ADRs and corrects its overload pass-through rule for remote releases/repeats. Neither ledger nor session gate is integrated into an agent/native callback. The new Opus ledger review call returned "user cancelled", as did the renewed gate-review call. Both components remain unaccepted pending independent review. Layout implementation remains a separate running assignment. No native input or screenshot inspection was activated.

## Layout delivered and corrected during coordinator validation, 2026-11-17

The original GLM layout assignment delivered the complete crate. Coordinator cancelled the overlapping recovery assignment once that delivery arrived. The crate is buildable and workspace membership is restored, superseding the temporary exclusion in f3f21b4.

Coordinator reproduced the delivered 47 passing tests, then found a half-open boundary bug: a segment ending on the included left/top edge incorrectly handed off. A new regression failed on that source. cross now returns no handoff when the end remains inside the convex source rectangle, after checking finite derived deltas. The existing upper-left corner test had encoded the same incorrect expectation; it now continues beyond the included corner to test a real tie exit. Included left/top endpoints and excluded right/bottom endpoints are checked separately.

Corrected source passes 48 tests, workspace formatting and strict Windows/Apple Silicon cross-clippy. Coordinator-owned Opus layout review is running. Layout remains a standalone unaccepted component, without native placement, DPI, performance or physical acceptance. Gate/press-ledger reviews remain open after their cancelled requests. The press-ledger draft commit is e32ab7, correcting the mistaken hash in the conversational handback.

## Gate race and Linux verification, 2026-11-17

Coordinator added a close/reopen race test that attempts reopening before joining old acquisition workers and retains all successful guards. A successful new epoch must never coexist with a successful old guard. Linux's newer Rust compiler then rejected deprecated fetch_update under strict clippy. Construction now uses a checked SeqCst CAS loop compatible with older toolchains; reservation operations remain unchanged and bounded to one count CAS. A concurrent construction test checks epoch identity uniqueness across sixteen fresh gates.

The gate now passes twelve tests, focused formatting and strict host/Apple cross-clippy on Windows. WSL Linux passed the standard rebuild script with accepted keymap included. It also passed focused layout, press-ledger and gate tests and strict all-target clippy after the deprecation fix. These runs use the existing isolated WSL Rust/Cargo homes and target directory, with locked offline dependencies. No native Mac execution or physical input evidence follows. The combined gate/ledger review request returned "user cancelled"; both remain unaccepted.

## Layout accepted after corner-containment correction, 2026-11-17

Opus found one blocker in the layout: independently rounded exit parameters can reconstruct a tangent slightly below the source origin, producing an arrival outside a destination with zero or positive origin. Coordinator reproduced the exact reported movement and observed y = -9.473903143468004e-15 outside the destination. The regression failed before correction. Tangent fractions now clamp to [0,1] and destination coordinates clamp at both the included minimum and excluded maximum.

The fixed repro and deterministic 24,000-movement sweep near all four corners, with destination origins zero, positive and negative, now assert containment for every arrival. Coordinator also separated duplicate-key validation from overlap checks to honor documented error precedence, corrected rectangle validation-order documentation and described corner ties as comparisons of rounded floating-point parameters. Infinity from axis division is documented without claiming boundary-difference overflow for contained starts.

Corrected layout passes fifty tests on Windows and Linux. Workspace formatting and strict all-target host clippy pass, as does Windows-to-Apple Silicon cross-clippy. The independent review's blocker is resolved and covered; acceptance is for the standalone pure geometry component only. Standard rebuild scripts now include layout. Native inventory, mixed-DPI adapters, physical handoff and performance remain unfinished. Gate and press ledger remain unaccepted pending independent review. No native capture/sharing was activated.

## Review and measurement lanes resumed, 2026-11-17

After refreshing orchestration capabilities, coordinator successfully started a new independent Opus review of the session gate and press ledger together. The earlier cancelled requests delivered no verdict and are not acceptance evidence. Review explicitly covers the updated identity allocator, reopen-before-join race, separate atomic state/count proof and callback disposition API misuse. Neither component is accepted yet.

GLM has a separate scoped assignment to add opt-in host-local batch microbenchmarks for the accepted keymap and layout components. That work must receive coordinator-owned Opus review before acceptance. It will not measure native latency or certify allocation behavior without instrumentation. Native integration remains pending review, and no capture, sharing or screenshot inspection was activated.

The ADR index now includes rebuild records 0003 through 0009 and distinguishes accepted standalone components from proposed/reviewing work. Identity storage remains cancelled. Layout and keymap ADR headers now point to their acceptance commits.

## Session gate and press ledger accepted after Opus corrections, 2026-11-17

Opus independently proved the SeqCst state/count drain interleavings but found one admission blocker: a one-shot count CAS could reject a healthy acquisition solely because a worker dropped a guard concurrently. Coordinator replaced it with the reviewer's wide-counter increment/ceiling-check/rollback strategy. Epoch recheck still follows the increment, and failed acquisitions undo their own count. No reservation retry loop was added. Construction alone retains its checked identity-allocation loop.

All required missing cases now pass. Eight threads perform 40,000 total healthy reservations without allowing Contended; close/reopen tests no longer accept that result from reserve. Tests cover open/zero-count drain rejection, current guards, transient failed acquisition count, unchanged count on failed reserve, an observed live-guard counter during drain, and close-versus-fault winner mode. The ledger adds successful remote down/up forwarding, stale repeated-down suppression, and Local/Dropped policy without an active epoch. Documentation requires preparation-time ledger allocation, reconciliation after missed ups, preservation of the owner's safety latch and gate retirement when close wins a concurrent fault, and no deliberate guard forgetting.

Corrected gate sixteen tests and ledger ten tests pass on Windows and WSL Linux. Focused formatting and strict host/Apple Silicon cross-clippy pass. Linux focused layout/gate/ledger tests and strict all-target clippy pass. The review's blocker and required cases are addressed; coordinator accepts these as standalone groundwork under their explicit owner obligations. No native integration, physical effect, callback timing or teardown completion is certified. Standard rebuild scripts now include both components. The desktop dismissal/placement Opus assignment returned "user cancelled" and did not start; UI remains unchanged. Mapping/layout benchmarks remain a separate active GLM assignment.

## Windows injection library draft, 2026-11-17

Coordinator committed ADR 0010 and implemented standalone kvm-input-windows after the GLM implementation call returned "user cancelled". The crate reuses accepted HID mapping, reservation and button types. It encodes keyboard/button transitions, relative i32 motion and signed native wheel units. All event-bearing Debug is redacted. Default features expose validation only. On Windows the explicit native-injection feature additionally exposes submit, which constructs one tagged INPUT, checks the borrowed reservation immediately before SendInput, and accepts exactly one insertion without retry. It does not prove foreground delivery or diagnose UIPI. The guard remains borrowed through result handling; closure can still race the pre-call check.

Windows default tests pass four cases; feature-enabled tests pass those plus two native record-construction checks. No test calls submit or SendInput. Strict feature-enabled Windows clippy, pure Apple cross-clippy and focused formatting pass. The only lockfile delta is the new package node referencing existing dependencies; windows0.62.2 was already present. No Linux execution of this crate is recorded yet.

The requested Opus review call returned "user cancelled". This is an unaccepted draft with no binary, hooks, UI/agent registration or running native code. Cleanup after closure requires a separate contract and is explicitly outside normal submission. No capture, injection, sharing or screenshot inspection was activated. Mapping/layout benchmark work remains separate.

## Mapping/layout benchmark acceptance and Linux injection encoding, 2026-11-17

Opus reviewed both GLM batch benchmarks and accepted the timing/checksum/statistics method with four corrections. Coordinator corrected runtime-toolchain/source claims, accurately described checksum consumption of results, and black-boxed the full linked-handoff result. Corrected optimized runs passed all semantic assertions; strict all-target clippy and focused formatting passed. Exact source hashes and whole-batch observations are recorded in performance-baseline.md. No native performance or budget claim follows.

Linux passed four pure Windows-injection encoding tests and strict all-target clippy. Its newer Cargo warned that the session-gate dependency was unused in pure builds. Both gate and windows bindings are now target-specific optional dependencies enabled only by native-injection. Feature-enabled Windows tests still pass six cases without submitting input, and strict clippy passes. The injection draft remains unaccepted pending Opus review, and no actual native input was run.

## Windows injection boundary accepted after Opus test corrections, 2026-11-17

Opus independently found no implementation blocker in feature gates, Win32 INPUT construction, unsafe-call argument validity, tag propagation, reservation lifetime or insertion-count handling. It required literal special-key tests and native mouse/record cross-checks. Coordinator added literal keyboard scan/prefix assertions for PrintScreen, keypad multiply, NumLock, divide/Enter distinctions, navigation/keypad, all modifier sides and explicit Pause rejection for both directions. New native record tests compare every button's flags/data against windows-rs constants, relative motion and wheel fields, scan-only keyboard-down, times and feedback tags. None calls submit or SendInput.

Windows passes five default unit tests plus a compile-fail doctest proving the submission API is absent, and nine feature-enabled unit tests that only construct records. Strict feature-enabled Windows clippy and pure Apple cross-clippy pass. Linux passes five pure tests, the absent-API doctest and strict all-target clippy. The coordinator accepts this standalone library within the reviewed contract. There is no capture, agent/UI integration, cleanup API, physical injection validation or latency acceptance. Native submission remains excluded from default builds and was never executed.

## Publication allocation probe, 2026-11-17

Coordinator implemented a standalone std sync_channel allocation probe rather than changing the input-engine queue. Windows and WSL Linux both pass two tests with positive controls on each participating thread. Channel construction allocates twice; the first producer try_send and full/disconnected producer paths allocate zero times in the observed runs. The receiver allocates twice during 128 warmup operations; 10,000 subsequent producer and consumer operations each allocate zero times. Full source, reproduction and narrow interpretation are recorded in performance-baseline.md. This is not a callback-timing or queue-selection acceptance gate.

Opus has an active scoped ADR0011 assignment to resolve callback/worker publication, emergency and missed-release handling, and cleanup after gate closure. The accepted normal injection API intentionally cannot clean up through a stale reservation. Native integration remains incomplete, and no native input or screenshot inspection was activated.

## Injection boundary in standard rebuild checks, 2026-11-17

Both rebuild scripts now include the accepted kvm-input-windows pure build and its compile-fail doctest that proves submit is absent from default builds. PowerShell adds explicit -WindowsInjection for the Windows-only feature-enabled record-construction tests and clippy; it rejects that option on non-Windows hosts. This option runs no actual submission, hooks or application process. Help describes its scope.

Actual Windows scripts/check-rebuild.ps1 -MacOS -WindowsInjection passed core tests, absent-API doctest, strict host clippy, nine feature-enabled record tests, feature clippy and installed Apple Silicon cross-clippy. WSL Linux standard rebuild script passed tests, absent-API doctest and strict host clippy; Apple cross-check was skipped because no Apple target is installed in that WSL toolchain. These checks do not launch capture/injection or establish physical readiness. ADR0011 callback/worker architecture remains a separate active Opus assignment.

## Callback/worker integration contract delivered, 2026-11-17

Opus delivered proposed ADR0011 defining single-writer hook/worker/owner cores, reservation-carrying publication, first-down versus remote-repeat/release failure behavior, raw emergency recognition, injected-event filtering, owner activation acknowledgements, drain and release-only cleanup on a separate gate. Scope0011a is a natively inert software core; scope0011b real hook installation remains blocked by explicit native decisions.

Coordinator corrected three design claims: the allocation probe is committed; passing AltGr's oversized synthetic scan is an unvalidated native asymmetry rather than proven safe; and stress acceptance permits an effect racing closure after its current check while the reservation fences drain. The D3 rebaseline recommendation now refuses native reactivation after observation loss until reviewed policy exists, because ignoring stale Local ledger entries would miss the stated leakage risk.

Coordinator approves only the software-core implementation scope and its 32-case adversarial matrix. No native suppression is accepted, and desktop switching, hook survival, missed-release rebaseline, physical emergency reachability, publication timing, panic/reentrancy and release-only native cleanup remain unresolved. The complete rebuild remains incomplete. This checkpoint launches no native input.

## Input-desktop API review, 2026-11-17

Coordinator checked primary Microsoft documentation for EVENT_SYSTEM_DESKTOPSWITCH, SetWinEventHook/UnhookWinEvent, GetThreadDesktop, GetUserObjectInformationW UOI_IO, OpenInputDesktop and desktop access/lifetime rules. desktop-observation-review.md records supported API behavior, an event-plus-retained-desktop observation candidate and the remaining test matrix. A borrowed GetThreadDesktop handle must not receive the CloseDesktop destructor used for owned OpenInputDesktop handles.

Queued WinEvent delivery and periodic queries cannot prove immediate revocation. Query failure/inactive state must latch observation loss; return to the original desktop cannot automatically resume. No native observer or hook was installed. ADR0011 D2 remains open for implementation review, revocation-gap measurement and physical evidence. Software-core and release-only cleanup design assignments continue separately.

## Release-only cleanup amendment delivered, 2026-11-17

Opus delivered proposed ADR0012. Coordinator approves its scoped implementation: private-field validated KeyRelease, a Windows/feature-gated submit_release, shared keyboard encoding and one native effect helper with fake-effect tests. No dependency, feature or manifest change is required. The API prevents Down representation but cannot distinguish route versus cleanup gate roles; the owner must prove route drain, maintain dedicated cleanup admission, bound attempts/deadlines and preserve exact held-control confirmation.

Coordinator corrected the introductory stale-check wording to permit a closure race after a successful check, clarified that unmapped HID usages cannot construct HidKey, and specified fake normal-route testing through the private helper without calling public submit. All native effects remain forbidden in tests. The default API remains natively inert. Software keyboard-route implementation continues separately; its eventual release wrapper must preserve HeldControl and the validated KeyRelease.

## Reservation-carrying publication allocation regression, 2026-11-17

Coordinator added crates/kvm-session-gate/tests/publication_allocations.rs. It uses the accepted test-only counting allocator pattern with per-thread positive controls. A real Gate reservation travels inside each channel message, stays current through consumer handling and drops on that consumer thread. The producer's measured region includes reserve, Arc-backed guard construction and try_send. The consumer's measured region includes recv_timeout, sequence/current checks and message/guard drop. Scaffolding barriers, preparation, positive controls and assertions are outside the measured regions.

After 128 warmup operations, 10,000 producer and consumer operations each report zero allocation calls through assertions. Every sequence is verified; final in-flight count is zero and closing the gate confirms drain. This test passes on Windows and WSL Linux, with focused formatting, strict host clippy and Apple Silicon cross-clippy passing. It is a steady-state allocation regression for this lockstep capacity-eight schedule, not a timing, arbitrary-contention, lock-freedom or native-callback result. Production gate code is unchanged. No sink or native input is invoked.

The renewed Opus utility dismissal/placement assignment again returned "user cancelled", so utility source remains unchanged. The software keyboard-route core and cleanup-only API implementations remain separate active GLM assignments.

## Release-only cleanup API delivered under review, 2026-11-17

GLM delivered ADR0012 changes only in kvm-input-windows lib.rs/native.rs/tests.rs. KeyRelease has one private validated HidKey field and no transition. Route and release encoding share key_descriptor; both native paths share submit_record and one production SendInput call site. The private effect seam permits stale/no-effect, insertion-count, normal-route regression and drain-fencing tests without calling any public submission function or native effect. release_descriptor is compiled only for tests or the native feature where it has a caller, without relaxing lints.

Coordinator independently passed Windows ten default tests, six doctests, twenty native-feature record/fake-effect tests, focused formatting, strict feature clippy and Apple pure cross-clippy. Linux passed ten default tests, six doctests and strict clippy. No manifest or lockfile change is present. These tests never call submit, submit_release, send or SendInput; signature coercion only verifies the public function type.

Coordinator-owned Opus review of the actual changes is active. The extension remains unaccepted at this checkpoint. Dedicated cleanup-gate identity, post-route-drain sequencing, retries/deadlines and exact HeldControl confirmation remain worker/owner obligations. The software keyboard-route assignment is separate. No native hook/input or screenshot inspection was activated.

## Release-only cleanup library accepted, 2026-11-17

Independent Opus review found no acceptance blocker or missing ADR0012 R1-R14 case in checkpoint31efc0e. It confirmed exact scope, unchanged closed errors/normal route API/default cfg, private validated Up-only KeyRelease, shared keyboard flags, one native effect call site and fake-effect ordering/drain tests. Coordinator added the optional missing coordination notes: never pass cleanup admission to normal submit, confirm held entries only after Ok, and never treat a newly reopened route gate's current reservation as proof of cleanup authority.

Coordinator's prior independent Windows/Linux tests and strict host/Apple checks passed on this implementation. A fresh full Windows cargo check --locked --offline --workspace --all-targets and cargo clippy --locked --offline --workspace --all-targets -- -D warnings also pass. This compiles legacy/reference targets without running their tests or application. Focused format and feature clippy pass after the documentation addition.

Acceptance is limited to the release-only library amendment. Post-route-drain sequencing, dedicated gate use, retry/deadline bounds, held-control confirmation and retirement still require reviewed keyboard-route integration. No physical cleanup, native submission or screenshot inspection was executed. The complete rebuild and native activation remain unfinished.

## Publication timing experiment checkpoint, 2026-11-17

Coordinator added a reservation+try_send timing experiment with two explicitly named consumer schedules. Control handshakes are bounded and outside timing; sequence/currency and final drain are asserted. Windows optimized execution, strict Windows/Apple cross-clippy and focused formatting pass. The independent review call returned "user cancelled". Source identity, observed single-run figures and limits are recorded in performance-baseline.md; this experiment is not accepted and closes no native-publication gate. The consumer-ready scenario is not proof of parking.

The Opus utility lifecycle assignment again returned "user cancelled"; its source remains unchanged. No replacement UI work was performed by another model. The software keyboard-route assignment remains separate. No hook or native input was run.

## Software keyboard-route core delivered under independent review, 2026-11-17

GLM delivered kvm-keyboard-route as a new crate plus one additive lockfile package node. It contains raw/chord policy, hook publication, worker/held cleanup, owner lifecycle and threaded/direct transports with fake sinks. No accepted crate was edited. No Windows bindings, native callback, binary or actual native sink is linked in the normal dependency graph.

Coordinator independently ran 33 simulation tests and three warmed allocation integration tests successfully on Windows and native WSL Linux. This is actual Linux execution, superseding the delivery report's inference that platform independence transfers Windows results. Strict host clippy passed on both; focused formatting and Apple Silicon cross-clippy passed. The normal dependency graph contains only the six workspace component crates. Windows's threaded stress run took substantially longer than Linux's on these different toolchains; these correctness runs are not performance evidence.

Coordinator-owned Opus review is active for the actual lifecycle/interleaving logic and A1-A32 coverage. In particular, the current Release(HidKey) wrapper does not yet implement accepted ADR0012's exact HeldControl preservation, device rejection and validated KeyRelease representation. The delivery predates that integration amendment and must be reconciled before acceptance. Review also covers acknowledgement timeouts, cleanup-gate revocation, conservative held-state tracking, latch/retirement handling and bounded teardown; passing tests alone establish none of those broader claims.

This checkpoint preserves the unaccepted draft. No agent/UI registration, hook installation, native submission, capture or screenshot inspection occurred.

## Worker cleanup review corrections in progress, 2026-11-17

Opus rejected acceptance of checkpoint5952709 for two ADR0012 mismatches and reported owner/transport gaps. Coordinator corrected the worker half: Release preserves HeldControl plus validated KeyRelease, conversion rejects foreign device/buttons/invalid usage/Pause, and confirmation uses the exact preserved control. StaleReservation stops cleanup immediately; UnsupportedKey stops and records EffectUnsupported; only NativeRejected retries. Invalid construction records ReleaseUnrepresentable. Fault signals are recorded before gate revocation, the engine is closed/discarded when faulting, cleanup preserves a terminal fault, and activation refuses non-Idle/faulted/held/stale admission.

Six new worker-contract tests pass on Windows and native WSL Linux. They assert exact conversion, cleanup-gate in-flight identity, no normal sink submissions during cleanup, stop-on-stale/unsupported, unchanged later held heads after three native rejections, exact-head confirmation on retry success and terminal fault preservation. Strict Windows/Linux clippy, Apple cross-clippy and focused formatting pass for this checkpoint. The older A14 simulation still assumes reactivation directly from Closing without a cleanup pass; that case now fails the strengthened contract and is assigned for correction with the owner tests. No full-suite pass is claimed after these edits.

GLM has a scoped owner/transport repair task covering cleanup-ack timeout revocation/drain, cleanup wait budgets, Active latch observation, Arc identity checks, correlated bounded acknowledgements, teardown reasons, hook latch ordering and missing allocation cases. Coordinator owns worker_core and worker_cleanup_tests only. The crate remains unaccepted and requires full renewed validation plus a fresh Opus review after both halves are integrated. No native input was activated.

## Owner and transport corrections ready for renewed review, 2026-11-17

GLM delivered the owner/transport corrections within its six-file scope. Cleanup acknowledgement failure now closes the cleanup epoch and enters bounded cleanup drain; the threaded cleanup wait uses the smaller cleanup/ack budget. Active pump observes latches and faults automatically. Assembly rejects distinct hook/worker route gates or a route gate shared with cleanup. Threaded commands use checked nonreused identities, bounded ack queues and stale-ack rejection; cleanup acks cannot confirm later Stop. Cleaning and Draining teardown expiry retain distinct reasons. Hook latch is stored before revocation, and public constructors document shared-clock requirements.

Coordinator removed the obsolete Release::from_held helper, leaving try_from_held as the validated constructor. The newly public synthetic re-entry setter is now absent from default builds: it is available only under non-default test-support or unit-test cfg. Default compile-fail documentation verifies absence. Full external re-entry allocation coverage runs with test-support; the feature enables no native APIs. ADR0011 explicitly permits the isolated test-only counting allocator while forbidding library unsafe code.

Independent Windows and native WSL Linux runs each pass46simulationtests plus10allocationtests with test-support, including cleanup errors, retries, engine faults and StdClock. Default absent-setter doctests pass. Strict Windows/Linux clippy, Apple cross-clippy and focused formatting pass. The previous A14 cleanup-before-reopen failure is corrected. These are correctness/allocation checks, not physical timing evidence.

A fresh coordinator-owned Opus review of the combined source is active. The crate remains unaccepted until that review resolves the earlier lifecycle and cleanup findings. No hook, native input or screenshot inspection was activated.
