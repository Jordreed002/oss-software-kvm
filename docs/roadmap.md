# Switchboard 0.4.0 roadmap

**26 December 2026 · Implementation and release checks**

The two-computer workflow is ready for paired-device testing. Hold public
distribution until the native checks below pass. A build that compiles on a
cross-target toolchain still needs testing with real displays, permissions,
keyboards and pointers.

## Local verification

| Check | Result |
| --- | --- |
| Windows x64 | 76 tests passed. An unsigned release executable built successfully. |
| Linux x64 under WSL | 71 tests passed. The Debian package contained the expected executable, launcher, setup guide and example permissions rule. All four matched the source or build byte for byte. |
| Rust checks | Formatting passed. Strict Clippy passed on Windows and for the Linux x64 and macOS Apple silicon targets. |
| Two simulated desktops | Both engines agreed on a layout, returned control with a modifier and button held, then shared the keyboard in the opposite direction and returned with Esc. The separate loopback tests exercised real pairing. |
| Automatic quit during a handoff | [The engine test](../src/core/engine/tests/regressions.rs) queued an actual quit request and a handoff in both orders, in a disposable profile. Only the first action took effect, for both sending and receiving. |
| Installer and release checks | The Windows and Bash recovery fixtures and seven packaging tests passed. The Bash fixtures ran outside macOS and skipped the native plist check. |
| Interface | Headless egui checks and light and dark renders covered pairing, the map, control direction, reconnect and settings. Primary actions fit at 660 × 590. |

These checks did not install software, grant permissions, use release signing
credentials or control a physical peer. The native acceptance table remains
open.

## Implemented in 0.4.0

| Area | User-visible result | Automated coverage |
| --- | --- | --- |
| Shutdown and recovery | Automatic updates need an idle engine, acknowledgement and process exit. A failed replacement restores the previous copy or leaves a recovery record. | [Windows](../tests/update.ps1) and [macOS](../tests/update.sh) fixtures exercise concurrent copies, missed acknowledgements, modified and missing stages, interrupted moves, logging failures, a delayed crash, a frozen engine and failed rollback. |
| Firewall | Repair shows the executable, adapter address and required ports. Windows adds only missing rules on a private local subnet and preserves existing policy. | [Mocked firewall rules](../src/platform/firewall_test.ps1) and [policy tests](../src/platform/firewall.rs) cover blocked, unknown, cancelled and partially applied changes. |
| Clipboard | New pairings start off. Both computers must opt in and the narrower mode applies. Disconnect, lock and preference changes revoke pending work. | [Clipboard](../src/core/clipboard.rs) and [session](../src/core/session.rs) tests cover byte limits, retries, delayed work, stale transfers and legacy capability flags. |
| Input and locking | Escape returns input. Timed-out Windows capture releases its cursor clip. Detected locks end handoffs. Linked locking needs two supported, opted-in computers. | [Engine regressions](../src/core/engine/tests/regressions.rs) cover stuck modifiers, held buttons, simultaneous crossings, stale events, missing lock state, echo suppression and failed requests. |
| Reconnection | Authenticated rediscovery follows address changes. Backoff, a countdown and explicit retry, network and disconnect actions replace unexplained retries. | [Discovery](../src/core/discovery.rs), [connection](../src/core/engine/connection.rs) and [loopback](../src/core/secure/tests.rs) tests cover DHCP, conflicting adapters, incompatible versions, a different computer and mutual approval. |
| Settings | Disconnect and sharing choices save immediately. Persistent errors are visible. Unreadable settings are preserved. | [Settings](../src/core/settings.rs) and engine tests exercise older preferences, missing credentials, failed saves, retry and restart. |
| Pairing and daily use | Nearby computers, two-minute visibility, manual setup, a code comparison, input destination, tray controls, configurable shortcuts and diagnostics are integrated. | [UI tests](../src/ui/tests.rs) exercise pairing choices, discovery, report privacy and the minimum window size. [Shortcut tests](../src/platform/shortcut.rs) cover key mapping and disabling the previous binding. |
| Display arrangement | Identify displays, preview a crossing, undo the last change and reset the layout. Disabled edges explain how to resume. | [Map tests](../src/ui/map/tests.rs) cover edge previews, cancellation, monitor numbering and disabled crossings. |
| Distribution | Cross-platform CI and release packaging are defined. The workflow prepares reviewable artifacts with a signed manifest. | [Packaging tests](../packaging/test_release.py) exercise channel, version, completeness, digest and signature checks. [Debian tests](../packaging/test_linux.py) check the payload and file permissions. |

## Next milestone — native acceptance

Keep one local keyboard and pointer available at each computer. Use disposable
profiles for failed-install and permission tests. Record the two builds, OS
versions, display scaling, result and any reproducible failure. Omit private
network addresses, credentials and clipboard samples from shared reports.

| Order | Scenario | Pass condition |
| --- | --- | --- |
| 1 | Pair Windows and macOS using discovery, then repeat with discovery blocked and manual IP entry. Cancel a code once. | The codes agree, cancelling stores no new trust and a new pair starts with sharing off. An unrelated computer cannot replace a saved peer. |
| 2 | Start a handoff on each side, then interrupt the network while holding Shift and dragging. Repeat with keyboard-only and pointer-only control. | Neither machine keeps a pressed key, button, hidden pointer or capture. Esc works from the sending side. No delayed event affects the next session. |
| 3 | Change DHCP addresses, unplug a dock and put one side to sleep. Disconnect during a retry and restart. | The intended machine reconnects on a valid network or prompts for a choice. Explicit disconnect survives restart. Manual visibility expires. |
| 4 | Use three monitors at mixed scale. Identify both groups, move one, test an edge, minimise, restore, undo and reset. Try each crossing guard. | Preview and actual landing agree. No handoff occurs in preview. Cancelling or hiding the map releases its pause. Both maps agree after edits. |
| 5 | Send text and a large image, change to text only mid-transfer, lock and disconnect. Repeat with the preceding SWB5 build on one side. | No pending copy leaks into a new session. The older peer shares input only. Locking stops control. Missing lock consent never locks the other computer. |
| 6 | Check firewall prompts in a disposable Private profile. Cancel once. Add a conflicting rule separately and repeat. Verify macOS permission denial and grant. | Cancellation preserves rules. Only the selected copy, adapter and missing ports can be allowed. A block remains intact. Unavailable permission has actionable guidance. |
| 7 | Start minimised, change the shortcut, close to the tray and reopen. Run a development copy beside the managed copy. Request an update while crossing an edge. | A single handoff or shutdown wins. Ambiguous ownership or an unresponsive engine defers replacement. Login starts the installed copy. |
| 8 | On each updater platform, test a signed candidate with the peer offline, a delayed crash, an unresponsive engine, an interrupted replacement and a failed backup launch. | A healthy app works offline. Failed candidates roll back when safe. Failed recovery keeps the available copies and reports the next action. |
| 9 | Repeat the essential pairing, capture, return, disconnect and recovery cases with Linux X11 and Wayland. | X11 uses real display edges. Native Wayland works via manual sharing within its [documented limits](../linux/README.md). The app remains reachable without a tray host. |
| 10 | Install and roll back the Windows installer, universal macOS package and Debian package on clean machines. | Signatures and package contents verify. No source updater is enabled by installation. Login, uninstallation and return to the previous package work. |

### Repeatable local checks

Run from the repository root with Rust stable. Use Python 3.11+ and OpenSSL 3
for package tests. The test harnesses use temporary files and loopback sockets.
They do not require launching the app or changing live firewall or login settings.

```sh
cargo fmt --all -- --check
cargo test --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
python3 -B -m unittest discover -s packaging -v
```

Use Windows PowerShell for `tests/update.ps1` and Bash for `tests/update.sh`.
See the [updater recovery guide](updater.md) and the [distribution guide](distribution.md)
for isolated tests, signing prerequisites and rollback procedures.

## After acceptance

1. **Release the reviewed pair of builds.** Configure protected signing
   environments, verify the release key independently and retain tested
   rollback packages. The workflow does not publish automatically.
2. **Improve recovery with evidence from device tests.** Prioritise any lost
   input, trapped cursor or unexpected sharing over new features. The current
   update guide is a manual action. A peer that fails the handshake cannot
   supply a trusted version. Revisit compatibility information in release
   manifests before changing the handshake.
3. **Evaluate application-specific crossing rules and native Wayland support.**
   Use the results from daily use to decide whether accidental crossings or
   compositor limits remain the larger barrier.
4. **Defer multiple peers, file transfer and drag-and-drop** until the
   two-computer workflow has passed the recovery tests. Each needs separate
   consent and a clear way to cancel.

Windows secure-desktop control remains [declined](lock-screen.md).
