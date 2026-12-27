# Switchboard updater recovery

The latest message is in `status`, with local time and a short commit ID
when available. Read `update.log` for history and `build.log` for build
output. Windows also writes `build.log.errors`.

| Platform | Update folder | Previous copy |
| --- | --- | --- |
| Windows | `%LOCALAPPDATA%\Switchboard\update` | `%LOCALAPPDATA%\Switchboard\app\previous.exe` |
| macOS | `~/Library/Application Support/Switchboard/update` | `previous.app` in the update folder |

## When an update waits

- Checks require clean `main`, a successful fetch and matching local, remote
  and fetched commits. A staged build must match that exact commit. Even an
  already signed build waits if the checkout changes or goes offline. The
  signed executable's SHA-256 must match the stored digest before requesting
  quit and again before the swap. macOS also verifies the bundle against the
  recorded signing requirement. Missing or mismatched stages are rebuilt
  when needed. A newer build failure leaves the older stage unused.
- The updater builds a detached local clone inside its update folder and
  cleans up that private build directory. It leaves the checkout's `target/`
  alone. Existing Switchboard login entries for a minimized build under
  this checkout's `target/` are redirected to the installed app. This does
  not opt anyone into starting at login.
- Finish sharing and quit any development copies. An automatic update asks
  the installed engine to quit when idle and waits for acknowledgment and
  exit. A timeout, ambiguous process or failed process check blocks the swap.
  `-Now` or `--now` can interrupt sharing by asking the engine to quit
  immediately. It can retry a failed build. It still needs acknowledgment
  and exit, including during rollback.
- On macOS, a build can finish while the screen is locked. Installation
  waits until your desktop is active, unlocked and awake, even with
  `--now`. If the desktop becomes unavailable during startup verification,
  the updater keeps the backup and retries verification on a later check.
  Unlock the Mac and leave the display awake for the next check. There is
  no need to change permissions or remove any update files.

## After an interruption

The next check handles an interrupted install before fetching code. Leave
the state files and backups in place. If the candidate has not moved yet,
the updater restores the original and checks the source again on a later
run. Once it identifies the candidate process the updater watches for 30
seconds, then allows another 30 seconds for the engine to confirm that
the UI responded, settings are healthy and displays are available. Windows
also checks the capture thread. macOS checks for an event tap when
Accessibility is granted. The other computer can be offline. A
deliberate quit during either period counts as a clean exit. If ownership
becomes unclear during verification, the next check retries verification
without assuming the candidate failed.

A failed candidate is moved aside only after it stops. If it is frozen,
quit it manually when safe. The updater restores the previous copy and
checks its startup too. If that check fails, **Recovery required** stays
pending and the next check retries the restored app. Inspect the installed
copy and log before retrying. If this was the first install and there is
no backup, use a corrected build or retry the failed one explicitly.

The `staged`, `installed`, `installing` and `failed` files record commit IDs.
`staged.sha256` detects changes since the signed build was staged. It is a
local integrity check. Trust in the checkout and release signatures
must be established separately. While `preparing` is present, the replacement
has not been moved into place. This prevents a lost stage being mistaken for
a successful installation.
The `rollback` file records whether a backup was available before moving
the failed candidate. The updater retains the previous copy until the
next swap and keeps the rejected candidate as `switchboard.exe.rejected`
beside the Windows executable or `rejected.app` in the Mac update folder.

## If the restored app cannot run

A pending rollback takes precedence over new builds, including explicit
retries. If repeated checks report that the **previous** app will not
start or respond, preserve both copies before starting over.

1. Wait for the current update script to finish. From the checkout run
   `powershell.exe -NoProfile -ExecutionPolicy Bypass -File update.ps1 -Uninstall`
   on Windows or `bash macos/update.sh --uninstall` on macOS. Confirm the
   scheduled check is off and no updater is running. End sharing and quit
   all Switchboard copies in all sessions. If one cannot exit, restart
   and confirm it is closed before continuing.
2. Verify that `rollback` contains `restore`, that the previous copy listed
   in the table has already moved back to the installed path, and that
   `previous.exe` or `previous.app` is absent. If any check fails, leave the
   recovery files in place. The restore may still be incomplete.
3. In Explorer or Finder, rename the entire `update` folder in the table
   to a fresh name such as `update-recovery-2026-12-26`. On Windows also
   rename `%LOCALAPPDATA%\Switchboard\app` to a fresh sibling folder.
   On macOS rename `~/Applications/Switchboard.app` to a fresh name such
   as `Switchboard-recovery-2026-12-26.app`. Never overwrite a saved copy.
   Keep settings, pairing and signing files in their original locations.
4. Confirm the corrected release is on trusted `main`. Run the updater
   once without options from a clean checkout. This is a fresh install
   and can retry the previously failed commit. Keep the archived files
   until startup, permissions and reconnection are verified. Re-enable
   scheduling with `-Install` or `--install` if it was previously enabled.

## Disposable checks

Run from the repository root in a fresh shell.

- Windows uses `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/update.ps1`.
- macOS uses `bash tests/update.sh`. Linux and Git Bash can run the shell
  fixtures with LF line endings. Only macOS runs the temporary plist check.

Both suites load the installer functions, simulate process and Git responses
and move stand-in files under a temporary directory. They do not register
updates, contact a remote, touch real login entries or launch Switchboard.
A native release check should still exercise a minimized login, a second
development copy, the quit and handoff race, signed launches, an actual
delayed crash and a frozen engine on each supported updater platform.
