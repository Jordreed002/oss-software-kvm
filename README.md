# Switchboard

Use one keyboard and mouse across **two computers** on a private LAN. Windows,
macOS and Linux run the same app. Either computer can take control, and both
show the same display map. The screen image stays on each computer.

## Connect for the first time

1. Open Switchboard on both computers. Use a network you trust. On the first
   computer select **Make visible**. Its name is announced on the selected
   network for up to two minutes.
2. On the second computer, select **Connect** beside the first computer under
   **Nearby computers**. If nothing appears, use **Manual setup** and enter the
   private IPv4 address shown on the first screen.
3. Compare all six digits on the two screens in person. Nearby names are
   unverified. If the codes differ, cancel pairing. Choose a clipboard setting
   on each computer, then select **Codes match** on both.
4. Drag the other computer on the map to match your desk. Move through an orange
   edge to switch. **Press Esc on the sending keyboard to return.**

Each computer remembers one pairing. **Disconnect** stops retries on that
computer, including after restart. It keeps the pairing, the last working
connection and your display layouts. To replace a computer, disconnect and
confirm **Forget paired computer…**. This also clears its saved connection and
layouts on this computer. If one side loses the pairing, forget it on the
other computer before comparing a fresh code.

### Permissions and platforms

- **Windows** uses a small capture window while sending. Use local controls
  for administrator prompts, sign-in screens and applications that block
  injected input.
- **macOS** needs **System Settings → Privacy & Security → Accessibility**
  for input control. Allow local network access if prompted. Recheck the
  selected app after switching installation locations or signing identities.
- **Linux** requires access to `/dev/input` and `/dev/uinput`. Review the
  [setup guide and access implications](linux/README.md) before enabling it.
  On native Wayland use **Share input** or the shortcut. Edge crossing is
  unavailable there and unreliable under XWayland.

## Control the other computer

Choose the devices under **Send to the other computer** or **Settings → Input**.

| Selection | What moves |
| --- | --- |
| Keyboard + mouse | Typing follows the pointer when you cross an edge. |
| Keyboard only | Use **Share input** or the shortcut. Each mouse stays local. |
| Mouse only | The pointer crosses an edge. Each keyboard stays local. |

**F8** shares or returns control. Change it to F1–F12 or disable it under
**Settings → Shortcuts**. **Esc** remains the return key. Windows reports
registration conflicts. macOS and Linux can check input availability but may
not detect a competing application shortcut. On Linux, a shortcut can also
reach the focused app. Between Mac and PC, Cmd and Ctrl swap for common
shortcuts. Some system shortcuts stay local.

One handoff can be active at a time. Simultaneous crossings cancel each
other. Try again from one side. A lost session releases local capture and
the keys and buttons Switchboard was injecting.

### Arrange and test displays

Each computer's monitors move as a group. Drag the other group to a free
edge and scroll over it to resize it on the map. **Undo last move** reverses
the most recent local edit. **Reset layout** restores a side-by-side layout.
Changes are shared and saved for the pair. Use **Arrange displays** to change
monitor positions within one computer's operating system.

Use **Save layout…** to name a setup such as *Desk* or *Laptop*. Each pair
can have up to 16 names of 40 characters each on this computer. To switch,
choose **Apply layout**, preview the arrangement, then confirm **Apply layout**.
Only the applied arrangement goes to the other computer. **Undo last move**
restores the previous arrangement. Removing a saved layout leaves the live
map in place.

After the displays settle, Switchboard offers a preview if exactly one saved
layout matches both desktops and it differs from the current map. A match
uses screen sizes, positions and primary displays. Nothing applies on its own.
If you unplug a monitor, you can preview an adjusted layout. Save it under a
new name to keep the original setup. Return input to the local computer before
editing. If a display group disappears, input stays local until it returns.

- **Identify displays** shows temporary numbers on this computer's monitors.
  On Wayland or when overlays are unavailable, use the map and resolutions.
- **Test edge** previews where the pointer would land. Hover a marked edge,
  then use **End test** or Esc. The preview does not send input.
- **Settings → Input** offers **At the edge**, **Pause at edge** (a quarter
  second) or **Push twice** (within half a second). **Stay on this computer**
  pauses outgoing edge crossings until you untick it or restart. Manual
  sharing still works.
- **Pointer speed** adjusts outgoing motion. The default is 1.5× on macOS
  and 1× elsewhere. Double-click the slider for 1×. Windows also applies its
  pointer speed and Enhance pointer precision settings.

### Sharing and locking

New pairings start with the clipboard **Off**. Choose **Text only** or
**Text & images** on both computers to share copies. The more restrictive
choice applies. Change it under **Settings → Sharing**. Existing pairings keep
their previous setting. Turning sharing off or disconnecting cancels pending
transfers. A copy already delivered to the operating system stays there.

The clipboard travels when control changes hands. Text takes priority over
images. Limits are 8 MiB of text, 66,355,200 image pixels and 32 MiB of
encoded PNG data. A skipped copy is reported in the window. Windows and
macOS skip recognised private clipboard markers. **Unmarked copies can
include passwords.** Linux uses X11 or XWayland and has no equivalent marker
check. Leave sharing off for sensitive work.

During a handoff Switchboard asks Windows and macOS to keep the displays
awake. A detected lock stops sharing even when linked locking is off.
**Lock both computers together** requires support, input permission and
agreement on both computers. A failed request or lost connection can leave
the other computer unlocked. Check it directly. Linked locking is unavailable
on Linux. [Unlock locally and handle protected prompts locally](docs/lock-screen.md).

### Run in the background

Under **Settings → General**, choose the appearance and optionally start
minimised at login. Closing the window quits by default. With a working tray
icon, you can enable **Close to the system tray** on Windows or **Close to
the menu bar** on macOS. On Linux, **Minimise on close** keeps the window
available in the window switcher even if the panel hides the icon.
Sharing then stays active after closing. The icon shows the peer,
control direction, paused crossings and latest local updater message. Use
**Open Switchboard** to return or **Quit Switchboard** to exit.

## Recover a connection

After **Disconnect**, choose **Reconnect** on the home screen or in the tray
or menu bar. If you disconnected both computers, choose it on both. Each
resumes its previous role for up to two minutes. **Cancel** stops the attempt.
Automatic retries resume only after the paired computer connects successfully.

If an older installation has no saved role, choose **Wait for the other
computer** on one side and **Connect** on the other. A paired computer
announces its availability without its name. Use **Manual setup** to select
a nearby computer or enter a different private address. Switchboard checks
the saved pairing before it remembers a replacement address.

A connection active at exit resumes on launch. After a network failure,
automatic retries wait 2, 5, 10, 30 and then 60 seconds. **Retry now** skips a
wait. Incompatible versions retry once a minute.

- Use **Choose network** if the saved adapter is missing or its new address
  is ambiguous. **Show VPN and virtual networks** reveals hidden adapters.
- **Review firewall** opens local network settings when incoming traffic
  appears restricted.
- **Choose another address** keeps the pairing if a different computer
  answers. Check the address on the computer you meant to reach.
- **Open update guide** explains how to update incompatible installations.

- **Connection health** or **Settings → Updates & diagnostics** shows build
  versions when available, the last interruption, connection time,
  round-trip latency, sharing state and local update history. A peer that
  cannot complete pairing may have an unknown version. **Copy diagnostics**
  omits names, IP addresses, pairing codes, logs and clipboard contents.
- If settings cannot be saved, keep the app open while correcting access.
  Failed writes are retried. If the existing file cannot be loaded, fix it
  and restart. Switchboard leaves the unreadable file alone.
- Per-user settings, layouts and the pairing credential are in
  `%APPDATA%\Switchboard`, `~/Library/Application Support/Switchboard` or
  `$XDG_CONFIG_HOME/Switchboard` (usually `~/.config/Switchboard`). Keep
  this folder private. Input events are not saved.

### Firewall and discovery

The listening computer needs inbound **TCP 42681**. **UDP 42682** is used
for local discovery. If only discovery is blocked, connect by IP. Review
incoming connections under **Settings → Connection**.

On Windows, **Allow Switchboard…** previews the running executable, network
address, profile and ports. After approval it rechecks policy and adds only
missing inbound rules on the selected adapter's **Private** profile for the
local subnet. It preserves custom rules and blocks. If a block, restricted
policy, unknown state or Public profile prevents repair, review the matching
rules in Windows Firewall or connect from that computer. Keep unrelated rules
intact. On macOS, review incoming connections for the current app bundle in
Firewall settings.

## Updating Switchboard

Use matching builds for all features. The previous SWB5 build can still
pair and share input with 0.4.0. Clipboard transfer and linked locking wait
until both machines support the new preferences. Keep the existing pairing
when updating. A different protocol requires updating both computers.

**Packaged installations** use the [verification, installation and rollback
guide](docs/distribution.md). The packaging workflow prepares files for
review. It does not publish them or enable automatic updates.

**Source installations** on Windows and macOS can opt into checks every five
minutes. Use a trusted clone with the signing setup below. The updater runs
code from `main`. For the first upgrade from an older updater, finish sharing,
quit both copies and update the checkout before running the new scripts.

| Action from the repository root | Windows PowerShell | macOS |
| --- | --- | --- |
| Check once | `.\update.ps1` | `bash macos/update.sh` |
| Enable periodic checks | `.\update.ps1 -Install` | `bash macos/update.sh --install` |
| Disable checks | `.\update.ps1 -Uninstall` | `bash macos/update.sh --uninstall` |

A clean, freshly fetched `main` is required even for a staged build. The
updater builds in a temporary clone. The installed copy lives at
`%LOCALAPPDATA%\Switchboard\app\switchboard.exe` or
`~/Applications/Switchboard.app`. Automatic updates wait for the engine to
agree to quit between handoffs, verify exit, then check startup and keep the
previous copy. An unresponsive app or another copy defers the swap.
**Explicit** `-Now` or `--now` can interrupt a handoff and retry a failed
build. See [recovery instructions and log locations](docs/updater.md) if
installation is interrupted. Linux updates are manual.

## Build

The release scripts stage builds in `target/release/signed/` (Windows, macOS) or
`target/linux/release/stage/` (Linux). Quit Switchboard and copy the build to
its intended location before setting up login or firewall rules.

- **Windows** (Rust + MSVC): `.\build.ps1`. Store the code signing certificate
  thumbprint from `Cert:\CurrentUser\My` in `%LOCALAPPDATA%\Switchboard\signing.sha1`
  as ASCII. A local self-signed certificate identifies a development build
  without establishing public trust.
- **macOS 13+** (Rust + Xcode command line tools): `bash macos/build.sh`.
  Save the uppercase fingerprint of your Apple signing identity from
  `security find-identity -v -p codesigning` in
  `~/Library/Application Support/Switchboard/signing.sha1`. The first signed
  build records its designated requirement beside it in `signing.requirement`.
  Later builds stop if that requirement changes. Check Accessibility again
  after replacing the signing identity.
- **Linux** (Rust, plus the X11/Wayland development packages listed in
  `linux/README.md`): `bash linux/build.sh`.

Keep the private keys in the local certificate store or Keychain. If a
certificate expires, review its replacement before updating the fingerprint.
Neither signing script switches signers automatically.

## Layout of the source

- `src/core/` — protocol, pairing (SPAKE2 + compared code), discovery,
  session, the shared arrangement model and the handoff engine. No OS code.
- `src/platform/` — one module per OS for display enumeration, input capture
  and injection.
- `src/ui/` — the egui window and tray icon, the same on every OS.
- `assets/tray/` — tray icon artwork (SVG masters and PNG exports).
- `legacy/` — the previous Win32 widget and Swift app, kept for reference.
- [Implementation roadmap and release checks](docs/roadmap.md) — current scope,
  automated coverage and remaining native-device validation.
