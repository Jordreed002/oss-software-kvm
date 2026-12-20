# Switchboard

Share a mouse and keyboard between Windows, macOS and Linux computers on a
private LAN. Every computer runs the same app. Either computer can send input
over the same connection, and either can edit the display arrangement.
Install the same version on both. Older builds cannot connect to this version;
pair again after updating.

## Choose what to share

Choose the input under **Send** on the computer whose hardware you want to use.

| Selection | How to use it |
| --- | --- |
| Keyboard + mouse | Move the pointer through an orange edge. Typing follows the pointer. |
| Keyboard only | Select **Share input** or press F8. The other computer's own mouse still controls its desktop. |
| Mouse only | Cross an orange edge with the mouse or trackpad. Type on the destination computer's own keyboard. |

Press **Esc** on the sending computer to return. Either computer can start
the next handoff. Only one direction can be active at a time; if both
computers start at the same moment, both cancel and you try again.

**Pointer speed** scales the motion a computer sends. It defaults to 1.5× on a
Mac (trackpad gestures are short) and 1× elsewhere, and remembers the last
setting. A Windows PC also applies its own pointer speed and **Enhance pointer
precision** setting to the motion it sends, so its mouse feels the same on the
other computer.

## Shared clipboard

Copy text or an image on one computer, move to the other and paste. The
clipboard travels when control moves: when you cross to the other computer, or
come back from it, the computer you were using sends what you copied, if it
changed. Large copies take a moment (about a second for 6 MB on a typical
LAN) and never hold up the mouse or keyboard.

Text is sent up to 8 MB and images up to about 66 megapixels. Anything a
password manager marks as private (the `ExcludeClipboardContentFromMonitorProcessing`
format on Windows, `org.nspasteboard.ConcealedType` on macOS) is never sent.
Turn sharing off under **Settings → Clipboard** on either computer; each
computer only sends and accepts while its own setting is on. On Linux the
clipboard works through X11 (XWayland on Wayland).

## Arrange the displays

Both computers show the same map: this computer's displays as its OS arranges
them, and the other computer's displays as one group. Drag the other computer
to any free edge of any of your displays. Scroll over it to change its size
relative to yours. Every place where a display of one computer touches a
display of the other becomes an orange edge that works in both directions.
When a single contact covers part of a free edge, the whole free edge hands
over.

Changes made on either computer apply to both and are saved per user for that
pair of computers. **Arrange displays** opens the OS display settings to
rearrange a computer's own monitors; Switchboard follows the new layout.

## Connect

1. On either computer, under **Wait for the other computer**, choose its local
   Wi-Fi or Ethernet address and select **Wait for connection**. Its address is
   then shown large, with a **Copy** button.
2. On the other computer, under **Connect to the other computer**, wait for the
   address to appear or type it, and select **Connect**.
3. On first use compare the six digits shown on both screens. Select **Match**
   on both only if they agree. A computer remembers one peer.
4. **Disconnect** ends the session. **Forget paired computer** clears the saved
   pairing.

The address list offers only Wi-Fi and Ethernet. Addresses from VPNs, WSL,
Docker and virtual machines are hidden, because the other computer usually
cannot reach them; turn on **Show VPN and virtual networks** in the list or in
Settings to see them.

The tray (menu bar on macOS) icon shows the state: two separate screens when
not connected, joined screens when connected, an arrow towards the computer
being controlled while input is shared, and **!** when something needs
attention. Its menu shows the current state and has Open Switchboard, Share
input, Disconnect and Quit Switchboard. Closing the window quits the app.

**Settings** (above the map) has **Start Switchboard when I log in**, which
starts the installed copy minimised so it reconnects on its own, the
appearance (match the system, light or dark), the network option and the
keyboard shortcuts.

Switchboard reconnects by itself after a lost connection, or when it is opened
again after closing while connected. **Disconnect**, **Cancel** or **Stop waiting** stops that on
the computer where you choose it.

Discovery uses UDP port 42682 while a computer listens. If broadcasts are
blocked, type the other computer's private IPv4 address. Both computers need
to reach each other over TCP port 42681. Use Switchboard only on trusted
networks. Pairing credentials, settings and layouts are stored in the
per-user Switchboard folder (`%APPDATA%\Switchboard`,
`~/Library/Application Support/Switchboard`, or `~/.config/Switchboard`).
Input events are never saved.

## Permissions

- **Windows**: while sending, Switchboard shows a small window that holds the
  focus and the pointer. Windows may block input into elevated windows; run
  Switchboard elevated only if you need to control elevated apps.
- **macOS**: allow Switchboard in **System Settings → Privacy & Security →
  Accessibility** (needed to capture and inject input), and allow local
  network access if asked. The signed build keeps the same identity, so the
  permission survives updates.
- **Linux**: Switchboard reads `/dev/input` and writes `/dev/uinput`. See
  [linux/README.md](linux/README.md) for the one-time udev rule and `input`
  group setup, and for X11 versus Wayland behaviour.

System shortcuts may stay local. Between a Mac and a PC, Cmd and Ctrl are
swapped so shortcuts follow the keyboard you type on.

## Automatic updates

From a clone of this repository with signing set up (see Build), turn updates
on once per computer:

- **Windows**: `powershell -ExecutionPolicy Bypass -File update.ps1 -Install`
- **macOS**: `bash macos/update.sh --install`

On a Windows PC that listens, Windows Firewall also has to allow the installed
app; permission for a copy in another folder does not count. Choose **Allow** if
Windows asks. If the other computer still cannot connect, run this once in
PowerShell as administrator, from the same Windows account:

```powershell
Get-NetFirewallApplicationFilter | Where-Object Program -like '*\switchboard.exe' |
    Get-NetFirewallRule | Where-Object Action -eq Block | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName Switchboard -Direction Inbound -Action Allow -RemoteAddress LocalSubnet `
    -Program "$env:LOCALAPPDATA\Switchboard\app\switchboard.exe"
```

Every five minutes the updater checks `main` on GitHub. When there is new app
code it pulls, wipes `target/`, makes a signed build, installs and launches it,
then wipes `target/` again. The installed app is
`%LOCALAPPDATA%\Switchboard\app\switchboard.exe` or
`~/Applications/Switchboard.app`.

- An update is built straight away and installs when no input is being shared:
  the updater asks Switchboard to quit, and it only agrees between handoffs.
  The two computers then reconnect by themselves.
- It waits while the clone has uncommitted changes or unpushed commits, or is
  not on `main`. A build that is already finished came from `main` and still
  installs.
- If a build fails, or the new app does not still run and respond after 30
  seconds, the previous app stays. That commit is not tried again by itself.
- An install that is cut short, for example by a restart, is finished or undone
  at the next check.
- Only the installed app is replaced. While a copy from another folder runs, the
  update waits until you quit it.

Run the script without options to check at once, with `-Now` / `--now` to
retry a failed build or replace an app in use, and with `-Uninstall` /
`--uninstall` to stop. The log is `update/update.log` in
`%LOCALAPPDATA%\Switchboard` or `~/Library/Application Support/Switchboard`.

Updates run whatever is on `main`, so keep push access to people you trust.

## Build

The release scripts stage builds in `target/release/signed/` (Windows, macOS) or
`target/linux/` (Linux). To install one by hand, quit Switchboard and copy it out
of `target/`, which the updater wipes.

- **Windows** (Rust + MSVC): `.\build.ps1`. Store the code signing certificate
  thumbprint from `Cert:\CurrentUser\My` in `%LOCALAPPDATA%\Switchboard\signing.sha1`
  as ASCII. A local self-signed certificate identifies a development build
  without establishing public trust.
- **macOS 13+** (Rust + Xcode command line tools): `bash macos/build.sh`.
  Save the uppercase fingerprint of your Apple signing identity from
  `security find-identity -v -p codesigning` in
  `~/Library/Application Support/Switchboard/signing.sha1`. The first signed
  build records its designated requirement beside it in `signing.requirement`.
  Later builds stop if that requirement changes, which keeps the Accessibility
  approval valid across updates.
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
