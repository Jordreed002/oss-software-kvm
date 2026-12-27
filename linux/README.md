# Switchboard on Linux

## Debian package

Before installing the local `.deb` with your package manager, follow the
verification steps in the repository's `docs/distribution.md` and quit
Switchboard. The package adds a launcher and `/usr/bin/switchboard`. Remove
any old per-user copy from your search path so the launcher starts the right
version.

Input access is a separate decision. The package puts a copy of this guide in
`/usr/share/doc/switchboard/` and an example rule in its `examples/` directory.
For the commands under **One-time setup**, use
`/usr/share/doc/switchboard/examples/60-switchboard.rules` in place of
`linux/60-switchboard.rules`. Installing or removing the package does not
change your groups, device rules or kernel modules.

## Build

```sh
sh linux/build.sh
```

The binary, a `.desktop` launcher and the udev rule are staged in
`target/linux/release/stage/`. Building needs Rust and a C toolchain
(`build-essential`). The binary links libc and the GCC runtime. The UI loads
`libxkbcommon`, `libwayland-client`/`libX11` and OpenGL (`libEGL`/`libGL`)
at runtime. The Debian package declares these dependencies.

Optional install for the current user:

```sh
install -Dm755 target/linux/release/stage/switchboard ~/.local/bin/switchboard
install -Dm644 target/linux/release/stage/switchboard.desktop ~/.local/share/applications/switchboard.desktop
```

## One-time setup (permissions)

Switchboard reads keyboards and mice from `/dev/input/event*` and injects
input through `/dev/uinput`. Both need the `input` group:

```sh
sudo install -m 0644 linux/60-switchboard.rules /etc/udev/rules.d/
echo uinput | sudo tee /etc/modules-load.d/uinput.conf   # load uinput at boot
sudo modprobe uinput
sudo udevadm control --reload-rules && sudo udevadm trigger
sudo usermod -aG input "$USER"
```

Then **log out and back in** (group membership applies to new sessions).
Check with `id -nG | grep -w input` and `ls -l /dev/uinput`
(`crw-rw---- root input`).

Note that the `input` group can read every keystroke on the machine; only add
users you trust.

## What works where

| | X11 | Wayland (GNOME, KDE, …) |
|---|---|---|
| Sharing (capture, Esc to return) | yes | yes |
| Sharing shortcut (F8 by default) | yes | yes |
| Receiving keys, buttons, wheel | yes | yes |
| Receiving pointer position | yes (XWarpPointer) | yes, via an absolute virtual pointer (**untested**) |
| Display layout | RandR monitors | one display (first connected output's preferred mode) |
| Edge crossing (move the pointer off the screen to switch) | yes | **no** — use the shortcut or *Share input* |

* **Capture** uses evdev and grabs (`EVIOCGRAB`) the shared devices while
  sharing, so local applications stop seeing them. Every handoff needs a
  readable keyboard with Esc. Mouse sharing also needs a mouse or touchpad.
  Losing the last keyboard ends capture even in mouse-only mode.
  A device whose keys are
  held when sharing starts is grabbed once they are released, so no key gets
  stuck locally. Devices plugged in while sharing join the capture; unplugging
  a shared device returns control.
* **Settings → Shortcuts** lets you choose F1–F12 or disable the shortcut.
  Outside a handoff the focused application can also receive that key.
  Esc remains the emergency return key.
* **Shared clipboard** uses X11 or XWayland and cannot detect private markers.
  Unmarked copies may contain passwords. Choose Off for sensitive work.
  Linked locking and screen-lock detection are unavailable on Linux.
* In *mouse only* mode keyboards are not grabbed; Esc still returns control
  (and also reaches the focused application).
* **Touchpads** are forwarded with basic support: one-finger motion, physical
  clicks and natural two-finger scrolling. No tap-to-click or gestures.
  Touchscreens and tablets are not captured.
* The local pointer is frozen while sharing but stays visible.
* **Wayland**: compositors don't expose the pointer position, so the cursor is
  unknown and edge crossing is unavailable. Receiving moves the pointer with a
  uinput absolute device spanning the whole desktop (libinput treats it like
  a VM tablet); with several monitors or fractional scaling the reported
  display is approximate.
* **XWayland** (`DISPLAY` set inside a Wayland session): RandR layout is used,
  but QueryPointer only tracks the pointer while it is over X11 windows, so
  edge crossing is unreliable; pointer placement uses the absolute device.
* **Tray icon** uses D-Bus StatusNotifierItem. Stock GNOME needs the
  AppIndicator extension to display it. **Minimise on close** keeps the
  window accessible through the window switcher even without a tray host.
