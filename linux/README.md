# Switchboard on Linux

## Build

```sh
sh linux/build.sh
```

The binary, a `.desktop` launcher and the udev rule are staged in
`target/linux/release/stage/`. Building needs only Rust and a C toolchain
(`build-essential`); no -dev packages. The binary links just libc. The UI
loads `libxkbcommon`, `libwayland-client`/`libX11` and OpenGL (`libEGL`/`libGL`)
at runtime, and every desktop install already has them.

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
| F8 hotkey | yes | yes |
| Receiving keys, buttons, wheel | yes | yes |
| Receiving pointer position | yes (XWarpPointer) | yes, via an absolute virtual pointer (**untested**) |
| Display layout | RandR monitors | one display (first connected output's preferred mode) |
| Edge crossing (move the pointer off the screen to switch) | yes | **no** — use F8 or *Share input* |

* **Capture** uses evdev and grabs (`EVIOCGRAB`) the shared devices while
  sharing, so local applications stop seeing them. A device whose keys are
  held when sharing starts is grabbed once they are released, so no key gets
  stuck locally. Devices plugged in while sharing join the capture; unplugging
  a shared device returns control.
* **F8** is seen from every keyboard but, when not sharing, is not swallowed —
  the focused application receives it too.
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
* **Tray icon**: published over D-Bus as a StatusNotifierItem (KDE, XFCE,
  Cinnamon and most panels show it). Stock GNOME needs the AppIndicator
  extension; without a tray host the app runs with the window only.
