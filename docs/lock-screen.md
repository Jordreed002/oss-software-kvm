# Locking and protected screens

**Decision on 20 December 2026** — Switchboard will not install a privileged
helper to control Windows sign-in screens, locked desktops or administrator
prompts. An additional service able to approve elevation would introduce a
privileged input path for software running in the user's session. Restricting
access to a local user would still leave that risk. The proposal is closed.

## What to do when a computer locks

Unlock it with its own keyboard or other local authentication method.
Handle administrator prompts on the computer showing them. Press Esc on
the sending keyboard to return control if a prompt interrupts a handoff.

On supported systems a detected lock ends a handoff, releases injected
input and suspends clipboard sharing. Switchboard also tells a compatible
peer that the screen is locked, so the other computer can avoid crossing
onto it. Allow for the short delay before a lock is detected. Linux does
not currently report screen lock state.

## Optional linked locking

Under **Settings → Sharing**, enable **Lock both computers together** on
both Windows or macOS computers. Both need input permission and compatible
versions. The setting starts off for each new pairing. When one computer
locks, the other can request a local lock from its own operating system.
It does not forward passwords or provide remote sign-in.

A linked lock needs a live connection. A missing permission, failed
request, unavailable lock state or interruption can leave the other
computer unlocked. Verify each screen directly before leaving the desk.
Each computer must be unlocked separately.
