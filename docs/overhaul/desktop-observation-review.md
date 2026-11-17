# Windows input-desktop observation review

Research checkpoint, 2026-11-17. This addresses the documentation portion of
ADR0011 D2. No observer is implemented, registered or run. D2 remains open for
native implementation review and physical acceptance.

## Documented API behavior

`EVENT_SYSTEM_DESKTOPSWITCH` is 0x0020 and identifies a change of the active
desktop. The event description provides no maximum delivery delay.
[Microsoft event constants](https://learn.microsoft.com/en-us/windows/win32/winauto/event-constants)

`SetWinEventHook` with out-of-context delivery queues notifications. Its
installing thread needs a message loop and receives that delivery on the same
thread. The documentation describes possible callback reentrancy. Process and
thread filter values of zero refer to processes/threads on the current desktop;
that wording does not establish coverage of every transition to a secure desktop.
[Microsoft SetWinEventHook](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwineventhook)

`UnhookWinEvent` must execute on the installing thread. Failing removal must
remain a reported teardown gap, with callback state retained until lifetime
safety is established.
[Microsoft UnhookWinEvent](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-unhookwinevent)

`GetThreadDesktop` returns the specified thread's desktop and permits querying
it with `GetUserObjectInformation`. Its returned handle is borrowed for lifetime
management purposes: it must not be passed to `CloseDesktop`. In contrast,
an owned handle returned by `OpenInputDesktop` needs closing. A future wrapper
must encode that distinction instead of using one unconditional destructor.
[Microsoft GetThreadDesktop](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getthreaddesktop),
[Microsoft CloseDesktop](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-closedesktop)

`GetUserObjectInformationW` with `UOI_IO` returns whether the queried desktop
receives user input. Use a fixed BOOL-sized output and verify API success and
the returned length. This avoids desktop-name enumeration and comparison of
unrelated handle values.
[Microsoft GetUserObjectInformationW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getuserobjectinformationw)

`OpenInputDesktop` can fail, and in a disconnected session it can identify the
desktop that will become active on reconnection. Therefore a successful open
alone does not establish that routing is safe now. Access checks depend on the
desktop security descriptor; observation failure cannot mean unchanged desktop.
[Microsoft OpenInputDesktop](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-openinputdesktop),
[Microsoft desktop access rights](https://learn.microsoft.com/en-us/windows/win32/winstation/desktop-security-and-access-rights)

Windows desktops are separate securable objects, and hook visibility is desktop
scoped. Microsoft's desktop overview describes Winlogon activation for secure
attention and UAC interactions, with restricted ordinary-user access. Observing
foreground-window changes is therefore insufficient as a desktop safety check.
[Microsoft desktops](https://learn.microsoft.com/en-us/windows/win32/winstation/desktops)

## Candidate implementation for separate review

Retain the hook thread's original desktop identity during preparation. Verify
it reports input-active before allowing activation. Register the exact desktop
switch event range on that thread, using out-of-context delivery without
skipping own-process/thread events. Keep all callback state alive through
unregistration. The callback should only latch observation loss and revoke the
route, without logging, querying windows, switching desktops or pumping messages.

As an independent control-plane observation, query UOI_IO on that retained
desktop. A false result, failed query, invalid handle or unexpected output shape
means observation loss, never healthy routing. Its scheduling cadence needs a
measured control-latency and idle-energy budget; do not choose an arbitrary
poll interval or run desktop queries in keyboard callbacks.

These are candidate mitigations, not proof of timely detection. An asynchronous
event and a periodic query both permit a gap before revocation. Their ordering
relative to input suppression and injection needs measurement. Returning to the
original desktop must not clear the latch, repair missed releases by guessing,
or resume automatically. The existing drain, cleanup and retirement rules apply.

The original desktop must stay bound to the hook thread. The observer never
calls SwitchDesktop, SetThreadDesktop, changes desktop ACLs, requests elevation
or opens a secure desktop as a recovery mechanism.

## Evidence still required

- Fake-API tests for inactive/error/short-output observations, duplicate events,
  events racing close, reentrancy and failed registration/removal.
- Lifetime audit of borrowed versus owned desktop handles and installing-thread
  cleanup. No callbacks may access released state.
- Explicitly authorized native observation of UAC entry/exit, secure attention,
  lock/unlock, disconnect/reconnect, alternate desktops and elevated foreground
  processes. Record event arrival and independent desktop-state samples.
- Measure the revocation gap under message-loop/CPU contention. Determine whether
  any suppression or injection happens in that gap and whether it is acceptable.
- Review missed-up reconciliation and watchdog behavior together with this
  observer. D2, D3 and hook-silent-removal risk cannot be certified independently.

No capture, injection, desktop change, observer registration, permission change
or screenshot inspection occurred in this research task.
