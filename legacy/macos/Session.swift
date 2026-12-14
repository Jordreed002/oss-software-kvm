import AppKit
import ApplicationServices

// Called on the network thread. AppKit state belongs to the main queue.
@_cdecl("sb_input_ready")
public func inputReady() {
    DispatchQueue.main.async {
        (NSApp as? Switchboard)?.drain()
    }
}

enum InputMode: Int32 {
    case both = 0, keyboard = 0x100000, trackpad = 0x200000

    var keys: Bool { self != .trackpad }
    var pointer: Bool { self != .keyboard }
    var description: String {
        switch self {
        case .both: return "keyboard and pointer"
        case .keyboard: return "keyboard only"
        case .trackpad: return "pointer only"
        }
    }
}

let remoteEventTag: Int64 = 0x53574233

func remoteEventSource() -> CGEventSource? {
    let source = CGEventSource(stateID: .privateState)
    source?.localEventsSuppressionInterval = 0
    return source
}

@_silgen_name("sb_begin") private func begin(_ ip: UnsafePointer<CChar>, _ code: UnsafePointer<CChar>, _ receiver: Int32) -> Int32
@_silgen_name("sb_approve") private func approvePeer() -> Int32
@_silgen_name("sb_poll") private func poll() -> Int32
@_silgen_name("sb_end") private func endSession()

extension Switchboard {
    func start(_ address: String, listening: Bool) {
        panel.makeFirstResponder(nil)
        let result = address.withCString { ip in
            "".withCString { begin(ip, $0, listening ? 1 : 0) }
        }
        guard result == 1 else {
            show(.idle, "Check the address", "Choose a detected computer or enter a private IPv4 address.")
            return
        }
        if listening {
            show(.listening, "Listening", "This Mac is visible at \(address). Choose Connect on the other computer within two minutes.")
        } else {
            show(.connecting, "Connecting…", "Waiting for the computer at \(address).")
        }
        let clock = Timer(timeInterval: 0.016, target: self, selector: #selector(drain), userInfo: nil, repeats: true)
        timer = clock
        RunLoop.main.add(clock, forMode: .common)
    }

    @objc func approve() {
        guard match.isEnabled, state == .listening || state == .connecting else { return }
        guard approvePeer() == 1 else { finish(failed: true); return }
        waitingForPeer()
    }

    @objc func drain() {
        if state == .receiving && incoming.pointer { pointer.syncPosition() }
        while state != .idle {
            let event = poll()
            if event == 0 {
                if state == .local, mode.pointer, let outgoing, sender.checkEdge(panel, side: outgoing) { sendInput(automatic: true) }
                return
            }
            if (0xa0000...0xa0003).contains(event), let side = Side(rawValue: event & 3) {
                if outgoing != side {
                    outgoing = side
                    if state == .local {
                        sender.reset()
                        local()
                    } else if state == .sending { sending() }
                }
                continue
            }
            if state == .returning && event > 0 && event != 3 { continue }
            switch event {
            case 0x40000000...0x400f423f where state == .connecting || state == .listening:
                let number = String(format: "%06d", event & 0xfffff)
                show(state, "Compare  \(number)", "Choose Match on both computers only if the numbers agree. Otherwise, cancel.")
                match.isEnabled = true
            case 1 where state == .connecting || state == .listening:
                // Keep the heartbeat responsive while typing into another app.
                activity = ProcessInfo.processInfo.beginActivity(
                    options: [.userInitiatedAllowingIdleSystemSleep],
                    reason: "Maintain the paired keyboard connection")
                local()
            case 3 where state == .receiving || state == .returning:
                releaseInput()
                sender.reset()
                local()
            case _ where state == .local:
                startReceiving(event)
            case 0x10000...0x103ff where state == .receiving && incoming.keys:
                keyboard.apply(event)
            case 0x10000000...0x10ffffff where state == .receiving && incoming.pointer:
                if let coordinate = pointer.move(event, flags: keyboard.flags) {
                    returnInput(coordinate)
                }
            case 0x50000...0x50102 where state == .receiving && incoming.pointer:
                pointer.button(event, flags: keyboard.flags)
            case 0x60000...0x6ffff where state == .receiving && incoming.pointer:
                pointer.scroll(event, flags: keyboard.flags)
            case 0x70000...0x7ffff where state == .sending:
                stopSending(at: event & 0xffff)
            default: finish(failed: true)
            }
        }
    }

    private func releaseInput() {
        pointer.releaseAll()
        keyboard.releaseAll()
    }

    private func startReceiving(_ frame: Int32) {
        guard let devices = InputMode(rawValue: frame & 0x300000),
              let side = Side.entry(for: frame & ~0x300000) else {
            finish(failed: true)
            return
        }
        sender.reset()
        incoming = devices
        guard AXIsProcessTrusted() else {
            returnInput(frame & 0xffff, denied: true)
            return
        }
        if devices.pointer { pointer.start(frame, side: side) }
        show(.receiving, "Receiving \(devices.description)", devices.pointer
             ? "Move back through the \(side.name) edge to return. You can still use this Mac’s own devices."
             : "Use this Mac’s pointer normally. Press Esc or F8 on the PC to stop sending keys.")
    }

    private func returnInput(_ coordinate: Int32, denied: Bool = false) {
        releaseInput()
        show(.returning, denied ? "Receiving blocked" : "Returning input",
             denied ? "Open Accessibility Settings and allow Switchboard to receive input." : "Waiting for the PC to stop sending.")
        if sendFrame(0x70000 | coordinate) != 1 { finish(failed: true) }
    }

    func local() {
        if !mode.pointer {
            show(.local, "Connected · Local input", "Choose Send input or press F8 to share this keyboard. The PC’s mouse stays local.")
            return
        }
        guard let side = outgoing?.name else {
            show(.local, "Connected · Local input", "Arrange the Mac next to a display in Windows to choose the handoff edge.")
            return
        }
        show(.local, "Connected · Local input", "Move to the \(side) edge of the main display to send input, or press F8 while this window is focused.")
    }

    @objc func switchMode() {
        if state == .sending { stopSending() }
        else if state == .local && isActive && panel.isKeyWindow { sendInput(automatic: false) }
    }

    private func sendInput(automatic: Bool) {
        guard !mode.pointer || outgoing != nil else { return }
        guard sender.capture(panel, side: outgoing ?? .left, mode: mode, automatic: automatic) else {
            finish(failed: true)
            return
        }
        sending()
    }

    private func sending() {
        show(.sending, "Sending \(mode.description)", mode.pointer
             ? "Move back through the facing edge, press Esc or F8, or leave this window to return."
             : "Keep this window focused and use the PC’s mouse. Press Esc or F8 to stop sending keys.")
    }

    func blur() {
        if state == .sending { stopSending(focus: false) }
    }

    private func stopSending(at coordinate: Int32? = nil, focus: Bool = true) {
        let stopped = sendFrame(3) == 1
        local()
        sender.restore(at: coordinate, focus: focus)
        if !stopped { finish(failed: true) }
    }

    @objc func disconnect() { finish(failed: false) }

    func finish(failed: Bool) {
        timer?.invalidate()
        timer = nil
        if let activity {
            ProcessInfo.processInfo.endActivity(activity)
            self.activity = nil
        }
        if state == .sending { _ = sendFrame(3) }
        state = .idle
        outgoing = nil
        sender.restore()
        endSession()
        releaseInput()
        refreshLAN()
        show(.idle, failed ? "Connection failed or lost" : "Local input",
             failed ? "Check the network and choose Listen again." : "Choose Listen here or connect to another computer on the LAN.")
    }
}
