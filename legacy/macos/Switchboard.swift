import AppKit
import ApplicationServices

@_silgen_name("sb_discover") private func discover() -> Int32
@_silgen_name("sb_forget") private func forgetPeer() -> Int32

private func localAddresses() -> [String] {
    var head: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&head) == 0, let first = head else { return [] }
    defer { freeifaddrs(first) }
    var addresses: [String] = []
    for node in sequence(first: first, next: { $0.pointee.ifa_next }) {
        let item = node.pointee
        guard item.ifa_flags & UInt32(IFF_UP) != 0,
              let addr = item.ifa_addr, addr.pointee.sa_family == AF_INET else { continue }
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        guard getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count),
                          nil, 0, NI_NUMERICHOST) == 0 else { continue }
        let ip = String(cString: host)
        let parts = ip.split(separator: ".").compactMap { Int($0) }
        guard parts.count == 4, parts[0] == 10 || (parts[0] == 192 && parts[1] == 168)
            || (parts[0] == 172 && (16...31).contains(parts[1])) else { continue }
        if String(cString: item.ifa_name).hasPrefix("en") { addresses.insert(ip, at: 0) }
        else { addresses.append(ip) }
    }
    return addresses
}

/// A rounded, theme-aware surface that groups related controls.
private final class Card: NSView {
    private let rows: NSStackView

    init(_ views: [NSView]) {
        rows = NSStackView(views: views)
        super.init(frame: .zero)
        wantsLayer = true
        rows.orientation = .vertical
        rows.alignment = .leading
        rows.spacing = 10
        rows.translatesAutoresizingMaskIntoConstraints = false
        addSubview(rows)
        NSLayoutConstraint.activate([
            rows.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 14),
            rows.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -14),
            rows.topAnchor.constraint(equalTo: topAnchor, constant: 12),
            rows.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -12),
        ])
        for view in views { view.widthAnchor.constraint(equalTo: rows.widthAnchor).isActive = true }
    }

    required init?(coder: NSCoder) { return nil }

    override var wantsUpdateLayer: Bool { true }

    override func updateLayer() {
        layer?.cornerRadius = 10
        layer?.borderWidth = 1
        layer?.backgroundColor = NSColor.controlBackgroundColor.cgColor
        layer?.borderColor = NSColor.separatorColor.cgColor
    }
}

private func caption(_ text: String) -> NSTextField {
    let label = NSTextField(labelWithString: text)
    label.font = .systemFont(ofSize: 13, weight: .medium)
    label.textColor = .secondaryLabelColor
    label.widthAnchor.constraint(equalToConstant: 104).isActive = true
    return label
}

private func row(_ views: [NSView]) -> NSStackView {
    let row = NSStackView(views: views)
    row.spacing = 10
    return row
}

@main
final class Switchboard: NSApplication, NSApplicationDelegate, NSWindowDelegate {
    enum State { case idle, listening, connecting, local, sending, receiving, returning }
    var state = State.idle
    let keyboard = RemoteKeyboard()
    let pointer = RemotePointer()
    let sender = Sender()
    var timer: Timer?
    var activity: NSObjectProtocol?
    var panel: NSWindow!
    private var filled = ""
    private lazy var lan = NSPopUpButton()
    private lazy var peer = NSTextField()
    private lazy var detected = NSTextField(labelWithString: "Searching the LAN…")
    private lazy var layout = NSTextField(labelWithString: "Handoff edge · Set automatically by Windows")
    var outgoing: Side?
    var incoming = InputMode.both
    private lazy var modes = NSSegmentedControl(labels: ["Both", "Keyboard only", "Trackpad only"],
                                                trackingMode: .selectOne, target: self, action: #selector(modeChanged))
    var mode: InputMode { InputMode(rawValue: Int32(modes.selectedSegment) << 20) ?? .both }
    private lazy var speed = NSSlider(value: 1.5, minValue: 0.5, maxValue: 4.0,
                                      target: self, action: #selector(speedChanged))
    private let speedLabel = NSTextField(labelWithString: "1.5×")

    @objc private func speedChanged() {
        let factor = (speed.doubleValue * 10).rounded() / 10
        sender.speed = CGFloat(factor)
        speedLabel.stringValue = String(format: "%.1f×", factor)
        UserDefaults.standard.set(factor, forKey: "trackpadSpeed")
    }
    private lazy var access = NSButton(title: "Open Accessibility Settings", target: self, action: #selector(openAccess))
    private lazy var permission = NSTextField(labelWithString: "")
    private lazy var receive = NSButton(title: "Listen", target: self, action: #selector(listen))
    private lazy var connect = NSButton(title: "Connect", target: self, action: #selector(join))
    private lazy var forget = NSButton(title: "Forget", target: self, action: #selector(clearTrust))
    lazy var match = NSButton(title: "Match", target: self, action: #selector(approve))
    private lazy var toggle = NSButton(title: "Send input (F8)", target: self, action: #selector(switchMode))
    private lazy var stop = NSButton(title: "Disconnect", target: self, action: #selector(disconnect))
    private lazy var status = NSTextField(labelWithString: "Local input")
    private lazy var detail = NSTextField(wrappingLabelWithString: "")

    static func main() {
        let app = Switchboard.shared
        app.setActivationPolicy(.regular)
        app.delegate = app as! Switchboard
        app.run()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let bar = NSMenu()
        let appMenu = NSMenu()
        bar.addItem(withTitle: "", action: nil, keyEquivalent: "").submenu = appMenu
        appMenu.addItem(withTitle: "Quit Switchboard", action: #selector(terminate(_:)), keyEquivalent: "q")
        let edit = NSMenu(title: "Edit")
        bar.addItem(withTitle: "", action: nil, keyEquivalent: "").submenu = edit
        for (name, action, key) in [("Cut", #selector(NSText.cut(_:)), "x"),
                                    ("Copy", #selector(NSText.copy(_:)), "c"),
                                    ("Paste", #selector(NSText.paste(_:)), "v"),
                                    ("Select All", #selector(NSText.selectAll(_:)), "a")] {
            edit.addItem(withTitle: name, action: action, keyEquivalent: key)
        }
        mainMenu = bar
        panel = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 512, height: 420),
                         styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        panel.title = "Switchboard"
        panel.delegate = self
        panel.isReleasedWhenClosed = false
        panel.acceptsMouseMovedEvents = true
        peer.placeholderString = "Automatic or manual IPv4"
        modes.selectedSegment = 0
        speed.doubleValue = UserDefaults.standard.object(forKey: "trackpadSpeed") as? Double ?? 1.5
        speedLabel.font = .monospacedDigitSystemFont(ofSize: 13, weight: .medium)
        speedLabel.widthAnchor.constraint(equalToConstant: 46).isActive = true
        speed.setContentHuggingPriority(.defaultLow, for: .horizontal)
        speedChanged()
        permission.font = .systemFont(ofSize: 12)
        permission.lineBreakMode = .byTruncatingTail
        layout.textColor = .secondaryLabelColor
        layout.font = .systemFont(ofSize: 12)
        status.font = .monospacedDigitSystemFont(ofSize: 20, weight: .semibold)
        detail.font = .systemFont(ofSize: 13)
        detail.textColor = .secondaryLabelColor
        detected.textColor = .secondaryLabelColor
        detected.font = .systemFont(ofSize: 12)
        detail.heightAnchor.constraint(equalToConstant: 36).isActive = true
        // Indigo marks the actions that move things forward.
        for button in [connect, toggle, match] { button.bezelColor = .systemIndigo }
        for button in [receive, connect, toggle, stop, forget, match, access] { button.controlSize = .large }
        access.controlSize = .regular
        let connection = Card([
            row([caption("This Mac"), lan, receive]),
            row([caption("Other PC"), peer, connect]),
            detected,
        ])
        let sharing = Card([
            row([caption("Send from Mac"), modes]),
            row([caption("Pointer speed"), speed, speedLabel]),
            layout,
            row([permission, NSView(), access]),
        ])
        let header = row([status, NSView(), match])
        let stack = NSStackView(views: [
            header,
            detail,
            connection,
            sharing,
            row([toggle, NSView(), forget, stop]),
        ])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 14
        stack.setCustomSpacing(4, after: header)
        stack.edgeInsets = NSEdgeInsets(top: 18, left: 20, bottom: 20, right: 20)
        for view in stack.arrangedSubviews {
            view.widthAnchor.constraint(equalToConstant: 472).isActive = true
        }
        for control in [lan, peer] as [NSControl] {
            control.setContentHuggingPriority(.defaultLow, for: .horizontal)
        }
        panel.contentView = stack
        panel.setContentSize(stack.fittingSize)
        refreshLAN()
        show(.idle, "Local input", "Choose Listen on one computer and Connect on the other. Either computer can then send input.")
        let search = Timer(timeInterval: 0.5, target: self, selector: #selector(searchLAN), userInfo: nil, repeats: true)
        RunLoop.main.add(search, forMode: .common)
        panel.initialFirstResponder = lan
        panel.center()
        panel.makeKeyAndOrderFront(nil)
        activate(ignoringOtherApps: true)
    }

    @objc private func searchLAN() {
        guard state == .idle else { return }
        let ip = UInt32(bitPattern: discover())
        let address = ip == 0 ? "" : [24, 16, 8, 0].map { String((ip >> $0) & 255) }.joined(separator: ".")
        detected.stringValue = address.isEmpty ? "Searching the LAN… You can also enter an address." : "Found computer at \(address)"
        guard peer.currentEditor() == nil, peer.stringValue.isEmpty || peer.stringValue == filled else { return }
        filled = address
        peer.stringValue = address
    }

    @objc private func clearTrust() {
        guard state == .idle else { return }
        let ok = forgetPeer() == 1
        show(.idle, ok ? "Pairing forgotten" : "Couldn’t forget pairing",
             ok ? "Compare numbers again next time you connect." : "Try again before connecting.")
    }

    func refreshLAN() {
        let previous = lan.titleOfSelectedItem
        lan.removeAllItems()
        lan.addItems(withTitles: localAddresses())
        if let previous, lan.itemTitles.contains(previous) { lan.selectItem(withTitle: previous) }
        if lan.numberOfItems == 0 { lan.addItem(withTitle: "No private IPv4") }
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        if state == .idle { refreshLAN() }
        refreshAccess()
    }

    @objc private func modeChanged() {
        sender.reset()
        if state == .local { local() }
        else if state == .idle { show(.idle, "Local input", "Choose Listen here or connect to another computer on the LAN.") }
    }

    @objc private func openAccess() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility") {
            NSWorkspace.shared.open(url)
        }
    }

    private func refreshAccess() {
        let allowed = AXIsProcessTrusted()
        permission.stringValue = allowed ? "Receiving enabled" : "Allow Accessibility to receive input"
        permission.textColor = allowed ? .secondaryLabelColor : .systemOrange
        access.isEnabled = !allowed
    }

    func show(_ next: State, _ title: String, _ hint: String) {
        state = next
        status.stringValue = title
        status.textColor = next == .sending || next == .receiving ? .systemOrange
            : next == .listening || next == .connecting ? .systemIndigo : .labelColor
        detail.stringValue = hint
        for control in [lan, peer, connect, receive, forget] as [NSControl] { control.isEnabled = next == .idle }
        refreshAccess()
        modes.isEnabled = next == .idle || next == .local
        if next == .receiving {
            layout.stringValue = incoming.pointer ? "Return edge · \(pointer.entrySide.name.capitalized)" : "The pointer stays local"
        } else if !mode.pointer {
            layout.stringValue = "Keyboard only · Use Send input or F8"
        } else if let outgoing {
            layout.stringValue = "Mac handoff edge · \(outgoing.name.capitalized) (from Windows)"
        } else if next == .local {
            layout.stringValue = "Waiting for the Windows display layout…"
        } else {
            layout.stringValue = "Handoff edge · Set automatically by Windows"
        }
        match.isEnabled = false
        toggle.isEnabled = (next == .local && (!mode.pointer || outgoing != nil)) || next == .sending
        toggle.title = next == .sending ? "Return local (F8)" : "Send input (F8)"
        stop.isEnabled = next != .idle
        stop.title = next == .listening || next == .connecting ? "Cancel" : "Disconnect"
        if next != .idle { detected.stringValue = "" }
    }

    func waitingForPeer() {
        match.isEnabled = false
        detail.stringValue = "Waiting for approval on the other computer."
    }

    @objc private func listen() {
        guard state == .idle else { return }
        refreshLAN()
        guard let address = lan.titleOfSelectedItem, address.contains(".") else {
            show(.idle, "No LAN address", "Join a private network and choose Listen again.")
            return
        }
        start(address, listening: true)
    }

    @objc private func join() {
        guard state == .idle else { return }
        start(peer.stringValue, listening: false)
    }

    override func sendEvent(_ event: NSEvent) {
        guard state == .local || state == .sending, isActive, panel.isKeyWindow else {
            super.sendEvent(event)
            return
        }
        // Ignore our own queued CGEvents even after a rapid direction change.
        if event.cgEvent?.getIntegerValueField(.eventSourceUserData) == remoteEventTag { return }
        if event.type == .keyDown || event.type == .keyUp {
            if event.keyCode == 100 || (event.keyCode == 53 && state == .sending) {
                if event.type == .keyDown && !event.isARepeat { switchMode() }
                return
            }
        }
        guard state == .sending else { super.sendEvent(event); return }
        switch event.type {
        case .keyDown, .keyUp, .flagsChanged:
            guard mode.keys else { super.sendEvent(event); return }
            if !sender.forward(event) { finish(failed: true) }
        case .mouseMoved, .scrollWheel,
             .leftMouseDragged, .rightMouseDragged, .otherMouseDragged,
             .leftMouseDown, .rightMouseDown, .otherMouseDown,
             .leftMouseUp, .rightMouseUp, .otherMouseUp:
            guard mode.pointer else { super.sendEvent(event); return }
            if !sender.forward(event) { finish(failed: true) }
        default: super.sendEvent(event)
        }
    }

    func windowDidResignKey(_ notification: Notification) { blur() }
    func applicationWillResignActive(_ notification: Notification) { blur() }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
    func applicationWillTerminate(_ notification: Notification) { disconnect() }
}
