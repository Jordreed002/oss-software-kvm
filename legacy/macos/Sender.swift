import AppKit

@_silgen_name("sb_send") func sendFrame(_ frame: Int32) -> Int32

@MainActor
final class Sender {
    var speed: CGFloat = 1.5
    private var originalCoalescing = true
    private var edge = ScreenEdge(bounds: .zero, side: .left)
    private var coordinate: Int32 = 0
    private var armed = false
    private var deadline: TimeInterval?
    private var previous: NSRunningApplication?
    private var captured = false
    private var capturedAt: TimeInterval = 0
    private var sent = Set<CGKeyCode>()
    private var remainder = CGPoint.zero
    private var wheel: CGFloat = 0

    func reset() {
        armed = false
        deadline = nil
        previous = nil
    }

    // Activation can complete on a later run loop turn.
    func checkEdge(_ panel: NSWindow, side: Side) -> Bool {
        if let deadline {
            if NSApp.isActive && panel.isKeyWindow {
                self.deadline = nil
                return true
            }
            if ProcessInfo.processInfo.systemUptime >= deadline { reset() }
            return false
        }
        guard let point = CGEvent(source: nil)?.location else { return false }
        edge = ScreenEdge(bounds: CGDisplayBounds(CGMainDisplayID()), side: side)
        guard edge.bounds.contains(point), NSEvent.pressedMouseButtons == 0 else {
            armed = false
            return false
        }
        let distance = edge.distance(point)
        if distance >= 12 { armed = true }
        guard armed, distance < 1 else { return false }
        armed = false
        coordinate = edge.coordinate(point)
        if !NSApp.isActive { previous = NSWorkspace.shared.frontmostApplication }
        deadline = ProcessInfo.processInfo.systemUptime + 1
        if panel.isMiniaturized { panel.deminiaturize(nil) }
        panel.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        return false
    }

    func capture(_ panel: NSWindow, side: Side, mode: InputMode, automatic: Bool) -> Bool {
        guard NSApp.isActive, panel.isKeyWindow else { return false }
        deadline = nil
        if !mode.pointer {
            // The wire format still requires an edge and coordinate.
            return sendFrame(side.startFrame(32768) | mode.rawValue) == 1
        }
        if !automatic {
            edge = ScreenEdge(bounds: CGDisplayBounds(CGMainDisplayID()), side: side)
            coordinate = edge.coordinate(CGEvent(source: nil)?.location ?? .zero)
        }
        // Park over the key window so AppKit routes clicks and scrolls here.
        let center = CGPoint(x: panel.frame.midX, y: CGDisplayBounds(CGMainDisplayID()).height - panel.frame.midY)
        guard CGAssociateMouseAndMouseCursorPosition(0) == .success else { return false }
        captured = true
        originalCoalescing = NSEvent.isMouseCoalescingEnabled
        NSEvent.isMouseCoalescingEnabled = false
        NSCursor.hide()
        guard CGWarpMouseCursorPosition(center) == .success else { return false }
        capturedAt = ProcessInfo.processInfo.systemUptime
        return sendFrame(edge.side.startFrame(coordinate) | mode.rawValue) == 1
    }

    func restore(at returned: Int32? = nil, focus: Bool = true) {
        defer { reset() }
        if captured {
            captured = false
            NSEvent.isMouseCoalescingEnabled = originalCoalescing
            CGWarpMouseCursorPosition(edge.point(returned ?? coordinate, inset: 6))
            CGAssociateMouseAndMouseCursorPosition(1)
            NSCursor.unhide()
        }
        sent.removeAll()
        remainder = .zero
        wheel = 0
        if focus, NSApp.isActive, let previous, !previous.isTerminated {
            previous.activate(options: [.activateIgnoringOtherApps])
        }
    }

    func forward(_ event: NSEvent) -> Bool {
        switch event.type {
        case .mouseMoved, .leftMouseDragged, .rightMouseDragged, .otherMouseDragged:
            // Ignore queued movement from the activation and cursor warp.
            guard event.timestamp >= capturedAt else { return true }
            remainder.x += event.deltaX * speed
            remainder.y += event.deltaY * speed
            var x = Int32(remainder.x)
            var y = Int32(remainder.y)
            remainder.x -= CGFloat(x)
            remainder.y -= CGFloat(y)
            while x != 0 || y != 0 {
                let dx = min(2047, max(-2048, x))
                let dy = min(2047, max(-2048, y))
                guard sendFrame(0x10000000 | ((dx & 0xfff) << 12) | (dy & 0xfff)) == 1 else { return false }
                x -= dx
                y -= dy
            }
        case .leftMouseDown, .rightMouseDown, .otherMouseDown, .leftMouseUp, .rightMouseUp, .otherMouseUp:
            guard (0...2).contains(event.buttonNumber) else { return true }
            let down = [.leftMouseDown, .rightMouseDown, .otherMouseDown].contains(event.type)
            return sendFrame(0x50000 | (down ? 256 : 0) | Int32(event.buttonNumber)) == 1
        case .scrollWheel:
            wheel += event.scrollingDeltaY * (event.hasPreciseScrollingDeltas ? 3 : 120)
            while abs(wheel) >= 1 {
                let units = Int32(min(32767, max(-32768, wheel)))
                guard sendFrame(0x60000 | (units & 0xffff)) == 1 else { return false }
                wheel -= CGFloat(units)
            }
        case .keyDown, .keyUp, .flagsChanged:
            let key = event.keyCode
            guard let scan = Keyboard.scans[key] else { return true }
            let frame = 0x10000 | scan
            if key == 57 {
                return sendFrame(frame | 0x200) == 1 && sendFrame(frame) == 1
            }
            let down: Bool
            if event.type == .flagsChanged {
                guard let (mask, _) = Keyboard.modifiers[key] else { return true }
                down = event.modifierFlags.rawValue & mask != 0
                if down && sent.contains(key) { return true }
            } else {
                down = event.type == .keyDown
            }
            if down { sent.insert(key) }
            else if sent.remove(key) == nil { return true }
            return sendFrame(frame | (down ? 0x200 : 0)) == 1
        default: break
        }
        return true
    }
}
