import AppKit

enum Side: Int32 {
    case left = 0, right, top, bottom

    var horizontal: Bool { self == .top || self == .bottom }
    var name: String { ["left", "right", "top", "bottom"][Int(rawValue)] }

    func startFrame(_ coordinate: Int32) -> Int32 {
        let opposite = rawValue ^ 1
        let base: Int32 = horizontal ? 0x80000 : 0x20000
        return base | ((opposite & 1) << 16) | coordinate
    }

    static func entry(for frame: Int32) -> Side? {
        switch frame >> 16 {
        case 2: return .left
        case 3: return .right
        case 8: return .top
        case 9: return .bottom
        default: return nil
        }
    }
}

// Quartz coordinates increase downwards. Keep the endpoints on visible pixels.
struct ScreenEdge {
    let bounds: CGRect
    let side: Side

    private var length: CGFloat { max(1, (side.horizontal ? bounds.width : bounds.height) - 1) }

    func distance(_ point: CGPoint) -> CGFloat {
        switch side {
        case .left: return point.x - bounds.minX
        case .right: return bounds.maxX - 1 - point.x
        case .top: return point.y - bounds.minY
        case .bottom: return bounds.maxY - 1 - point.y
        }
    }

    func coordinate(_ point: CGPoint) -> Int32 {
        let offset = side.horizontal ? point.x - bounds.minX : point.y - bounds.minY
        return Int32((min(1, max(0, offset / length)) * 65535).rounded())
    }

    func point(_ coordinate: Int32, inset: CGFloat) -> CGPoint {
        let offset = CGFloat(coordinate) * length / 65535
        switch side {
        case .left: return CGPoint(x: bounds.minX + inset, y: bounds.minY + offset)
        case .right: return CGPoint(x: bounds.maxX - 1 - inset, y: bounds.minY + offset)
        case .top: return CGPoint(x: bounds.minX + offset, y: bounds.minY + inset)
        case .bottom: return CGPoint(x: bounds.minX + offset, y: bounds.maxY - 1 - inset)
        }
    }
}

final class RemotePointer {
    private let source = remoteEventSource()
    private var entry = ScreenEdge(bounds: .zero, side: .left)
    var entrySide: Side { entry.side }
    private var position = CGPoint.zero
    private var returnArmed = false
    private var earliestReturn: TimeInterval = 0
    private var lastMotion: TimeInterval = 0
    private var held = [Int]()
    private var wheel: Int32 = 0
    private var lastClick: (id: Int, time: TimeInterval, point: CGPoint, count: Int64)?
    private let buttons: [(CGMouseButton, CGEventType, CGEventType, CGEventType)] = [
        (.left, .leftMouseDown, .leftMouseUp, .leftMouseDragged),
        (.right, .rightMouseDown, .rightMouseUp, .rightMouseDragged),
        (.center, .otherMouseDown, .otherMouseUp, .otherMouseDragged)
    ]

    func start(_ frame: Int32, side: Side) {
        returnArmed = false
        earliestReturn = ProcessInfo.processInfo.systemUptime + 0.16
        entry = ScreenEdge(bounds: CGDisplayBounds(CGMainDisplayID()), side: side)
        position = entry.point(frame & 0xffff, inset: 4)
        CGWarpMouseCursorPosition(position)
        mouse(.mouseMoved, id: 0, flags: [])
    }

    // Reconcile physical pointer movement between batches of network events.
    func syncPosition() {
        // Quartz posts asynchronously. Do not rewind to a previous event
        // while a continuous stream of motion is still being delivered.
        guard ProcessInfo.processInfo.systemUptime - lastMotion > 0.04 else { return }
        guard let point = CGEvent(source: nil)?.location, entry.bounds.contains(point) else { return }
        if abs(point.x - position.x) >= 1 || abs(point.y - position.y) >= 1 {
            position = point
        }
    }

    private func mouse(_ type: CGEventType, id: Int, flags: CGEventFlags,
                       dx: Int32 = 0, dy: Int32 = 0) {
        guard let event = CGEvent(mouseEventSource: source, mouseType: type,
                                  mouseCursorPosition: position, mouseButton: buttons[id].0) else { return }
        event.flags = flags.union(CGEventSource.flagsState(.hidSystemState))
        event.setIntegerValueField(.mouseEventButtonNumber, value: Int64(id))
        event.setIntegerValueField(.mouseEventDeltaX, value: Int64(dx))
        event.setIntegerValueField(.mouseEventDeltaY, value: Int64(dy))
        if let click = lastClick, click.id == id, type != .mouseMoved {
            event.setIntegerValueField(.mouseEventClickState, value: click.count)
        }
        event.setIntegerValueField(.eventSourceUserData, value: remoteEventTag)
        event.post(tap: .cghidEventTap)
    }

    func move(_ frame: Int32, flags: CGEventFlags) -> Int32? {
        lastMotion = ProcessInfo.processInfo.systemUptime
        let dx = (frame << 8) >> 20
        let dy = (frame << 20) >> 20
        let rect = entry.bounds
        position.x = min(rect.maxX - 1, max(rect.minX, position.x + CGFloat(dx)))
        position.y = min(rect.maxY - 1, max(rect.minY, position.y + CGFloat(dy)))
        let type: CGEventType = held.last.map { buttons[$0].3 } ?? .mouseMoved
        mouse(type, id: held.last ?? 0, flags: flags, dx: dx, dy: dy)
        let delta = entry.side.horizontal ? dy : dx
        let outward = entry.side == .top || entry.side == .left ? delta < 0 : delta > 0
        if entry.distance(position) >= 24 { returnArmed = true }
        guard returnArmed, held.isEmpty, outward, entry.distance(position) <= 0 else { return nil }
        returnArmed = false
        guard ProcessInfo.processInfo.systemUptime >= earliestReturn else { return nil }
        return entry.coordinate(position)
    }

    func button(_ frame: Int32, flags: CGEventFlags) {
        let id = Int(frame & 255)
        let down = frame & 256 != 0
        guard buttons.indices.contains(id), down != held.contains(id) else { return }
        if down {
            held.append(id)
            let now = ProcessInfo.processInfo.systemUptime
            var count: Int64 = 1
            if let old = lastClick, old.id == id, now - old.time <= NSEvent.doubleClickInterval,
               abs(old.point.x - position.x) < 4, abs(old.point.y - position.y) < 4 {
                count = old.count + 1
            }
            lastClick = (id, now, position, count)
        } else {
            held.removeAll { $0 == id }
        }
        mouse(down ? buttons[id].1 : buttons[id].2, id: id, flags: flags)
    }

    func scroll(_ frame: Int32, flags: CGEventFlags) {
        wheel += Int32(Int16(truncatingIfNeeded: frame))
        let lines = wheel / 120
        wheel %= 120
        guard lines != 0, let event = CGEvent(scrollWheelEvent2Source: source, units: .line,
                                             wheelCount: 1, wheel1: lines, wheel2: 0, wheel3: 0) else { return }
        event.location = position
        event.flags = flags.union(CGEventSource.flagsState(.hidSystemState))
        event.setIntegerValueField(.eventSourceUserData, value: remoteEventTag)
        event.post(tap: .cghidEventTap)
    }

    func releaseAll() {
        for id in held { button(0x50000 | Int32(id), flags: []) }
        lastClick = nil
        wheel = 0
    }
}
