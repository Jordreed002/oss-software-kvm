import AppKit

enum Keyboard {
    // Physical key positions. Bit 8 denotes the Set 1 E0 prefix.
    static let scans: [CGKeyCode: Int32] = {
        var map: [CGKeyCode: Int32] = [
            53: 0x01, 48: 0x0f, 36: 0x1c, 42: 0x2b, 50: 0x29, 49: 0x39,
            10: 0x56, 57: 0x3a, 56: 0x2a, 60: 0x36, 59: 0x1d, 62: 0x11d,
            58: 0x38, 61: 0x138, 55: 0x15b, 54: 0x15c,
            // Help/Insert, Delete, Home, End, Page Up/Down, arrows
            114: 0x152, 117: 0x153, 115: 0x147, 119: 0x14f, 116: 0x149,
            121: 0x151, 123: 0x14b, 124: 0x14d, 125: 0x150, 126: 0x148,
            // Keypad
            71: 0x45, 75: 0x135, 67: 0x37, 78: 0x4a, 69: 0x4e, 76: 0x11c,
            82: 0x52, 65: 0x53, 83: 0x4f, 84: 0x50, 85: 0x51, 86: 0x4b,
            87: 0x4c, 88: 0x4d, 89: 0x47, 91: 0x48, 92: 0x49
        ]
        func row(_ start: Int32, _ keys: [CGKeyCode]) {
            for (offset, key) in keys.enumerated() { map[key] = start + Int32(offset) }
        }
        row(0x02, [18,19,20,21,23,22,26,28,25,29,27,24,51])
        row(0x10, [12,13,14,15,17,16,32,34,31,35,33,30])
        row(0x1e, [0,1,2,3,5,4,38,40,37,41,39])
        row(0x2c, [6,7,8,9,11,45,46,43,47,44])
        row(0x3b, [122,120,99,118,96,97,98,100,101,109])
        row(0x57, [103,111])
        row(0x64, [105,107,113,106,64,79,80,90])
        return map
    }()
    static let keys = Dictionary(uniqueKeysWithValues: scans.map { ($1, $0) })

    // Device-dependent masks distinguish both sides even when both are down.
    static let modifiers: [CGKeyCode: (UInt, CGEventFlags)] = [
        59: (0x01, .maskControl), 62: (0x2000, .maskControl),
        56: (0x02, .maskShift), 60: (0x04, .maskShift),
        55: (0x08, .maskCommand), 54: (0x10, .maskCommand),
        58: (0x20, .maskAlternate), 61: (0x40, .maskAlternate)
    ]
}

final class RemoteKeyboard {
    private var held = Set<CGKeyCode>()
    private let source = remoteEventSource()

    func apply(_ frame: Int32) {
        guard let key = Keyboard.keys[frame & 0x1ff] else { return }
        post(key, down: frame & 0x200 != 0)
    }

    private func post(_ key: CGKeyCode, down: Bool) {
        let wasDown = held.contains(key)
        if down && wasDown && Keyboard.modifiers[key] != nil { return }
        guard down || wasDown,
              let event = CGEvent(keyboardEventSource: source, virtualKey: key, keyDown: down)
        else { return }
        if down { held.insert(key) } else { held.remove(key) }
        if Keyboard.modifiers[key] != nil || key == 57 { event.type = .flagsChanged }
        event.flags = flags
        if down && wasDown { event.setIntegerValueField(.keyboardEventAutorepeat, value: 1) }
        event.setIntegerValueField(.eventSourceUserData, value: remoteEventTag)
        event.post(tap: .cghidEventTap)
    }

    var flags: CGEventFlags {
        var flags: CGEventFlags = []
        for code in held {
            if let (side, flag) = Keyboard.modifiers[code] {
                flags.formUnion(flag)
                flags.insert(CGEventFlags(rawValue: UInt64(side)))
            }
        }
        return flags
    }

    func releaseAll() {
        for key in held where Keyboard.modifiers[key] == nil { post(key, down: false) }
        for key in held { post(key, down: false) }
    }
}
