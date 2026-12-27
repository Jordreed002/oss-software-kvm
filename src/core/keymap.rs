//! Keyboard mapping shared by every platform: one source of truth for the
//! native-keycode <-> wire-scan tables, plus the sender-side shortcut
//! translator that makes Mac and PC keyboards feel native on the other OS.
//!
//! # Wire format
//! Keys travel as PC set-1 make codes in a `u16`; bit `0x100` is the `E0`
//! prefix. The convention is exactly what Windows reports in `WM_KEYDOWN`
//! (`lParam` scan + extended bit), so Windows needs no table. Two quirks of
//! that convention matter everywhere else:
//!
//! * **Num Lock is `0x145`, Pause is `0x45`.** Windows flags Num Lock as an
//!   extended key and reports Pause (really `E1 1D 45`) as plain `0x45`.
//!   Ctrl+Pause (Break) arrives as `0x146`; it is accepted as Pause.
//! * **Print Screen is `0x137`**; Alt+Print Screen (SysRq) arrives as `0x154`
//!   and is accepted as Print Screen.
//!
//! Keys are mapped by *physical position*: the scan code names the key cap
//! location on a PC keyboard, not the character. Character layout is the
//! receiver's business (its own keyboard layout setting).
//!
//! # Tables
//! Each table is a list of `(native, scan)` pairs that round-trip, plus a
//! list of one-way aliases (extra inputs that land on an existing key). The
//! lookup arrays are built at compile time and the build *fails* if a
//! round-trip pair is duplicated, so `scan_to_x(x_to_scan(k)?) == Some(k)`
//! holds for every key in a round-trip list.

// ---------------------------------------------------------------------------
// Wire scan-code names used below.
// ---------------------------------------------------------------------------

/// Named set-1 scan codes (with `0x100` = `E0`) for the keys the translator
/// and integrators need to reference.
pub mod scan {
    pub const ESCAPE: u16 = 0x01;
    pub const LEFT_CTRL: u16 = 0x1d;
    pub const LEFT_SHIFT: u16 = 0x2a;
    pub const RIGHT_SHIFT: u16 = 0x36;
    pub const LEFT_ALT: u16 = 0x38;
    pub const CAPS_LOCK: u16 = 0x3a;
    /// Pause/Break (see module docs: Windows reports it without `E0`).
    pub const PAUSE: u16 = 0x45;
    pub const SCROLL_LOCK: u16 = 0x46;
    pub const F13: u16 = 0x64;
    pub const F14: u16 = 0x65;
    pub const F15: u16 = 0x66;
    pub const RIGHT_CTRL: u16 = 0x11d;
    pub const PRINT_SCREEN: u16 = 0x137;
    /// Right Alt, AltGr on international layouts.
    pub const RIGHT_ALT: u16 = 0x138;
    pub const NUM_LOCK: u16 = 0x145;
    pub const INSERT: u16 = 0x152;
    /// Left Windows / Super / Mac Command.
    pub const LEFT_META: u16 = 0x15b;
    /// Right Windows / Super / Mac Command.
    pub const RIGHT_META: u16 = 0x15c;
    /// The PC Menu ("Application") key.
    pub const MENU: u16 = 0x15d;

    /// True for the eight modifier keys (Ctrl, Shift, Alt, Meta; both sides).
    #[must_use]
    pub const fn is_modifier(scan: u16) -> bool {
        matches!(
            scan,
            LEFT_CTRL
                | RIGHT_CTRL
                | LEFT_SHIFT
                | RIGHT_SHIFT
                | LEFT_ALT
                | RIGHT_ALT
                | LEFT_META
                | RIGHT_META
        )
    }
}

/// Wire scan codes fit in 9 bits.
const SCAN_SPACE: usize = 0x200;

// ---------------------------------------------------------------------------
// macOS virtual keycodes (kVK_*, Carbon HIToolbox/Events.h) <-> scan.
// ---------------------------------------------------------------------------

/// Round-trip pairs `(kVK, scan)`.
///
/// Notes on the non-obvious entries:
/// * `50` (kVK_ANSI_Grave) is the key left of `1` on ANSI keyboards -> `0x29`.
///   `10` (kVK_ISO_Section) -> `0x56` (the ISO key left of Z). On ISO Apple
///   keyboards macOS *swaps* these two codes relative to physical position;
///   see [`mac_iso_swap`].
/// * `114` Help sits where Insert is and is the Insert of Apple's extended
///   keyboards -> `0x152`.
/// * `71` keypad Clear sits where Num Lock is -> `0x145` (Num Lock).
///   (The legacy Swift table used `0x45`, which on this wire is Pause.)
/// * `63` fn is *not* listed: macOS consumes it (fn+arrows already arrive as
///   Home/End/etc.), and no PC receiver has a usable equivalent.
/// * `110` is the undocumented "PC application key" code macOS assigns to the
///   HID Menu usage -> `0x15d`.
/// * F13–F20 (`105,107,113,106,64,79,80,90`) -> PC F13–F20 `0x64..=0x6b`.
/// * JIS: `93` Yen -> `0x7d`, `94` underscore/Ro -> `0x73`, `95` keypad comma
///   -> `0x7e`, `102` Eisu -> `0x7b` (Muhenkan position), `104` Kana -> `0x79`
///   (Henkan position). Korean Lang1/Lang2 keys also report `104`/`102` on
///   macOS; see the one-way list.
/// * `72/73/74` volume keys (sent by some external keyboards) -> PC media
///   codes. Built-in Mac media keys are `NX_SYSDEFINED` events instead; see
///   [`nx_keytype_to_scan`].
const MAC_PAIRS: &[(u16, u16)] = &[
    // Number row: 1 2 3 4 5 6 7 8 9 0 - = Backspace
    (18, 0x02),
    (19, 0x03),
    (20, 0x04),
    (21, 0x05),
    (23, 0x06),
    (22, 0x07),
    (26, 0x08),
    (28, 0x09),
    (25, 0x0a),
    (29, 0x0b),
    (27, 0x0c),
    (24, 0x0d),
    (51, 0x0e),
    // Tab Q W E R T Y U I O P [ ] Return
    (48, 0x0f),
    (12, 0x10),
    (13, 0x11),
    (14, 0x12),
    (15, 0x13),
    (17, 0x14),
    (16, 0x15),
    (32, 0x16),
    (34, 0x17),
    (31, 0x18),
    (35, 0x19),
    (33, 0x1a),
    (30, 0x1b),
    (36, 0x1c),
    // A S D F G H J K L ; ' (backslash: ANSI row 2 / ISO key left of Return)
    (0, 0x1e),
    (1, 0x1f),
    (2, 0x20),
    (3, 0x21),
    (5, 0x22),
    (4, 0x23),
    (38, 0x24),
    (40, 0x25),
    (37, 0x26),
    (41, 0x27),
    (39, 0x28),
    (42, 0x2b),
    // Z X C V B N M , . /
    (6, 0x2c),
    (7, 0x2d),
    (8, 0x2e),
    (9, 0x2f),
    (11, 0x30),
    (45, 0x31),
    (46, 0x32),
    (43, 0x33),
    (47, 0x34),
    (44, 0x35),
    // Escape, grave/section, space, caps lock
    (53, 0x01),
    (50, 0x29),
    (10, 0x56),
    (49, 0x39),
    (57, 0x3a),
    // Modifiers: Shift, Control, Option(=Alt), Command(=Meta); left then right
    (56, 0x2a),
    (60, 0x36),
    (59, 0x1d),
    (62, 0x11d),
    (58, 0x38),
    (61, 0x138),
    (55, 0x15b),
    (54, 0x15c),
    // Menu (PC application key)
    (110, 0x15d),
    // F1..F12
    (122, 0x3b),
    (120, 0x3c),
    (99, 0x3d),
    (118, 0x3e),
    (96, 0x3f),
    (97, 0x40),
    (98, 0x41),
    (100, 0x42),
    (101, 0x43),
    (109, 0x44),
    (103, 0x57),
    (111, 0x58),
    // F13..F20
    (105, 0x64),
    (107, 0x65),
    (113, 0x66),
    (106, 0x67),
    (64, 0x68),
    (79, 0x69),
    (80, 0x6a),
    (90, 0x6b),
    // Help/Insert, Forward Delete, Home, End, Page Up, Page Down
    (114, 0x152),
    (117, 0x153),
    (115, 0x147),
    (119, 0x14f),
    (116, 0x149),
    (121, 0x151),
    // Arrows: left right down up
    (123, 0x14b),
    (124, 0x14d),
    (125, 0x150),
    (126, 0x148),
    // Keypad: Clear(=Num Lock) / * - + Enter = .
    (71, 0x145),
    (75, 0x135),
    (67, 0x37),
    (78, 0x4a),
    (69, 0x4e),
    (76, 0x11c),
    (81, 0x59),
    (65, 0x53),
    // Keypad digits 0..9
    (82, 0x52),
    (83, 0x4f),
    (84, 0x50),
    (85, 0x51),
    (86, 0x4b),
    (87, 0x4c),
    (88, 0x4d),
    (89, 0x47),
    (91, 0x48),
    (92, 0x49),
    // JIS: Yen, underscore (Ro), keypad comma, Eisu, Kana
    (93, 0x7d),
    (94, 0x73),
    (95, 0x7e),
    (102, 0x7b),
    (104, 0x79),
    // Volume up / down / mute
    (72, 0x130),
    (73, 0x12e),
    (74, 0x120),
];

/// One-way `(scan -> kVK)` aliases for PC keys a Mac keyboard lacks. Each
/// lands on the Mac key in the same physical place (Apple extended keyboards
/// put F13/F14/F15 where Print Screen/Scroll Lock/Pause are). These do *not*
/// round-trip: the Mac key maps back to its own canonical scan.
const MAC_SCAN_ALIASES: &[(u16, u16)] = &[
    (0x137, 105), // Print Screen -> F13
    (0x154, 105), // Alt+Print Screen (SysRq) -> F13
    (0x46, 107),  // Scroll Lock -> F14
    (0x45, 113),  // Pause -> F15
    (0x146, 113), // Ctrl+Pause (Break) -> F15
    (0x70, 104),  // JIS Katakana/Hiragana -> Kana
    (0x72, 104),  // Korean Hangul (HID Lang1) -> Kana (macOS uses 104 for Lang1)
    (0x71, 102),  // Korean Hanja (HID Lang2) -> Eisu (macOS uses 102 for Lang2)
];

const MAC_SPACE: usize = 128;
const NO_MAC: u16 = u16::MAX;

const MAC_TO_SCAN: [u16; MAC_SPACE] = {
    let mut t = [0u16; MAC_SPACE];
    let mut i = 0;
    while i < MAC_PAIRS.len() {
        let (k, s) = MAC_PAIRS[i];
        assert!((k as usize) < MAC_SPACE && (s as usize) < SCAN_SPACE && s != 0);
        assert!(t[k as usize] == 0, "duplicate Mac keycode in MAC_PAIRS");
        t[k as usize] = s;
        i += 1;
    }
    t
};

const SCAN_TO_MAC: [u16; SCAN_SPACE] = {
    let mut t = [NO_MAC; SCAN_SPACE];
    let mut i = 0;
    while i < MAC_PAIRS.len() {
        let (k, s) = MAC_PAIRS[i];
        assert!(t[s as usize] == NO_MAC, "duplicate scan in MAC_PAIRS");
        t[s as usize] = k;
        i += 1;
    }
    let mut i = 0;
    while i < MAC_SCAN_ALIASES.len() {
        let (s, k) = MAC_SCAN_ALIASES[i];
        assert!(
            t[s as usize] == NO_MAC,
            "Mac alias shadows a round-trip scan"
        );
        assert!(
            MAC_TO_SCAN[k as usize] != 0,
            "Mac alias targets an unmapped keycode"
        );
        t[s as usize] = k;
        i += 1;
    }
    t
};

/// macOS virtual keycode (`CGKeyCode`, kVK_*) -> wire scan. `None` for keys
/// that are never forwarded (fn = 63, unknown codes).
///
/// On ISO keyboards call [`mac_iso_swap`] on the keycode first.
///
/// ```ignore
/// assert_eq!(mac_to_scan(0), Some(0x1e));     // A
/// assert_eq!(mac_to_scan(55), Some(0x15b));   // Left Command -> Left Meta
/// assert_eq!(mac_to_scan(114), Some(0x152));  // Help -> Insert
/// assert_eq!(mac_to_scan(71), Some(0x145));   // keypad Clear -> Num Lock
/// assert_eq!(mac_to_scan(63), None);          // fn is never forwarded
/// ```
#[must_use]
pub fn mac_to_scan(keycode: u16) -> Option<u16> {
    MAC_TO_SCAN
        .get(usize::from(keycode))
        .copied()
        .filter(|&s| s != 0)
}

/// Wire scan -> macOS virtual keycode for `CGEventCreateKeyboardEvent`.
///
/// Many-to-one (intentional): Print Screen/SysRq -> F13, Scroll Lock -> F14,
/// Pause/Break -> F15, Katakana/Hiragana and Hangul -> Kana, Hanja -> Eisu.
/// `None` for keys macOS cannot express (F21–F24, browser/app launch keys,
/// Power/Sleep).
///
/// On ISO keyboards call [`mac_iso_swap`] on the result. For media keys
/// prefer [`scan_to_nx_keytype`]: posting kVK 72–74 does not change volume.
///
/// ```ignore
/// assert_eq!(scan_to_mac(0x1e), Some(0));     // A
/// assert_eq!(scan_to_mac(0x137), Some(105));  // Print Screen -> F13
/// assert_eq!(scan_to_mac(0x15d), Some(110));  // Menu -> PC application key
/// assert_eq!(mac_to_scan(scan_to_mac(0x2b).unwrap()), Some(0x2b));
/// ```
#[must_use]
pub fn scan_to_mac(scan: u16) -> Option<u16> {
    SCAN_TO_MAC
        .get(usize::from(scan))
        .copied()
        .filter(|&k| k != NO_MAC)
}

/// Swap kVK 10 (ISO §) and 50 (grave) — an involution.
///
/// On keyboards whose type is ISO (`KBGetLayoutType(LMGetKbdType()) ==
/// kKeyboardISO`), macOS reports the key left of `1` as 10 and the key left of
/// Z as 50, the reverse of their physical PC positions. Apply this to
/// captured keycodes before [`mac_to_scan`] and to [`scan_to_mac`] results
/// before posting, only when the local keyboard type is ISO, so the top-left
/// key always travels as `0x29` and the key left of Z as `0x56`.
///
/// ```ignore
/// assert_eq!(mac_iso_swap(10), 50);
/// assert_eq!(mac_iso_swap(50), 10);
/// assert_eq!(mac_iso_swap(0), 0);
/// ```
#[must_use]
pub const fn mac_iso_swap(keycode: u16) -> u16 {
    match keycode {
        10 => 50,
        50 => 10,
        k => k,
    }
}

/// macOS `NX_KEYTYPE_*` aux-control codes <-> scan, for media keys that macOS
/// delivers/accepts as `NSEventTypeSystemDefined` (subtype 8) events rather
/// than keycodes.
const NX_PAIRS: &[(u8, u16)] = &[
    (0, 0x130),  // NX_KEYTYPE_SOUND_UP -> Volume Up
    (1, 0x12e),  // NX_KEYTYPE_SOUND_DOWN -> Volume Down
    (7, 0x120),  // NX_KEYTYPE_MUTE -> Mute
    (16, 0x122), // NX_KEYTYPE_PLAY -> Play/Pause
    (17, 0x119), // NX_KEYTYPE_NEXT -> Next Track
    (18, 0x110), // NX_KEYTYPE_PREVIOUS -> Previous Track
];

/// `NX_KEYTYPE_*` media key captured on macOS -> wire scan. Brightness,
/// keyboard illumination and fast/rewind have no PC scan and return `None`.
#[must_use]
pub fn nx_keytype_to_scan(keytype: u8) -> Option<u16> {
    NX_PAIRS.iter().find(|p| p.0 == keytype).map(|p| p.1)
}

/// Wire scan -> `NX_KEYTYPE_*` to post on macOS (check this before
/// [`scan_to_mac`]).
///
/// ```ignore
/// assert_eq!(scan_to_nx_keytype(0x130), Some(0)); // Volume Up
/// assert_eq!(scan_to_nx_keytype(0x1e), None);
/// ```
#[must_use]
pub fn scan_to_nx_keytype(scan: u16) -> Option<u8> {
    NX_PAIRS.iter().find(|p| p.1 == scan).map(|p| p.0)
}

// ---------------------------------------------------------------------------
// Linux evdev KEY_* codes (linux/input-event-codes.h) <-> scan.
// ---------------------------------------------------------------------------

/// Round-trip pairs `(KEY_*, scan)` beyond the identity block.
///
/// evdev codes 1..=83 equal the set-1 make code (KEY_ESC=1 .. KEY_KPDOT=83),
/// *except* KEY_NUMLOCK (69), which is `0x145` on this wire because plain
/// `0x45` is Pause. Everything else is listed here.
const EVDEV_PAIRS: &[(u16, u16)] = &[
    (69, 0x145),  // KEY_NUMLOCK
    (86, 0x56),   // KEY_102ND (ISO key left of Z)
    (87, 0x57),   // KEY_F11
    (88, 0x58),   // KEY_F12
    (89, 0x73),   // KEY_RO (JIS \_ , ABNT2 /?)
    (90, 0x78),   // KEY_KATAKANA (HID Lang3)
    (91, 0x77),   // KEY_HIRAGANA (HID Lang4)
    (92, 0x79),   // KEY_HENKAN
    (93, 0x70),   // KEY_KATAKANAHIRAGANA
    (94, 0x7b),   // KEY_MUHENKAN
    (96, 0x11c),  // KEY_KPENTER
    (97, 0x11d),  // KEY_RIGHTCTRL
    (98, 0x135),  // KEY_KPSLASH
    (99, 0x137),  // KEY_SYSRQ (Print Screen)
    (100, 0x138), // KEY_RIGHTALT (AltGr)
    (102, 0x147), // KEY_HOME
    (103, 0x148), // KEY_UP
    (104, 0x149), // KEY_PAGEUP
    (105, 0x14b), // KEY_LEFT
    (106, 0x14d), // KEY_RIGHT
    (107, 0x14f), // KEY_END
    (108, 0x150), // KEY_DOWN
    (109, 0x151), // KEY_PAGEDOWN
    (110, 0x152), // KEY_INSERT
    (111, 0x153), // KEY_DELETE
    (113, 0x120), // KEY_MUTE
    (114, 0x12e), // KEY_VOLUMEDOWN
    (115, 0x130), // KEY_VOLUMEUP
    (116, 0x15e), // KEY_POWER
    (117, 0x59),  // KEY_KPEQUAL
    (119, 0x45),  // KEY_PAUSE
    (121, 0x7e),  // KEY_KPCOMMA (JIS / ABNT2 keypad comma)
    (122, 0x72),  // KEY_HANGEUL (HID Lang1)
    (123, 0x71),  // KEY_HANJA (HID Lang2)
    (124, 0x7d),  // KEY_YEN
    (125, 0x15b), // KEY_LEFTMETA
    (126, 0x15c), // KEY_RIGHTMETA
    (127, 0x15d), // KEY_COMPOSE (Menu)
    (128, 0x168), // KEY_STOP (browser stop)
    (140, 0x121), // KEY_CALC
    (142, 0x15f), // KEY_SLEEP
    (143, 0x163), // KEY_WAKEUP
    (155, 0x16c), // KEY_MAIL
    (156, 0x166), // KEY_BOOKMARKS (browser favourites)
    (157, 0x16b), // KEY_COMPUTER
    (158, 0x16a), // KEY_BACK
    (159, 0x169), // KEY_FORWARD
    (163, 0x119), // KEY_NEXTSONG
    (164, 0x122), // KEY_PLAYPAUSE
    (165, 0x110), // KEY_PREVIOUSSONG
    (166, 0x124), // KEY_STOPCD
    (172, 0x132), // KEY_HOMEPAGE
    (173, 0x167), // KEY_REFRESH
    (183, 0x64),  // KEY_F13
    (184, 0x65),  // KEY_F14
    (185, 0x66),  // KEY_F15
    (186, 0x67),  // KEY_F16
    (187, 0x68),  // KEY_F17
    (188, 0x69),  // KEY_F18
    (189, 0x6a),  // KEY_F19
    (190, 0x6b),  // KEY_F20
    (191, 0x6c),  // KEY_F21
    (192, 0x6d),  // KEY_F22
    (193, 0x6e),  // KEY_F23
    (194, 0x76),  // KEY_F24
    (217, 0x165), // KEY_SEARCH
    (226, 0x16d), // KEY_MEDIA (media select)
];

/// One-way `(KEY_* -> scan)` aliases: evdev keys that are the same physical
/// key as an existing scan.
const EVDEV_ALIASES: &[(u16, u16)] = &[
    (85, 0x29),   // KEY_ZENKAKUHANKAKU: JIS top-left key == grave position
    (95, 0x7e),   // KEY_KPJPCOMMA -> keypad comma
    (200, 0x122), // KEY_PLAYCD -> Play/Pause
    (201, 0x122), // KEY_PAUSECD -> Play/Pause
    (171, 0x16d), // KEY_CONFIG (consumer "media select" on some keyboards)
];

/// One-way `(scan -> KEY_*)` aliases: alternative wire codes from Windows.
const SCAN_EVDEV_ALIASES: &[(u16, u16)] = &[
    (0x154, 99),  // Alt+Print Screen (SysRq) -> KEY_SYSRQ
    (0x54, 99),   // SysRq without E0 -> KEY_SYSRQ
    (0x146, 119), // Ctrl+Pause (Break) -> KEY_PAUSE
];

const EVDEV_SPACE: usize = 256;

const fn evdev_identity(code: u16) -> bool {
    code >= 1 && code <= 83 && code != 69
}

const EVDEV_TO_SCAN: [u16; EVDEV_SPACE] = {
    let mut t = [0u16; EVDEV_SPACE];
    let mut c = 1;
    while c <= 83 {
        if evdev_identity(c) {
            t[c as usize] = c;
        }
        c += 1;
    }
    let mut i = 0;
    while i < EVDEV_PAIRS.len() {
        let (k, s) = EVDEV_PAIRS[i];
        assert!((k as usize) < EVDEV_SPACE && (s as usize) < SCAN_SPACE && s != 0);
        assert!(t[k as usize] == 0, "duplicate evdev code in EVDEV_PAIRS");
        t[k as usize] = s;
        i += 1;
    }
    let mut i = 0;
    while i < EVDEV_ALIASES.len() {
        let (k, s) = EVDEV_ALIASES[i];
        assert!(t[k as usize] == 0, "evdev alias shadows a round-trip code");
        t[k as usize] = s;
        i += 1;
    }
    t
};

const SCAN_TO_EVDEV: [u16; SCAN_SPACE] = {
    let mut t = [0u16; SCAN_SPACE];
    let mut c = 1;
    while c <= 83 {
        if evdev_identity(c) {
            t[c as usize] = c;
        }
        c += 1;
    }
    let mut i = 0;
    while i < EVDEV_PAIRS.len() {
        let (k, s) = EVDEV_PAIRS[i];
        assert!(t[s as usize] == 0, "duplicate scan in EVDEV_PAIRS");
        t[s as usize] = k;
        i += 1;
    }
    let mut i = 0;
    while i < SCAN_EVDEV_ALIASES.len() {
        let (s, k) = SCAN_EVDEV_ALIASES[i];
        assert!(t[s as usize] == 0, "scan alias shadows a round-trip scan");
        t[s as usize] = k;
        i += 1;
    }
    t
};

/// Linux evdev `KEY_*` code -> wire scan.
///
/// Covers a 105-key ISO / 104-key ANSI PC keyboard, JIS (Ro, Yen, Henkan,
/// Muhenkan, Katakana/Hiragana, Zenkaku/Hankaku), Korean Hangul/Hanja,
/// ABNT2, F13–F24, keypad `=`/comma, and the common multimedia/browser/power
/// keys. `None` for anything else (KEY_FN, brightness, etc.).
///
/// Many-to-one (intentional): KEY_ZENKAKUHANKAKU -> `0x29` (it is the grave
/// key), KEY_KPJPCOMMA -> `0x7e`, KEY_PLAYCD/KEY_PAUSECD -> Play/Pause,
/// KEY_CONFIG -> Media Select.
///
/// ```ignore
/// assert_eq!(evdev_to_scan(30), Some(0x1e));   // KEY_A
/// assert_eq!(evdev_to_scan(69), Some(0x145));  // KEY_NUMLOCK
/// assert_eq!(evdev_to_scan(119), Some(0x45));  // KEY_PAUSE
/// assert_eq!(evdev_to_scan(125), Some(0x15b)); // KEY_LEFTMETA
/// assert_eq!(evdev_to_scan(85), Some(0x29));   // KEY_ZENKAKUHANKAKU
/// ```
#[must_use]
pub fn evdev_to_scan(code: u16) -> Option<u16> {
    EVDEV_TO_SCAN
        .get(usize::from(code))
        .copied()
        .filter(|&s| s != 0)
}

/// Wire scan -> Linux evdev `KEY_*` code for uinput.
///
/// Many-to-one (intentional): `0x154`/`0x54` (SysRq) -> `KEY_SYSRQ`, `0x146`
/// (Break) -> `KEY_PAUSE`.
///
/// ```ignore
/// assert_eq!(scan_to_evdev(0x1e), Some(30));
/// assert_eq!(scan_to_evdev(0x138), Some(100));  // AltGr -> KEY_RIGHTALT
/// assert_eq!(scan_to_evdev(0x15d), Some(127));  // Menu -> KEY_COMPOSE
/// assert_eq!(evdev_to_scan(scan_to_evdev(0x7d).unwrap()), Some(0x7d));
/// ```
#[must_use]
pub fn scan_to_evdev(scan: u16) -> Option<u16> {
    SCAN_TO_EVDEV
        .get(usize::from(scan))
        .copied()
        .filter(|&k| k != 0)
}

// ---------------------------------------------------------------------------
// Sender-side shortcut translation.
// ---------------------------------------------------------------------------

/// Operating system family of a peer, for choosing shortcut conventions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Os {
    Windows,
    Mac,
    Linux,
}

impl Os {
    /// The OS this binary was built for.
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::Mac
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Linux
        }
    }

    /// Stable wire byte (for the `Hello` message).
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Windows => 0,
            Self::Mac => 1,
            Self::Linux => 2,
        }
    }

    /// Inverse of [`Os::to_u8`]; unknown values (a newer peer) -> `None`.
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Windows),
            1 => Some(Self::Mac),
            2 => Some(Self::Linux),
            _ => None,
        }
    }
}

/// Translation options. Each only applies between a Mac and a PC OS
/// (Windows or Linux); same-family pairs are always identity.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Options {
    /// Swap Ctrl and Meta (Command / Windows / Super) on both sides, so the
    /// typing keyboard's shortcut habits carry over: Mac Cmd+C copies on a PC,
    /// PC Ctrl+C copies on a Mac. The displaced modifier stays reachable
    /// (Mac Ctrl -> Win/Super, PC Win -> Mac Control). Left stays left,
    /// right stays right. Default `true`.
    pub swap_command_control: bool,
    /// Mac -> PC only: send Apple F13/F14/F15 (which sit where Print Screen /
    /// Scroll Lock / Pause are on Apple extended keyboards) as those PC keys,
    /// since a Mac keyboard has no other way to press them. The reverse
    /// direction is always mapped by [`scan_to_mac`]. Default `true`; turn
    /// off if F13–F15 are bound as macro keys on the PC.
    pub mac_f13_f15_as_pc_keys: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            swap_command_control: true,
            mac_f13_f15_as_pc_keys: true,
        }
    }
}

/// Maps captured key events on the sender to the events the receiver should
/// see, keeping held state so every key-up matches its key-down.
///
/// Rules (Mac <-> Windows/Linux; Windows <-> Linux and same-OS are identity):
/// * Ctrl <-> Meta swap per [`Options::swap_command_control`]. Option/Alt
///   stays Alt (same physical role, and `AltGr` = Right Option keeps working
///   for international layouts).
/// * Mac F13/F14/F15 -> Print Screen / Scroll Lock / Pause per
///   [`Options::mac_f13_f15_as_pc_keys`].
/// * From a Mac, Caps Lock is a toggle: macOS reports one `flagsChanged` per
///   press, so each captured Caps Lock *down* becomes a down+up tap and
///   Caps Lock ups are dropped.
/// * Key-ups (and autorepeat downs) reuse the mapping chosen at the first
///   key-down, even if options change mid-press. A key-up with no recorded
///   key-down (pressed before the handoff began) is dropped.
/// * If two held inputs map to the same output, the output is released only
///   when the last of them is released.
///
/// ```ignore
/// let mut t = Translator::new(Os::Mac, Os::Windows, Options::default());
/// let mut out = Vec::new();
/// t.map(0x15b, true, &mut out);  // Left Command down
/// t.map(0x2e, true, &mut out);   // C down
/// t.map(0x2e, false, &mut out);  // C up
/// t.map(0x15b, false, &mut out); // Left Command up
/// assert_eq!(out, [(0x1d, true), (0x2e, true), (0x2e, false), (0x1d, false)]);
///
/// // Options changing mid-press do not strand a key:
/// out.clear();
/// t.map(0x15b, true, &mut out);
/// t.set_options(Options { swap_command_control: false, ..Options::default() });
/// t.map(0x15b, false, &mut out);
/// assert_eq!(out, [(0x1d, true), (0x1d, false)]);
///
/// // PC keyboard driving a Mac: Ctrl+C becomes Cmd+C, Win becomes Control.
/// let mut t = Translator::new(Os::Windows, Os::Mac, Options::default());
/// out.clear();
/// t.map(0x1d, true, &mut out);
/// t.map(0x15b, true, &mut out);
/// t.release_all(&mut out);
/// assert_eq!(out, [(0x15b, true), (0x1d, true), (0x15b, false), (0x1d, false)]);
///
/// // Mac Caps Lock: each press is a toggle tap.
/// let mut t = Translator::new(Os::Mac, Os::Linux, Options::default());
/// out.clear();
/// t.map(0x3a, true, &mut out);
/// t.map(0x3a, false, &mut out);
/// assert_eq!(out, [(0x3a, true), (0x3a, false)]);
/// ```
#[derive(Clone, Debug)]
pub struct Translator {
    from: Os,
    to: Os,
    options: Options,
    /// `held[input]` is the output scan sent for a held input, or 0.
    held: [u16; SCAN_SPACE],
}

impl Translator {
    #[must_use]
    pub fn new(from: Os, to: Os, options: Options) -> Self {
        Self {
            from,
            to,
            options,
            held: [0; SCAN_SPACE],
        }
    }

    /// Change options; keys already held keep their original mapping.
    pub fn set_options(&mut self, options: Options) {
        self.options = options;
    }

    #[must_use]
    pub fn options(&self) -> Options {
        self.options
    }

    /// True when exactly one side is a Mac.
    fn crosses_mac(&self) -> bool {
        (self.from == Os::Mac) != (self.to == Os::Mac)
    }

    /// The output for a fresh key-down under the current options.
    fn remap(&self, scan: u16) -> u16 {
        if !self.crosses_mac() {
            return scan;
        }
        if self.options.swap_command_control {
            match scan {
                scan::LEFT_CTRL => return scan::LEFT_META,
                scan::LEFT_META => return scan::LEFT_CTRL,
                scan::RIGHT_CTRL => return scan::RIGHT_META,
                scan::RIGHT_META => return scan::RIGHT_CTRL,
                _ => {}
            }
        }
        if self.from == Os::Mac && self.options.mac_f13_f15_as_pc_keys {
            match scan {
                scan::F13 => return scan::PRINT_SCREEN,
                scan::F14 => return scan::SCROLL_LOCK,
                scan::F15 => return scan::PAUSE,
                _ => {}
            }
        }
        scan
    }

    /// Map one captured key event (scan, down) to zero or more events to send.
    pub fn map(&mut self, scan: u16, down: bool, out: &mut Vec<(u16, bool)>) {
        let Some(slot) = self
            .held
            .get(usize::from(scan))
            .copied()
            .filter(|_| scan != 0)
        else {
            return;
        };
        let index = usize::from(scan);
        if scan == scan::CAPS_LOCK && self.from == Os::Mac {
            if down {
                out.push((scan::CAPS_LOCK, true));
                out.push((scan::CAPS_LOCK, false));
            }
            return;
        }
        if down {
            // Autorepeat keeps the mapping chosen at the first down.
            let mapped = if slot != 0 { slot } else { self.remap(scan) };
            self.held[index] = mapped;
            out.push((mapped, true));
        } else if slot != 0 {
            self.held[index] = 0;
            if !self.held.contains(&slot) {
                out.push((slot, false));
            }
        }
    }

    /// Key-ups for everything still held (call when a handoff ends).
    /// Ordinary keys are released before modifiers so the receiver never
    /// sees a bare key-up under a changed modifier state.
    pub fn release_all(&mut self, out: &mut Vec<(u16, bool)>) {
        let start = out.len();
        for pass_modifiers in [false, true] {
            for slot in &mut self.held {
                let mapped = *slot;
                if mapped != 0 && scan::is_modifier(mapped) == pass_modifiers {
                    *slot = 0;
                    if !out[start..].contains(&(mapped, false)) {
                        out.push((mapped, false));
                    }
                }
            }
        }
    }
}
