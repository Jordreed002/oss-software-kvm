//! Dependency-free microbenchmark for the pure keymap lookup paths.
//!
//! Times [`hid_from_windows`] over supported (hit) and unsupported (miss)
//! scan identities, [`windows_from_hid`] over injectable HID keys, and the
//! [`ModifierState`] press/release ledger over a pool mixing both sides of
//! all four modifiers with non-modifier keys it must ignore. Run with
//! `cargo bench -p kvm-keymap --bench keymap_lookup --locked --offline`.
//!
//! # Measurement contract
//!
//! * Whole batches are timed with `Instant`; no individual lookup is ever
//!   timed, and no per-event latency or tail distribution is reported. These
//!   are userspace table lookups: nothing printed here is a claim about
//!   native keyboard latency or any physical path.
//! * Each scenario prints its exact warmup batch count, measured sample
//!   count, operations per batch, whole-batch min/median/p95 nanoseconds, and
//!   the amortized ns/op derived by explicit division of those numbers.
//! * Lookup inputs and ledger state cross a
//!   `std::hint::black_box` boundary on every operation. Outcomes are consumed
//!   by a checked checksum. Pooled inputs
//!   cycle by loop index so no input is constant-foldable. Per-op figures
//!   include those boundaries, the pool indexing and the loop overhead.
//! * `Instant::now`/`elapsed` call overhead and timer quantization (about
//!   100 ns ticks under the Windows QPC timer) are included in every
//!   whole-batch figure.
//! * Pools are built and validated in untimed setup; sample storage is
//!   preallocated. Semantic checks (exact mapping identities, the 0x45
//!   three-way split, Pause's capture-only asymmetry, ledger side/aggregate
//!   behaviour) run only outside timed batches, after measurement completes.
//! * No allocation is instrumented: this report measures no allocation count
//!   and no allocator time, and claims none. The timed calls are
//!   allocation-free by the crate's documented contract; this bench does not
//!   re-verify that contract.
//!
//! # Scope limits
//!
//! This microbenchmark exercises pure userspace table lookups and one byte of
//! ledger state on one thread of one process. It measures no physical key
//! capture, no low-level hook dispatch, no native injection and no
//! encryption, and its numbers must not be read as claims about any of those
//! paths. No performance budget is inferred from any figure printed here.

use std::hint::black_box;
use std::time::Instant;

use kvm_keymap::{hid_from_windows, windows_from_hid, HidKey, ModifierState, WinScan};

/// Untimed batches run before measurement, to warm caches and the timer.
const WARMUP_BATCHES: usize = 3;
/// Timed batches per scenario; every batch yields one whole-batch sample.
const SAMPLES: usize = 30;

/// Supported usages spread across every documented region of the audited
/// coverage, in table order: letters, digits, typing positions, function
/// rows, navigation, keypad, ISO/JIS positions and both sides of all four
/// modifiers. Because the scan-to-usage table is scanned linearly by usage
/// order, this spread also spreads the hit depth across the whole table.
#[rustfmt::skip]
const SPREAD_USAGES: [u16; 37] = [
    0x04, 0x10, 0x1D,             // letters a, m, z
    0x1E, 0x27,                   // digits 1, 0
    0x28, 0x2C, 0x35, 0x39,       // enter, space, grave, caps lock
    0x3A, 0x3F, 0x45,             // F1, F6, F12
    0x46, 0x47,                   // print screen, scroll lock
    0x49, 0x4C, 0x4F, 0x52,       // insert, delete, right, up
    0x53, 0x58, 0x5C, 0x63,       // num lock, keypad enter, keypad 4, keypad .
    0x64, 0x65,                   // non-US backslash, application
    0x68, 0x73,                   // F13, F24
    0x87, 0x89, 0x8B,             // Ro, Yen, NonConvert
    0xE0, 0xE1, 0xE2, 0xE3,       // left control/shift/alt/meta
    0xE4, 0xE5, 0xE6, 0xE7,       // right control/shift/alt/meta
];

/// Scans documented as outside the audited coverage: reserved bytes, the
/// Pause/NumLock plain-0x45 trap, modifier-dependent encodings, the fake
/// `PrintScreen` shift, consumer/media positions deliberately not adapted,
/// Power, and every E1 byte except Pause's 0x45.
#[rustfmt::skip]
const MISS_SCANS: [WinScan; 18] = [
    WinScan::Plain(0x00), // below the lowest mapped byte (escape is 0x01)
    WinScan::Plain(0x45), // plain 0x45 is unmapped: the pause/num-lock trap
    WinScan::Plain(0x54), // SysReq encoding
    WinScan::E0(0x1E),    // no extended row for 0x1E
    WinScan::E0(0x2A),    // print-screen fake shift (vk 0xFF records)
    WinScan::E0(0x46),    // Ctrl+Pause break encoding
    WinScan::E0(0x5E),    // Power (documented divergence)
    WinScan::E0(0x10),    // previous track (consumer/media, not adapted)
    WinScan::E0(0x19),    // next track
    WinScan::E0(0x20),    // mute
    WinScan::E0(0x22),    // play/pause
    WinScan::E0(0x24),    // stop
    WinScan::E0(0x2E),    // volume down
    WinScan::E0(0x30),    // volume up
    WinScan::E1(0x00),    // only E1 0x45 maps
    WinScan::E1(0x1D),
    WinScan::E1(0x46),
    WinScan::E1(0xFF),
];

/// Eight modifier usages (both sides of control/shift/alt/meta) interleaved
/// with eight supported non-modifier usages the ledger must ignore.
#[rustfmt::skip]
const MODIFIER_POOL_USAGES: [u16; 16] = [
    0xE0, 0x04, // left control, a
    0xE1, 0x46, // left shift, print screen
    0xE2, 0x48, // left alt, pause (capture-only non-modifier)
    0xE3, 0x53, // left meta, num lock
    0xE4, 0x68, // right control, F13
    0xE5, 0x87, // right shift, Ro
    0xE6, 0x8B, // right alt (AltGr position), NonConvert
    0xE7, 0x65, // right meta, application
];

fn main() {
    print_identity();
    println!();
    println!("keymap-lookup microbenchmark: pure table lookups, one thread");
    println!("timing unit: whole batch; stats: min/median/p95 (nearest-rank p95)");
    println!("scope: userspace key-identity lookups only; no physical capture,");
    println!("hook dispatch, native injection or encryption is measured or claimed");
    println!();
    bench_scan_lookup_supported_hit();
    bench_scan_lookup_unsupported_miss();
    bench_hid_to_scan_injectable();
    bench_modifier_press_release_mixed();
    println!();
    println!("done: every semantic check passed outside the timed batches");
}

/// Prints what this binary is and how it was built, so a saved report ties
/// back to a source path and crate version. The runtime rustc probe does not
/// identify the compiler used to build this binary. The rustc
/// probe is a host-local subprocess run once, outside every timed batch.
fn print_identity() {
    let compiler = option_env!("RUSTC").unwrap_or("rustc");
    let probe = std::process::Command::new(compiler)
        .arg("--version")
        .output();
    let version = match probe {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        }
        _ => format!("unavailable (`{compiler} --version` did not run)"),
    };
    println!(
        "source: {} (crate {} {})",
        file!(),
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION")
    );
    println!("rustc on PATH at runtime: {version}");
    // Cargo exposes no TARGET/PROFILE/RUSTFLAGS variables to crate code (a
    // build script would be needed), so build identity stops at these
    // compile-time facts; nothing further is inferred.
    println!(
        "build: debug_assertions={} target_os={} target_arch={}",
        cfg!(debug_assertions),
        std::env::consts::OS,
        std::env::consts::ARCH
    );
}

/// Runs `run_batch` for warmup then samples, collecting each batch's
/// self-reported elapsed nanoseconds and an exact outcome checksum.
///
/// Each scenario times only its own hot loop inside the closure, so pool
/// construction and checksum expectations stay outside the timed window.
fn measure_batches(mut run_batch: impl FnMut() -> (u128, u64)) -> (Vec<u128>, u64) {
    let mut checksum = 0_u64;
    for _ in 0..WARMUP_BATCHES {
        let (elapsed, contribution) = run_batch();
        checksum = checksum.wrapping_add(contribution);
        black_box((elapsed, checksum));
    }
    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let (elapsed, contribution) = run_batch();
        checksum = checksum.wrapping_add(contribution);
        samples.push(elapsed);
    }
    (samples, checksum)
}

/// Whole-batch min, median (mean of the middle pair) and nearest-rank p95.
fn batch_stats(samples: &mut [u128]) -> (u128, u128, u128) {
    samples.sort_unstable();
    let count = samples.len();
    let min = samples[0];
    let median = samples[count / 2 - 1].midpoint(samples[count / 2]);
    let p95 = samples[(count * 95).div_ceil(100) - 1];
    (min, median, p95)
}

/// Groups an integer nanosecond count with `_` separators for readability.
fn fmt_ns(value: u128) -> String {
    let digits = value.to_string();
    let len = digits.len();
    if len <= 3 {
        return digits;
    }
    let mut grouped = String::with_capacity(len + len / 3);
    let head = len % 3;
    if head > 0 {
        grouped.push_str(&digits[..head]);
        grouped.push('_');
    }
    let mut index = head;
    while index < len {
        if index > head {
            grouped.push('_');
        }
        grouped.push_str(&digits[index..index + 3]);
        index += 3;
    }
    grouped
}

/// Prints one scenario's exact counts, whole-batch statistics and the
/// amortized ns/op derived from each statistic by explicit division.
fn report(
    name: &str,
    op_unit: &str,
    ops_per_batch: usize,
    samples: &[u128],
    stats: (u128, u128, u128),
) {
    let (min, median, p95) = stats;
    let ops = ops_per_batch as u128;
    println!("[{name}] 1 op = {op_unit}");
    println!(
        "  warmup_batches={} measured_samples={} ops_per_batch={ops_per_batch}",
        WARMUP_BATCHES,
        samples.len()
    );
    println!(
        "  whole_batch_ns: min={} median={} p95={}",
        fmt_ns(min),
        fmt_ns(median),
        fmt_ns(p95)
    );
    println!(
        "  amortized_ns_per_op: min {} / {ops} = {}",
        fmt_ns(min),
        per_op(min, ops)
    );
    println!(
        "  amortized_ns_per_op: median {} / {ops} = {}",
        fmt_ns(median),
        per_op(median, ops)
    );
    println!(
        "  amortized_ns_per_op: p95 {} / {ops} = {}",
        fmt_ns(p95),
        per_op(p95, ops)
    );
}

/// Exact `nanos / ops` in nanoseconds with two decimal places, computed in
/// integer centi-nanoseconds, truncated to 0.01 ns. This is display precision,
/// not a claim about the timer's resolution or measurement accuracy.
fn per_op(nanos: u128, ops: u128) -> String {
    let centis = nanos * 100 / ops;
    format!("{}.{:02}", centis / 100, centis % 100)
}

/// Builds a supported HID key or panics with the offending usage.
fn hid_key(usage: u16) -> HidKey {
    HidKey::from_usage(usage).unwrap_or_else(|| panic!("usage {usage:#06x} must be supported"))
}

/// The spread usages as validated HID keys, in table order.
fn spread_keys() -> Vec<HidKey> {
    SPREAD_USAGES.iter().copied().map(hid_key).collect()
}

/// The supported scan pool: the spread usages' injectable scans in table
/// order (derived through the crate's own forward mapping, so the pool holds
/// no hand-copied scan bytes), plus capture-only Pause (`E1 0x45`), which is
/// the deepest possible reverse-lookup hit.
fn hit_scans() -> Vec<WinScan> {
    let mut scans: Vec<WinScan> = spread_keys()
        .iter()
        .copied()
        .map(|key| windows_from_hid(key).expect("spread usage must be injectable"))
        .collect();
    scans.push(WinScan::E1(0x45));
    for scan in &scans {
        assert!(
            hid_from_windows(*scan).is_some(),
            "every pool scan must be a setup-verified hit"
        );
    }
    scans
}

/// Maps a scan identity to a distinct integer so checksums are
/// value-sensitive: prefix classes cannot collide with each other or bytes.
fn scan_identity(scan: WinScan) -> u64 {
    match scan {
        WinScan::Plain(byte) => u64::from(byte),
        WinScan::E0(byte) => 0x100 + u64::from(byte),
        WinScan::E1(byte) => 0x200 + u64::from(byte),
    }
}

/// Supported scan lookups: `hid_from_windows` over the 38-scan hit pool
/// (37 injectable spread rows plus capture-only Pause), accumulating the
/// exact usage of every hit into the checksum.
fn bench_scan_lookup_supported_hit() {
    const OPS: usize = 4096;
    let scans = hit_scans();
    let pool_len = scans.len();

    // Untimed expectation: the exact per-batch usage sum when every pooled
    // scan resolves to its row.
    let mut per_batch = 0_u64;
    for index in 0..OPS {
        let scan = scans[index % pool_len];
        let usage = hid_from_windows(scan)
            .expect("pool scans are setup-verified hits")
            .usage();
        per_batch += u64::from(usage);
    }

    let (mut samples, checksum) = measure_batches(|| {
        let start = Instant::now();
        let mut usage_sum = 0_u64;
        for index in 0..OPS {
            let scan = scans[index % pool_len];
            usage_sum += u64::from(hid_from_windows(black_box(scan)).map_or(0, HidKey::usage));
        }
        (start.elapsed().as_nanos(), usage_sum)
    });

    let batches = u64::try_from(WARMUP_BATCHES + SAMPLES).expect("batch count fits u64");
    assert_eq!(
        checksum,
        per_batch * batches,
        "every pooled scan must resolve to its exact usage"
    );
    let stats = batch_stats(&mut samples);
    report(
        "scan_lookup_supported_hit",
        "one supported scan -> HID lookup (38 distinct scans cycling every audited region; linear table hit)",
        OPS,
        &samples,
        stats,
    );

    // Untimed semantics: the 0x45 byte splits three ways, E0 0x37 is print
    // screen (not keypad multiply), and plain letters map to their row.
    assert_eq!(hid_from_windows(WinScan::Plain(0x45)), None);
    assert_eq!(
        hid_from_windows(WinScan::E0(0x45)).map(HidKey::usage),
        Some(0x53)
    );
    assert_eq!(
        hid_from_windows(WinScan::E1(0x45)).map(HidKey::usage),
        Some(0x48)
    );
    assert_eq!(
        hid_from_windows(WinScan::Plain(0x1E)).map(HidKey::usage),
        Some(0x04)
    );
    assert_eq!(
        hid_from_windows(WinScan::Plain(0x58)).map(HidKey::usage),
        Some(0x45)
    );
    assert_eq!(
        hid_from_windows(WinScan::E0(0x5B)).map(HidKey::usage),
        Some(0xE3)
    );
    assert_eq!(
        hid_from_windows(WinScan::E0(0x37)).map(HidKey::usage),
        Some(0x46)
    );
    assert_eq!(
        hid_from_windows(WinScan::Plain(0x37)).map(HidKey::usage),
        Some(0x55)
    );
}

/// Unsupported scan lookups: `hid_from_windows` over the 18-scan miss pool.
/// A miss scans the full table before returning `None`, so it is inherently
/// the more expensive shape; both shapes are reported as measured.
fn bench_scan_lookup_unsupported_miss() {
    const OPS: usize = 4096;
    for scan in MISS_SCANS {
        assert!(
            hid_from_windows(scan).is_none(),
            "every pool scan must be a setup-verified miss"
        );
    }

    let (mut samples, checksum) = measure_batches(|| {
        let start = Instant::now();
        let mut misses = 0_u64;
        for index in 0..OPS {
            let scan = MISS_SCANS[index % MISS_SCANS.len()];
            misses += u64::from(hid_from_windows(black_box(scan)).is_none());
        }
        (start.elapsed().as_nanos(), misses)
    });

    let expected = u64::try_from(OPS * (WARMUP_BATCHES + SAMPLES)).expect("count fits u64");
    assert_eq!(checksum, expected, "every pooled scan must miss");
    let stats = batch_stats(&mut samples);
    report(
        "scan_lookup_unsupported_miss",
        "one unsupported scan -> HID lookup (18 distinct documented misses; full-table scan)",
        OPS,
        &samples,
        stats,
    );

    // Untimed semantics: the one capture-only asymmetry. Pause is recognized
    // from its E1 scan but deliberately has no injectable Set-1 record.
    let pause = hid_key(0x48);
    assert_eq!(hid_from_windows(WinScan::E1(0x45)), Some(pause));
    assert_eq!(windows_from_hid(pause), None);
}

/// HID-to-scan conversion: `windows_from_hid` over the 37 injectable spread
/// keys, accumulating a prefix-classed identity of every resolved scan.
fn bench_hid_to_scan_injectable() {
    const OPS: usize = 4096;
    let keys = spread_keys();
    let pool_len = keys.len();

    // Untimed expectation: the exact per-batch scan identity sum.
    let mut per_batch = 0_u64;
    for index in 0..OPS {
        let key = keys[index % pool_len];
        let scan = windows_from_hid(key).expect("spread keys are injectable");
        per_batch += scan_identity(scan);
    }

    let (mut samples, checksum) = measure_batches(|| {
        let start = Instant::now();
        let mut scan_sum = 0_u64;
        for index in 0..OPS {
            let key = keys[index % pool_len];
            scan_sum += windows_from_hid(black_box(key)).map_or(0, scan_identity);
        }
        (start.elapsed().as_nanos(), scan_sum)
    });

    let batches = u64::try_from(WARMUP_BATCHES + SAMPLES).expect("batch count fits u64");
    assert_eq!(
        checksum,
        per_batch * batches,
        "every pooled key must convert to its exact scan identity"
    );
    let stats = batch_stats(&mut samples);
    report(
        "hid_to_scan_injectable",
        "one HID key -> injectable scan lookup (37 distinct keys cycling the audited coverage)",
        OPS,
        &samples,
        stats,
    );

    // Untimed semantics: every pooled key round-trips to the same key, and
    // the two Control sides split by prefix exactly as documented.
    for key in &keys {
        let scan = windows_from_hid(*key).expect("spread keys are injectable");
        let back = hid_from_windows(scan).expect("injectable scans are recognized");
        assert_eq!(back.usage(), key.usage());
    }
    assert_eq!(windows_from_hid(hid_key(0xE0)), Some(WinScan::Plain(0x1D)));
    assert_eq!(windows_from_hid(hid_key(0xE4)), Some(WinScan::E0(0x1D)));
}

/// Mixed modifier press/release: one press plus one release of the same
/// pooled key per op, cycling all eight modifier usages interleaved with
/// eight non-modifier usages the ledger ignores, then one ledger read.
fn bench_modifier_press_release_mixed() {
    const OPS: usize = 4096;
    let pool: Vec<HidKey> = MODIFIER_POOL_USAGES.iter().copied().map(hid_key).collect();
    let mut ledger = ModifierState::new();

    let (mut samples, checksum) = measure_batches(|| {
        let start = Instant::now();
        let mut released = 0_u64;
        for index in 0..OPS {
            let key = pool[index % pool.len()];
            black_box(&mut ledger).press(black_box(key));
            black_box(&mut ledger).release(black_box(key));
            released += u64::from(black_box(ledger).is_all_released());
        }
        (start.elapsed().as_nanos(), released)
    });

    let expected = u64::try_from(OPS * (WARMUP_BATCHES + SAMPLES)).expect("count fits u64");
    assert_eq!(
        checksum, expected,
        "each press/release pair must return the ledger to all-released"
    );
    let stats = batch_stats(&mut samples);
    report(
        "modifier_press_release_mixed",
        "one press + one release of a pooled key + one ledger read (8 modifiers interleaved with 8 ignored non-modifiers)",
        OPS,
        &samples,
        stats,
    );

    // Untimed semantics: the ledger ends empty; aggregates survive one
    // side's release; duplicate presses and stray releases are idempotent;
    // non-modifiers are ignored; all eight sides track and clear.
    assert!(ledger.is_all_released());
    let mut probe = ModifierState::new();
    probe.press(hid_key(0xE0));
    probe.press(hid_key(0xE4));
    assert!(probe.left_control());
    assert!(probe.right_control());
    assert!(probe.control());
    probe.release(hid_key(0xE0));
    assert!(!probe.left_control());
    assert!(probe.control(), "aggregate must survive one side's release");
    probe.release(hid_key(0xE4));
    assert!(!probe.control());
    probe.press(hid_key(0xE1));
    probe.press(hid_key(0xE1));
    assert!(probe.left_shift(), "duplicate press stays held");
    probe.release(hid_key(0xE1));
    probe.release(hid_key(0xE1));
    probe.press(hid_key(0x04));
    assert!(probe.is_all_released(), "non-modifiers are ignored");
    for usage in 0xE0..=0xE7 {
        probe.press(hid_key(usage));
    }
    assert!(!probe.is_all_released());
    for usage in 0xE0..=0xE7 {
        probe.release(hid_key(usage));
    }
    assert!(probe.is_all_released());
}
