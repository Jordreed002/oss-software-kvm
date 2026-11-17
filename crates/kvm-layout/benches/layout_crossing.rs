//! Dependency-free microbenchmark for the committed-layout crossing path.
//!
//! Times [`Layout::cross`] over one prebuilt six-display, four-link
//! [`StandardLayout`]: linked first-exit handoffs (exit through an edge that
//! carries a committed link), unlinked first exits (the first exited edge has
//! no link, including segments that would meet a linked edge later), and
//! movement that stays inside the source display. Run with
//! `cargo bench -p kvm-layout --bench layout_crossing --locked --offline`.
//!
//! # Measurement contract
//!
//! * Whole batches are timed with `Instant`; no individual crossing is ever
//!   timed, and no per-event latency or tail distribution is reported. This
//!   is geometry evaluation: nothing printed here is a claim about pointer
//!   latency, native injection or any physical path.
//! * Each scenario prints its exact warmup batch count, measured sample
//!   count, operations per batch, whole-batch min/median/p95 nanoseconds, and
//!   the amortized ns/op derived by explicit division of those numbers.
//! * The layout and every movement pool are built and validated once in
//!   untimed setup; timed batches only call `cross` on that prebuilt state.
//! * Crossing inputs cross a `std::hint::black_box` boundary on
//!   every operation. Outcomes feed a checked checksum; linked handoffs also
//!   cross a full-result black-box boundary. Pooled segments cycle by loop index so no input is
//!   constant-foldable. Per-op figures include those boundaries, the pool
//!   indexing and the loop overhead.
//! * `Instant::now`/`elapsed` call overhead and timer quantization (about
//!   100 ns ticks under the Windows QPC timer) are included in every
//!   whole-batch figure.
//! * Sample storage is preallocated. Semantic checks (destination identity,
//!   edge identities, arrival-point containment, exact tangent mapping,
//!   included/excluded boundary semantics) run only outside timed batches,
//!   after measurement completes.
//! * No allocation is instrumented: this report measures no allocation count
//!   and no allocator time, and claims none. `cross` is documented
//!   allocation-free by the crate's contract; this bench does not re-verify
//!   that contract.
//!
//! # Scope limits
//!
//! This microbenchmark exercises pure userspace geometry evaluation on one
//! thread of one process. It measures no pointer capture, no network
//! transport, no native input injection, no residual catch-up movement and no
//! encryption, and its numbers must not be read as claims about any of those
//! paths. No performance budget is inferred from any figure printed here.

// Exact float equality is intentional in the untimed semantic checks: the
// spot-checked operands are chosen exactly representable, and boundary values
// must match to the bit.
#![allow(clippy::float_cmp)]

use std::hint::black_box;
use std::time::Instant;

use kvm_layout::{
    DisplayId, DisplayKey, Edge, HostId, LayoutDraft, LinkTarget, Point, Rect, StandardLayout,
};

/// Untimed batches run before measurement, to warm caches and the timer.
const WARMUP_BATCHES: usize = 3;
/// Timed batches per scenario; every batch yields one whole-batch sample.
const SAMPLES: usize = 30;
/// Distinct movement segments per pool, cycled through by index.
const POOL_LEN: usize = 64;

/// Host IDs of the prebuilt layout: nonzero, opaque labels only.
const HOST_1: u128 = 0x1111;
const HOST_2: u128 = 0x2222;
const HOST_3: u128 = 0x3333;

fn main() {
    print_identity();
    println!();
    println!("layout-crossing microbenchmark: prebuilt layout, synthetic segments, one thread");
    println!("timing unit: whole batch; stats: min/median/p95 (nearest-rank p95)");
    println!("scope: userspace geometry evaluation only; no pointer capture,");
    println!("transport, native injection or encryption is measured or claimed");
    println!();
    bench_linked_handoff();
    bench_unlinked_first_exit();
    bench_inside_movement();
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
/// construction and layout rebuilds stay outside the timed window.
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

fn key(host_raw: u128, display_raw: u64) -> DisplayKey {
    DisplayKey::new(
        HostId::new(host_raw).expect("host id is nonzero"),
        DisplayId::new(display_raw).expect("display id is nonzero"),
    )
}

fn point(x: f64, y: f64) -> Point {
    Point::new(x, y).expect("pool coordinates are finite")
}

fn rect(x: f64, y: f64, width: f64, height: f64) -> Rect {
    Rect::new(x, y, width, height).expect("rect arguments are valid")
}

/// The prebuilt layout: two displays per host across three hosts, side by
/// side or stacked within each host (touching edges, no overlap), joined by
/// four explicit directional links. Returns the layout, the crossing source
/// (host 1 display 1, whose Right edge is linked) and that link's
/// destination (host 2 display 1). Built once per scenario, outside every
/// timed batch; `cross` never rebuilds or mutates it.
fn prebuilt_layout() -> (StandardLayout, DisplayKey, DisplayKey) {
    let h1d1 = key(HOST_1, 1);
    let h1d2 = key(HOST_1, 2);
    let h2d1 = key(HOST_2, 1);
    let h2d2 = key(HOST_2, 2);
    let h3d1 = key(HOST_3, 1);
    let h3d2 = key(HOST_3, 2);
    let mut draft = LayoutDraft::new();
    draft
        .add_display(h1d1, rect(0.0, 0.0, 1920.0, 1080.0))
        .expect("display h1d1");
    draft
        .add_display(h1d2, rect(1920.0, 0.0, 2560.0, 1440.0))
        .expect("display h1d2");
    draft
        .add_display(h2d1, rect(0.0, 0.0, 2560.0, 1440.0))
        .expect("display h2d1");
    draft
        .add_display(h2d2, rect(0.0, 1440.0, 1920.0, 1080.0))
        .expect("display h2d2");
    draft
        .add_display(h3d1, rect(0.0, 0.0, 3840.0, 2160.0))
        .expect("display h3d1");
    draft
        .add_display(h3d2, rect(0.0, 2160.0, 2560.0, 1440.0))
        .expect("display h3d2");
    draft
        .add_link(h1d1, Edge::Right, h2d1, Edge::Left)
        .expect("link h1d1 right");
    draft
        .add_link(h2d1, Edge::Left, h1d1, Edge::Right)
        .expect("link h2d1 left");
    draft
        .add_link(h1d2, Edge::Right, h3d1, Edge::Left)
        .expect("link h1d2 right");
    draft
        .add_link(h2d2, Edge::Bottom, h3d2, Edge::Top)
        .expect("link h2d2 bottom");
    let layout = draft.build();
    assert_eq!(layout.display_count(), 6);
    assert_eq!(layout.link_count(), 4);
    (layout, h1d1, h2d1)
}

/// 64 linked segments: every one starts inside h1d1 and first exits its
/// linked Right edge at a varying tangent height, with vertical drift small
/// enough that the first exit is always the horizontal crossing.
fn linked_pool() -> Vec<(Point, Point)> {
    let mut pool = Vec::with_capacity(POOL_LEN);
    for index in 0..POOL_LEN {
        let i = u32::try_from(index).expect("pool index fits u32");
        let start_x = 50.0 + f64::from((i * 97) % 1750);
        let start_y = 20.0 + f64::from((i * 53) % 1030);
        let end_x = 1940.0 + f64::from((i * 71) % 400);
        let drift = 5.0 - f64::from(i % 11);
        pool.push((point(start_x, start_y), point(end_x, start_y + drift)));
    }
    pool
}

/// 64 unlinked segments over h1d1 in four shapes: left exits, top exits,
/// bottom exits, and diagonals whose first exit is the unlinked Top edge
/// while the segment would reach the linked Right edge later. The linked
/// Right edge is committed the whole time; only the first exit decides.
fn unlinked_pool() -> Vec<(Point, Point)> {
    let mut pool = Vec::with_capacity(POOL_LEN);
    for index in 0..POOL_LEN {
        let i = u32::try_from(index).expect("pool index fits u32");
        let (from, to) = match index % 4 {
            0 => {
                // Left exit: dx < 0, vertical drift small.
                let from_x = 10.0 + f64::from((i * 97) % 1890);
                let from_y = 20.0 + f64::from((i * 53) % 1030);
                let to_x = -(10.0 + f64::from((i * 37) % 90));
                let drift = 5.0 - f64::from(i % 11);
                (point(from_x, from_y), point(to_x, from_y + drift))
            }
            1 => {
                // Top exit: straight up.
                let from_x = 10.0 + f64::from((i * 97) % 1890);
                let from_y = 10.0 + f64::from((i * 47) % 1050);
                let to_y = -(5.0 + f64::from((i * 29) % 40));
                (point(from_x, from_y), point(from_x, to_y))
            }
            2 => {
                // Bottom exit: straight down.
                let from_x = 10.0 + f64::from((i * 97) % 1890);
                let from_y = 10.0 + f64::from((i * 47) % 1050);
                let to_y = 1090.0 + f64::from((i * 31) % 50);
                (point(from_x, from_y), point(from_x, to_y))
            }
            _ => {
                // Diagonal: first exit is Top at t = 1/3, while the segment
                // would reach the linked Right edge later (t >= 0.78).
                let from_x = 100.0 + f64::from((i * 61) % 800);
                let from_y = 400.0 + f64::from((i * 43) % 600);
                let to = point(2000.0 + f64::from(i % 200), -2.0 * from_y);
                assert!(
                    to.x() > 1920.0,
                    "diagonal must be able to reach the linked edge later"
                );
                (point(from_x, from_y), to)
            }
        };
        pool.push((from, to));
    }
    pool
}

/// 64 segments whose endpoints both lie inside h1d1: the movement stays
/// inside the source rectangle and `cross` returns `Ok(None)` on its
/// contains-the-endpoint path.
fn inside_pool() -> Vec<(Point, Point)> {
    let mut pool = Vec::with_capacity(POOL_LEN);
    for index in 0..POOL_LEN {
        let i = u32::try_from(index).expect("pool index fits u32");
        let from = point(
            10.0 + f64::from((i * 89) % 1890),
            10.0 + f64::from((i * 47) % 1050),
        );
        let to = point(
            10.0 + f64::from((i * 83) % 1890),
            10.0 + f64::from((i * 31) % 1050),
        );
        pool.push((from, to));
    }
    pool
}

/// Linked handoff: `cross` over segments whose first exit is h1d1's linked
/// Right edge, counting handoffs that land on the committed destination.
fn bench_linked_handoff() {
    const OPS: usize = 4096;
    let (layout, source, destination) = prebuilt_layout();
    let pool = linked_pool();
    let pool_len = pool.len();

    // Untimed setup validation: every pooled segment hands off through the
    // linked Right edge into the committed destination.
    for (from, to) in &pool {
        let handoff = layout
            .cross(source, *from, *to)
            .expect("valid crossing request")
            .expect("linked right exit hands off");
        assert_eq!(handoff.destination, destination);
        assert_eq!(handoff.source_edge, Edge::Right);
    }

    let (mut samples, checksum) = measure_batches(|| {
        let start = Instant::now();
        let mut handed = 0_u64;
        for index in 0..OPS {
            let (from, to) = pool[index % pool_len];
            if let Ok(Some(handoff)) =
                black_box(&layout).cross(black_box(source), black_box(from), black_box(to))
            {
                handed += u64::from(black_box(handoff).destination == destination);
            }
        }
        (start.elapsed().as_nanos(), handed)
    });

    let expected = u64::try_from(OPS * (WARMUP_BATCHES + SAMPLES)).expect("count fits u64");
    assert_eq!(
        checksum, expected,
        "every pooled segment must hand off to the committed destination"
    );
    let stats = batch_stats(&mut samples);
    report(
        "linked_handoff_first_exit",
        "one cross() call on the prebuilt 6-display/4-link layout (first exit through the linked edge)",
        OPS,
        &samples,
        stats,
    );

    // Untimed semantics: exact tangent mapping through a representable pair
    // (exit fraction 270/1080 = 0.25 arrives at 0.25 * 1440 = 360 exact),
    // every pooled arrival point inside the destination rectangle, and the
    // reciprocal direction hands back through h2d1's linked Left edge.
    let handoff = layout
        .cross(source, point(960.0, 270.0), point(2000.0, 270.0))
        .expect("valid crossing request")
        .expect("linked right exit hands off");
    assert_eq!(handoff.destination, destination);
    assert_eq!(handoff.source_edge, Edge::Right);
    assert_eq!(handoff.destination_edge, Edge::Left);
    assert_eq!(handoff.point.x(), 0.0);
    assert_eq!(handoff.point.y(), 360.0);
    let destination_rect = layout.display(destination).expect("destination present");
    for (from, to) in &pool {
        let pooled = layout
            .cross(source, *from, *to)
            .expect("valid crossing request")
            .expect("linked right exit hands off");
        assert!(destination_rect.contains(pooled.point));
    }
    let back = layout
        .cross(destination, point(100.0, 300.0), point(-50.0, 300.0))
        .expect("valid crossing request")
        .expect("reciprocal left exit hands back");
    assert_eq!(back.destination, source);
    assert_eq!(back.source_edge, Edge::Left);
    assert_eq!(back.destination_edge, Edge::Right);
    let source_rect = layout.display(source).expect("source present");
    assert!(source_rect.contains(back.point));
}

/// Unlinked first exit: `cross` over segments whose first exit lands on an
/// edge of h1d1 with no committed link, returning `Ok(None)` even though the
/// same layout carries a live link on another edge of the same display.
fn bench_unlinked_first_exit() {
    const OPS: usize = 4096;
    let (layout, source, destination) = prebuilt_layout();
    let pool = unlinked_pool();

    // Untimed setup validation: only the Right edge of the source carries a
    // link, and every pooled segment first exits Left, Top or Bottom.
    assert_eq!(
        layout.edge_link(source, Edge::Right),
        Some(LinkTarget {
            destination,
            destination_edge: Edge::Left
        })
    );
    assert_eq!(layout.edge_link(source, Edge::Left), None);
    assert_eq!(layout.edge_link(source, Edge::Top), None);
    assert_eq!(layout.edge_link(source, Edge::Bottom), None);
    for (from, to) in &pool {
        assert_eq!(layout.cross(source, *from, *to), Ok(None));
    }

    let (mut samples, checksum) = measure_batches(|| {
        let start = Instant::now();
        let mut stayed = 0_u64;
        for index in 0..OPS {
            let (from, to) = pool[index % pool.len()];
            if let Ok(None) =
                black_box(&layout).cross(black_box(source), black_box(from), black_box(to))
            {
                stayed += 1;
            }
        }
        (start.elapsed().as_nanos(), stayed)
    });

    let expected = u64::try_from(OPS * (WARMUP_BATCHES + SAMPLES)).expect("count fits u64");
    assert_eq!(
        checksum, expected,
        "an unlinked first exit must never hand off"
    );
    let stats = batch_stats(&mut samples);
    report(
        "unlinked_first_exit",
        "one cross() call on the same prebuilt layout (first exit at an unlinked edge; some segments would meet the linked edge later)",
        OPS,
        &samples,
        stats,
    );

    // Untimed semantics: half-open boundary rules — ending on the included
    // Left boundary stays inside, ending on the excluded Right boundary is
    // an exit through the linked edge.
    assert_eq!(
        layout.cross(source, point(500.0, 500.0), point(0.0, 500.0)),
        Ok(None)
    );
    assert!(layout
        .cross(source, point(500.0, 500.0), point(1920.0, 500.0))
        .expect("valid crossing request")
        .is_some());
}

/// Inside movement: `cross` over segments whose endpoints both lie inside
/// the source display; the movement stays inside and no handoff occurs.
fn bench_inside_movement() {
    const OPS: usize = 4096;
    let (layout, source, _) = prebuilt_layout();
    let pool = inside_pool();
    let source_rect = layout.display(source).expect("source present");

    // Untimed setup validation: both endpoints of every pooled segment lie
    // inside the source rectangle.
    for (from, to) in &pool {
        assert!(source_rect.contains(*from));
        assert!(source_rect.contains(*to));
        assert_eq!(layout.cross(source, *from, *to), Ok(None));
    }

    let (mut samples, checksum) = measure_batches(|| {
        let start = Instant::now();
        let mut stayed = 0_u64;
        for index in 0..OPS {
            let (from, to) = pool[index % pool.len()];
            if let Ok(None) =
                black_box(&layout).cross(black_box(source), black_box(from), black_box(to))
            {
                stayed += 1;
            }
        }
        (start.elapsed().as_nanos(), stayed)
    });

    let expected = u64::try_from(OPS * (WARMUP_BATCHES + SAMPLES)).expect("count fits u64");
    assert_eq!(
        checksum, expected,
        "movement that stays inside must never hand off"
    );
    let stats = batch_stats(&mut samples);
    report(
        "inside_movement",
        "one cross() call on the same prebuilt layout (movement stays inside the source display)",
        OPS,
        &samples,
        stats,
    );

    // Untimed semantics: zero-length movement is not an exit, and the source
    // display is unchanged by any number of crossing evaluations.
    assert_eq!(
        layout.cross(source, point(500.0, 500.0), point(500.0, 500.0)),
        Ok(None)
    );
    assert_eq!(layout.display_count(), 6);
    assert_eq!(layout.link_count(), 4);
    assert_eq!(layout.display(source), Some(source_rect));
}
