//! Codec, planner, classifier and recovery acceptance tests (ADR 0018 Ãƒâ€šÃ‚Â§12
//! S1-S9, P1-P4). The fake-filesystem crash matrix C1-C9 lives in `crash.rs`.
//! No test here reads or writes a file, opens IPC, spawns a thread or a
//! process, sleeps, reads a clock or calls any native API.

use super::*;

#[test]
fn recovery_checks_future_header_before_size_even_for_complete_read() {
    let mut bytes = b"software-kvm-committed-layout 2\n".to_vec();
    bytes.resize(BOUND + 1, b'x');
    for complete in [false, true] {
        assert!(matches!(
            recover::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(
                Observation::Present {
                    bytes: &bytes,
                    complete
                },
                Observation::Absent,
            ),
            Recovery::Blocked(BlockReason::FutureVersion(2))
        ));
    }
}

#[test]
fn layout_error_debug_does_not_render_embedded_identity() {
    let key = kvm_layout::DisplayKey::new(
        kvm_layout::HostId::new(u128::MAX).unwrap(),
        kvm_layout::DisplayId::new(u64::MAX).unwrap(),
    );
    let error = DecodeError::Layout(kvm_layout::LayoutError::DuplicateDisplay { existing: key });
    assert_eq!(format!("{error:?}"), "Layout([REDACTED])");
    assert!(
        matches!(error, DecodeError::Layout(kvm_layout::LayoutError::DuplicateDisplay { existing }) if existing == key)
    );
}
use crate::codec::MAGIC_AND_SPACE;
use core::num::NonZeroU64;
use kvm_committed_config::WriteReport;
use kvm_layout::{
    DisplayId, DisplayKey, Edge, HostId, Layout, LayoutError, Rect, DEFAULT_DISPLAY_CAPACITY,
    DEFAULT_LINK_CAPACITY,
};

/// The standard capacities as type aliases for this file.
type Image = StoreImage<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>;
type StandardLayout = Layout<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>;
const BOUND: usize = max_encoded_len::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>();

const STORE_VALUE: u128 = 0x0123_4567_89ab_cdef_0011_2233_4455_6677;

fn store_id() -> StoreId {
    StoreId::new(STORE_VALUE).expect("nonzero store value")
}

fn nonzero(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).expect("nonzero revision")
}

fn host(value: u128) -> HostId {
    HostId::new(value).expect("nonzero host value")
}

fn key(host_value: u128, display_value: u64) -> DisplayKey {
    DisplayKey::new(
        host(host_value),
        DisplayId::new(display_value).expect("nonzero display value"),
    )
}

fn rect(x: f64, y: f64, width: f64, height: f64) -> Rect {
    Rect::new(x, y, width, height).expect("valid rectangle")
}

/// Two displays on two hosts with reciprocal links, the east one at `east_x`.
fn two_host_layout(east_x: f64) -> StandardLayout {
    let mut draft = kvm_layout::StandardDraft::new();
    let west = key(0x11, 1);
    let east = key(0x22, 2);
    draft
        .add_display(west, rect(0.0, 0.0, 1920.0, 1080.0))
        .expect("west display");
    draft
        .add_display(east, rect(east_x, 0.0, 1920.0, 1080.0))
        .expect("east display");
    draft
        .add_link(west, Edge::Right, east, Edge::Left)
        .expect("west to east");
    draft
        .add_link(east, Edge::Left, west, Edge::Right)
        .expect("east to west");
    draft.build()
}

/// Full standard capacity: 16 displays (eight per host) and all 64 source
/// edges linked.
fn full_capacity_layout() -> StandardLayout {
    let mut draft = kvm_layout::StandardDraft::new();
    for slot in 0..8u32 {
        let first = key(0x101, u64::from(slot) + 1);
        let second = key(0x202, u64::from(slot) + 1);
        draft
            .add_display(first, rect(f64::from(slot), 0.0, 1.0, 1.0))
            .expect("host one display");
        draft
            .add_display(second, rect(f64::from(slot), 5.0, 1.0, 1.0))
            .expect("host two display");
    }
    // Every display's four source edges: 16 displays x 4 edges = 64 links.
    for host_value in [0x101u128, 0x202u128] {
        for slot in 0..8u32 {
            let source = key(host_value, u64::from(slot) + 1);
            let other_host = if host_value == 0x101 { 0x202 } else { 0x101 };
            let destination = key(other_host, u64::from(slot % 8) + 1);
            for edge in Edge::ALL {
                draft
                    .add_link(source, edge, destination, edge.opposite())
                    .expect("full-capacity link");
            }
        }
    }
    let layout = draft.build();
    assert_eq!(layout.display_count(), 16);
    assert_eq!(layout.link_count(), 64);
    layout
}

/// Builds a committed content image at `revision` over `layout`, starting
/// from a first reservation on a fresh store.
fn content_image_at(layout: &StandardLayout, revision: u64) -> Image {
    let revision = nonzero(revision);
    let reserved = reservation_image(None, store_id(), revision).expect("first reservation plans");
    content_image(&reserved, None, revision, layout).expect("content plans")
}

/// Encodes an image into a fixed buffer and returns the owned bytes.
fn encoded(image: &Image) -> Vec<u8> {
    let mut buffer = [0u8; BOUND];
    let len = encode(image, &mut buffer).expect("image fits the bound");
    buffer[..len].to_vec()
}

/// Compares layouts display by display and edge by edge (ADR 0017 Ãƒâ€šÃ‚Â§12).
fn layouts_equal(a: &StandardLayout, b: &StandardLayout) -> bool {
    a.display_count() == b.display_count()
        && a.link_count() == b.link_count()
        && a.displays().all(|(display_key, r)| {
            b.display(display_key) == Some(r)
                && Edge::ALL
                    .iter()
                    .all(|&edge| a.edge_link(display_key, edge) == b.edge_link(display_key, edge))
        })
        && b.displays()
            .all(|(display_key, r)| a.display(display_key) == Some(r))
}

/// One round-trip check: decode, re-encode, byte equality, layout equality.
fn assert_round_trips(image: &Image) {
    let bytes = encoded(image);
    let decoded = decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&bytes)
        .expect("canonical image decodes");
    assert_eq!(decoded.store().get(), image.store().get());
    assert_eq!(decoded.reserved(), image.reserved());
    match (decoded.committed(), image.committed()) {
        (None, None) => {}
        (Some((decoded_revision, decoded_layout)), Some((revision, layout))) => {
            assert_eq!(decoded_revision, revision);
            assert!(layouts_equal(decoded_layout, layout));
        }
        pair => panic!("committed state changed across the round-trip: {pair:?}"),
    }
    assert_eq!(encoded(&decoded), bytes, "re-encoding must be identical");
}

// S1: exact round-trip over the coverage set.
#[test]
fn s1_exact_round_trip_over_the_coverage_set() {
    // Host u128::MAX and 1, display u64::MAX, -0.0 origin (bit pattern
    // preserved), negative values, 1e300, a subnormal width, all four edges.
    let mut draft = kvm_layout::StandardDraft::new();
    let west = key(u128::MAX, u64::MAX);
    let east = key(1, u64::MAX);
    let subnormal = f64::from_bits(1);
    draft
        .add_display(west, rect(-0.0, -100.5, 1e300, 1080.0))
        .expect("west display with extreme values");
    // A subnormal width survives only from a zero origin: -100.5 + 5e-324
    // rounds back and would collapse the extent.
    draft
        .add_display(east, rect(0.0, 0.0, subnormal, 1.0))
        .expect("east display");
    // All four edges as source: west uses Left/Right/Top, east Bottom and
    // the rest, both directions through opposite edges.
    draft
        .add_link(west, Edge::Left, east, Edge::Right)
        .expect("left link");
    draft
        .add_link(west, Edge::Right, east, Edge::Left)
        .expect("right link");
    draft
        .add_link(west, Edge::Top, east, Edge::Bottom)
        .expect("top link");
    draft
        .add_link(west, Edge::Bottom, east, Edge::Top)
        .expect("bottom link");
    let layout = draft.build();
    assert_eq!(layout.link_count(), 4);

    let image = content_image_at(&layout, 7);
    assert_round_trips(&image);

    // The -0.0 origin survives as its exact bit pattern in the bytes.
    let bytes = encoded(&image);
    let line = bytes
        .split(|&byte| byte == b'\n')
        .find(|line| line.starts_with(b"display "))
        .expect("display line");
    // x bits of -0.0 are 0x8000000000000000 and must appear verbatim.
    assert!(
        line.windows(16).any(|window| window == b"8000000000000000"),
        "the -0.0 bit pattern must be encoded verbatim"
    );

    // An empty committed layout (committed revision with zero displays), a
    // committed `none` with reserved 0 and with reserved > 0, and full
    // standard capacity.
    let empty_map = kvm_layout::StandardDraft::new().build();
    assert_round_trips(&content_image_at(&empty_map, 1));

    // `committed none` with reserved 0 exists only on the wire (the planner
    // always reserves at least 1), so build it as a file and decode it.
    let reserved_zero = format!(
        "software-kvm-committed-layout 1\nstore {STORE_VALUE:032x}\nreserved 0\n\
         committed none\ndisplays 0\nlinks 0\ncrc32 {:08x}\n",
        crc_of_prefix(&format!(
            "software-kvm-committed-layout 1\nstore {STORE_VALUE:032x}\nreserved 0\n\
             committed none\ndisplays 0\nlinks 0\n"
        ))
    );
    let decoded =
        decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(reserved_zero.as_bytes())
            .expect("reserved 0 with nothing committed is legal");
    assert_eq!(decoded.reserved(), 0);
    assert!(decoded.committed().is_none());
    assert_eq!(
        encoded(&decoded),
        reserved_zero.as_bytes(),
        "re-encoding must be identical"
    );

    let with_mark = reservation_image(None, store_id(), nonzero(9)).expect("mark only");
    assert_eq!(with_mark.reserved(), 9);
    assert!(with_mark.committed().is_none());
    assert_round_trips(&with_mark);

    let full = content_image_at(&full_capacity_layout(), 3);
    assert_round_trips(&full);
}

/// CRC-32 of a wire prefix, computed through the crate's own implementation.
fn crc_of_prefix(prefix: &str) -> u32 {
    crate::crc::crc32(prefix.as_bytes())
}

/// A complete present observation of `bytes`.
fn present(bytes: &[u8]) -> Observation<'_> {
    Observation::Present {
        bytes,
        complete: true,
    }
}

// S2: display order preserved; links in canonical order regardless of the
// order they were staged in the draft.
#[test]
fn s2_display_order_and_canonical_link_order() {
    let mut draft = kvm_layout::StandardDraft::new();
    let first = key(0x11, 1);
    let second = key(0x22, 2);
    let third = key(0x33, 3);
    draft
        .add_display(third, rect(0.0, 0.0, 100.0, 100.0))
        .expect("staged first");
    draft
        .add_display(first, rect(0.0, 200.0, 100.0, 100.0))
        .expect("staged second");
    draft
        .add_display(second, rect(0.0, 400.0, 100.0, 100.0))
        .expect("staged third");
    // Staged in a scrambled order; canonical order is display order then
    // Edge::ALL order.
    draft
        .add_link(second, Edge::Top, first, Edge::Bottom)
        .expect("staged link one");
    draft
        .add_link(third, Edge::Left, second, Edge::Right)
        .expect("staged link two");
    draft
        .add_link(first, Edge::Bottom, second, Edge::Top)
        .expect("staged link three");
    let layout = draft.build();

    let image = content_image_at(&layout, 1);
    let bytes = encoded(&image);
    let lines: Vec<&[u8]> = bytes.split(|&byte| byte == b'\n').collect();
    let display_lines: Vec<&&[u8]> = lines
        .iter()
        .filter(|line| line.starts_with(b"display "))
        .collect();
    // Display order preserved: third, first, second.
    assert!(
        display_lines[0].starts_with(b"display 00000000000000000000000000000033 0000000000000003")
    );
    assert!(
        display_lines[1].starts_with(b"display 00000000000000000000000000000011 0000000000000001")
    );
    assert!(
        display_lines[2].starts_with(b"display 00000000000000000000000000000022 0000000000000002")
    );

    // Canonical link order: display order (third, first, second), then
    // Edge::ALL order within each display.
    let link_lines: Vec<String> = bytes
        .split(|&byte| byte == b'\n')
        .filter(|line| line.starts_with(b"link "))
        .map(|line| String::from_utf8_lossy(line).into_owned())
        .collect();
    assert_eq!(link_lines.len(), 3);
    assert!(
        link_lines[0].starts_with("link 00000000000000000000000000000033 0000000000000003 left"),
        "third display's link comes first"
    );
    assert!(
        link_lines[1].starts_with("link 00000000000000000000000000000011 0000000000000001 bottom"),
        "first display's link comes second"
    );
    assert!(
        link_lines[2].starts_with("link 00000000000000000000000000000022 0000000000000002 top"),
        "second display's link comes last"
    );

    assert_round_trips(&image);
}

/// Rebuilds a file from its lines with a fresh CRC over everything before
/// the `crc32` line.
fn reassemble_with_fresh_crc(lines: &[String]) -> Vec<u8> {
    let body: String = lines
        .iter()
        .map(|line| format!("{line}\n"))
        .take(lines.len().saturating_sub(1))
        .collect();
    let mut bytes = body.into_bytes();
    let crc = crate::crc::crc32(&bytes);
    bytes.extend_from_slice(format!("crc32 {crc:08x}\n").as_bytes());
    bytes
}

/// One S3 mutation case: a name, mutated lines, whether the CRC is
/// refreshed, and the expected error. Most grammar mutations fail before
/// the checksum is reached, so the stale CRC is irrelevant for them.
struct Case {
    name: &'static str,
    lines: Vec<String>,
    fresh_crc: bool,
    expected: DecodeError,
}

/// The base S3 file as lines: a valid two-display two-link image. The
/// trailing empty split element after the final newline is dropped, so the
/// last entry is the `crc32` line at index 10.
fn base_lines() -> Vec<String> {
    let bytes = encoded(&content_image_at(&two_host_layout(1920.0), 1));
    let mut lines: Vec<String> = bytes
        .split(|&byte| byte == b'\n')
        .map(|line| String::from_utf8_lossy(line).into_owned())
        .collect();
    assert_eq!(
        lines.pop(),
        Some(String::new()),
        "the file ends with one LF"
    );
    lines
}

// S3: each strictness mutation has its own case and its stated error.
#[test]
#[allow(clippy::too_many_lines)] // one case per row keeps each table one function
fn s3_strictness_mutations() {
    let base = base_lines();

    let mutated = |name: &'static str,
                   fresh_crc: bool,
                   expected: DecodeError,
                   mutate: fn(&mut Vec<String>)| {
        let mut lines = base.clone();
        mutate(&mut lines);
        Case {
            name,
            lines,
            fresh_crc,
            expected,
        }
    };

    let cases = vec![
        mutated("unknown line", false, DecodeError::Malformed, |lines| {
            lines[1] = format!("stash {}", &lines[1][6..]);
        }),
        mutated(
            "repeated reserved",
            false,
            DecodeError::Malformed,
            |lines| {
                lines.insert(3, lines[2].clone());
                lines.remove(4);
            },
        ),
        mutated("missing line", false, DecodeError::Malformed, |lines| {
            lines.remove(2);
        }),
        mutated("swapped lines", false, DecodeError::Malformed, |lines| {
            lines.swap(1, 2);
        }),
        mutated("uppercase hex", false, DecodeError::Malformed, |lines| {
            let value = lines[1][6..].to_uppercase();
            lines[1] = format!("store {value}");
        }),
        mutated("short hex", false, DecodeError::Malformed, |lines| {
            lines[1] = lines[1][..lines[1].len() - 1].to_string();
        }),
        mutated(
            "leading-zero decimal",
            false,
            DecodeError::Malformed,
            |lines| {
                lines[2] = "reserved 01".to_string();
            },
        ),
        mutated("plus decimal", false, DecodeError::Malformed, |lines| {
            lines[2] = "reserved +1".to_string();
        }),
        mutated("u64 overflow", false, DecodeError::Malformed, |lines| {
            lines[2] = format!("reserved {}", u128::from(u64::MAX) + 1);
        }),
        mutated("tab", false, DecodeError::Malformed, |lines| {
            lines[2] = lines[2].replacen(' ', "\t", 1);
        }),
        mutated("double space", false, DecodeError::Malformed, |lines| {
            lines[2] = lines[2].replacen(' ', "  ", 1);
        }),
        mutated("trailing space", false, DecodeError::Malformed, |lines| {
            lines[2] = format!("{} ", lines[2]);
        }),
        mutated(
            "BOM inside a line",
            false,
            DecodeError::Malformed,
            |lines| {
                lines[2] = "reserved \u{feff}1".to_string();
            },
        ),
        mutated("NUL", false, DecodeError::Malformed, |lines| {
            lines[2] = "reserved \0 1".to_string();
        }),
        mutated("non-ASCII", false, DecodeError::Malformed, |lines| {
            lines[2] = "reserved \u{e9}1".to_string();
        }),
        mutated(
            "count above lines",
            false,
            DecodeError::Malformed,
            |lines| {
                lines[4] = "displays 3".to_string();
            },
        ),
        mutated(
            "count below lines",
            false,
            DecodeError::Malformed,
            |lines| {
                lines[4] = "displays 1".to_string();
            },
        ),
        mutated(
            "count above capacity",
            false,
            DecodeError::CapacityExceeded,
            |lines| {
                lines[4] = "displays 17".to_string();
            },
        ),
        // A zero identifier is a rebuild-step rule (Ã‚Â§3 step 6), so the CRC
        // must be refreshed to reach it past the checksum step.
        mutated("zero host", true, DecodeError::Malformed, |lines| {
            lines[5] = lines[5].replace(
                "00000000000000000000000000000011",
                "00000000000000000000000000000000",
            );
        }),
        mutated("zero display", true, DecodeError::Malformed, |lines| {
            // Patch the display field positionally: a substring replace
            // would hit the same pattern inside the host's hex digits.
            let mut parts: Vec<String> = lines[5].split(' ').map(str::to_string).collect();
            parts[2] = "0000000000000000".to_string();
            lines[5] = parts.join(" ");
        }),
        mutated("version zero", false, DecodeError::Malformed, |lines| {
            lines[0] = "software-kvm-committed-layout 0".to_string();
        }),
        mutated(
            "version future",
            false,
            DecodeError::FutureVersion(2),
            |lines| {
                lines[0] = "software-kvm-committed-layout 2".to_string();
            },
        ),
        mutated("crc mismatch", false, DecodeError::Checksum, |lines| {
            let crc = &mut lines[10];
            let digit = if crc.ends_with('0') { '1' } else { '0' };
            *crc = format!("crc32 0000000{digit}");
        }),
        mutated(
            "reserved below committed",
            true,
            DecodeError::Inconsistent,
            |lines| {
                lines[2] = "reserved 1".to_string();
                lines[3] = "committed 2".to_string();
            },
        ),
        mutated("store zero", true, DecodeError::Inconsistent, |lines| {
            lines[1] = format!("store {:032x}", 0u128);
        }),
    ];

    for case in cases {
        let bytes = if case.fresh_crc {
            reassemble_with_fresh_crc(&case.lines)
        } else {
            case.lines
                .iter()
                .flat_map(|line| [line.as_bytes(), b"\n"].concat())
                .collect::<Vec<u8>>()
        };
        let outcome = decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&bytes);
        assert_eq!(
            outcome.err(),
            Some(case.expected),
            "case {} must fail with {:?}",
            case.name,
            case.expected
        );
    }

    // CRLF anywhere, a missing final newline, and bytes after the crc32 line
    // are whole-file mutations.
    let valid = encoded(&content_image_at(&two_host_layout(1920.0), 1));

    let mut crlf = valid.clone();
    let first_newline = crlf.iter().position(|&byte| byte == b'\n').expect("one");
    crlf[first_newline] = b'\r';
    crlf.insert(first_newline + 1, b'\n');
    assert_eq!(
        decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&crlf).err(),
        Some(DecodeError::Malformed),
        "CRLF must be rejected"
    );

    let missing_final = &valid[..valid.len() - 1];
    assert_eq!(
        decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(missing_final).err(),
        Some(DecodeError::Malformed),
        "missing final newline must be rejected"
    );

    let mut trailing = valid.clone();
    trailing.extend_from_slice(b"x\n");
    assert_eq!(
        decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&trailing).err(),
        Some(DecodeError::Malformed),
        "bytes after the crc32 line must be rejected"
    );

    let with_bom = {
        let mut prefixed = b"\xEF\xBB\xBF".to_vec();
        prefixed.extend_from_slice(&valid);
        prefixed
    };
    assert_eq!(
        decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&with_bom).err(),
        Some(DecodeError::Foreign),
        "a BOM before the magic makes the file foreign"
    );
}

// S4: layout rejections pass through `kvm-layout`.
#[test]
#[allow(clippy::too_many_lines)] // one case per row keeps each table one function
fn s4_layout_rejections_pass_through() {
    // Each case patches one geometry or link field of a valid file and
    // refreshes the CRC, so the failure is exactly the rebuild step.
    let base = encoded(&content_image_at(&two_host_layout(1920.0), 1));
    let nan = f64::NAN.to_bits();
    let infinity = f64::INFINITY.to_bits();
    let zero = 0.0f64.to_bits();
    let negative = (-5.0f64).to_bits();
    let small = 1e-308f64.to_bits();

    let cases: Vec<(&str, u64, LayoutError)> = vec![
        ("NaN width", nan, LayoutError::NonFiniteExtent),
        ("infinite height", infinity, LayoutError::NonFiniteExtent),
        ("zero width", zero, LayoutError::NonPositiveExtent),
        ("negative height", negative, LayoutError::NonPositiveExtent),
        ("collapsed extent", small, LayoutError::CollapsedExtent),
        ("infinite origin", infinity, LayoutError::NonFiniteExtent),
    ];

    for (name, bits, expected) in cases {
        let mut lines: Vec<String> = base
            .split(|&byte| byte == b'\n')
            .map(|line| String::from_utf8_lossy(line).into_owned())
            .collect();
        // Drop the trailing empty element from the final newline.
        assert_eq!(lines.pop(), Some(String::new()));
        // The east display line (index 6): replace its width field, the
        // fifth after the keyword (host, display, x, y, width, height).
        let mut parts: Vec<String> = lines[6].split(' ').map(str::to_string).collect();
        assert_eq!(parts.len(), 7);
        parts[5] = format!("{bits:016x}");
        lines[6] = parts.join(" ");
        let bytes = reassemble_with_fresh_crc(&lines);
        assert_eq!(
            decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&bytes).err(),
            Some(DecodeError::Layout(expected)),
            "{name} must pass the LayoutError through"
        );
    }

    // Duplicate display key, same-host overlap and link errors through
    // hand-built files with fresh CRCs. The last line is a placeholder crc32
    // line that `reassemble_with_fresh_crc` replaces.
    let build_file = |displays: &[String], links: &[String]| -> Vec<u8> {
        let mut lines = vec![
            "software-kvm-committed-layout 1".to_string(),
            format!("store {STORE_VALUE:032x}"),
            "reserved 1".to_string(),
            "committed 1".to_string(),
            format!("displays {}", displays.len()),
        ];
        lines.extend_from_slice(displays);
        lines.push(format!("links {}", links.len()));
        lines.extend_from_slice(links);
        lines.push("crc32 00000000".to_string());
        reassemble_with_fresh_crc(&lines)
    };

    let display = |host: u128, display: u64, x: f64| {
        format!(
            "display {host:032x} {display:016x} {:016x} {:016x} {:016x} {:016x}",
            x.to_bits(),
            0.0f64.to_bits(),
            100.0f64.to_bits(),
            100.0f64.to_bits()
        )
    };
    let link = |source_host: u128,
                source: u64,
                source_edge: &str,
                destination_host: u128,
                destination: u64,
                destination_edge: &str| {
        format!(
            "link {source_host:032x} {source:016x} {source_edge} \
             {destination_host:032x} {destination:016x} {destination_edge}"
        )
    };

    let duplicate = build_file(
        &[
            display(0x11, 1, 0.0),
            display(0x11, 1, 200.0),
            display(0x22, 2, 0.0),
        ],
        &[],
    );
    assert!(
        matches!(
            decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&duplicate),
            Err(DecodeError::Layout(LayoutError::DuplicateDisplay { .. }))
        ),
        "duplicate display keys must pass the LayoutError through"
    );

    let overlap = build_file(
        &[
            display(0x11, 1, 0.0),
            display(0x11, 2, 50.0),
            display(0x22, 2, 0.0),
        ],
        &[],
    );
    assert!(
        matches!(
            decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&overlap),
            Err(DecodeError::Layout(LayoutError::SameHostOverlap { .. }))
        ),
        "same-host overlap must pass the LayoutError through"
    );

    let unknown_endpoint = build_file(
        &[display(0x11, 1, 0.0), display(0x22, 2, 0.0)],
        &[link(0x11, 9, "right", 0x22, 2, "left")],
    );
    assert!(
        matches!(
            decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&unknown_endpoint),
            Err(DecodeError::Layout(LayoutError::UnknownLinkEndpoint { .. }))
        ),
        "unknown endpoints must pass the LayoutError through"
    );

    let same_host = build_file(
        &[display(0x11, 1, 0.0), display(0x11, 2, 200.0)],
        &[link(0x11, 1, "right", 0x11, 2, "left")],
    );
    assert!(
        matches!(
            decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&same_host),
            Err(DecodeError::Layout(LayoutError::SameHostLink { .. }))
        ),
        "same-host links must pass the LayoutError through"
    );

    let orientation = build_file(
        &[display(0x11, 1, 0.0), display(0x22, 2, 0.0)],
        &[link(0x11, 1, "right", 0x22, 2, "right")],
    );
    assert_eq!(
        decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&orientation).err(),
        Some(DecodeError::Layout(LayoutError::EdgeOrientationMismatch {
            source_edge: Edge::Right,
            destination_edge: Edge::Right
        })),
        "orientation mismatch must pass the LayoutError through"
    );

    let duplicate_edge = build_file(
        &[
            display(0x11, 1, 0.0),
            display(0x22, 2, 0.0),
            display(0x33, 3, 0.0),
        ],
        &[
            link(0x11, 1, "right", 0x22, 2, "left"),
            link(0x11, 1, "right", 0x33, 3, "left"),
        ],
    );
    assert!(
        matches!(
            decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&duplicate_edge),
            Err(DecodeError::Layout(LayoutError::DuplicateEdgeLink { .. }))
        ),
        "duplicate source edges must pass the LayoutError through"
    );
}

// S5: image invariants and non-canonical link order.
#[test]
fn s5_invariants_and_non_canonical_order() {
    // `reserved < committed` and `store 0` are covered in S3; here the
    // non-canonical link order with a correct CRC is `NonCanonical`.
    let base = encoded(&content_image_at(&two_host_layout(1920.0), 1));
    let mut lines: Vec<String> = base
        .split(|&byte| byte == b'\n')
        .map(|line| String::from_utf8_lossy(line).into_owned())
        .collect();
    assert_eq!(
        lines.pop(),
        Some(String::new()),
        "the file ends with one LF"
    );
    // Swap the two link lines: the grammar and CRC both pass, but the
    // canonical encoding orders links by display order then Edge::ALL.
    let first_link = lines[8].clone();
    lines[8] = lines[9].clone();
    lines[9] = first_link;
    assert!(
        lines[8].starts_with("link") && lines[9].starts_with("link"),
        "the swapped lines must both be link lines"
    );
    let bytes = reassemble_with_fresh_crc(&lines);
    assert_eq!(
        decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&bytes).err(),
        Some(DecodeError::NonCanonical),
        "links out of canonical order with a correct CRC are NonCanonical"
    );
}

// S6: every single-bit flip of a small valid file is rejected.
#[test]
fn s6_every_single_bit_flip_is_rejected() {
    let bytes = encoded(&content_image_at(&two_host_layout(1920.0), 1));
    let mut mutations_examined = 0usize;
    for byte_index in 0..bytes.len() {
        for bit in 0..8 {
            let mut flipped = bytes.clone();
            flipped[byte_index] ^= 1 << bit;
            mutations_examined += 1;
            assert!(
                decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&flipped).is_err(),
                "a flip at byte {byte_index} bit {bit} must be rejected"
            );
        }
    }
    assert!(mutations_examined > 3000, "the file must be non-trivial");
}

// S7: the bound, `TooLarge` and `BufferTooSmall`.
#[test]
fn s7_bounds() {
    assert_eq!(
        max_encoded_len::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(),
        9845
    );
    assert!(
        max_encoded_len::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>() <= 16 * 1024,
        "the standard bound must be at most 16 KiB"
    );

    // A full standard layout encodes within the bound.
    let full = content_image_at(&full_capacity_layout(), 3);
    let mut buffer = [0u8; BOUND];
    let len = encode(&full, &mut buffer).expect("full layout fits the bound");
    assert!(len <= BOUND);
    assert!(decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&buffer[..len]).is_ok());

    // `max + 1` bytes of anything is `TooLarge` before any other check,
    // even foreign zeros.
    let mut too_long = vec![0u8; BOUND + 1];
    too_long[..MAGIC_AND_SPACE.len()].copy_from_slice(MAGIC_AND_SPACE);
    assert_eq!(
        decode::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(&too_long).err(),
        Some(DecodeError::TooLarge)
    );

    // A short buffer is `BufferTooSmall`.
    let short = encoded(&full);
    let mut tiny = vec![0u8; short.len() - 1];
    assert_eq!(
        encode(&full, &mut tiny).err(),
        Some(EncodeError::BufferTooSmall)
    );

    // The exact length is enough.
    let mut exact = vec![0u8; short.len()];
    assert_eq!(
        encode(&full, &mut exact).expect("exact buffer"),
        short.len()
    );
}

// S8: the CRC test vector.
#[test]
fn s8_crc_test_vector() {
    assert_eq!(crate::crc::crc32(b"123456789"), 0xCBF4_3926);
    // Incremental folding agrees with the one-shot form.
    let mut state = 0xFFFF_FFFF_u32;
    for &byte in b"123456789" {
        state = crate::crc::crc32_update(state, byte);
    }
    assert_eq!(!state, 0xCBF4_3926);
}

// S9: redaction of every public Debug output.
#[test]
fn s9_debug_redaction() {
    let mut draft = kvm_layout::StandardDraft::new();
    draft
        .add_display(key(u128::MAX, u64::MAX), rect(12345.5, 0.0, 1920.0, 1080.0))
        .expect("display with distinctive values");
    let layout = draft.build();
    let image = content_image_at(&layout, u64::MAX - 1);

    let present = Observation::Present {
        bytes: b"abc",
        complete: true,
    };
    let incomplete = Observation::Present {
        bytes: b"abc",
        complete: false,
    };

    let renderings = [
        format!("{:?}", StoreId::new(u128::MAX).expect("nonzero")),
        format!("{image:?}"),
        format!("{:?}", DecodeError::TooLarge),
        format!("{:?}", DecodeError::Foreign),
        format!("{:?}", DecodeError::Malformed),
        format!("{:?}", DecodeError::FutureVersion(u32::MAX)),
        format!("{:?}", DecodeError::CapacityExceeded),
        format!("{:?}", DecodeError::Checksum),
        format!("{:?}", DecodeError::Inconsistent),
        format!("{:?}", DecodeError::NonCanonical),
        format!("{:?}", PlanError::ReservationNotAhead),
        format!("{:?}", PlanError::NotReserved),
        format!("{:?}", PlanError::PriorMismatch),
        format!("{:?}", ReserveOutcome::Reserved),
        format!("{:?}", ReserveOutcome::NotReserved),
        format!("{:?}", ReserveOutcome::Indeterminate),
        format!("{:?}", EncodeError::BufferTooSmall),
        format!("{:?}", BlockReason::Unreadable),
        format!("{:?}", BlockReason::Foreign),
        format!("{:?}", BlockReason::FutureVersion(2)),
        format!("{:?}", BlockReason::Malformed),
        format!("{:?}", BlockReason::TooLarge),
        format!("{:?}", BlockReason::CapacityExceeded),
        format!("{:?}", BlockReason::Checksum),
        format!("{:?}", BlockReason::Layout),
        format!("{:?}", BlockReason::Inconsistent),
        format!("{:?}", BlockReason::NonCanonical),
        format!("{:?}", BlockReason::PrimaryMissingWithAmbiguousTemp),
        format!(
            "{:?}",
            recover::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(
                Observation::Absent,
                Observation::Absent
            )
        ),
        format!(
            "{:?}",
            recover::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(
                present,
                Observation::Absent
            )
        ),
        format!(
            "{:?}",
            recover::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(
                incomplete,
                Observation::Absent
            )
        ),
        format!("{present:?}"),
        format!("{incomplete:?}"),
        format!("{:?}", Observation::Absent),
        format!("{:?}", Observation::Unreadable),
        format!("{:?}", Step::CreateTemp),
        format!("{:?}", Step::SyncDirectory),
    ];

    let forbidden = [
        // u64::MAX and u128::MAX in decimal.
        "18446744073709551615",
        "18446744073709551614",
        "340282366920938463463374607431768211455",
        // The same values in hex, with and without a prefix.
        "0xffffffffffffffff",
        "ffffffffffffffff",
        "0xffffffffffffffffffffffffffffffff",
        "ffffffffffffffffffffffffffffffff",
        // The distinctive coordinate and the store value.
        "12345.5",
        "12345",
        "0123456789abcdef",
    ];
    for rendering in &renderings {
        for leak in forbidden {
            assert!(
                !rendering.contains(leak),
                "Debug output {rendering:?} leaked {leak:?}"
            );
        }
    }

    // DecodeError::Layout preserves the typed payload while its wrapper redacts it.
    // Callers may inspect the payload explicitly; Debug never delegates to it.
    let passed = DecodeError::Layout(LayoutError::ZeroHostId);
    assert_eq!(format!("{passed:?}"), "Layout([REDACTED])");
}

// P1: reservation_image.
#[test]
fn p1_reservation_image() {
    let fresh = store_id();

    // No prior: fresh store, committed none, reserved = R.
    let first = reservation_image(None, fresh, nonzero(1)).expect("first reservation");
    assert_eq!(first.store().get(), STORE_VALUE);
    assert_eq!(first.reserved(), 1);
    assert!(first.committed().is_none());
    assert_round_trips(&first);

    // With a prior committed image: R must be strictly ahead.
    let prior = content_image_at(&two_host_layout(1920.0), 3);
    assert_eq!(
        reservation_image(Some(&prior), fresh, nonzero(3)).err(),
        Some(PlanError::ReservationNotAhead),
        "R equal to the mark is refused"
    );
    assert_eq!(
        reservation_image(Some(&prior), fresh, nonzero(2)).err(),
        Some(PlanError::ReservationNotAhead),
        "R below the mark is refused"
    );

    let next = reservation_image(Some(&prior), fresh, nonzero(4)).expect("ahead");
    assert_eq!(next.store().get(), prior.store().get());
    assert_eq!(next.reserved(), 4);
    let (next_revision, next_layout) = next.committed().expect("committed content kept");
    let (prior_revision, prior_layout) = prior.committed().expect("prior committed");
    assert_eq!(next_revision, prior_revision);
    assert!(layouts_equal(next_layout, prior_layout));

    // The committed content and store are byte-identical apart from the
    // reserved line: compare everything before the fixed 15-byte crc32 line.
    let prior_bytes = encoded(&prior);
    let next_bytes = encoded(&next);
    assert_eq!(prior_bytes.len(), next_bytes.len());
    let body_end = prior_bytes.len() - 15;
    let differences = (0..body_end)
        .filter(|&index| prior_bytes[index] != next_bytes[index])
        .count();
    assert_eq!(
        differences, 1,
        "only the reserved digit differs outside the crc32 line"
    );
}

// P2: content_image.
#[test]
fn p2_content_image() {
    let layout = two_host_layout(1920.0);
    let committed = content_image_at(&layout, 3);
    let reserved = reservation_image(None, store_id(), nonzero(4)).expect("reserve");

    // NotReserved: the image's mark is not the revision.
    assert_eq!(
        content_image(&reserved, None, nonzero(5), &layout).err(),
        Some(PlanError::NotReserved),
        "the mark must equal the revision"
    );

    // PriorMismatch: the reserved image has nothing committed, but the owner
    // reports a committed revision.
    let owner_committed = committed.committed().map(|(revision, _)| revision);
    assert_eq!(
        content_image(&reserved, owner_committed, nonzero(4), &layout).err(),
        Some(PlanError::PriorMismatch)
    );
    // And symmetrically, a committed reserved image with no owner record.
    let reserved_after_commit = reservation_image(Some(&committed), store_id(), nonzero(4))
        .expect("reserve over a committed image");
    assert_eq!(
        content_image(&reserved_after_commit, None, nonzero(4), &layout).err(),
        Some(PlanError::PriorMismatch)
    );

    // NotReserved is checked before PriorMismatch.
    assert_eq!(
        content_image(&reserved, owner_committed, nonzero(5), &layout).err(),
        Some(PlanError::NotReserved),
        "NotReserved wins when both would fail"
    );

    // Success: only committed changes; store and reserved stay.
    let next = content_image(&reserved_after_commit, owner_committed, nonzero(4), &layout)
        .expect("content plans");
    assert_eq!(next.store().get(), reserved_after_commit.store().get());
    assert_eq!(next.reserved(), 4);
    let (revision, next_layout) = next.committed().expect("newly committed");
    assert_eq!(revision, nonzero(4));
    assert!(layouts_equal(next_layout, &layout));
    assert_round_trips(&next);
}

// P3: every classifier row.
#[test]
#[allow(clippy::too_many_lines)] // one case per row keeps each table one function
fn p3_classifier_rows() {
    let prior_bytes = b"prior-canonical-bytes";
    let expected_bytes = b"expected-canonical-bytes";
    let other_bytes = b"something-else-entirely";

    let too_long = Observation::Present {
        bytes: expected_bytes,
        complete: false,
    };

    // Reserve rows.
    // (None, == expected) -> Reserved.
    assert_eq!(
        classify_reserve(
            None,
            present(expected_bytes),
            Some(prior_bytes),
            expected_bytes
        ),
        ReserveOutcome::Reserved
    );
    // (any, == prior) -> NotReserved; also Absent when prior is None.
    assert_eq!(
        classify_reserve(
            None,
            present(prior_bytes),
            Some(prior_bytes),
            expected_bytes
        ),
        ReserveOutcome::NotReserved
    );
    assert_eq!(
        classify_reserve(
            Some(Step::ReplacePrimary),
            present(prior_bytes),
            Some(prior_bytes),
            expected_bytes
        ),
        ReserveOutcome::NotReserved
    );
    assert_eq!(
        classify_reserve(None, Observation::Absent, None, expected_bytes),
        ReserveOutcome::NotReserved
    );
    // (Some, == expected) -> NotReserved: the mark may be on disk, which is
    // harmless because it only increases.
    assert_eq!(
        classify_reserve(
            Some(Step::SyncDirectory),
            present(expected_bytes),
            Some(prior_bytes),
            expected_bytes
        ),
        ReserveOutcome::NotReserved
    );
    // (any, anything else) -> Indeterminate: absent with a prior, unreadable,
    // too long, other bytes.
    assert_eq!(
        classify_reserve(None, Observation::Absent, Some(prior_bytes), expected_bytes),
        ReserveOutcome::Indeterminate
    );
    assert_eq!(
        classify_reserve(
            Some(Step::WriteTemp),
            Observation::Unreadable,
            Some(prior_bytes),
            expected_bytes
        ),
        ReserveOutcome::Indeterminate
    );
    assert_eq!(
        classify_reserve(
            None,
            present(other_bytes),
            Some(prior_bytes),
            expected_bytes
        ),
        ReserveOutcome::Indeterminate
    );
    assert_eq!(
        classify_reserve(None, too_long, Some(prior_bytes), expected_bytes),
        ReserveOutcome::Indeterminate
    );

    // Content rows.
    // (None, == expected) -> Applied (call-completed).
    assert_eq!(
        classify_content(None, present(expected_bytes), prior_bytes, expected_bytes),
        WriteReport::Applied
    );
    // (temp step, == prior) -> NotApplied: the replace was never issued.
    for step in [Step::CreateTemp, Step::WriteTemp, Step::SyncTemp] {
        assert_eq!(
            classify_content(
                Some(step),
                present(prior_bytes),
                prior_bytes,
                expected_bytes
            ),
            WriteReport::NotApplied,
            "temp-step failure with the prior bytes is NotApplied"
        );
    }
    // (ReplacePrimary or SyncDirectory, any) -> Indeterminate.
    assert_eq!(
        classify_content(
            Some(Step::ReplacePrimary),
            present(prior_bytes),
            prior_bytes,
            expected_bytes
        ),
        WriteReport::Indeterminate
    );
    assert_eq!(
        classify_content(
            Some(Step::SyncDirectory),
            present(expected_bytes),
            prior_bytes,
            expected_bytes
        ),
        WriteReport::Indeterminate
    );
    // (None, != expected) -> Indeterminate.
    assert_eq!(
        classify_content(None, present(prior_bytes), prior_bytes, expected_bytes),
        WriteReport::Indeterminate
    );
    // (any, absent, unreadable, too long or other bytes) -> Indeterminate.
    assert_eq!(
        classify_content(
            Some(Step::CreateTemp),
            Observation::Absent,
            prior_bytes,
            expected_bytes
        ),
        WriteReport::Indeterminate
    );
    assert_eq!(
        classify_content(
            Some(Step::CreateTemp),
            Observation::Unreadable,
            prior_bytes,
            expected_bytes
        ),
        WriteReport::Indeterminate
    );
    assert_eq!(
        classify_content(None, too_long, prior_bytes, expected_bytes),
        WriteReport::Indeterminate
    );
    assert_eq!(
        classify_content(
            Some(Step::WriteTemp),
            present(other_bytes),
            prior_bytes,
            expected_bytes
        ),
        WriteReport::Indeterminate
    );
    // A failure at a temp step with the expected bytes visible cannot claim
    // NotApplied: the conservative catch-all applies.
    assert_eq!(
        classify_content(
            Some(Step::SyncTemp),
            present(expected_bytes),
            prior_bytes,
            expected_bytes
        ),
        WriteReport::Indeterminate
    );
}

/// Recovery equality for tests: same variant, same stale-temp flag, and for
/// `Restorable` the same canonical bytes. `Recovery` deliberately has no
/// `PartialEq` in the public API.
fn recovery_matches(
    actual: &Recovery<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>,
    expected: &Recovery<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>,
) -> bool {
    match (actual, expected) {
        (Recovery::Fresh { stale_temp: a }, Recovery::Fresh { stale_temp: b }) => a == b,
        (Recovery::Blocked(a), Recovery::Blocked(b)) => a == b,
        (
            Recovery::Restorable {
                image,
                stale_temp: a,
            },
            Recovery::Restorable {
                image: expected_image,
                stale_temp: b,
            },
        ) => a == b && encoded(image) == encoded(expected_image),
        _ => false,
    }
}

/// Asserts a recovery verdict with the actual value in the panic message.
fn assert_recovery(
    actual: &Recovery<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>,
    expected: &Recovery<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>,
    context: &str,
) {
    assert!(
        recovery_matches(actual, expected),
        "{context}: expected {expected:?}, got a different verdict"
    );
}

// P4: every recovery row.
#[test]
#[allow(clippy::too_many_lines)] // one case per row keeps each table one function
fn p4_recovery_rows() {
    let reserved_only = reservation_image(None, store_id(), nonzero(2)).expect("mark");
    let content = content_image_at(&two_host_layout(1920.0), 2);
    let content_bytes = encoded(&content);
    let reserved_bytes = encoded(&reserved_only);

    let run =
        |primary, temp| recover::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(primary, temp);

    // (Absent, Absent) -> Fresh.
    assert_recovery(
        &run(Observation::Absent, Observation::Absent),
        &Recovery::Fresh { stale_temp: false },
        "absent primary and temp is a first run",
    );

    // (Absent, temp decodes with committed none) -> Fresh { stale_temp }.
    assert_recovery(
        &run(Observation::Absent, present(&reserved_bytes)),
        &Recovery::Fresh { stale_temp: true },
        "a first reservation interrupted before the replace",
    );

    // (Absent, anything else) -> Blocked(PrimaryMissingWithAmbiguousTemp):
    // garbage temp, temp with committed content, unreadable temp, torn read.
    let garbage = b"not a store file at all".to_vec();
    let ambiguous = Recovery::Blocked(BlockReason::PrimaryMissingWithAmbiguousTemp);
    assert_recovery(
        &run(Observation::Absent, present(&garbage)),
        &ambiguous,
        "garbage temp",
    );
    assert_recovery(
        &run(Observation::Absent, present(&content_bytes)),
        &ambiguous,
        "temp with committed content",
    );
    assert_recovery(
        &run(Observation::Absent, Observation::Unreadable),
        &ambiguous,
        "unreadable temp",
    );
    let torn = Observation::Present {
        bytes: &reserved_bytes,
        complete: false,
    };
    assert_recovery(
        &run(Observation::Absent, torn),
        &ambiguous,
        "torn temp read",
    );

    // (Unreadable, any) -> Blocked(Unreadable).
    for temp in [
        Observation::Absent,
        present(&garbage),
        Observation::Unreadable,
    ] {
        assert_recovery(
            &run(Observation::Unreadable, temp),
            &Recovery::Blocked(BlockReason::Unreadable),
            "unreadable primary",
        );
    }

    // (Present, Absent) -> Restorable; the temp adds stale_temp.
    let recovered = run(present(&content_bytes), Observation::Absent);
    let Recovery::Restorable {
        image,
        stale_temp: false,
    } = recovered
    else {
        panic!("a valid complete primary is restorable: {recovered:?}")
    };
    assert_eq!(image.reserved(), 2);
    assert!(image.committed().is_some());

    assert_recovery(
        &run(present(&content_bytes), present(&garbage)),
        &Recovery::Restorable {
            image: content,
            stale_temp: true,
        },
        "a present temp is stale but never trusted",
    );

    // A future version is detected on an incomplete prefix (Ãƒâ€šÃ‚Â§3 step 1 note).
    let mut future = b"software-kvm-committed-layout 2\n".to_vec();
    future.resize(BOUND + 1, b'x');
    let future_observation = Observation::Present {
        bytes: &future,
        complete: false,
    };
    assert_recovery(
        &run(future_observation, Observation::Absent),
        &Recovery::Blocked(BlockReason::FutureVersion(2)),
        "future version on an incomplete prefix",
    );

    // A complete future-version file maps the same way.
    let future_complete = b"software-kvm-committed-layout 7\nstore x\n".to_vec();
    assert_recovery(
        &run(present(&future_complete), Observation::Absent),
        &Recovery::Blocked(BlockReason::FutureVersion(7)),
        "future version on a complete file",
    );

    // An incomplete v1 file is TooLarge; an incomplete foreign file is
    // Foreign; an incomplete file with a broken version line is Malformed.
    let mut long_v1 = encoded(&content);
    long_v1.resize(BOUND + 1, b'\n');
    let long_observation = Observation::Present {
        bytes: &long_v1,
        complete: false,
    };
    assert_recovery(
        &run(long_observation, Observation::Absent),
        &Recovery::Blocked(BlockReason::TooLarge),
        "incomplete version-1 read",
    );

    let mut foreign = b"some other tool's file ".to_vec();
    foreign.resize(BOUND + 1, b' ');
    let foreign_observation = Observation::Present {
        bytes: &foreign,
        complete: false,
    };
    assert_recovery(
        &run(foreign_observation, Observation::Absent),
        &Recovery::Blocked(BlockReason::Foreign),
        "incomplete foreign read",
    );

    let mut bad_version = b"software-kvm-committed-layout 0x\n".to_vec();
    bad_version.resize(BOUND + 1, b'\n');
    let bad_observation = Observation::Present {
        bytes: &bad_version,
        complete: false,
    };
    assert_recovery(
        &run(bad_observation, Observation::Absent),
        &Recovery::Blocked(BlockReason::Malformed),
        "incomplete read with a broken version line",
    );

    // A checksum failure on a complete file maps to Checksum.
    let mut corrupt = content_bytes.clone();
    let last = corrupt.len() - 2;
    corrupt[last] = if corrupt[last] == b'0' { b'1' } else { b'0' };
    assert_recovery(
        &run(present(&corrupt), Observation::Absent),
        &Recovery::Blocked(BlockReason::Checksum),
        "checksum failure",
    );

    // Blocked holds no image: the enum carries none (compile-time shape),
    // and every Blocked verdict above came from the table's rows.
    assert!(matches!(
        run(present(&corrupt), present(&garbage)),
        Recovery::Blocked(_)
    ));
}

fn checked_assessment(primary: Observation<'_>, temp: Observation<'_>) -> Assessment {
    let assessment = assess::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(primary, temp);
    // ADR 0021 T1: each exercised observation pair preserves both verdict and reason.
    match recover::<DEFAULT_DISPLAY_CAPACITY, DEFAULT_LINK_CAPACITY>(primary, temp) {
        Recovery::Blocked(reason) => {
            let Assessment::Blocked(class) = assessment else {
                panic!("blocked recovery must have a diagnostic class: {reason:?}");
            };
            assert_eq!(class.reason(), reason);
        }
        Recovery::Fresh { .. } | Recovery::Restorable { .. } => {
            assert_eq!(assessment, Assessment::NotBlocked);
        }
    }
    assessment
}

fn staged_assessment(bytes: &[u8]) -> Assessment {
    checked_assessment(Observation::Absent, present(bytes))
}

fn committed_value_offset(bytes: &[u8]) -> usize {
    let marker = b"\ncommitted ";
    bytes
        .windows(marker.len())
        .position(|part| part == marker)
        .unwrap()
        + marker.len()
}

#[test]
fn t1_recovery_rows_keep_the_same_verdict_and_reason() {
    let reserved = encoded(&reservation_image(None, store_id(), nonzero(2)).unwrap());
    let content = encoded(&content_image_at(&two_host_layout(1920.0), 2));
    let incomplete = Observation::Present {
        bytes: &reserved,
        complete: false,
    };
    let staged = [
        (Observation::Absent, Assessment::NotBlocked),
        (present(&reserved), Assessment::NotBlocked),
        (
            present(b"foreign"),
            Assessment::Blocked(BlockedClass::StagedUnrecognized),
        ),
        (
            present(&content),
            Assessment::Blocked(BlockedClass::StagedContent),
        ),
        (
            incomplete,
            Assessment::Blocked(BlockedClass::StagedUnrecognized),
        ),
        (
            Observation::Unreadable,
            Assessment::Blocked(BlockedClass::StagedUnreadable),
        ),
    ];
    for (temp, expected) in staged {
        assert_eq!(checked_assessment(Observation::Absent, temp), expected);
        assert_eq!(
            checked_assessment(Observation::Unreadable, temp),
            Assessment::Blocked(BlockedClass::PrimaryUnreadable)
        );
        assert_eq!(
            checked_assessment(present(&content), temp),
            Assessment::NotBlocked
        );
        assert_eq!(
            checked_assessment(present(b"foreign"), temp),
            Assessment::Blocked(BlockedClass::PrimaryInvalid(BlockReason::Foreign))
        );
    }
}

#[test]
fn t2_t3_exact_reservation_prefixes() {
    let cases = [(1, 1), (u128::MAX, u64::MAX)]
        .into_iter()
        .chain((0..=19).map(|power| (1 << 124, 10u64.pow(power))));
    for (store, reserved) in cases {
        let image =
            reservation_image(None, StoreId::new(store).unwrap(), nonzero(reserved)).unwrap();
        let bytes = encoded(&image);
        let value_offset = committed_value_offset(&bytes);
        for len in 0..=value_offset {
            assert_eq!(
                staged_assessment(&bytes[..len]),
                Assessment::Blocked(BlockedClass::StagedLayoutless),
                "layoutless prefix of length {len}"
            );
        }
        for len in (value_offset + 1)..bytes.len() {
            assert_eq!(
                staged_assessment(&bytes[..len]),
                Assessment::Blocked(BlockedClass::StagedReservationOnly),
                "reservation-only prefix of length {len}"
            );
        }
        assert_eq!(staged_assessment(&bytes), Assessment::NotBlocked);
    }
}

#[test]
fn t4_content_prefixes_and_checksum_failure() {
    for layout in [two_host_layout(1920.0), full_capacity_layout()] {
        let mut bytes = encoded(&content_image_at(&layout, 2));
        let value_offset = committed_value_offset(&bytes);
        for len in 0..=bytes.len() {
            let class = if len <= value_offset {
                BlockedClass::StagedLayoutless
            } else {
                BlockedClass::StagedContent
            };
            assert_eq!(
                staged_assessment(&bytes[..len]),
                Assessment::Blocked(class),
                "prefix length {len}"
            );
        }
        flip_checksum_digit(&mut bytes);
        assert_eq!(
            staged_assessment(&bytes),
            Assessment::Blocked(BlockedClass::StagedContent)
        );
    }
}

fn flip_checksum_digit(bytes: &mut [u8]) {
    let digit = &mut bytes[bytes.len() - 2];
    *digit = if *digit == b'0' { b'1' } else { b'0' };
}

#[test]
fn t5_noncanonical_staging_is_unrecognized() {
    let prefix = format!(
        "software-kvm-committed-layout 1\nstore {STORE_VALUE:032x}\nreserved 1\ncommitted n"
    );
    let cases = [
        ("uppercase hex", prefix.replace("ab", "AB")),
        ("CR", prefix.replace("1\nstore", "1\r\nstore")),
        ("tab", prefix.replace("store ", "store\t")),
        ("double space", prefix.replace("store ", "store  ")),
        ("BOM", format!("\u{feff}{prefix}")),
        ("NUL", prefix.replace("committed ", "committed \0")),
        (
            "zero store",
            prefix.replace(&format!("{STORE_VALUE:032x}"), &"0".repeat(32)),
        ),
        (
            "zero store without newline",
            format!("software-kvm-committed-layout 1\nstore {}", "0".repeat(32)),
        ),
        ("reserved zero", prefix.replace("reserved 1", "reserved 0")),
        (
            "reserved zero without newline",
            prefix.replace("1\ncommitted n", "0"),
        ),
        (
            "leading-zero decimal",
            prefix.replace("reserved 1", "reserved 01"),
        ),
        (
            "decimal overflow",
            prefix.replace("reserved 1", "reserved 18446744073709551616"),
        ),
        ("plus sign", prefix.replace("reserved 1", "reserved +1")),
        ("version zero", prefix.replace("layout 1", "layout 0")),
        ("foreign magic", prefix.replace("software-kvm", "other-kvm")),
        (
            "committed zero",
            prefix.replace("committed n", "committed 0"),
        ),
        ("bad reservation suffix", format!("{prefix}one\ndisplays 1")),
    ];
    for (case, text) in cases {
        assert_eq!(
            staged_assessment(text.as_bytes()),
            Assessment::Blocked(BlockedClass::StagedUnrecognized),
            "{case}"
        );
    }
}

#[test]
fn t1_t5_every_single_bit_flip_preserves_the_verdict() {
    let reserved = reservation_image(None, store_id(), nonzero(2)).unwrap();
    let content = content_image_at(&two_host_layout(1920.0), 2);
    for image in [reserved, content] {
        let mut bytes = encoded(&image);
        for index in 0..bytes.len() {
            for bit in 0..8 {
                bytes[index] ^= 1 << bit;
                let staged = staged_assessment(&bytes);
                if image.committed().is_none() {
                    // A version-digit flip can still be a recognized future version.
                    assert!(
                        matches!(
                            staged,
                            Assessment::Blocked(
                                BlockedClass::StagedUnrecognized
                                    | BlockedClass::StagedFutureVersion(_)
                            )
                        ),
                        "full reservation with bit {bit} flipped at {index}: {staged:?}"
                    );
                }
                checked_assessment(present(&bytes), Observation::Absent);
                bytes[index] ^= 1 << bit;
            }
        }
    }
}

#[test]
fn t6_torn_store_digit_has_no_integrity_and_no_decision_may_use_store_or_reservation() {
    let image = reservation_image(None, store_id(), nonzero(2)).unwrap();
    let mut bytes = encoded(&image);
    bytes.truncate(committed_value_offset(&bytes) + 1);
    bytes[MAGIC_AND_SPACE.len() + b"1\nstore ".len()] ^= 1;
    assert_eq!(
        staged_assessment(&bytes),
        Assessment::Blocked(BlockedClass::StagedReservationOnly)
    );
}

#[test]
fn t7_future_versions_take_precedence_over_size_and_prefix_classes() {
    for bytes in [
        b"software-kvm-committed-layout 2".as_slice(),
        b"software-kvm-committed-layout 02\n".as_slice(),
        b"software-kvm-committed-layout 4294967296\n".as_slice(),
    ] {
        assert_eq!(
            checked_assessment(Observation::Absent, present(bytes)),
            Assessment::Blocked(BlockedClass::StagedUnrecognized)
        );
    }
    for version in [2, u32::MAX] {
        let header = format!("software-kvm-committed-layout {version}\n");
        let mut oversized = header.as_bytes().to_vec();
        oversized.resize(BOUND + 1, b'x');
        for observation in [
            present(header.as_bytes()),
            present(&oversized),
            Observation::Present {
                bytes: &oversized,
                complete: false,
            },
        ] {
            assert_eq!(
                checked_assessment(Observation::Absent, observation),
                Assessment::Blocked(BlockedClass::StagedFutureVersion(version))
            );
            assert_eq!(
                checked_assessment(observation, Observation::Absent),
                Assessment::Blocked(BlockedClass::PrimaryFutureVersion(version))
            );
        }
    }
}

#[test]
fn t8_unreadable_oversized_and_invalid_observations() {
    assert_eq!(
        checked_assessment(Observation::Absent, Observation::Unreadable),
        Assessment::Blocked(BlockedClass::StagedUnreadable)
    );
    assert_eq!(
        checked_assessment(Observation::Unreadable, Observation::Absent),
        Assessment::Blocked(BlockedClass::PrimaryUnreadable)
    );

    let mut bytes = encoded(&content_image_at(&two_host_layout(1920.0), 2));
    let mut oversized = bytes.clone();
    oversized.resize(BOUND + 1, b'x');
    for complete in [false, true] {
        let observation = Observation::Present {
            bytes: &oversized,
            complete,
        };
        assert_eq!(
            checked_assessment(Observation::Absent, observation),
            Assessment::Blocked(BlockedClass::StagedUnrecognized)
        );
        assert_eq!(
            checked_assessment(observation, Observation::Absent),
            Assessment::Blocked(BlockedClass::PrimaryInvalid(BlockReason::TooLarge))
        );
    }

    let text = std::str::from_utf8(&bytes).unwrap();
    let lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let mut bad_layout = lines.clone();
    let mut fields: Vec<_> = bad_layout[5].split(' ').collect();
    fields[5] = "0000000000000000";
    bad_layout[5] = fields.join(" ");
    let mut inconsistent = lines.clone();
    inconsistent[2] = "reserved 1".into();
    let mut noncanonical = lines;
    noncanonical.swap(8, 9);
    let capacity = text.replace(
        "displays 2",
        &format!("displays {}", DEFAULT_DISPLAY_CAPACITY + 1),
    );
    flip_checksum_digit(&mut bytes);
    let primary_errors = [
        (b"foreign".to_vec(), BlockReason::Foreign),
        (
            b"software-kvm-committed-layout 0\n".to_vec(),
            BlockReason::Malformed,
        ),
        (capacity.into_bytes(), BlockReason::CapacityExceeded),
        (bytes, BlockReason::Checksum),
        (reassemble_with_fresh_crc(&bad_layout), BlockReason::Layout),
        (
            reassemble_with_fresh_crc(&inconsistent),
            BlockReason::Inconsistent,
        ),
        (
            reassemble_with_fresh_crc(&noncanonical),
            BlockReason::NonCanonical,
        ),
    ];
    for (bytes, reason) in primary_errors {
        assert_eq!(
            checked_assessment(present(&bytes), Observation::Absent),
            Assessment::Blocked(BlockedClass::PrimaryInvalid(reason))
        );
    }
}

#[test]
fn t10_reservation_bound_and_redacted_debug() {
    let image: Image =
        reservation_image(None, StoreId::new(u128::MAX).unwrap(), nonzero(u64::MAX)).unwrap();
    let mut buffer = [0; crate::assess::RESERVATION_ONLY_MAX];
    let len = encode(&image, &mut buffer).expect("the maximum reservation-only image fits");
    let assessment = staged_assessment(&buffer[..len - 1]);
    assert_eq!(format!("{assessment:?}"), "Blocked(StagedReservationOnly)");
    let Assessment::Blocked(class) = assessment else {
        panic!("torn staging must block")
    };
    assert_eq!(format!("{class:?}"), "StagedReservationOnly");
    assert_eq!(
        format!("{:?}", BlockedClass::StagedFutureVersion(2)),
        "StagedFutureVersion(2)"
    );
    assert_eq!(
        format!("{:?}", BlockedClass::PrimaryFutureVersion(2)),
        "PrimaryFutureVersion(2)"
    );
}
