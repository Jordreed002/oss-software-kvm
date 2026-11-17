//! The `software-kvm-committed-layout` version 1 codec (ADR 0018 §2-§4).
//!
//! One canonical bounded ASCII encoding per image, strict decoding in the
//! fixed §3 order, exact IEEE-754 bit patterns for geometry, CRC-32 over every
//! byte before the `crc32` line, and a `const` upper bound on the encoded
//! length. `StoreImage` has no public constructor: it is produced only by
//! [`decode`] and by the §6 planner functions, so every image satisfies the
//! §2 invariants by construction.

use core::fmt;
use core::num::{NonZeroU128, NonZeroU64};

use kvm_layout::{DisplayId, DisplayKey, Edge, HostId, Layout, LayoutDraft, LayoutError, Rect};

use crate::crc::crc32;

/// The format version this build writes and accepts.
pub const FORMAT_VERSION: u32 = 1;

/// The magic word starting every file, without its trailing space.
pub(crate) const MAGIC: &[u8] = b"software-kvm-committed-layout";

/// The magic word plus the one space that always follows it.
pub(crate) const MAGIC_AND_SPACE: &[u8] = b"software-kvm-committed-layout ";

// Fixed line maxima the bound is computed from (ADR 0018 §2). Geometry
// values are always 16 hex digits, counts at most 20 decimal digits, edges
// at most "bottom".
const HEADER_LINE_MAX: usize = MAGIC.len() + 1 + 10 + 1;
const STORE_LINE_MAX: usize = 5 + 1 + 32 + 1;
const RESERVED_LINE_MAX: usize = 8 + 1 + 20 + 1;
const COMMITTED_LINE_MAX: usize = 9 + 1 + 20 + 1;
const DISPLAYS_LINE_MAX: usize = 8 + 1 + 20 + 1;
const LINKS_LINE_MAX: usize = 5 + 1 + 20 + 1;
const DISPLAY_LINE_MAX: usize = 7 + 6 + 32 + 16 * 5 + 1;
const LINK_LINE_MAX: usize = 4 + 6 + 32 + 16 + 32 + 16 + 6 + 6 + 1;
const CRC_LINE_MAX: usize = 5 + 1 + 8 + 1;

/// Upper bound on the encoded length of any image at the given capacities.
///
/// Computed from the fixed line maxima; for the standard capacities
/// (16 displays, 64 links) it is 9845, below the required 16 KiB (§2).
#[must_use]
pub const fn max_encoded_len<const DISPLAYS: usize, const LINKS: usize>() -> usize {
    HEADER_LINE_MAX
        + STORE_LINE_MAX
        + RESERVED_LINE_MAX
        + COMMITTED_LINE_MAX
        + DISPLAYS_LINE_MAX
        + DISPLAYS * DISPLAY_LINE_MAX
        + LINKS_LINE_MAX
        + LINKS * LINK_LINE_MAX
        + CRC_LINE_MAX
}

/// A caller-supplied store identity: a nonzero `u128` namespaced once per
/// store and never changed after that (ADR 0018 §2).
///
/// The codec never generates one. It namespaces revisions but proves nothing
/// by itself: it is not a credential, a host identity or trust material, and
/// a future consumer must pair `(store, revision)`. How production sources a
/// fresh random value is an integration decision (§16 B-D4).
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct StoreId(NonZeroU128);

impl StoreId {
    /// Creates a store identity from a raw value.
    ///
    /// # Errors
    ///
    /// Returns `None` when `value` is zero; the §2 invariants require a
    /// nonzero store.
    #[must_use]
    pub const fn new(value: u128) -> Option<Self> {
        match NonZeroU128::new(value) {
            Some(nonzero) => Some(Self(nonzero)),
            None => None,
        }
    }

    /// Returns the raw identity value.
    #[must_use]
    pub const fn get(self) -> u128 {
        self.0.get()
    }
}

impl fmt::Debug for StoreId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted (ADR 0018 §4, S9): no store value in any form.
        f.write_str("StoreId")
    }
}

/// One whole stored image: the store identity, the persisted reservation
/// high-water mark, and the optional committed record (ADR 0018 §2).
///
/// Built only by [`decode`] and by the §6 planner functions, so the invariants
/// (`store` nonzero, `reserved >= committed`) always hold.
#[derive(Clone, Copy)]
pub struct StoreImage<const DISPLAYS: usize, const LINKS: usize> {
    store: StoreId,
    reserved: u64,
    committed: Option<(NonZeroU64, Layout<DISPLAYS, LINKS>)>,
}

impl<const DISPLAYS: usize, const LINKS: usize> StoreImage<DISPLAYS, LINKS> {
    /// Assembles an image from parts the caller (in-crate) has validated.
    pub(crate) const fn new_parts(
        store: StoreId,
        reserved: u64,
        committed: Option<(NonZeroU64, Layout<DISPLAYS, LINKS>)>,
    ) -> Self {
        Self {
            store,
            reserved,
            committed,
        }
    }

    /// The store identity this image belongs to.
    #[must_use]
    pub const fn store(&self) -> StoreId {
        self.store
    }

    /// The persisted reservation high-water mark.
    #[must_use]
    pub const fn reserved(&self) -> u64 {
        self.reserved
    }

    /// The committed revision and layout, if anything is committed.
    ///
    /// `None` means nothing is committed, which is distinct from a committed
    /// empty layout (§2).
    #[must_use]
    pub const fn committed(&self) -> Option<(NonZeroU64, &Layout<DISPLAYS, LINKS>)> {
        match &self.committed {
            None => None,
            Some((revision, layout)) => Some((*revision, layout)),
        }
    }

    /// Whether a reservation exists at all (`reserved > 0`). Debug-only
    /// category (S9); the value itself is never shown.
    const fn reservation_exists(&self) -> bool {
        self.reserved != 0
    }
}

// Redacted by design (ADR 0018 §4, S9): the omitted fields are exactly the
// store, revision and layout values that must not be printed.
#[allow(clippy::missing_fields_in_debug)]
impl<const DISPLAYS: usize, const LINKS: usize> fmt::Debug for StoreImage<DISPLAYS, LINKS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted (ADR 0018 §4, S9): categories and counts only. No store,
        // revision, host ID, display ID or rectangle value.
        let (committed, displays, links) = match &self.committed {
            None => (false, 0, 0),
            Some((_, layout)) => (true, layout.display_count(), layout.link_count()),
        };
        f.debug_struct("StoreImage")
            .field("committed", &committed)
            .field("displays", &displays)
            .field("links", &links)
            .field("reserved", &self.reservation_exists())
            .finish()
    }
}

/// Reason an [`encode`] call refused.
///
/// `BufferTooSmall` is the only failure: the buffer cannot hold the canonical
/// encoding.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum EncodeError {
    /// The output buffer is shorter than the canonical encoding.
    BufferTooSmall,
}

impl fmt::Debug for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BufferTooSmall")
    }
}

/// Reason a [`decode`] call refused, in the fixed §3 order.
///
/// No variant carries bytes, identifiers, coordinates or paths. The `Layout`
/// variant passes [`LayoutError`] through unchanged and this crate never
/// formats it (ADR 0017 §11); `FutureVersion` carries the format version
/// found, which is guidance text, not a revision.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum DecodeError {
    /// The input is longer than [`max_encoded_len`].
    TooLarge,
    /// The input does not start with the magic word.
    Foreign,
    /// A line, field or byte violates the grammar.
    Malformed,
    /// The file declares a format version above `FORMAT_VERSION`.
    FutureVersion(u32),
    /// A display or link count is above the decoded capacity.
    CapacityExceeded,
    /// The CRC-32 does not match the bytes before the `crc32` line.
    Checksum,
    /// Rebuilding the layout through `kvm-layout` failed.
    Layout(LayoutError),
    /// `store` is zero or `reserved` is below the committed revision.
    Inconsistent,
    /// The parsed image re-encodes to different bytes.
    NonCanonical,
}

impl fmt::Debug for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("TooLarge"),
            Self::Foreign => f.write_str("Foreign"),
            Self::Malformed => f.write_str("Malformed"),
            Self::FutureVersion(version) => write!(f, "FutureVersion({version})"),
            Self::CapacityExceeded => f.write_str("CapacityExceeded"),
            Self::Checksum => f.write_str("Checksum"),
            // Passed through unchanged (ADR 0018 §3): this crate never
            // formats the LayoutError itself.
            Self::Layout(_) => f.write_str("Layout([REDACTED])"),
            Self::Inconsistent => f.write_str("Inconsistent"),
            Self::NonCanonical => f.write_str("NonCanonical"),
        }
    }
}

/// Encodes `image` into `out` canonically and returns the byte length.
///
/// # Errors
///
/// Returns [`EncodeError::BufferTooSmall`] when `out` is shorter than the
/// canonical encoding. A buffer of [`max_encoded_len`] bytes always suffices.
pub fn encode<const DISPLAYS: usize, const LINKS: usize>(
    image: &StoreImage<DISPLAYS, LINKS>,
    out: &mut [u8],
) -> Result<usize, EncodeError> {
    let mut emitter = Emitter::buffer(out);
    emit_canonical(image, &mut emitter);
    if emitter.overflow {
        return Err(EncodeError::BufferTooSmall);
    }
    Ok(emitter.written)
}

/// Emits the whole canonical encoding of `image` through `emitter`.
fn emit_canonical<const DISPLAYS: usize, const LINKS: usize>(
    image: &StoreImage<DISPLAYS, LINKS>,
    emitter: &mut Emitter<'_>,
) {
    emitter.slice(MAGIC);
    emitter.sp();
    emitter.dec(u64::from(FORMAT_VERSION));
    emitter.lf();

    emitter.slice(b"store ");
    emitter.hex128(image.store.get());
    emitter.lf();

    emitter.slice(b"reserved ");
    emitter.dec(image.reserved);
    emitter.lf();

    match image.committed {
        None => emitter.slice(b"committed none\n"),
        Some((revision, _)) => {
            emitter.slice(b"committed ");
            emitter.dec(revision.get());
            emitter.lf();
        }
    }

    let display_count = image
        .committed
        .as_ref()
        .map_or(0, |(_, layout)| layout.display_count());
    emitter.slice(b"displays ");
    emitter.dec(display_count as u64);
    emitter.lf();

    if let Some((_, layout)) = &image.committed {
        for (key, rect) in layout.displays() {
            emitter.slice(b"display ");
            emitter.hex128(key.host.get());
            emitter.sp();
            emitter.hex64(key.display.get());
            emitter.sp();
            emitter.hex64(rect.x().to_bits());
            emitter.sp();
            emitter.hex64(rect.y().to_bits());
            emitter.sp();
            emitter.hex64(rect.width().to_bits());
            emitter.sp();
            emitter.hex64(rect.height().to_bits());
            emitter.lf();
        }
    }

    let link_count = image
        .committed
        .as_ref()
        .map_or(0, |(_, layout)| layout.link_count());
    emitter.slice(b"links ");
    emitter.dec(link_count as u64);
    emitter.lf();

    if let Some((_, layout)) = &image.committed {
        for (key, _) in layout.displays() {
            for edge in Edge::ALL {
                if let Some(target) = layout.edge_link(key, edge) {
                    emitter.slice(b"link ");
                    emitter.hex128(key.host.get());
                    emitter.sp();
                    emitter.hex64(key.display.get());
                    emitter.sp();
                    emitter.edge(edge);
                    emitter.sp();
                    emitter.hex128(target.destination.host.get());
                    emitter.sp();
                    emitter.hex64(target.destination.display.get());
                    emitter.sp();
                    emitter.edge(target.destination_edge);
                    emitter.lf();
                }
            }
        }
    }

    // The CRC covers exactly what was emitted so far; a comparing emitter
    // receives the same bytes a buffering one would, so both agree.
    let crc = emitter.crc_so_far();
    emitter.slice(b"crc32 ");
    emitter.hex32(crc);
    emitter.lf();
}

/// Whether `bytes` is exactly the canonical encoding of `image` (§3 step 7).
/// Streams the canonical bytes against `bytes` with no buffer.
fn encoding_matches<const DISPLAYS: usize, const LINKS: usize>(
    image: &StoreImage<DISPLAYS, LINKS>,
    bytes: &[u8],
) -> bool {
    let mut emitter = Emitter::compare(bytes);
    emit_canonical(image, &mut emitter);
    emitter.compare_ok_and_exhausted()
}

/// Decodes and validates a whole file (ADR 0018 §3).
///
/// The first failure wins and nothing is partially returned: size, magic,
/// version, line grammar, checksum, layout rebuild, image invariants, and
/// finally a canonical re-encode comparison, in that order.
///
/// # Errors
///
/// Returns the first failed check as a [`DecodeError`].
pub fn decode<const DISPLAYS: usize, const LINKS: usize>(
    bytes: &[u8],
) -> Result<StoreImage<DISPLAYS, LINKS>, DecodeError> {
    if bytes.len() > max_encoded_len::<DISPLAYS, LINKS>() {
        return Err(DecodeError::TooLarge);
    }
    if !bytes.starts_with(MAGIC_AND_SPACE) {
        return Err(DecodeError::Foreign);
    }

    let mut pos = 0usize;
    check_version_line(bytes, &mut pos)?;
    let header = parse_header_lines(bytes, &mut pos)?;

    // A count above the capacity is rejected before the lines it counts are
    // read (§3 step 4).
    let display_count = parse_count_line(bytes, &mut pos, b"displays")?;
    if display_count > DISPLAYS as u64 {
        return Err(DecodeError::CapacityExceeded);
    }
    let mut displays = [ParsedDisplay::ZERO; DISPLAYS];
    parse_display_lines(bytes, &mut pos, display_count, &mut displays)?;

    let link_count = parse_count_line(bytes, &mut pos, b"links")?;
    if link_count > LINKS as u64 {
        return Err(DecodeError::CapacityExceeded);
    }
    if header.committed_value.is_none() && (display_count != 0 || link_count != 0) {
        return Err(DecodeError::Malformed);
    }
    let mut links = [ParsedLink::ZERO; LINKS];
    parse_link_lines(bytes, &mut pos, link_count, &mut links)?;

    check_crc_line(bytes, &mut pos)?;
    let layout = rebuild_layout::<DISPLAYS, LINKS>(display_count, &displays, link_count, &links)?;
    check_invariants(&header)?;

    let store = StoreId::new(header.store_value).ok_or(DecodeError::Inconsistent)?;
    let committed = match header.committed_value {
        None => None,
        // The grammar already rejected a zero committed revision, so this is
        // always `Some`; the branch keeps the code panic-free.
        Some(revision) => Some((
            NonZeroU64::new(revision).ok_or(DecodeError::Malformed)?,
            layout,
        )),
    };
    let image = StoreImage::new_parts(store, header.reserved, committed);

    // Canonical re-encoding: exactly one byte encoding per image (§3 step 7).
    // The canonical bytes are streamed against the input; no buffer exists,
    // so no capacity-derived stack size and no allocation.
    if !encoding_matches(&image, bytes) {
        return Err(DecodeError::NonCanonical);
    }
    Ok(image)
}

/// The fixed lines two to four: store identity, reservation mark, committed
/// record.
struct ParsedHeader {
    store_value: u128,
    reserved: u64,
    committed_value: Option<u64>,
}

/// Checks line one: magic word and format version (§3 step 3).
fn check_version_line(bytes: &[u8], pos: &mut usize) -> Result<(), DecodeError> {
    let line = next_line(bytes, pos)?;
    let mut fields = Fields::new(line);
    fields.token(MAGIC)?;
    let raw = fields.dec()?;
    let version = u32::try_from(raw).map_err(|_| DecodeError::Malformed)?;
    if version == 0 {
        return Err(DecodeError::Malformed);
    }
    if version > FORMAT_VERSION {
        return Err(DecodeError::FutureVersion(version));
    }
    Ok(())
}

/// Parses lines two to four into a [`ParsedHeader`].
fn parse_header_lines(bytes: &[u8], pos: &mut usize) -> Result<ParsedHeader, DecodeError> {
    let store_value = {
        let line = next_line(bytes, pos)?;
        let mut fields = Fields::new(line);
        fields.token(b"store")?;
        let value = fields.hex128()?;
        fields.done()?;
        value
    };
    let reserved = {
        let line = next_line(bytes, pos)?;
        let mut fields = Fields::new(line);
        fields.token(b"reserved")?;
        let value = fields.dec()?;
        fields.done()?;
        value
    };
    let committed_value = {
        let line = next_line(bytes, pos)?;
        let mut fields = Fields::new(line);
        fields.token(b"committed")?;
        if fields.rest() == b"none" {
            fields.consume_rest();
            None
        } else {
            let value = fields.dec()?;
            if value == 0 {
                return Err(DecodeError::Malformed);
            }
            Some(value)
        }
    };
    Ok(ParsedHeader {
        store_value,
        reserved,
        committed_value,
    })
}

/// Parses one `displays` or `links` count line.
fn parse_count_line(bytes: &[u8], pos: &mut usize, keyword: &[u8]) -> Result<u64, DecodeError> {
    let line = next_line(bytes, pos)?;
    let mut fields = Fields::new(line);
    fields.token(keyword)?;
    let value = fields.dec()?;
    fields.done()?;
    Ok(value)
}

/// Parses `count` display lines into `slots`, whose length is the capacity
/// and therefore at least `count`.
fn parse_display_lines(
    bytes: &[u8],
    pos: &mut usize,
    count: u64,
    slots: &mut [ParsedDisplay],
) -> Result<(), DecodeError> {
    for slot in slots.iter_mut().take(narrow(count)) {
        let line = next_line(bytes, pos)?;
        *slot = parse_display_line(line)?;
    }
    Ok(())
}

/// Parses `count` link lines into `slots`, whose length is the capacity and
/// therefore at least `count`.
fn parse_link_lines(
    bytes: &[u8],
    pos: &mut usize,
    count: u64,
    slots: &mut [ParsedLink],
) -> Result<(), DecodeError> {
    for slot in slots.iter_mut().take(narrow(count)) {
        let line = next_line(bytes, pos)?;
        *slot = parse_link_line(line)?;
    }
    Ok(())
}

/// Checks the final `crc32` line and that nothing follows it.
fn check_crc_line(bytes: &[u8], pos: &mut usize) -> Result<(), DecodeError> {
    let covered_end = *pos;
    let line = next_line(bytes, pos)?;
    let mut fields = Fields::new(line);
    fields.token(b"crc32")?;
    let stored = fields.hex32()?;
    fields.done()?;
    if *pos != bytes.len() {
        return Err(DecodeError::Malformed);
    }
    if stored != crc32(&bytes[..covered_end]) {
        return Err(DecodeError::Checksum);
    }
    Ok(())
}

/// Rebuilds the layout through `kvm-layout` in file order (§3 step 6). Any
/// `LayoutError` passes through; any zero identifier is grammar-level.
fn rebuild_layout<const DISPLAYS: usize, const LINKS: usize>(
    display_count: u64,
    displays: &[ParsedDisplay],
    link_count: u64,
    links: &[ParsedLink],
) -> Result<Layout<DISPLAYS, LINKS>, DecodeError> {
    let mut draft = LayoutDraft::<DISPLAYS, LINKS>::default();
    for display in displays.iter().take(narrow(display_count)) {
        if display.host == 0 || display.display == 0 {
            return Err(DecodeError::Malformed);
        }
        let rect = Rect::new(
            f64::from_bits(display.x_bits),
            f64::from_bits(display.y_bits),
            f64::from_bits(display.width_bits),
            f64::from_bits(display.height_bits),
        )
        .map_err(DecodeError::Layout)?;
        let key = DisplayKey::new(
            HostId::new(display.host).map_err(DecodeError::Layout)?,
            DisplayId::new(display.display).map_err(DecodeError::Layout)?,
        );
        draft.add_display(key, rect).map_err(DecodeError::Layout)?;
    }
    for link in links.iter().take(narrow(link_count)) {
        if link.source_host == 0
            || link.source_display == 0
            || link.destination_host == 0
            || link.destination_display == 0
        {
            return Err(DecodeError::Malformed);
        }
        let source = DisplayKey::new(
            HostId::new(link.source_host).map_err(DecodeError::Layout)?,
            DisplayId::new(link.source_display).map_err(DecodeError::Layout)?,
        );
        let destination = DisplayKey::new(
            HostId::new(link.destination_host).map_err(DecodeError::Layout)?,
            DisplayId::new(link.destination_display).map_err(DecodeError::Layout)?,
        );
        draft
            .add_link(source, link.source_edge, destination, link.destination_edge)
            .map_err(DecodeError::Layout)?;
    }
    Ok(draft.build())
}

/// Checks the image invariants: nonzero store, `reserved >= committed`
/// (§3 step 6, after the rebuild).
fn check_invariants(header: &ParsedHeader) -> Result<(), DecodeError> {
    if header.store_value == 0 {
        return Err(DecodeError::Inconsistent);
    }
    if let Some(committed) = header.committed_value {
        if header.reserved < committed {
            return Err(DecodeError::Inconsistent);
        }
    }
    Ok(())
}

/// Parses one canonical decimal `u64` from a whole byte slice: `0`, or a
/// nonzero digit followed by digits, with no sign and no overflow. Shared
/// with recovery's prefix classification.
pub(crate) fn parse_canonical_decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 20 {
        return None;
    }
    let first = bytes[0];
    if !first.is_ascii_digit() {
        return None;
    }
    if first == b'0' && bytes.len() > 1 {
        return None;
    }
    let mut value: u64 = 0;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        let digit = u64::from(byte - b'0');
        value = value.checked_mul(10)?.checked_add(digit)?;
    }
    Some(value)
}

/// Narrows a count already checked against a capacity of at most `usize`
/// capacity, so the conversion is always lossless.
fn narrow(count: u64) -> usize {
    usize::try_from(count).unwrap_or(usize::MAX)
}

/// Holds one parsed display line before the layout is rebuilt.
#[derive(Clone, Copy)]
struct ParsedDisplay {
    host: u128,
    display: u64,
    x_bits: u64,
    y_bits: u64,
    width_bits: u64,
    height_bits: u64,
}

impl ParsedDisplay {
    const ZERO: Self = Self {
        host: 0,
        display: 0,
        x_bits: 0,
        y_bits: 0,
        width_bits: 0,
        height_bits: 0,
    };
}

/// Holds one parsed link line before the layout is rebuilt.
#[derive(Clone, Copy)]
struct ParsedLink {
    source_host: u128,
    source_display: u64,
    source_edge: Edge,
    destination_host: u128,
    destination_display: u64,
    destination_edge: Edge,
}

impl ParsedLink {
    const ZERO: Self = Self {
        source_host: 0,
        source_display: 0,
        source_edge: Edge::Left,
        destination_host: 0,
        destination_display: 0,
        destination_edge: Edge::Left,
    };
}

/// Parses one `display` line.
fn parse_display_line(line: &[u8]) -> Result<ParsedDisplay, DecodeError> {
    let mut fields = Fields::new(line);
    fields.token(b"display")?;
    let host = fields.hex128()?;
    fields.sp()?;
    let display = fields.hex64()?;
    fields.sp()?;
    let x_bits = fields.hex64()?;
    fields.sp()?;
    let y_bits = fields.hex64()?;
    fields.sp()?;
    let width_bits = fields.hex64()?;
    fields.sp()?;
    let height_bits = fields.hex64()?;
    fields.done()?;
    Ok(ParsedDisplay {
        host,
        display,
        x_bits,
        y_bits,
        width_bits,
        height_bits,
    })
}

/// Parses one `link` line.
fn parse_link_line(line: &[u8]) -> Result<ParsedLink, DecodeError> {
    let mut fields = Fields::new(line);
    fields.token(b"link")?;
    let source_host = fields.hex128()?;
    fields.sp()?;
    let source_display = fields.hex64()?;
    fields.sp()?;
    let source_edge = fields.edge()?;
    fields.sp()?;
    let destination_host = fields.hex128()?;
    fields.sp()?;
    let destination_display = fields.hex64()?;
    fields.sp()?;
    let destination_edge = fields.edge()?;
    fields.done()?;
    Ok(ParsedLink {
        source_host,
        source_display,
        source_edge,
        destination_host,
        destination_display,
        destination_edge,
    })
}

/// Returns the next `\n`-terminated line without its newline and advances
/// `pos` past it.
fn next_line<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<&'a [u8], DecodeError> {
    let rest = &bytes[*pos..];
    match rest.iter().position(|&byte| byte == b'\n') {
        Some(index) => {
            let line = &rest[..index];
            *pos += index + 1;
            Ok(line)
        }
        // Missing final newline, or a truncated file.
        None => Err(DecodeError::Malformed),
    }
}

/// Field cursor inside one line. Lines never contain their `\n`, so any
/// other unexpected byte (CR, tab, an extra space, a BOM, NUL, non-ASCII)
/// fails the exact-length or exact-keyword parses below.
struct Fields<'a> {
    line: &'a [u8],
    pos: usize,
}

impl<'a> Fields<'a> {
    const fn new(line: &'a [u8]) -> Self {
        Self { line, pos: 0 }
    }

    /// Consumes `keyword` plus exactly one following space.
    fn token(&mut self, keyword: &[u8]) -> Result<(), DecodeError> {
        let rest = &self.line[self.pos..];
        if rest.len() > keyword.len()
            && &rest[..keyword.len()] == keyword
            && rest[keyword.len()] == b' '
        {
            self.pos += keyword.len() + 1;
            Ok(())
        } else {
            Err(DecodeError::Malformed)
        }
    }

    /// Consumes exactly one space.
    fn sp(&mut self) -> Result<(), DecodeError> {
        if self.line.get(self.pos) == Some(&b' ') {
            self.pos += 1;
            Ok(())
        } else {
            Err(DecodeError::Malformed)
        }
    }

    /// Consumes the rest of the line as the field value.
    fn dec(&mut self) -> Result<u64, DecodeError> {
        let rest = self.rest();
        let value = parse_canonical_decimal(rest).ok_or(DecodeError::Malformed)?;
        self.consume_rest();
        Ok(value)
    }

    /// Consumes exactly 32 lowercase hex digits.
    fn hex128(&mut self) -> Result<u128, DecodeError> {
        let rest = &self.line[self.pos..];
        if rest.len() < 32 {
            return Err(DecodeError::Malformed);
        }
        let mut value: u128 = 0;
        for &byte in &rest[..32] {
            value = (value << 4) | u128::from(nibble(byte).ok_or(DecodeError::Malformed)?);
        }
        self.pos += 32;
        Ok(value)
    }

    /// Consumes exactly 16 lowercase hex digits.
    fn hex64(&mut self) -> Result<u64, DecodeError> {
        let rest = &self.line[self.pos..];
        if rest.len() < 16 {
            return Err(DecodeError::Malformed);
        }
        let mut value: u64 = 0;
        for &byte in &rest[..16] {
            value = (value << 4) | u64::from(nibble(byte).ok_or(DecodeError::Malformed)?);
        }
        self.pos += 16;
        Ok(value)
    }

    /// Consumes exactly 8 lowercase hex digits.
    fn hex32(&mut self) -> Result<u32, DecodeError> {
        let rest = &self.line[self.pos..];
        if rest.len() < 8 {
            return Err(DecodeError::Malformed);
        }
        let mut value: u32 = 0;
        for &byte in &rest[..8] {
            value = (value << 4) | nibble(byte).ok_or(DecodeError::Malformed)?;
        }
        self.pos += 8;
        Ok(value)
    }

    /// Consumes one edge name. A partial word is caught by the caller's
    /// following space or end-of-line check.
    fn edge(&mut self) -> Result<Edge, DecodeError> {
        let rest = self.rest();
        for (name, edge) in EDGE_NAMES {
            if rest.starts_with(name) {
                self.pos += name.len();
                return Ok(edge);
            }
        }
        Err(DecodeError::Malformed)
    }

    fn rest(&self) -> &'a [u8] {
        &self.line[self.pos..]
    }

    fn consume_rest(&mut self) {
        self.pos = self.line.len();
    }

    /// The line must be fully consumed.
    fn done(&self) -> Result<(), DecodeError> {
        if self.pos == self.line.len() {
            Ok(())
        } else {
            Err(DecodeError::Malformed)
        }
    }
}

/// One lowercase hex nibble; uppercase is rejected (S3).
fn nibble(byte: u8) -> Option<u32> {
    match byte {
        b'0'..=b'9' => Some(u32::from(byte - b'0')),
        b'a'..=b'f' => Some(u32::from(byte - b'a') + 10),
        _ => None,
    }
}

/// Edge names in the grammar, paired with their edges.
const EDGE_NAMES: [(&[u8], Edge); 4] = [
    (b"left", Edge::Left),
    (b"right", Edge::Right),
    (b"top", Edge::Top),
    (b"bottom", Edge::Bottom),
];

/// Where an [`Emitter`] sends each canonical byte.
enum Output<'a> {
    /// Fill a caller buffer for [`encode`].
    Buffer(&'a mut [u8]),
    /// Compare against an input byte for byte for the §3 step 7 check.
    Compare {
        bytes: &'a [u8],
        pos: usize,
        ok: bool,
    },
}

/// Emits canonical bytes either into a buffer or against a comparison input.
///
/// A running CRC-32 over everything emitted so far lets both modes agree on
/// the `crc32` line without any stored buffer.
struct Emitter<'a> {
    output: Output<'a>,
    written: usize,
    overflow: bool,
    crc_state: u32,
}

impl<'a> Emitter<'a> {
    fn buffer(out: &'a mut [u8]) -> Self {
        Self {
            output: Output::Buffer(out),
            written: 0,
            overflow: false,
            crc_state: 0xFFFF_FFFF,
        }
    }

    fn compare(bytes: &'a [u8]) -> Self {
        Self {
            output: Output::Compare {
                bytes,
                pos: 0,
                ok: true,
            },
            written: 0,
            overflow: false,
            crc_state: 0xFFFF_FFFF,
        }
    }

    fn push(&mut self, byte: u8) {
        match &mut self.output {
            Output::Buffer(out) => match out.get_mut(self.written) {
                Some(slot) => *slot = byte,
                None => self.overflow = true,
            },
            Output::Compare { bytes, pos, ok } => {
                *ok = *ok && *pos < bytes.len() && bytes[*pos] == byte;
                *pos += 1;
            }
        }
        self.crc_state = crate::crc::crc32_update(self.crc_state, byte);
        self.written += 1;
    }

    fn slice(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.push(byte);
        }
    }

    fn sp(&mut self) {
        self.push(b' ');
    }

    fn lf(&mut self) {
        self.push(b'\n');
    }

    /// Finalized CRC-32 of every byte emitted so far.
    fn crc_so_far(&self) -> u32 {
        !self.crc_state
    }

    /// Compare mode only: every emitted byte matched, and the input had
    /// nothing beyond them.
    fn compare_ok_and_exhausted(&self) -> bool {
        match &self.output {
            Output::Compare { bytes, pos, ok } => *ok && *pos == bytes.len(),
            Output::Buffer(_) => false,
        }
    }

    fn dec(&mut self, value: u64) {
        const DIGITS: [u8; 10] = *b"0123456789";
        let mut reversed = [0u8; 20];
        let mut len = 0usize;
        let mut rest = value;
        loop {
            // `rest % 10` is below 10, so indexing is always in bounds.
            reversed[len] = DIGITS[(rest % 10) as usize];
            len += 1;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        while len > 0 {
            len -= 1;
            self.push(reversed[len]);
        }
    }

    fn hex128(&mut self, value: u128) {
        for byte in value.to_be_bytes() {
            self.hex_byte(byte);
        }
    }

    fn hex64(&mut self, value: u64) {
        for byte in value.to_be_bytes() {
            self.hex_byte(byte);
        }
    }

    fn hex32(&mut self, value: u32) {
        for byte in value.to_be_bytes() {
            self.hex_byte(byte);
        }
    }

    fn hex_byte(&mut self, byte: u8) {
        const HEX: [u8; 16] = *b"0123456789abcdef";
        // Both nibbles are below 16, so indexing is always in bounds.
        self.push(HEX[(byte >> 4) as usize]);
        self.push(HEX[(byte & 0x0f) as usize]);
    }

    fn edge(&mut self, edge: Edge) {
        let name: &[u8] = match edge {
            Edge::Left => b"left",
            Edge::Right => b"right",
            Edge::Top => b"top",
            Edge::Bottom => b"bottom",
        };
        self.slice(name);
    }
}
