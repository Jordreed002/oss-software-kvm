# ADR 0018: Committed layout storage and recovery

- **Status:** Accepted Stage 1 model and Stage 2 call-completed temporary-directory behavior,
  2026-11-17. It addresses accepted
  [ADR 0017](0017-committed-configuration-topology.md) §10 and blocker **C1** for the bounded
  committed layout only. It authorizes, after root review, one pure software stage (**Stage 1**,
  §13): a `no_std` codec, write planner, outcome classifier and recovery planner, a fake-filesystem
  crash matrix, and one minimal amendment to the accepted `ConfigOwner` (§9). It also specifies the
  std file adapter (**Stage 2**, §14). Stage 2 may be delegated only after Stage 1 is accepted. No
  stage authorizes production agent wiring, a production path, writing any real user
  configuration, legacy migration, readiness confirmation, local-API commands, credentials,
  identity storage, peer trust, native input or UI. `kvm-agent` keeps its read-only behavior.
- **Date:** 2026-11-17

## Context

ADR0020 amends the restore-caller rule to include the integration that owns the concrete
adapter handle and its lock and consumes recovery from that handle's own open call. This
slice declines in-process replacement of an unsettled owner. It requires drop and reopen
with a fresh instance instead. These amendments establish no production path or durability.

ADR 0017 gave committed layout revisions their in-memory semantics. Its §10 lists what real storage
still needs: a schema with a concrete version delta, strict decoding, a durable write with
read-back, a persisted revision high-water mark reserved before content, a journal and recovery,
a restore constructor, a single-writer lock, future-version preservation, and interrupted-write
handling. This ADR answers each item for the layout section only (§15 maps them).

### Facts from the sources at `9fe95a4`

| # | Fact | Source |
| --- | --- | --- |
| G1 | `ConfigOwner::prepare_commit` reserves the next revision in memory (`reservation + 1`, checked) before any store step. `PendingCommit::revision()` exposes it. `pending_layout` returns the exact layout to write. `finish_commit` takes `WriteReport::{Applied, NotApplied, Indeterminate}`. `Indeterminate` makes the instance permanently `Unsettled`, and no method clears that. | `kvm-committed-config/src/lib.rs` |
| G2 | `ConfigOwner` has only `new(instance)`. `ConfigRevision` has no public constructor. `CommittedRecord.inventory` is a non-optional `InventoryGeneration`, and `Committed::inventory()` returns it. The only use outside the crate's tests is the crate doctest. | `kvm-committed-config/src/lib.rs` |
| G3 | `Layout` is built only by `LayoutDraft::build`. `displays()` iterates in slot order, which is insertion order. Links are not stored in insertion order. Each display slot keeps a four-edge adjacency, read through `edge_link(key, edge)`. | `kvm-layout/src/layout.rs`, `draft.rs` |
| G4 | `Rect::new(x, y, w, h)` rejects non-finite input, non-positive extents, infinite sums and collapsed extents. It stores `right = x + w` and `bottom = y + h`. IEEE addition is deterministic, so the same four `f64` bit patterns rebuild an identical `Rect`, including `-0.0` origins and subnormal extents. | `kvm-layout/src/geometry.rs` |
| G5 | `HostId` is a nonzero `u128` and `DisplayId` a nonzero `u64`. `LayoutDraft::add_display` and `add_link` reject duplicate keys, same-host overlap, unknown or same-host link endpoints, orientation mismatch, duplicate source edges and capacity overflow, with no mutation. | `kvm-layout/src/id.rs`, `draft.rs` |
| G6 | The agent contract says: the agent is the only writer, draft/validate/commit with expected revisions, atomic durable writes, legacy and replacement never write the same active profile, imports preserve originals, and future-version files are not overwritten. | `docs/overhaul/agent-contract.md` |
| G7 | The plan keeps local API, peer wire, general configuration and runtime-profile versions independent. General configuration is v3 at the base, and the next version may be chosen only against a concrete delta. Future-version configuration is preserved with guidance. Interrupted writes restore the last working configuration. There is no silent identity regeneration. | `docs/overhaul/recommended-plan.md` |
| G8 | The local API's snapshot revision is not a configuration revision. Decoders reject unknown fields and duplicate keys. No settings commands exist until their owners exist. | `docs/overhaul/local-api-schema.md` |
| G9 | Legacy `FileConfigStore::save` writes the temp file and calls `sync_all`. It then renames the **primary to a backup** and the temp to the primary, syncs the directory on Unix only (a no-op on Windows), and deletes the backup. `load` falls back to the backup when the primary is missing. `load_or_default` turns a missing file into defaults. The model uses `#[serde(default)]` on many fields. | `kvm-config/src/store.rs`, `model.rs` |
| G10 | `kvm-config` is a legacy reference crate. ADR 0003 approves no legacy part implicitly. The reuse register has no configuration-store entry. ADR 0005 is cancelled. | ADR 0003, `reuse-register.md`, ADR 0016 |
| G11 | The workspace `rust-version` is 1.91. | root `Cargo.toml` |

### Operating-system facts (primary sources, checked 2026-11-17)

| # | Fact | Source |
| --- | --- | --- |
| O1 | POSIX `rename`: when `new` exists, the link named `new` "shall remain visible to other threads throughout the renaming operation and refer either to the file referred to by `new` or `old` before the operation began". This is atomic **visibility**. POSIX states nothing here about crash durability. | The Open Group, `rename()`, POSIX.1-2024 |
| O2 | Linux `fsync(2)`: fsync "does not necessarily ensure that the entry in the directory containing the file has also reached disk. For that an explicit fsync() on a file descriptor for the directory is also needed." It includes flushing a disk cache if present, but "older kernels and lesser used filesystems do not know how to flush disk caches". | man7.org `fsync(2)` |
| O3 | Apple `fsync(2)`: the drive "may not physically write the data to the platters for quite some time and it may be written in an out-of-order sequence". `F_FULLFSYNC` "asks the drive to flush all buffered data to permanent storage". | Apple `fsync(2)` man page |
| O4 | Rust std (1.89 source): `File::sync_all` calls `fcntl(F_FULLFSYNC)` on Apple targets and `fsync` on other Unix. On Windows it calls `FlushFileBuffers` (1.91 source). The public docs promise only that it "will attempt to ensure that all in-memory data reaches the filesystem", and they name no system call. | rust-lang/rust `library/std/src/sys/fs/{unix,windows}.rs`; `std::fs::File` docs |
| O5 | Rust std `fs::rename` uses `rename` on Unix. On Windows it uses `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`, falling back to `SetFileInformationByHandle(FileRenameInfoEx, REPLACE_IF_EXISTS \| POSIX_SEMANTICS)` on access denied. It never passes `MOVEFILE_WRITE_THROUGH`. The docs say nothing about atomicity and note that the behavior "may change in the future". | `std::fs::rename` docs; 1.91 std source |
| O6 | `MoveFileExW`: `MOVEFILE_WRITE_THROUGH` means "the function does not return until the file is actually moved on the disk". The page makes no atomicity statement. | Microsoft Learn, `MoveFileExW` |
| O7 | `ReplaceFileW` combines several rename steps. It documents partial-failure states (`ERROR_UNABLE_TO_MOVE_REPLACEMENT_2` leaves "the file to be replaced … with a different name"), and `REPLACEFILE_WRITE_THROUGH` "is not supported". Microsoft's TxF alternatives page suggests write-new-then-replace for document-like data, with no durability guarantee. | Microsoft Learn, `ReplaceFileW`; "Alternatives to using Transactional NTFS" |
| O8 | `FlushFileBuffers` flushes one file's buffers. Flushing a whole volume needs a volume handle and administrative privileges. Microsoft documents no unprivileged directory flush. Std `File::open` does not set `FILE_FLAG_BACKUP_SEMANTICS`, so std cannot open a directory handle on Windows. | Microsoft Learn, `FlushFileBuffers`; 1.91 std source |
| O9 | `File::try_lock` (stable since 1.89) is `flock(LOCK_EX \| LOCK_NB)` on Linux, Apple and BSDs, and `LockFileEx(EXCLUSIVE \| FAIL_IMMEDIATELY)` on Windows. It "may be advisory or mandatory". It is released when the handle and its duplicates close. On other targets it returns `Unsupported`. | `std::fs::File` docs; 1.89 std source |

What follows from these facts:

- **Guaranteed by documented calls:** atomic visibility of a replace on POSIX (O1); file content and
  metadata handed to the device with a cache flush request on Linux, and a full drive flush on Apple
  through std (O2, O3, O4); on Linux, the directory entry once the directory is fsynced (O2); and
  exclusion between cooperating lock holders (O9).
- **Not guaranteed by any call this design uses:** Windows atomicity or write-through of
  `std::fs::rename` (O5, O6); any Windows directory-entry flush (O8); that a drive honors flush
  requests (O2, O3); behavior on network, synced or FUSE filesystems; and that an Apple
  `F_FULLFSYNC` on a **directory** descriptor succeeds. That last one is unverified and Stage 2
  must measure it.
- A **read-back** reads through the OS cache. It proves what the OS will return now, not what the
  media holds.

Physical power-loss durability therefore can't be promised from documentation on any platform. It
needs hardware or VM acceptance evidence (§16 B-D2). This ADR names two separate levels and never
lets one stand in for the other:

| Level | Meaning | Who can claim it |
| --- | --- | --- |
| **Call-completed** | Every documented step of the §6 protocol returned success on this platform, and the read-back matched the expected bytes exactly. | The Stage 2 adapter, through `WriteReport::Applied` |
| **Power-loss accepted** | The protocol survives real power interruption on a named OS, filesystem and device class. | Only recorded physical evidence. No code claims it. |

## Decision

### 1. Scope and staging

The storage owns **one** document: the committed layout record from ADR 0017, its revision, the
persisted reservation high-water mark and a store identity. Keyboard, failsafe, clipboard, startup,
network, peer, trust, identity and legacy settings are out of scope (ADR 0017 C4).

The first stage is the **pure codec and recovery planner**, built so that the write protocol itself
is pure data (§6). That is the smallest stage that moves durability forward. A file adapter is
about twenty std calls. What is hard and easy to get wrong is the format, the strictness, deciding
which report is truthful after each partial failure, and recovering without guessing. A pure planner
lets the tests enumerate every interruption point against a model filesystem with two
rename-durability profiles. Temp-directory tests cannot do that. Stage 2 then binds each protocol
step to exactly one std call, with nothing left to decide. Shipping an adapter first would repeat
the legacy store (G9) with its decisions untested.

### 2. Format: `software-kvm-committed-layout` version 1

This is a **new document**, not general configuration v4. Its version line is independent of the
legacy general configuration (v3), the local API schema, the peer wire and runtime profiles (G7).
The concrete delta from legacy topology (ADR 0017 F8) that justifies a new document:

| Item | Legacy v3 | Format 1 |
| --- | --- | --- |
| Host | absent | nonzero `u128`, 32 lowercase hex digits |
| Display ID | 16-byte value, host-less | nonzero `u64` scoped to its host, 16 lowercase hex digits |
| Geometry | `x`, `y` only | `x`, `y`, `width`, `height` as exact IEEE-754 bit patterns |
| Links | display ID pairs | directional, source edge and destination edge, no inferred reciprocal |
| Revision | `device_route_revision` (routes only) | committed configuration revision and reserved high-water mark |
| Integrity | none | CRC-32 and canonical re-encoding check |

The file is ASCII text with LF line endings and exactly this grammar. `SP` is one space. Every
line ends in exactly one `\n`, including the last.

```
software-kvm-committed-layout SP <version>
store SP <hex32>
reserved SP <dec64>
committed SP none            | committed SP <dec64-nonzero>
displays SP <dec64>
display SP <hex32 host> SP <hex16 display> SP <hex16 x> SP <hex16 y> SP <hex16 width> SP <hex16 height>   (repeated)
links SP <dec64>
link SP <hex32 host> SP <hex16 display> SP <edge> SP <hex32 host> SP <hex16 display> SP <edge>             (repeated)
crc32 SP <hex8>
```

- `<version>` is canonical decimal `u32`. Format 1 writes `1`.
- `<hexN>` is exactly N lowercase hex digits. Host and display values must be nonzero. Geometry
  values are `f64::to_bits` and decode with `f64::from_bits`. There are no decimal floats, so the
  value round-trips exactly, including `-0.0`. `Rect::new` validation still applies on decode, so
  NaN, infinities, non-positive and collapsed extents are rejected.
- `<dec64>` is canonical decimal `u64`: `0` or a nonzero digit followed by digits, with no sign,
  no leading zero and no overflow.
- `<edge>` is one of `left`, `right`, `top`, `bottom`.
- `committed none` requires `displays 0` and `links 0`. `committed <r>` with zero displays is a
  committed empty map. That is legal, and distinct from nothing committed.
- **Canonical order.** Display lines follow `Layout::displays()` order, which is insertion order and
  is preserved on decode. Link lines follow display order, then `Edge::ALL` order, one line per
  `edge_link` that is present.
- `crc32` is CRC-32/ISO-HDLC (polynomial `0xEDB88320` reflected, init and xorout `0xFFFFFFFF`)
  over every byte before the `crc32` line.
- **Invariants:** `store` is nonzero. If something is committed, `reserved >= committed`.
- **Bound:** `max_encoded_len::<D, L>()` is a `const fn` computed from the fixed line maxima. For
  the standard capacities (16 displays, 64 links) it must be at most 16 KiB. Input longer than the
  bound is rejected before any line is parsed.

`store` is a `StoreId`, a nonzero `u128` that the caller supplies **once**, when the first
reservation is written to a fresh store, and that is kept unchanged after that. The codec never
generates one. It namespaces revisions, but does not itself survive deletion or detect reuse of a caller-supplied identity: a future
consumer must pair `(store, revision)`, so a recreated store using a fresh caller-supplied identity cannot be mistaken for the old one even
though its revisions start again. How production sources it (a fresh random value) is an
integration decision (§16 B-D4). It is not a credential, a host identity or trust material.

### 3. Strict decoding

`decode::<D, L>(bytes) -> Result<StoreImage<D, L>, DecodeError>` runs in this order. The first
failure wins and nothing is partially returned.

1. `TooLarge` if `bytes.len() > max_encoded_len::<D, L>()`. (Recovery checks the header before
   the size, so a large future-version file is still classified as `FutureVersion`. See §8.)
2. `Foreign` unless the bytes start with `software-kvm-committed-layout `.
3. `Malformed` if the version isn't canonical `u32`, or is `0`. `FutureVersion(v)` if `v > 1`.
4. A line-by-line parse of exactly the grammar above. Any other byte (CR, tab, a second space,
   trailing space, BOM, NUL, non-ASCII, uppercase hex), any missing, extra, repeated or reordered
   line, or a missing final newline is `Malformed`. A count above `D` or `L` is `CapacityExceeded`,
   checked before the lines it counts are read. A count that doesn't match the number of lines
   that follow is `Malformed`.
5. `Checksum` if the CRC doesn't match.
6. Rebuilding the layout through `LayoutDraft::add_display` and `add_link` in file order. Any
   `LayoutError` is `Layout(LayoutError)`, and any zero ID is `Malformed`. `store == 0` or
   `reserved < committed` is `Inconsistent`.
7. Re-encoding the built image and comparing it with the input bytes. Any difference is
   `NonCanonical`. This catches links in a non-canonical order and any representation the parser
   accepted but the encoder wouldn't produce. Every image therefore has exactly one byte encoding,
   and a read-back comparison is plain byte equality.

Duplicate and unknown fields can't pass. The grammar fixes every line's position. Duplicate display
keys and duplicate source edges fail in `kvm-layout`. Any other duplicate breaks the counts or the
re-encoding. No field has a default.

`DecodeError` carries no bytes, IDs, coordinates or paths. Its `Layout` variant passes
`LayoutError` through unchanged, and the store crate never formats it (ADR 0017 §11 redaction).

### 4. Types (names normative, shapes indicative)

```rust
pub const FORMAT_VERSION: u32 = 1;
pub struct StoreId(NonZeroU128);                       // new(u128) -> Option; get(); redacted Debug
pub struct StoreImage<const D: usize, const L: usize> { /* private */ }
impl StoreImage {
    pub fn store(&self) -> StoreId;
    pub fn reserved(&self) -> u64;
    pub fn committed(&self) -> Option<(NonZeroU64, &Layout<D, L>)>;
}
pub const fn max_encoded_len<const D: usize, const L: usize>() -> usize;
pub fn encode<const D: usize, const L: usize>(image: &StoreImage<D, L>, out: &mut [u8]) -> Result<usize, EncodeError>; // BufferTooSmall
pub fn decode<const D: usize, const L: usize>(bytes: &[u8]) -> Result<StoreImage<D, L>, DecodeError>;
```

The crate is `no_std` outside tests, with no allocation, no `unsafe`, no I/O, no clock and no
features. A `StoreImage` can be built only by `decode` and by the two planner functions in §6.
There is no public field constructor, so an image always satisfies the §2 invariants. Every public
type has a hand-written `Debug` showing categories only: committed or not, display and link counts,
and whether a reservation exists.

### 5. Files, path ownership and the single writer

The adapter gets a **caller-supplied existing directory**. It never resolves a default, per-user,
legacy or production path, and it never creates the directory. It owns exactly three names in
it:

| Name | Role |
| --- | --- |
| `committed-layout` | Primary file. The only authoritative content. Its name never changes with the format version, so an older binary always sees and preserves a newer file. |
| `committed-layout.tmp` | Staging file. **Never authoritative**, except for the narrow first-run classification in §8. |
| `committed-layout.lock` | Lock file. Opened read and write with create and no truncate. Never deleted, because deleting lock files races with other openers. Its content is unused. |

**Single writer.** `open` takes `File::try_lock` on the lock file before it reads anything (O9).
`WouldBlock` returns `Busy`, and nothing is read or written. `Unsupported` or any other error
returns `LockUnavailable`, and no store is opened. The lock is held for the adapter's lifetime and
released when the handle closes, so a crashed process leaves no stale lock. The lock is advisory on
Unix. It excludes only cooperating holders: two new agents, or an agent and a test. The legacy
runtime never uses this directory or these names, so the two can't write the same file (G6).
Choosing a production directory that is distinct from legacy configuration is part of integration
(§16 B-D4). Network, cloud-synced and FUSE directories are unsupported, and that is not detected
(§16 B-D6).

Every read is bounded. The adapter reads at most `max_encoded_len + 1` bytes and reports whether
the file is longer. On Unix the adapter creates files with mode `0o600`, since host and display IDs
are private but not secret. On Windows the files inherit the caller directory's ACL.

### 6. Write protocol: reserve before content

One commit runs **two phases**. Each phase is one replace of the primary file through this fixed
sequence:

```rust
pub enum Step { CreateTemp, WriteTemp, SyncTemp, ReplacePrimary, SyncDirectory }
```

After the sequence, or after the first step that fails, the adapter **always** reads the primary
back (`Observation`, §8). The pure planner builds each phase's expected image:

```rust
pub fn reservation_image<D, L>(prior: Option<&StoreImage<D, L>>, fresh_store: StoreId, revision: NonZeroU64)
    -> Result<StoreImage<D, L>, PlanError>;   // ReservationNotAhead
pub fn content_image<D, L>(reserved: &StoreImage<D, L>, owner_committed: Option<NonZeroU64>,
                           revision: NonZeroU64, layout: &Layout<D, L>)
    -> Result<StoreImage<D, L>, PlanError>;   // NotReserved, PriorMismatch
```

- **Reserve phase.** `expected = prior` with `reserved := R`, and identical committed content.
  `fresh_store` is used only when `prior` is `None`. `R <= prior.reserved` → `ReservationNotAhead`,
  nothing is written, and the caller finishes with `NotApplied`.
- **Content phase.** It runs only after the reserve phase returned `Reserved` (below). `expected`
  has `committed := (R, layout)`, `reserved = R`, and the same store. `content_image` refuses with
  `NotReserved` unless `reserved.reserved() == R`. It refuses with `PriorMismatch` unless the
  reserved image's committed revision equals the owner's current committed revision, which is the
  caller's `owner.committed().map(|c| c.revision().get())`.

The caller sequence (Stage 2 tests, later integration):

```
let pending = owner.prepare_commit(&draft)?;            // reserves R in memory (G1)
match store.reserve(pending.revision()) {               // reserve phase
    Reserved      => match store.write_content(R, owner.pending_layout(&pending)?) {
                        report => owner.finish_commit(pending, report) },
    NotReserved   => owner.finish_commit(pending, NotApplied),
    Indeterminate => owner.finish_commit(pending, Indeterminate),
}
```

**Why reserve first.** A revision may leave the process before it is committed. ADR 0017 §4
reserves it at prepare time, and the plan has peers confirm a revision before commit. The content
phase is issued only once the read-back shows `reserved >= R`. So every revision that was ever
written as content, or later exposed, is at or below the high-water mark the OS has accepted.
Recovery restores that mark, and the owner's next revision is `reserved + 1`. For process restarts that retain the OS-accepted image, and the DirSynced modeled crash profile,
a successfully reserved revision is not reissued for another layout. A prepared but not yet
successfully reserved revision is internal only and may be reused after a crash. The weaker
RenameMayRevert power-loss profile does not preserve this guarantee. The persisted high-water mark is as durable as the reserve phase, which means it
is call-completed, not power-loss accepted (§16 B-D1, B-D2).

**No separate journal.** Each phase is a single replace of one file. The stage the protocol
reached can be read off the primary's content: it is the prior image, the reserved image or the
content image. The temp file is never promoted. A separate intent journal would itself need the same
atomic write and would add a second recovery source with no new information. Recovery (§8) plays the
journal's role.

### 7. Truthful outcome classification

External publication rule: a PendingCommit revision is internal until reserve returns
Reserved. No peer, UI success result or durable external reference may receive it earlier.
A crash before reservation can reuse an unexposed internal number. No type enforces this
integration obligation. After power loss under RenameMayRevert even a Reserved result can
roll back; this protocol alone cannot prevent externally visible revision reuse on that
profile. Production acceptance remains blocked on B-D1/B-D2.

The classifiers are pure. `prior` and `expected` are compared as canonical bytes. `failed_at` is the
first failed `Step`, or `None` if every step returned success. On Windows, `SyncDirectory` is
`Skipped` (O8): it isn't a failure, and the platform's weaker guarantee is recorded in §16.

```rust
pub fn classify_reserve(failed_at: Option<Step>, readback: Observation<'_>,
                        prior: Option<&[u8]>, expected: &[u8]) -> ReserveOutcome; // Reserved | NotReserved | Indeterminate
pub fn classify_content(failed_at: Option<Step>, readback: Observation<'_>,
                        prior: &[u8], expected: &[u8]) -> WriteReport;
```

| Phase | `failed_at` | Read-back | Result |
| --- | --- | --- | --- |
| reserve | `None` | `== expected` | `Reserved` |
| reserve | any | `== prior` (or `Absent` when `prior` is `None`) | `NotReserved`. The committed content is provably unchanged in the OS view, and `R` was never exposed. |
| reserve | `Some(_)` | `== expected` | `NotReserved`. The committed content is identical in both images. The mark may be on disk, which is harmless because it only increases. |
| reserve | any | anything else (absent with a prior, unreadable, other bytes) | `Indeterminate` |
| content | `None` | `== expected` | `Applied` (call-completed) |
| content | `CreateTemp`, `WriteTemp` or `SyncTemp` | `== prior` | `NotApplied`. The replace was never issued. |
| content | `ReplacePrimary` or `SyncDirectory` | any | `Indeterminate` |
| content | `None` | `!= expected` | `Indeterminate` |
| content | any | absent, unreadable, too long or other bytes | `Indeterminate` |

The rules are deliberately conservative. Once `ReplacePrimary` has been issued, a failure is
`Indeterminate` even when the read-back shows the prior bytes. POSIX says a failed rename changes
nothing, but Windows documents no such guarantee (O5, O6), and one rule for every platform keeps the
planner free of platform branches. The cost is an unsettled instance, which recovery (§8) resolves
on a new instance. Relaxing this per platform would need an amendment backed by evidence.

`NotApplied` keeps ADR 0017's meaning for the **committed record** only. A higher reservation
mark may have landed. The mark only increases and is never committed content, so ADR 0017's "store
step definitely did not change stored state" is narrowed to "did not change the committed revision
or layout". That is the one reading change this ADR makes to ADR 0017 §4.

After any `Indeterminate`, the Stage 2 adapter enters `NeedsRecovery` and refuses `reserve` and
`write_content` until `recover()` re-reads the files under the lock it still holds.

### 8. Recovery: no guessed state

```rust
pub enum Observation<'a> { Absent, Unreadable, Present { bytes: &'a [u8], complete: bool } }
pub fn recover<D, L>(primary: Observation<'_>, temp: Observation<'_>) -> Recovery<D, L>;
pub enum Recovery<D, L> {
    Fresh { stale_temp: bool },
    Restorable { image: StoreImage<D, L>, stale_temp: bool },
    Blocked(BlockReason),
}
pub enum BlockReason { Unreadable, Foreign, FutureVersion(u32), Malformed, TooLarge,
                       CapacityExceeded, Checksum, Layout, Inconsistent, NonCanonical,
                       PrimaryMissingWithAmbiguousTemp }
```

| Primary | Temp | Result |
| --- | --- | --- |
| `Absent` | `Absent` | `Fresh`. This is a first run. |
| `Absent` | decodes, and committed is `none` | `Fresh { stale_temp: true }`. This is a first reservation interrupted before the replace. That image can only come from an empty prior, and `R` was never exposed, because content needs a read-back `Reserved`. |
| `Absent` | anything else (unreadable, undecodable, or with committed content) | `Blocked(PrimaryMissingWithAmbiguousTemp)`. Either a primary was lost or a first write was torn, and the two can't be told apart. Nothing is restored or deleted. |
| `Unreadable` | any | `Blocked(Unreadable)` |
| `Present` | any | The header is checked on the available prefix first: a foreign magic is `Foreign`, version `v > 1` is `FutureVersion(v)` even if `complete` is false, and a bad version is `Malformed`. Otherwise `complete == false` is `TooLarge`, and any other `decode` error maps to its reason. On success the result is `Restorable { image, stale_temp }`. |

For a `Present` primary the temp file is never read and never trusted. Its content is never promoted,
merged or compared. The next `CreateTemp` truncates it.

`Blocked` holds no image and no write plan. The Stage 2 adapter in `Blocked` refuses every write,
and has no delete, rename-aside, repair or "reset to empty" operation. In particular:

- **Future-version files** are preserved byte for byte, and no owner is restored, so nothing
  can be committed over them (G6, G7). The guidance names the version found and that this build
  supports `1`. It never names the path or the content.
- **Corrupt or foreign files** are preserved and block commits. Rolling back automatically to
  "the last working file" is **rejected** for this stage. With a single primary there is no older
  file, and picking an older copy without the user's acknowledgment would silently undo a
  revision that may already have been reported as committed. An explicit user-directed reset needs
  a new `StoreId` so that revisions can't collide, and it is deferred (§16 B-D5).
- **Missing data is never defaulted.** There is no default geometry, no empty layout presented as
  committed, no legacy import and no counter carried over from legacy fields.

### 9. Minimal amendment to accepted `ConfigOwner` (in `kvm-committed-config`)

Three changes and nothing else:

```rust
impl<const D: usize, const L: usize> ConfigOwner<D, L> {
    /// Opens an owner for a fresh instance at a state read back by recovery.
    pub fn restore(instance: u128, committed: Option<(NonZeroU64, Layout<D, L>)>, reserved: u64)
        -> Result<Self, Rejected>;   // Rejected::RestoreInconsistent when committed > reserved
}
impl Committed<'_, D, L> { pub const fn inventory(&self) -> Option<InventoryGeneration>; } // was non-optional
pub enum Rejected { /* existing variants */, RestoreInconsistent }  // fixed Display text, no payload
```

The restored owner is settled, with no pending commit, no lease, current inventory `None`,
`reservation = reserved` and `lease_counter = 0`. It has the committed record at revision `r`, with
the layout and `inventory = None`. `restore(i, None, 0)` is equal to `new(i)` by the ADR 0017 §12
comparison helper. `restore(i, None, h)` with `h > 0` is allowed, and the first commit is then
`h + 1`. `restore` returns `Result` because the only caller-supplied invariant is
`reserved >= committed`, and the `Layout` is valid by construction (G3). If the reservation is at
`u64::MAX`, the next `prepare_commit` returns `RevisionExhausted`, which is existing behavior.

`Committed::inventory()` becomes optional because a restored layout was prepared against no
inventory generation of this instance. Inventing one would fabricate a fence (ADR 0017 §2). A
generation isn't persisted, because generations are opaque values scoped to one instance. `None`
means **restored and unvalidated against any inventory**, and a later readiness integration must
treat it like a mismatched generation (ADR 0017 §4). This changes an accepted public signature.
The crate has no callers outside itself (G2), and the doctest and tests change with it.

**Trust constraints on `restore`.** `restore` is a caller claim at the same trust level as
`WriteReport::Applied`. It does not prove read-back, durability or anything for readiness.

1. The only production caller allowed in the future is the storage adapter, immediately after
   `Recovery::Restorable` and while holding the store lock, with a fresh instance per ADR 0016 §3.
   `Fresh` uses `ConfigOwner::new`. `Blocked` creates no owner, so commits stay impossible. Review
   enforces this, not types, because a sealed token from the store crate would invert the
   dependency.
2. Restoring never calls or implies `set_config_revision`, never confirms ADR 0016 `Configuration`
   or `Topology`, and isn't `Finished::Committed`. A future integration ADR names any ledger
   mapping for a restored revision.
3. Restoring from a temp file, a legacy file, a default or a guess is forbidden.
4. The owner does not carry `StoreId`. Integration pairs it with revisions (§2).
5. After an in-process `Indeterminate`, a new restored instance may replace the unsettled one only
   after the old instance's use lease has been released under ADR 0017 §5. Wiring that is C5
   integration, not this ADR.

### 10. Interruption and failure behavior

| Event | Outcome |
| --- | --- |
| I/O error before `ReplacePrimary` (disk full, permission, sharing violation on the temp file) | The read-back shows the prior image, so the result is `NotReserved` or `NotApplied`. The previous committed map is kept. |
| Error at `ReplacePrimary` (for example antivirus holding the primary on Windows) or at `SyncDirectory` | Reserve phase: `NotReserved` if the read-back shows prior or expected bytes, otherwise `Indeterminate`. Content phase: `Indeterminate`. Recovery classifies it on a new instance; a weaker-profile power loss may roll back the reservation. |
| Process killed at any step | At the next open, recovery yields the profile-allowed prior/expected image, Fresh where section8 permits, or Blocked for absent primary plus ambiguous temp. In particular, a kill before the first replace can leave an empty temp and permanently block this stage until the future explicit reset path. A torn temp is ignored only when a valid primary exists. The restored `reserved` covers every revision whose content phase was issued. |
| Power loss after `Applied` on Linux or macOS (directory sync completed) | Expected to recover `expected` if the device honors flushes (O2, O3, O4). Not accepted until B-D2. |
| Power loss after `Applied` on Windows | It may recover `prior`, because the rename has no documented write-through or directory flush (O5, O8). The committed map would roll back and the reservation mark could fall. Recorded gap B-D1. |
| Corrupt, truncated or zero-length primary after a crash | `Blocked`. The bytes are preserved, and no owner is restored. |
| Future-version primary | `Blocked(FutureVersion)`. Never overwritten. |
| A second agent or test opens the same directory | `Busy`. Nothing is read. |
| Lock unsupported on the target | `LockUnavailable`, and no store is opened. |

### 11. Dependency and reuse decisions (for the reuse register)

Root source references for the Stage 2 assumptions include
[Rust File documentation](https://doc.rust-lang.org/std/fs/struct.File.html) and
[Microsoft MoveFileExW documentation](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw).
Stage 1 tests model abstract outcomes; they do not establish OS behavior or remove the
documented Stage 2 and power-loss gates.

| Candidate | Decision | Reason |
| --- | --- | --- |
| Legacy `kvm-config::FileConfigStore` (G9) | **Reviewed reference, not reused.** No code is copied. | Moving the primary aside to a backup opens a window with no primary file. `load_or_default` and `#[serde(default)]` invent values. There is no Windows directory flush and no statement of that gap. There is no reservation mark, lock or future-version handling. Kept: the idea of temp + `sync_all` + replace + Unix directory sync, which is general practice and not a code reuse. |
| `serde`, `toml`, `serde_json` | Rejected for this document | Default duplicate-key and default-field behavior would need extra work to make strict. Formatting decimal floats complicates exact round-trips. It is a dependency surface for a `no_std` crate with one fixed grammar. |
| `crc32fast` | Rejected | A bitwise CRC-32 is about ten lines and is tested against the `"123456789"` → `0xCBF43926` vector. Speed is irrelevant for ≤16 KiB control-plane files. |
| `fs2` (legacy, in the lockfile) | Rejected | std `File::try_lock` (O9, ≥ 1.89 ≤ workspace 1.91) supersedes it. |
| `tempfile` (in the lockfile) | Not used | Stage 2 tests use `std::env::temp_dir()` with a unique per-test subdirectory and remove it afterwards. |
| `windows-sys` `MoveFileExW(MOVEFILE_WRITE_THROUGH)` | Deferred, candidate for B-D1 | It needs `unsafe` FFI review and a measured benefit. The docs still promise no atomicity (O6). |
| `kvm-layout`, `kvm-committed-config` | Reused through public API, plus the §9 amendment | Accepted ADR 0006 and ADR 0017 components |

The coordinator records the legacy store decision in the reuse register after acceptance. This ADR
doesn't edit that file.

### 12. Stage 1 acceptance matrix (pure, in-crate tests)

**Codec**

| # | Required |
| --- | --- |
| S1 | Exact round-trip: `decode(encode(img))` re-encodes to identical bytes, and the layouts are equal display by display and edge by edge (`Edge::ALL`). Coverage includes host `u128::MAX` and `1`, display `u64::MAX`, origins `-0.0` (bit pattern preserved), negative values, `1e300`, a subnormal width, all four edges, an empty committed layout, `committed none` with `reserved` 0 and >0, and full standard capacity. |
| S2 | Display order is preserved across a round-trip. Links come out in canonical order regardless of the order they were staged in the draft. |
| S3 | Each strictness mutation from §3 step 4 has its own case and its stated error: unknown line, repeated `reserved`, missing line, swapped lines, uppercase hex, short hex, leading-zero and `+` decimals, `u64` overflow, tab, double space, trailing space, CRLF, missing final newline, bytes after `crc32`, BOM, NUL, non-ASCII, count above or below the number of lines, count above capacity (rejected before line parsing), zero host and zero display. |
| S4 | Layout rejections pass through `kvm-layout`: duplicate display key, same-host overlap, unknown endpoint, same-host link, orientation mismatch, duplicate source edge, NaN, infinity, zero, negative and collapsed extents given as bit patterns. |
| S5 | `reserved < committed` and `store 0` → `Inconsistent`. Links out of canonical order with a correct CRC → `NonCanonical`. |
| S6 | Every single-bit flip of a small valid file is rejected. No flip decodes to a different valid image. |
| S7 | `TooLarge` for `max+1` bytes. A full standard layout encodes within the bound, and the bound is ≤ 16 KiB. `BufferTooSmall` for a short buffer. |
| S8 | The CRC test vector. |
| S9 | Redaction: the `Debug` of `StoreId`, `StoreImage`, `Recovery`, `BlockReason`, `DecodeError` (except a passed-through `LayoutError`) and `PlanError` contains no host, display, coordinate, revision or store value in decimal, hex or float form. |

**Planner, classifiers and recovery**

| # | Required |
| --- | --- |
| P1 | `reservation_image` requires `R > prior.reserved` and keeps the committed content and store byte-identical. With no prior it uses `fresh_store` and `committed none`. |
| P2 | `content_image` refuses `NotReserved` and `PriorMismatch`. On success it sets only committed and keeps store and reserved. |
| P3 | Every row of the §7 tables, one case each, for both classifiers. |
| P4 | Every row of the §8 table. A future version is detected on an incomplete prefix. `Blocked` carries no image. |

**Owner amendment (in `kvm-committed-config`)**

| # | Required |
| --- | --- |
| A1 | `restore(i, None, 0)` equals `new(i)` by the §12 helper. |
| A2 | `restore(i, Some((r, L)), h ≥ r)`: committed revision `r`, an identical layout, `inventory() == None`, settled, no pending commit, no lease. `begin_draft(Uncommitted, g)` → `RevisionMismatch`. After the generation advances, a draft on `Revision(r)` commits at `h + 1`. |
| A3 | `restore` with `h < r` → `RestoreInconsistent`. `h == u64::MAX` → `prepare_commit` returns `RevisionExhausted`. |
| A4 | All ADR 0017 T1–T22 still pass, with `inventory()` now `Some(..)` for prepared commits. The doctest is updated. |
| A5 | Redaction of a restored owner (as T21). `RestoreInconsistent` has fixed `Display` text. |

**Crash matrix (fake filesystem, `cfg(test)` only)**

The fake is a test helper in the store crate's `tests.rs`, or a `cfg(test)` module next to it. It is
not a public trait. It models the three names, each with **visible** content and **durable**
content, and the name bindings, also visible and durable. `SyncTemp` makes the temp content
durable. `ReplacePrimary` rebinds the visible name. `SyncDirectory` makes the bindings durable under
the `DirSynced` profile. Under the `RenameMayRevert` profile (the Windows model) an unsynced
rebinding may persist or revert, and the tests explore both branches. A crash replaces the visible
state with the durable state. Content written without a sync may survive as empty, as a prefix or in
full. It runs the §6 sequence with the real planner and classifiers, injects an error at any step
and a crash at any point, then runs `recover` and `ConfigOwner::restore`.

| # | Required |
| --- | --- |
| C1 | For every phase, every error step and every crash point (before and after each step, after the read-back, after `finish_commit`), under both profiles: under DirSynced recovery is Fresh/Restorable with the prior or expected phase image, or Blocked(PrimaryMissingWithAmbiguousTemp) when a fresh store has no primary and ambiguous staging content. Under RenameMayRevert it may also recover the attempt's original durable pre-reservation image or block with absent primary and ambiguous temp after content-phase rollback. This is not limited to a temp torn before the first replace. The allowed set is those complete images only, never a mixed image. |
| C2 | Reserve before content: under DirSynced after successful reservation, every content-phase crash recovers `reserved >= R`. Under RenameMayRevert, explicitly demonstrate a branch recovering below R and label it B-D1, never assert the stronger guarantee. **Negative control:** a test-only mutant that skips the reserve phase shows that a crash can recover `reserved < R`. This proves the matrix detects the hazard. |
| C3 | `Applied` then a crash under `DirSynced` recovers `expected`. Under RenameMayRevert it may recover the original durable pre-reservation image, the reserved image or expected content. The fake assumes atomic visibility; absence of corruption in this model is not a Windows guarantee. Name the B-D1 rollback/reuse gap explicitly. |
| C4 | NotReserved/NotApplied then a crash may recover the prior image or a reservation-only image allowed by the profile. The attempted new committed map never appears; the prior committed map is preserved. |
| C5 | `Indeterminate` leaves the owner unsettled. `recover` plus `restore` gives a settled new instance at the prior or the expected committed state. Under DirSynced its next revision exceeds every successfully reserved revision. Reuse of never-reserved internal revisions is allowed. RenameMayRevert must expose possible reuse after power loss as B-D1, not claim global monotonicity. |
| C6 | A torn or garbage temp file is never authoritative when a primary is present. With the primary absent it is either `Fresh` (a committed-none image) or `Blocked(PrimaryMissingWithAmbiguousTemp)`. |
| C7 | An injected bit flip, truncation or zero length in the primary → `Blocked`. No write follows, and the fake's bytes are unchanged. |
| C8 | A future-version primary → `Blocked(FutureVersion)`, with no write and byte-identical preservation. |
| C9 | A scripted run of 200 or more commits with random errors, crashes and restarts, from a fixed seed with no clock: Applied committed revisions strictly increase and never repeat under DirSynced. Each restore is at or above the last Applied revision and matches the latest layout prepared at its revision. Restores themselves need not be monotonic: an OS-visible Indeterminate content revision can be restored on a clean restart, then roll back to the last Applied content on power loss. Every successfully Reserved revision must not be issued again, asserted independently. |

No Stage 1 test touches a real file, the OS, a thread, a process, a clock or a native API.

### 13. Stage 1 implementation scope (GLM)

Allowed:

- `crates/kvm-layout-store/Cargo.toml`: workspace metadata and lints, path dependencies on
  `kvm-layout` and `kvm-committed-config` only, no features, no dev-dependencies.
- `crates/kvm-layout-store/src/*.rs`: for example `lib.rs`, `codec.rs`, `crc.rs`, `plan.rs`,
  `recovery.rs`, and `tests.rs` with the `cfg(test)` fake.
- `crates/kvm-committed-config/src/lib.rs` and `src/tests.rs`: only the §9 amendment, the A1–A5
  tests and the doctest update.
- `Cargo.lock`: exactly one added package node. Diff the file before and after to confirm.

Forbidden: every other crate, including `kvm-layout` and `kvm-agent*`. Also forbidden: the root
`Cargo.toml`, scripts, docs, ADRs, the index, progress and the reuse register; `std::fs` or any
I/O outside `cfg(test)` (and the fake does no real I/O); a public storage or filesystem trait; any
external dependency; `unsafe`; legacy imports; readiness, lifecycle or API types in signatures; and
any production path.

Validation, on Windows and on Linux (WSL):

- `cargo fmt --all -- --check`
- `cargo test --locked --offline -p kvm-layout-store -p kvm-committed-config`, including doctests
- strict `cargo clippy --locked --offline -p kvm-layout-store -p kvm-committed-config --all-targets -- -D warnings`
- `cargo test --locked --offline -p kvm-layout -p kvm-agent -p kvm-agent-readiness`, unchanged
- `cargo tree -p kvm-layout-store -e normal` lists only `kvm-layout` and `kvm-committed-config`
  among workspace crates, and no external crate. `cargo tree -p kvm-agent` contains neither
  `kvm-layout-store` nor `kvm-committed-config`.
- `scripts/check-rebuild.*`, including Apple cross-clippy, after the coordinator adds the package
  and its doctest run.
- `git diff --stat`, which must list only the allowed paths.

### 14. Stage 2 contract: opt-in std adapter (gated on Stage 1 acceptance)

Add a new crate `kvm-layout-store-fs` (std, no external dependencies, no `unsafe`) that depends on
the Stage 1 crate. It is opt-in, and no binary or agent depends on it.

```rust
pub struct FsLayoutStore<const D: usize, const L: usize> { /* lock handle, dir, last image, state */ }
impl FsLayoutStore<D, L> {
    pub fn open(dir: &Path) -> Result<(Self, Recovery<D, L>), OpenError>; // Busy, LockUnavailable, Io(kind)
    pub fn recover(&mut self) -> Recovery<D, L>;                            // re-reads under the held lock
    pub fn reserve(&mut self, revision: NonZeroU64, fresh_store: StoreId) -> ReserveOutcome;
    pub fn write_content(&mut self, revision: NonZeroU64, owner_committed: Option<NonZeroU64>,
                         layout: &Layout<D, L>) -> WriteReport;
    pub const fn directory_sync(&self) -> DirectorySync;                   // Performed | NotAvailable (Windows)
}
```

Each step maps to exactly one std call: `CreateTemp` is `OpenOptions` write + create + truncate
(`0o600` on Unix). `WriteTemp` is `write_all`. `SyncTemp` is `sync_all`, after which the handle is
dropped before the replace. `ReplacePrimary` is `fs::rename`. `SyncDirectory` is
`File::open(dir)?.sync_all()` on Unix and `Skipped` on Windows. The read-back is a bounded read of
`max+1` bytes. `reserve` and `write_content` refuse with `NotReserved` or `Indeterminate` without
any I/O when the state is `Blocked` or `NeedsRecovery`, or when a planner function refuses. Errors
carry `io::ErrorKind` only, with no path and no bytes.

Stage 2 tests use only unique subdirectories under `std::env::temp_dir()`:

Adapter phase fencing additionally requires one fresh successful reservation on that
handle for exactly one content attempt. Open/recover and another reserve clear any earlier
grant, and every content attempt consumes it. A recovered reserved high-water mark alone
must not authorize replacing content at that revision. With a present primary, only temp
existence is inspected; staging content is read only if the primary is absent.

This adapter adds that phase guard to the pure classifiers. Its three existing path
dependencies are layout-store, layout and committed-config, because the pure store does
not re-export the signature types. No external dependency or production caller is added.
An ordinary partial first WriteTemp failure can leave absent primary plus a torn temp:
NotReserved preserves the committed state, but the next open is Blocked until a future
explicit repair/reset path. This is not limited to process kills.

The caller directory is trusted. Relative paths require an unchanged process current
directory for the store lifetime; symlinks are followed, and FIFO/special-file opens can
block despite bounded read size. These are production-path gates, not covered guarantees.

- a round-trip through `open`, reserve, content and reopen, comparing layouts,
- `Busy` from a second `open` in the same process,
- future-version and corrupt primaries preserved byte for byte, with no write,
- a stale temp file ignored and then overwritten,
- a directory that doesn't exist, and a read-only directory where the platform allows it, giving
  `NotReserved`,
- a **process-kill loop**: the test binary re-runs itself as a child, commits in a loop and is
  killed at random. Every reopen must classify according to section8. A valid primary gives Restorable with an image the child wrote; an interrupted first write may give Fresh or Blocked. Blocked bytes must remain unchanged and no further write is permitted. Applied revisions must increase within the supported interruption model, not every restored observation.

Kill tests are process-interruption evidence. They are not power-loss evidence. Stage 2 also
records, as an observation and not an assertion, whether the Apple directory `sync_all` succeeds
on APFS. Stage 2 gets its own GLM delegation and an independent review. It needs no further design
unless Stage 1 changes the §4 to §8 shapes, in which case an amendment comes first.

## Consequences

- C1 gets a concrete, bounded store design for the layout. It has an exact format, strict decoding,
  reserve-before-content high-water persistence, outcome classification that never claims more than
  the read-back shows, and recovery that blocks instead of guessing.
- `ConfigOwner` gets a restore path whose result is honest about its provenance:
  `inventory() == None` for a restored layout. Unsettled instances have a defined way out on a new
  instance.
- Stage 1 changes nothing at runtime. Stage 2 gives a real file adapter that is call-completed only,
  and still has no caller in the agent.
- Cost: one `no_std` crate, one later std crate, two whole-file replaces per commit, and one
  accepted signature change.
- Accepted risk: any failure after the replace was issued leaves the instance unsettled until
  recovery, and a corrupt primary blocks commits until a reset path exists.

### Tradeoffs

| Choice | Chosen | Rejected and why |
| --- | --- | --- |
| First stage | Pure planner with a fake-filesystem crash matrix | An adapter-first stage tests only the cases a temp directory can reproduce and leaves partial-failure truth untested. |
| High-water storage | Same file, separate reserve phase | A second file would add a second recovery source and a cross-file invariant. A reserve-and-content single write can't reserve before content. |
| Backup and rollback | None. A corrupt primary blocks. | Legacy primary-to-backup rename opens a window with no primary file. Automatic rollback silently undoes a committed revision. |
| Replace call | `fs::rename` | `ReplaceFileW` has documented partial states and no write-through (O7). |
| Post-replace failure | Always `Indeterminate` | A POSIX-only `NotApplied` would add platform branches for little gain. |
| Format | Fixed canonical ASCII, bit-exact floats, CRC | Serde formats make strictness and exact float round-trips extra work. A binary format is harder to inspect and no stricter. |
| Version number | A new document at version 1 | "v4" would imply a migration from legacy v3, which this ADR doesn't perform. |
| Store identity | A caller-supplied `StoreId` in the file | Without it, a recreated store silently reuses revisions 1, 2, and so on. |

### 15. ADR 0017 §10 coverage

| §10 item | Here |
| --- | --- |
| Schema, version delta, bounds, unknown and duplicate rejection | §2, §3 |
| Durable write with read-back | §6, §7 at the call-completed level. Power-loss level blocked (B-D1, B-D2). |
| Persisted high-water mark reserved before content | §6, C2 |
| Journal and recovery | §6 (no separate journal), §8 |
| `restore` constructor | §9 |
| Exclusive single writer | §5 |
| Future-version preservation, interrupted-write rollback | §8. Automatic rollback rejected, preservation and blocking instead. |
| Legacy migration adapter | Still deferred (ADR 0017 C4). No import here. |
| Other configuration sections | Still deferred (ADR 0017 C4) |

### 16. Blockers before any "durable" claim or production use

- **B-D1, Windows replace durability.** Std's rename doesn't write through, and Windows has no
  unprivileged directory flush (O5, O8). Options: `MoveFileExW(MOVEFILE_WRITE_THROUGH)` through a
  reviewed FFI with measured behavior, or physical evidence that the rename persists. Until then,
  Windows `Applied` is call-completed only.
- **B-D2, physical power-loss acceptance** on each supported OS, filesystem and device class, by VM
  hard reset or power cut with recorded results. Without it, no document or UI may describe a
  commit as surviving power loss, and the ADR 0016 `Configuration` fact stays `Unconfirmed`.
- **B-D3, Apple directory `F_FULLFSYNC`.** Measured in Stage 2. If it fails, the macOS
  `SyncDirectory` mapping needs an amendment.
- **B-D4, production path and identity sourcing.** A per-user directory separate from legacy
  configuration, a fresh random `StoreId`, ADR 0016 instance sourcing, and stopping the legacy
  runtime before the agent opens the store. Integration ADR (ADR 0017 C5).
- **B-D5, explicit user reset or repair** of a blocked store, with a new `StoreId` and preservation
  of the blocked file.
- **B-D6, unsupported filesystems.** Network, synced and FUSE directories, where locking and
  rename semantics differ. Detection or a refusal policy is deferred.
- ADR 0017 C2–C6 are unchanged: the inventory source, peer agreement, other sections and migration,
  integration and ledger mapping, and identity. ADR 0005 stays cancelled.

### Coordinator follow-ups

- [ ] Root review of this contract. If it is accepted, update the index, progress and the reuse
  register (§11). This design task edits none of them.
- [ ] Delegate §13 Stage 1 to GLM. Add `kvm-layout-store` to `scripts/check-rebuild.*` with its
  doctest run. Run host and WSL validation and an independent Opus acceptance review.
- [ ] After Stage 1 is accepted, delegate §14 Stage 2 separately and review it independently.
- [ ] Track B-D1 to B-D6. Open an integration ADR only when B-D4 can be answered.
