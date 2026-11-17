# ADR 0021: Blocked layout store assessment and the path to explicit repair

- **Status:** Stage A accepted for read-only software diagnostics, 2026-11-17.
  Stage B remains blocked. From accepted checkpoint `277c25d`, it addresses
  [ADR 0018](0018-configuration-storage-recovery.md) §16 **B-D5** (explicit reset or repair of a
  blocked store) and [ADR 0020](0020-stored-configured-ownership.md) follow-up **R3** (a content
  `Indeterminate` can put a blocked store on the startup path). After root review it would
  authorize one software slice, **Stage A** (§9): a pure, read-only classification of *why* a
  store is blocked, plus one read-only adapter inspection, with evidence from test-owned temporary
  directories only. Stage A performs **no mutation of any store name**. It does not repair, reset,
  quarantine, rename, delete, truncate, promote or export anything, and it changes no existing
  classification. **Stage B** (§10), an explicit quarantine-and-fresh-identity repair, is
  specified so it can be reviewed, but it is **not authorized**. It stays blocked on the user
  decisions in §11 and on store and epoch identity sourcing (ADR 0018 B-D4). Nothing here selects
  a production, per-user, default or legacy path, touches real user configuration, wires the agent
  or a UI, confirms readiness, or claims physical durability. `kvm-agent` stays read-only.
- **Date:** 2026-11-17

## Context

Stage A acceptance: independent Sol review found no implementation blockers at `fe82f63`.
Root added direct rejection checks for malformed future-version headers and compared F5's
staged content with the complete expected R2 encoding. Focused Windows and native WSL tests,
strict lint, formatting, doctests and the existing kill loop pass. Root's full Windows rebuild
also passes; the concurrent keyboard harness had a separate newer-Linux-toolchain lint issue.
The accepted diagnostics preserve existing verdicts, bytes, cached state and content grants.
They grant no repair or readiness authority. FIFOs, devices and Windows symlinks remain
untested, and the stable-name and trusted-directory limits remain unchanged. Stage B is not
authorized and none of U1-U6 is settled by this acceptance.

ADR 0018 §8 recovery never guesses. When the primary file is present but invalid, or absent with
an ambiguous staging file, the store is `Blocked`. The adapter then refuses every write, and
ADR 0020's `StoredCoordinator::open` builds no owner and releases the lock. That is correct, but
it is also terminal: no accepted API can tell the user why a store is blocked, and no API can get
out of the block. Two accepted paths lead there in ordinary operation, without any external
tampering:

1. **Torn first write.** The first reservation's `CreateTemp` or `WriteTemp` is interrupted by a
   process kill, or by an ordinary partial `write_all` failure. That leaves no primary and an
   empty or truncated `committed-layout.tmp`. Recovery returns
   `Blocked(PrimaryMissingWithAmbiguousTemp)` (ADR 0018 §10 "Process killed", §14 note).
2. **Content `Indeterminate`.** ADR 0020 V14 shows a content-phase `Indeterminate` followed by a
   reopen that is `Blocked(Unreadable)` while the obstacle remains, then
   `Blocked(PrimaryMissingWithAmbiguousTemp)` with a staging file that holds committed content.

The forces are in tension. A user must eventually be able to leave a blocked state. But every
exit discards something: a staging file that may hold the newest layout, a high-water mark that
protected published revisions, or a store identity that external references may depend on. This
ADR separates what the bytes *prove* from what only a user can decide. It authorizes only the
part that proves things and changes nothing.

### Facts from the sources at `277c25d`

| # | Fact | Source |
| --- | --- | --- |
| E1 | `recover(primary, temp)` returns `Fresh`, `Restorable` or `Blocked(BlockReason)`. With the primary absent, a temp that decodes completely with committed `none` is `Fresh { stale_temp: true }`. Any other temp (unreadable, incomplete, undecodable, or decoding with committed content) is `Blocked(PrimaryMissingWithAmbiguousTemp)`. A present primary is classified header first: `Foreign`, `FutureVersion(v)`, `Malformed`, then `TooLarge` if incomplete, then the decode error. | `kvm-layout-store/src/recovery.rs` |
| E2 | `BlockReason` has 11 payload-free variants, except `FutureVersion(u32)`. `Recovery`, `BlockReason` and `Observation` are public and publicly constructible. They prove no read. | `recovery.rs`, ADR 0020 K-F10 |
| E3 | `StoreImage` is built only by `decode` and the planners. `reservation_image(None, S, R)` produces `store S`, `reserved R`, committed `none`. `encode` is canonical, so every image has exactly one byte encoding (ADR 0018 §3 step 7). `StoreId` and `StoreImage` have redacted `Debug`. | `codec.rs`, `plan.rs` |
| E4 | The format's line order is fixed: version, `store`, `reserved`, `committed`, `displays`, display lines, `links`, link lines, `crc32`. The CRC covers every byte before the `crc32` line. A truncated file therefore has **no integrity check** over the bytes it contains. | ADR 0018 §2 |
| E5 | `FsLayoutStore::open` takes `try_lock` on `committed-layout.lock` before any read and returns `(Self, Recovery)`. A `Blocked` directory still opens. The handle then refuses `reserve` (as `NotReserved`) and `write_content` (as `Indeterminate`) with no I/O. `recover(&mut self)` re-reads under the held lock and clears the content grant. | `kvm-layout-store-fs/src/store.rs` |
| E6 | The adapter reads the temp file's **content** only when the primary is absent. With a primary present it checks only the temp name's existence, through `symlink_metadata`. Reads are bounded to `max_encoded_len + 1` bytes and follow symlinks. A FIFO can block. The caller directory is trusted. | `store.rs` `classify_current`, ADR 0018 §14 |
| E7 | `CreateTemp` is `OpenOptions` write + create + **truncate**. Any later write through any handle destroys whatever staging bytes exist at that moment. | `store.rs` `run_protocol` |
| E8 | The adapter has no operation that deletes, renames aside, repairs or resets a name, and exposes no getter for its image, `StoreId`, reservation or state. | `store.rs`, ADR 0018 §8 |
| E9 | `StoredCoordinator::open(dir, instance, factory, fresh_store)` consumes the `Recovery` from its own `FsLayoutStore::open` call. On `Blocked(reason)` it drops the handle, releasing the lock, and returns `StoredOpenError::Blocked(reason)` with no owner. On `Fresh` it adopts the caller's `fresh_store` candidate unchecked. On `Restorable` the file's identity stands. | `kvm-keyboard-coordinator/src/stored.rs` |
| E10 | `SessionFactory` is sealed, and its only implementor is the `cfg(test)` simulated factory. No code outside the coordinator crate's tests can build a `StoredCoordinator`. | ADR 0020 K-F3 |
| E11 | No API publishes a `(StoreId, ConfigRevision)` pair. A revision leaves `StoredCoordinator` only as `StoredCommit::Committed(r)`, after `Applied` and owner finish. `Preserved { reservation_confirmed }` exposes no revision. | ADR 0020 §3, §5, K13, R5 |
| E12 | Crash model (Stage 1 fake). Under `DirSynced`, `SyncDirectory` makes the primary binding durable, and `Reserved` is classified only after it. Under `RenameMayRevert`, an unsynced rebinding may persist or revert at a crash, back to the durable state before the attempt's first rename. Synced temp content survives a reverted rename. Unsynced temp content survives as empty, a prefix or in full. | `kvm-layout-store/src/crash.rs` `FakeFs`, `crashed_states` |
| E13 | ADR 0018 §9 item 3 forbids restoring an owner from a temp file, a legacy file, a default or a guess. ADR 0018 §8 rejects automatic rollback and says a user-directed reset "needs a new `StoreId`". | ADR 0018 |

### What the bytes can and cannot prove

**Facts derived from the model (E12) and the format (E3, E4):**

- **D1. Committed `none` in a staged image is exact evidence about its prior.** The reserve phase
  copies the prior's committed record unchanged. The content phase always stages committed
  content. So a staged image whose committed line is `none` proves that the adapter's cached prior
  (its last read-back or recovery) had **no committed record**, or that there was no prior at all.
  It proves nothing about a primary lost later, or one changed by a non-cooperating writer.
- **D2. A layoutless prefix holds no layout.** If a staging file ends before the first byte of the
  committed value, it contains at most a version, a store identity and a reservation mark. Under
  any version it holds no committed layout bytes. Discarding it can lose identity and counter
  evidence, but no layout.
- **D3. Store and reservation values in a truncated file have no integrity.** The CRC line is
  missing (E4). A flipped hex digit in a torn prefix yields another valid-looking store or mark.
  **No decision may depend on the values `S` or `R` read from a torn prefix**, except as
  best-effort refusal evidence (§10 I-B4).
- **D4. Under `DirSynced` with process interruption only**, an absent primary means no reserve
  phase on this directory ever returned `Reserved`. A synced binding never reverts in that model,
  and `Reserved` follows the directory sync. So no revision of this store was ever publishable.
  The staging file can then only be a first reservation's: torn (layoutless or reservation-only),
  or complete, which is already `Fresh`.
- **D5. Under `RenameMayRevert`**, which is the Windows model and the B-D1 gap, an absent primary
  can follow a `Reserved` result **and** an `Applied` result. A first reservation's unsynced
  rename can revert to "no primary", while the synced staging file of a later phase survives. A
  layoutless or empty staging file, or one holding committed content, can then stand where a
  `Committed(r)` was already returned to the caller. **No byte pattern distinguishes this from
  D4.**
- **D6. External deletion of the primary** by the user, antivirus or a sync tool is outside every
  model. After it, any staging pattern is possible, and nothing about history is provable.

Therefore **no class of blocked bytes proves that nothing was ever committed or published** on
every supported platform. D4 holds only for the modeled `DirSynced` profile with no external
interference. That is the central reason any data-changing repair stays a user decision.

**On a new `StoreId`.** ADR 0018 §8 says a reset "needs a new `StoreId`". That is necessary, but it
is **not sufficient**, and this ADR does not assume it makes old revisions safe:

- A new identity separates revisions only for consumers that key by `(store, revision)`. No such
  consumer exists, and none is specified (E11, ADR 0020 R5). Peers, UI caches, logs or support
  notes that hold a bare revision `r` would see `r` reissued under the new store.
- Holders of an old `(S, r)` reference have no defined behavior when `S` disappears. "Store
  replaced" is not a protocol state anywhere yet.
- Under D5, a `Committed(r)` already returned may be undone by the very power loss that caused
  the block. A new identity cannot restore what the user was told was saved.
- How a fresh identity is sourced, and whether it is truly fresh, is B-D4, and that is
  unanswered. A caller-supplied candidate equal to the old `S` would silently reuse every
  revision under the same namespace.

## Decision

### Root review clarifications, 2026-11-17

Stage A is reviewed for implementation only. Stage B remains blocked and no file-changing
repair is authorized, including a test-only prototype.

- Class names describe available bytes. A truncated prefix that matches a reservation-only
  encoding has no integrity check and cannot prove the originating write's history or prior
  committed state. D1 is a derivation under the trusted, uncorrupted writer model only, not an
  unconditional fact about arbitrary supplied observations. Do not present a diagnostic class
  as evidence that nothing was previously committed or published.
- D2's no-layout statement concerns the recognized format-1 byte range. It is not a claim
  about the meaning of an arbitrary future format or foreign bytes. Future-version detection
  takes precedence and must never imply layoutless eligibility.
- Inspection checks metadata before reading. The promise that it avoids non-regular entries
  assumes names remain stable between metadata and open. The advisory writer lock does not
  protect against replacement by non-cooperating actors. Do not document a race-free or secure
  no-follow guarantee, or a timing bound for adversarial special-file replacement.
- `FsLayoutStore::open` remains unchanged and can read a symlink or block on a FIFO before
  `inspect` is available. Tests must obtain a handle over regular/absent names first, then
  install a test-owned symlink when testing the new metadata gate. Stage A does not make the
  overall open-and-inspect flow safe for an untrusted directory.
- T3 means prefix lengths from zero through the offset of the committed value, inclusive.
  Such a prefix contains none of the committed value's bytes. T2 starts at offset plus one.
- Descriptions of staged content or a primary as damaged/newer are diagnostic guidance,
  not integrity or provenance guarantees. Existing recovery still decides whether blocked.

### 1. Two stages, one authorized

| Stage | What | Status |
| --- | --- | --- |
| **A** | Pure `assess` in `kvm-layout-store`. Read-only `FsLayoutStore::inspect` in `kvm-layout-store-fs`. Tests in test-owned temp directories and in the fake crash matrix. No mutation, no new state, no coordinator change. | Delegable to GLM **after** root accepts this ADR (§9). |
| **B** | Explicit, user-intended quarantine of a staging file that holds no layout, under the held lock, followed by a fresh identity in the same function, through a new `StoredCoordinator` constructor. | Specified (§10). **Blocked** on U1 to U6 (§11) and B-D4. Not delegable. |

Everything else stays preserved and blocked with no in-app action: a staging file with committed
content, any invalid or unreadable primary, and future-version bytes. §4 lists these.

### 2. Options compared

| # | Option | Verdict |
| --- | --- | --- |
| O1 | Status quo: blocked forever, a reason code only | Insufficient. It is safe, but users can't tell a torn first write from a lost layout. |
| **O2** | **Read-only diagnostics, no mutation (Stage A)** | **Chosen first.** It classifies exactly what the bytes prove, gives each class a guidance category, and changes no bytes, state or authority. It is the precondition for any reviewed intent in Stage B. |
| O3 | Byte export: copy preserved files to a user-chosen location | Deferred (U2). It needs a destination path outside the store directory, which is production path policy (B-D4), and the bytes hold private host and display IDs. Copying is also a write. |
| O4 | Quarantine-and-fresh for layoutless staging (Stage B) | Specified, blocked. It is identity-dependent (D3, the `StoreId` points above). |
| O5 | Extend `recover` so a torn first write is `Fresh` automatically | **Rejected.** That is an automatic reset. The next `CreateTemp` would then truncate the evidence (E7). Under D5 it could also silently reissue revisions already returned as `Committed`. |
| O6 | Rebuild a primary from the staging file (adopt `S`/`R`, or adopt staged content) | **Rejected.** It promotes temp, which ADR 0018 §8 and §9 item 3 forbid. Torn values have no integrity (D3). Staged content was never classified `Applied`. |
| O7 | Delete or truncate the staging file or primary | **Rejected.** That is data deletion. |
| O8 | Roll back to an older copy or backup | **Rejected.** No older copy exists (ADR 0018 §8). Adding backups reopens the legacy design (ADR 0018 §11). |
| O9 | Reset an invalid primary to empty with a new `StoreId` (B-D5 as literally written) | Deferred to user choice (U4). It discards a committed layout that may be the user's current map, and its revision-safety argument is incomplete (the `StoreId` points above). |
| O10 | Clean up the torn staging file inside the same handle after a first-write `NotReserved` | Not needed and rejected. The same handle's next `reserve` already truncates staging (E7). Removing it would be deletion, and the block only appears on a later open. |

### 3. Blocked classes (Stage A, pure)

`assess` refines one `Recovery::Blocked` verdict into exactly one class. It never changes the
verdict: **`assess` is `NotBlocked` exactly when `recover` on the same observations is not
`Blocked`.**

| Class | Primary | Staging bytes (complete read) | What the bytes prove | `recover` reason |
| --- | --- | --- | --- | --- |
| `StagedReservationOnly` | absent | A **proper** prefix of `E = encode(reservation_image(None, S, R))`, where `S` and `R` come from the prefix's own complete `store` and `reserved` lines, extending at least one byte past `committed ` (so the committed value is the `n` of `none`) | The staged write carried no committed record (D1). No layout bytes. `S` and `R` are unverified (D3). | `PrimaryMissingWithAmbiguousTemp` |
| `StagedLayoutless` | absent | Empty, or a proper prefix of some canonical format-1 reservation-only encoding that ends **at or before** the first byte of the committed value | No layout bytes under any version (D2). `S` and `R` may be missing or partial. | same |
| `StagedContent` | absent | Lines 1 to 3 are canonical and line 4 starts `committed ` followed by `1`–`9`, whatever follows. This includes a full decode with committed content (the V14 case) | Layout bytes may be present, possibly the newest layout, possibly never `Applied`. | same |
| `StagedFutureVersion(v)` | absent | The magic and a canonical version `v > 1`, complete or on the available prefix | Bytes from a newer binary | same |
| `StagedUnrecognized` | absent | Anything else: foreign magic, a non-canonical byte, a zero store, `reserved 0`, a full-length reservation-only file that fails its CRC, an oversize non-future file | Nothing. It may be anything. | same |
| `StagedUnreadable` | absent | The staging file is `Unreadable` | Nothing | same |
| `PrimaryFutureVersion(v)` | present | (not read, E6) | A newer binary's committed store | `FutureVersion(v)` |
| `PrimaryInvalid(reason)` | present | (not read) | The authoritative file is damaged or foreign | each other present-primary reason |
| `PrimaryUnreadable` | unreadable | (not read) | Nothing | `Unreadable` |

The rules are evaluated in this order for an absent primary with a complete staging read:
decode succeeds with committed content → `StagedContent`; decode reports `FutureVersion(v)` →
`StagedFutureVersion(v)`; then `StagedReservationOnly`, `StagedLayoutless`, `StagedContent` by
prefix, and `StagedUnrecognized`. An incomplete staging read checks the header first, as E1 does
for a primary: a future version gives `StagedFutureVersion(v)`, anything else
`StagedUnrecognized`.

The `StagedReservationOnly` and `StagedLayoutless` length ranges don't overlap, and both exclude a
full-length `E`. A complete `E` is `Fresh`, so it is never blocked. **No class is a permission.**
The names describe bytes, not eligibility. Nothing in Stage A or in any accepted API accepts a
class.

### 4. What stays preserved with no repair path in this ADR

- **`StagedContent`.** It may hold the newest layout, and the user may have been told it was
  saved (D5) or not (a content `Indeterminate`). Adopting it is temp promotion (O6). Discarding
  it may lose the user's current map. Both are user decisions (U3), and neither is specified here.
- **`PrimaryInvalid`, `PrimaryUnreadable`.** The authoritative file, or an obstacle at its name.
  Resetting means discarding a committed layout (O9, U4).
- **`StagedFutureVersion`, `PrimaryFutureVersion`.** These are never touched by this build, under
  any intent. The guidance is to use the newer version (ADR 0018 §8).
- **`StagedUnrecognized`, `StagedUnreadable`.** The bytes prove nothing, so no class-based
  argument exists.
- **Any name that is not a regular file** (§5 `NonRegularName`): symlinks, directories, FIFOs,
  devices and metadata errors. Path trust is the caller's (E6). Acting through a link is out of
  scope.

### 5. Stage A API amendments (additive only)

**`kvm-layout-store`** (pure, `no_std`, no allocation): a new module `assess.rs`.

```rust
pub enum Assessment { NotBlocked, Blocked(BlockedClass) }
pub enum BlockedClass {
    StagedReservationOnly, StagedLayoutless, StagedContent, StagedFutureVersion(u32),
    StagedUnrecognized, StagedUnreadable,
    PrimaryFutureVersion(u32), PrimaryInvalid(BlockReason), PrimaryUnreadable,
}
impl BlockedClass { pub const fn reason(self) -> BlockReason; } // the §3 mapping, total
pub fn assess<const D: usize, const L: usize>(primary: Observation<'_>, temp: Observation<'_>)
    -> Assessment;
```

- `assess` calls the accepted `recover` first, then refines it. It never re-implements the
  verdict.
- The `E` reconstruction uses a fixed stack buffer of a non-generic `const RESERVATION_ONLY_MAX`.
  A committed-`none` image has zero displays and zero links whatever `D` and `L` are, so stable
  Rust needs no generic array length. A test asserts that the encoding of the largest
  reservation-only image (`S = u128::MAX`, `R = u64::MAX`) fits.
- The `Debug` impls are hand-written categories. `FutureVersion` shows the version only, as
  ADR 0018 already does. No store, reservation, revision, ID or byte appears.
- No value of `S` or `R` is returned, stored or exposed (D3).

**`kvm-layout-store-fs`**: one read-only method and two small types.

```rust
pub enum Inspection { Assessed(Assessment), NonRegularName }
impl FsLayoutStore<D, L> {
    pub fn inspect(&self) -> Inspection;   // &self: no state, image or grant change
}
```

The steps run in order, under the lock the handle already holds:

1. `symlink_metadata(primary)`: `NotFound` means absent. A regular file means it is read.
   Anything else, **including an error**, returns `NonRegularName`, and the primary is not
   opened.
2. If the primary is a regular file, do one bounded read of it. The staging name is not read
   (E6). Run `assess` with staging `Absent` or `Unreadable` by existence only, exactly as
   `classify_current` does.
3. If the primary is absent, run `symlink_metadata(temp)`. Anything other than `NotFound` or a
   regular file returns `NonRegularName`, and the staging file is not opened. Otherwise do one
   bounded read of it and run `assess`.

`inspect` takes `&self`. It never clears or grants a content attempt, never changes
`Ready`/`NeedsRecovery`/`Blocked`, and never writes, creates, truncates, renames, removes or
syncs. It may disagree with the handle's cached state if a non-cooperating writer changed the
files. It is an observation, not a transition. Its metadata gate exists so that inspection never
opens a FIFO, a device or a link target. That is stricter than the accepted `classify_current`,
which this ADR leaves unchanged. The check-then-open race is outside the cooperating-writer model.

**Unchanged, byte for byte:** `recover`, `Recovery`, `BlockReason`, `Observation`, the codec, the
planners, `FsLayoutStore::{open, recover, reserve, write_content}`, `classify_current`, every
coordinator source, `kvm-committed-config` and `kvm-layout`. No new dependency, so `Cargo.toml`
and `Cargo.lock` don't change.

### 6. Placement and the sealed factory

- Stage A lives entirely in the two store crates. It needs no `SessionFactory` and no owner,
  because it creates no owner and grants nothing. Its only caller is the tests. **No production
  caller is added.** A diagnostic flow in tests is `FsLayoutStore::open`, then `inspect`, then
  drop.
- `StoredCoordinator` is **not** changed in Stage A. Its `Blocked` arm still drops the lock
  before returning (E9). Surfacing a `BlockedClass` through `StoredOpenError` is an accepted
  public enum change. It is deferred to Stage B, which needs a coordinator change anyway.
- Stage B **must** be placed in the coordinator's `stored` module (E10). The quarantine, the
  post-quarantine recovery and the fresh-identity owner have to be built in one function under
  one held lock. ADR 0020 already forbids passing an `FsLayoutStore` or a `Recovery` into the
  wrapper. A standalone repair tool, crate or adapter-only command that runs without an owner is
  rejected. It would release the lock between repair and first open, and an ordinary `Fresh`
  open would then adopt any candidate identity unchecked (E9).

### 7. Stage A invariants

- **A-I1 No mutation.** In every Stage A test, the bytes and presence of `committed-layout` and
  `committed-layout.tmp` are identical before and after `open` + `inspect` + drop. The lock name
  may be created by `open` (ADR 0020 root clarification) and is unchanged by `inspect`.
- **A-I2 Verdict consistency.** `assess(p, t) == NotBlocked` exactly when `recover(p, t)` is not
  `Blocked`, for every observation pair in the test corpus.
- **A-I3 Reason mapping.** `assess(p, t) == Blocked(c)` implies `recover(p, t) == Blocked(c.reason())`.
- **A-I4 No authority.** No public function in any crate accepts an `Assessment`, `BlockedClass`
  or `Inspection`. `inspect` leaves the handle's subsequent `reserve` and `write_content` results
  exactly what they would have been without it, including an outstanding content grant.
- **A-I5 Exactness.** `StagedReservationOnly` only for the §3 proper prefixes of the exactly
  reconstructed `E`. `StagedLayoutless` only for prefixes ending at or before the committed
  value. Any byte that could begin layout data excludes both.
- **A-I6 Bounded and gated.** At most `max_encoded_len + 1` bytes are read per name. Staging
  content is read only with the primary absent. `inspect` never opens a non-regular name.
- **A-I7 Redaction.** No `Debug` or `Display` of any new type contains a store, reservation,
  revision, host, display, coordinate, path or byte value.
- **A-I8 Purity.** `assess` is `no_std`, with no allocation, no I/O, no `unsafe` and no clock.

### 8. Stage A test matrix

**Pure (`kvm-layout-store`, `cfg(test)`)**

| # | Required |
| --- | --- |
| T1 | A-I2 and A-I3 over a corpus: every ADR 0018 §8 row; every prefix of `E` for `(S, R)` in `{(1, 1), (u128::MAX, u64::MAX), (0x10…, 10^k)}`; every prefix of a full-capacity content image; every single-bit flip of a full reservation-only image and of a small content image; and every post-crash state of the existing C1 enumeration. |
| T2 | `StagedReservationOnly` for every proper prefix length of each `E`, from one byte past `committed ` to `len - 1`. The full `E` is `NotBlocked` (`Fresh`). |
| T3 | `StagedLayoutless` for every prefix length from `0` through the first byte of the committed value, exclusive, including the empty file and a partial magic. |
| T4 | `StagedContent` for every prefix of a content image that reaches the committed value's first digit, and for its full encoding. This includes a content image with the CRC corrupted. |
| T5 | `StagedUnrecognized` for each of: uppercase hex, CR, tab, double space, BOM, NUL, `store` of zeros (complete line), `reserved 0`, a leading-zero decimal, `+`, version `0`, foreign magic, `committed 0`. Also for every single-bit flip of a full-length `E`: none may classify as `StagedReservationOnly` or `StagedLayoutless`. |
| T6 | **Recorded limit (D3).** One labeled case shows a flipped store hex digit inside a torn `E` prefix still classifying as `StagedReservationOnly`, because the prefix has no integrity. The label says no decision may use `S` or `R`. |
| T7 | `StagedFutureVersion(v)` for complete and incomplete staging with version `2` and `u32::MAX`. `PrimaryFutureVersion(v)` likewise. |
| T8 | `StagedUnreadable` (staging `Unreadable`). `StagedUnrecognized` for an oversize version-1 staging file. `PrimaryUnreadable`. `PrimaryInvalid(r)` for each remaining reason. |
| T9 | **Crash-matrix facts**, in `crash.rs` as new tests, with existing C1 to C9 unchanged. Under `DirSynced`, every blocked post-crash state classifies only as `StagedReservationOnly` or `StagedLayoutless`, and only in runs where no reserve phase returned `Reserved` (D4). Under `RenameMayRevert`, label B-D1 and demonstrate at least one branch where `StagedLayoutless` follows a `Reserved` result, and one where `StagedContent` follows an `Applied` result (D5). If the model reachability differs from this reading at `277c25d`, **stop and report**. Don't adjust the expectation. |
| T10 | A-I7 redaction with `S = u128::MAX`, `R = u64::MAX`. A-I8: the crate still builds `no_std`, and `RESERVATION_ONLY_MAX` covers the largest image. |

**Adapter (`kvm-layout-store-fs`, unique test-owned temp directories, ADR 0020 §10 guard rules)**

| # | Required |
| --- | --- |
| F1 | For each class the test can build with public encoders and plain file writes in its own directory (reservation-only prefix, empty staging, layoutless prefix, full and partial staged content, future-version staging, unrecognized staging, future-version primary, corrupt primary), `open` gives `Blocked` with the matching reason and `inspect` gives `Assessed(Blocked(class))`. A-I1 holds. |
| F2 | `inspect` is repeatable: three calls return the same result with A-I1 intact. On a `Blocked` handle after `inspect`, `reserve` is still `NotReserved` and `write_content` is still `Indeterminate`, with no I/O (snapshot unchanged). |
| F3 | A-I4 grant neutrality. On a `Ready` handle, `reserve(R)` is `Reserved`, then `inspect`, then `write_content(R)` is `Applied`. Without a reserve, `inspect` then `write_content` is still `NotApplied`. |
| F4 | `NonRegularName`: a directory created by the test at the primary name, and, with the primary absent, at the staging name. Neither is opened, and the snapshot is unchanged. On Unix only, a symlink at the staging name to a test-owned regular file gives `NonRegularName`. Windows symlinks need privileges and are not attempted. FIFOs and devices are not created, because that would need FFI or a process, and this is recorded as untested. |
| F5 | Adapter-level V14: Applied `R1`, then `Reserved R2`. The test replaces the primary with a directory obstacle and calls `write_content(R2)`, which gives `Indeterminate`. Drop. `open` with the obstacle gives `Blocked(Unreadable)`, and `inspect` gives `NonRegularName`. Remove only the test's obstacle. `open` gives `Blocked(PrimaryMissingWithAmbiguousTemp)`, and `inspect` gives `StagedContent`, with the staged bytes unchanged. Same stop condition as ADR 0020: if renaming onto a directory succeeds on a host, stop and report. |
| F6 | `Busy` is unaffected: a second `open` while a handle exists returns `Busy`, and no inspection is possible without a handle. A-I7 for `Inspection` with a unique path segment in the directory name. |
| F7 | All existing tests in both crates, including the crash matrix and the kill loop, and every `kvm-keyboard-coordinator`, `kvm-committed-config`, `kvm-layout`, `kvm-agent*` test, pass unchanged. |

No new test spawns a process or thread, sleeps, reads a clock, or uses a path it didn't create.

### 9. Stage A implementation scope (GLM, after root acceptance)

Allowed:

- `crates/kvm-layout-store/src/assess.rs` (new). In `src/lib.rs`: `mod assess;`, the re-exports
  `assess`, `Assessment` and `BlockedClass`, and one crate-doc paragraph stating that assessment
  is diagnostic, grants nothing and changes no verdict. In `src/tests.rs` (or a new `cfg(test)`
  file): T1 to T8 and T10. In `src/crash.rs`: T9 as new tests only.
- `crates/kvm-layout-store-fs/src/store.rs`: `Inspection` and `inspect` only. In `src/lib.rs`:
  the re-export and one doc paragraph. In `src/tests.rs`: F1 to F6.

Forbidden: any change to an existing function body, signature, `Debug` or test in either crate.
Every other crate, including `kvm-keyboard-coordinator`, `kvm-committed-config`, `kvm-layout` and
`kvm-agent*`. `Cargo.toml`, `Cargo.lock`, `scripts/`, docs, ADRs, the index, progress and the
reuse register. Any `std::fs` create, write, rename, remove, copy, link, `set_permissions` or
sync call in non-test code. Any public function that accepts an `Assessment`, `BlockedClass` or
`Inspection`. Any getter or return of `S`, `R`, an image or bytes. `unsafe`, FFI, threads,
processes and clocks. Any production, default, per-user or legacy path.

Validation, on Windows and on Linux (WSL, temp root on the Linux filesystem):

- `cargo fmt --all -- --check`
- `cargo test --locked --offline -p kvm-layout-store -p kvm-layout-store-fs`, including doctests
- strict `cargo clippy --locked --offline -p kvm-layout-store -p kvm-layout-store-fs --all-targets -- -D warnings`
- `cargo test --locked --offline -p kvm-keyboard-coordinator -p kvm-committed-config -p kvm-layout -p kvm-agent`, unchanged
- `cargo tree -p kvm-layout-store -e normal` and `-p kvm-layout-store-fs` unchanged.
  `git diff --exit-code Cargo.lock`.
- `scripts/check-rebuild.*`, including Apple cross-clippy (compile only)
- `git diff --stat` lists only the allowed paths. No `kvm-*` test directory remains under the
  temp root.

**Stop conditions:** a non-test mutation seems needed. An existing test or signature must change.
`assess` seems to need allocation or a generic-length array. T9 reachability differs from §8's
reading. Renaming onto a directory succeeds. Any assertion seems to need a durability, readiness
or "nothing was ever committed" claim.

### 10. Stage B specification (not authorized)

This section exists so root and the user can review the shape before deciding §11. It is
**blocked**. No GLM delegation, prototype or test-only implementation is authorized. Even in test
directories, its only defense against revision reuse is identity freshness, and that is
unsourced (B-D4).

**Scope if unblocked.** Only `StagedLayoutless` and `StagedReservationOnly`, and only the
classes the user selects in U1. Never `StagedContent`, primary classes, future versions,
unrecognized or unreadable bytes, or `NonRegularName`.

**Adapter primitive** (in `kvm-layout-store-fs`):

```rust
pub struct QuarantineGrant { /* private: class, staged length, CRC-32 of staged bytes */ }  // !Clone, !Copy
impl FsLayoutStore<D, L> {
    pub fn grant_quarantine(&mut self) -> Option<QuarantineGrant>;      // re-reads; one grant per handle
    pub fn quarantine_staged(&mut self, grant: QuarantineGrant) -> QuarantineOutcome;
}
pub enum QuarantineOutcome { Quarantined, Refused(QuarantineRefusal), Indeterminate }
```

The one fixed new name is `committed-layout.quarantine`. It is never authoritative, never read
for content by recovery, and never overwritten or deleted. `quarantine_staged` runs in order:

1. The grant must have come from this handle and must not have been consumed. Any `reserve`,
   `write_content`, `recover` or second grant clears it, as for the content grant (E5).
2. Re-read under the held lock. The class must still be in U1's set. The staged length and
   CRC-32 must equal the grant's. The primary and staging names must be absent and regular per
   `symlink_metadata`, and the quarantine name must be `NotFound` per `symlink_metadata`.
   Otherwise refuse with no I/O beyond reads. The CRC is a change detector between review and
   action, not a security boundary. Eligibility is re-derived from the fresh bytes every time.
3. One `fs::rename(temp, quarantine)`, then the Unix directory sync, as in ADR 0018 §14.
4. Read back: primary absent, staging absent, quarantine regular with an equal length and CRC.
   Then `Quarantined`. Anything else is `Indeterminate`, and the handle becomes `NeedsRecovery`.

`std::fs::rename` replaces an existing target on every platform, which is why the existence
check in step 2 is required. The race between that check and the rename is open to
non-cooperating writers only. One quarantine is allowed per directory. A second blocked event
with the quarantine name occupied is refused, and the user must act outside the app (U2).

**Recovery amendment B-R1.** With the primary absent, staging absent and the quarantine present,
the adapter must not report plain `Fresh` to an ordinary open. Otherwise an interrupted repair
would be adopted silently with an unchecked candidate (E9). That changes the accepted `Recovery`
enum or `FsLayoutStore::open`, so it needs root acceptance as an amendment to ADR 0018 §8 and
ADR 0020 §4. Proposed: a new adapter-level outcome, `QuarantinePendingFresh`, that
`StoredCoordinator::open` maps to a new `StoredOpenError::RepairPending`. Only the Stage B
constructor resolves it, and it requires a new intent.

**Coordinator constructor** (in `stored`, so reachable only through the sealed factory, E10):

```rust
pub fn open_after_quarantine(dir: &Path, instance: u128, factory: F, fresh_store: StoreId,
                             intent: RepairIntent) -> Result<Self, StoredRepairError>;
```

In one function, under one lock: open, inspect, grant, `quarantine_staged`, `recover`, then
reserve revision `1` under `fresh_store` (or the U5 floor), `recover` again, and restore the owner
from that same handle's `Restorable` reservation-only image. That needs an ADR 0018 §9 item 1 and
ADR 0020 §3 wording amendment: "the same handle's recovery in the same function, after a
quarantine on that handle". The early reservation ensures that a crash after the quarantine
leaves either `QuarantinePendingFresh` (B-R1, re-intent required) or a normal `Restorable` store,
never an unchecked `Fresh`.

**Stage B invariants (for later review):**

- **I-B1** Nothing is deleted, truncated or overwritten. The staged bytes survive under the
  quarantine name, byte for byte.
- **I-B2** The primary is never written from staging-derived content. The only primary written is
  `reservation_image(None, fresh_store, 1)` (or the U5 floor) through the accepted protocol.
- **I-B3** The lock is held from the inspection through the first `Reserved`. No public method
  splits the sequence.
- **I-B4** `fresh_store != S` when `S` is readable from a complete `store` line in the staged or
  quarantined bytes. This is a best-effort refusal only (D3). It is never evidence of freshness.
  For `StagedLayoutless` without a complete `store` line, freshness rests entirely on B-D4
  sourcing, which is why Stage B is blocked.
- **I-B5** The intent's class must equal the freshly assessed class. No intent is reusable.
  `RepairIntent` carries the class, the reviewed length and CRC, and an explicit acknowledgment
  value for U3 wording. It is publicly constructible, and its construction by a real user review
  is an integration obligation that types can't enforce.
- **I-B6** An interrupted repair at any step reopens as the same blocked class (rename not
  visible), `QuarantinePendingFresh` (rename visible, no reservation) or `Restorable`. Under
  `RenameMayRevert`, the quarantine rename can revert to the same blocked class, which is safe
  and repeatable. No durability is claimed for the quarantine or the new reservation.
- **I-B7** No path, byte, identity or revision appears in any `Debug`, error or outcome.

### 11. Decisions that require a future user choice before any real data action

These are product and user decisions, not engineering defaults. None may be answered by an
implementer.

| # | Decision | Why it is the user's |
| --- | --- | --- |
| U1 | Is in-app repair offered at all, and for which classes: `StagedReservationOnly` only, or also `StagedLayoutless` (which includes the common empty staging file)? | Under D5 and D6 even these may follow a layout the user was told was saved. |
| U2 | What happens to quarantined bytes: retention period, whether the user may export them (O3) and to where, and what to do when the one quarantine name is already occupied. | Private host and display IDs, and a destination path outside the store is production path policy (B-D4). |
| U3 | The acknowledgment wording: "a previously saved arrangement, if one existed, cannot be recovered from these files", and whether a `StagedContent` store may ever be discarded or adopted after the user reviews the staged layout. Adoption would need a new design, because it is temp promotion today (O6). | It may discard the user's newest map, or present unapplied content as committed. |
| U4 | Whether an invalid or unreadable **primary** may ever be quarantined and reset (O9), and with what confirmation. | It discards a committed layout that is the user's current configuration. |
| U5 | Revision counter after repair: restart at `1` under a fresh identity, or carry a floor. A floor from a torn prefix is unverified (D3) and would amend ADR 0018 §9 item 3. **Recommended: restart at `1` and rely on identity**, which makes U6 and B-D4 binding. | It trades unpaired-consumer safety against trusting unverified bytes. |
| U6 | The external-reference policy before any `(StoreId, revision)` is published (ADR 0020 R5): what peers, UI and logs do when a store identity is replaced. | A new `StoreId` alone doesn't make old published revisions safe (Context). |

Future-version bytes have no decision row. This build never acts on them.

## Consequences

- A blocked store can now be **explained** precisely, from the bytes alone, without changing them.
  A torn first write (`StagedReservationOnly`, `StagedLayoutless`) is distinguishable from a
  possibly lost layout (`StagedContent`), from a damaged authoritative file, and from a newer
  binary's data.
- Stage A changes no verdict, state, grant or byte. The only new I/O is read-only, bounded and
  metadata-gated. Cost: one pure module, one adapter method and two enums. Nothing in the
  coordinator or agent changes.
- **Accepted risk, unchanged:** a blocked store still blocks startup (ADR 0020 R3). Users get
  categories, not an exit. Every exit stays blocked on §11 and B-D4.
- The analysis records three limits that also bound any future repair: torn prefixes have no
  integrity (D3); no byte pattern proves nothing was published under `RenameMayRevert` or external
  deletion (D5, D6); and a new `StoreId` is necessary but not sufficient.
- Observation for root: the accepted `Fresh { stale_temp: true }` row already discards a complete
  reservation-only staging file on the next `CreateTemp` (E7) and adopts any candidate identity
  (E9). D1 and D4 make that safe in the modeled `DirSynced` process-interruption case. Under D5
  and D6 it shares Stage B's identity hazard. This ADR doesn't change it (see RR3).

### Tradeoffs

| Choice | Chosen | Rejected and why |
| --- | --- | --- |
| First step | Read-only classification | Any mutation first would act before the bytes' meaning is reviewed (O4 to O9). |
| Class granularity | Byte-exact prefix classes against the reconstructed encoding | A heuristic like "looks like a first write" would guess. A CRC can't help because truncation removes it (E4). |
| Use of `S`/`R` from torn bytes | Never as input to a decision | Torn values have no integrity (D3). |
| Inspection receiver | `&self`, no state change | Making it a transition would duplicate `recover` and could disturb grants. |
| Non-regular names | Not opened by `inspect` | The accepted read path follows links and can block on FIFOs (E6). The diagnostic path shouldn't. |
| Coordinator surfacing | Deferred to Stage B | Changing `StoredOpenError` is an accepted-API change with no consumer yet. |
| Repair mechanism (Stage B) | Rename aside to one fixed name, never overwrite, then fresh identity in the same locked function | Deleting loses evidence. Promoting guesses. A standalone tool drops the lock and allows an unchecked `Fresh` (E9). |

### Root review follow-ups

- [ ] **RR1.** Review this ADR. If Stage A is accepted, update the index and progress, and
  delegate §9 to GLM with host and WSL validation and an independent acceptance review. This
  design task edits none of them.
- [ ] **RR2.** Record B-D5 as split: **diagnosis**, by Stage A; **action**, blocked on U1 to U6
  and B-D4. Update ADR 0018 §16 B-D5's wording on acceptance, because "with a new `StoreId`" alone
  is insufficient (Context).
- [ ] **RR3.** Decide whether the accepted `Fresh { stale_temp: true }` row (E1) should stay
  automatic, given D5 and D6. Any change is an amendment to accepted ADR 0018 §8 behavior, and
  this ADR proposes none.
- [ ] **RR4.** Before Stage B: approve or reject amendment B-R1 (`QuarantinePendingFresh`,
  `RepairPending`), the ADR 0018 §9 item 1 and ADR 0020 §3 wording for post-quarantine restore,
  and the `StoredOpenError` change for surfacing a `BlockedClass`.
- [ ] **RR5.** Put the U1 to U6 decisions to the user through the product owner, together with
  guidance copy per class. That copy must name no path, identity, revision or content. Stage B
  design review follows only after those decisions and B-D4.
- [ ] **RR6.** Physical durability (B-D1 to B-D3), unsupported filesystems (B-D6), FIFOs and
  devices, symlink policy, and non-cooperating writers remain excluded. Neither stage changes them.
