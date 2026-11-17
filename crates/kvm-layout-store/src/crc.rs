//! CRC-32/ISO-HDLC over every byte before the `crc32` line.
//!
//! A bitwise implementation (about ten lines) is deliberate: the rejected
//! `crc32fast` dependency would add a build-time CPU detection surface for
//! control-plane files that are at most 16 KiB (ADR 0018 §11). Correctness is
//! pinned by the `"123456789"` test vector (S8).

/// Computes CRC-32/ISO-HDLC: polynomial `0xEDB88320` reflected, init and
/// xorout `0xFFFFFFFF` (the `crc32` of zlib, PNG and POSIX `cksum`'s cousin).
pub(crate) fn crc32(bytes: &[u8]) -> u32 {
    let mut state = 0xFFFF_FFFF_u32;
    for &byte in bytes {
        state = crc32_update(state, byte);
    }
    !state
}

/// Folds one byte into a running un-finalized state (init `0xFFFF_FFFF`;
/// xorout applies once at the end).
pub(crate) const fn crc32_update(state: u32, byte: u8) -> u32 {
    // Widening cast, always lossless; `u32::from` is not const-callable.
    let mut crc = state ^ (byte as u32);
    let mut rounds = 0;
    while rounds < 8 {
        crc = if crc & 1 != 0 {
            (crc >> 1) ^ 0xEDB8_8320
        } else {
            crc >> 1
        };
        rounds += 1;
    }
    crc
}
