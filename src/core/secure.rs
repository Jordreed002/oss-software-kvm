//! Authenticated, encrypted LAN channel for protocol v2 records.
//!
//! Handshake (per-operation timeout of `HANDSHAKE_TIMEOUT`):
//! 1. Both sides send a hello: magic, a "known" flag and the public id of the
//!    remembered peer secret (`peer_id`). Both hellos are bound into the keys.
//! 2. Recognized peer (both hold the same remembered secret): SPAKE2 (Ed25519)
//!    with the 256-bit remembered secret as password. No comparison needed.
//!    A failure here is an error; it never falls back to first pairing.
//! 3. First pairing, only when neither side has a saved pair: SPAKE2 with a fixed public password, i.e. an
//!    unauthenticated exchange, made safe by a 6-digit short authentication
//!    string (SAS) the users compare on both devices. Side A (non-receiver)
//!    first commits to its message, B answers, then A reveals, so an active
//!    attacker cannot grind messages to make the two SAS values collide.
//! 4. HKDF-SHA256 over the SPAKE2 key, salted with the transcript hash, yields
//!    two directional ChaCha20-Poly1305 keys plus (first pairing) the SAS and
//!    the secret to remember once both users approve.
//! 5. Each side sends a key-confirmation tag and verifies the peer's.
//!
//! Records: 2-byte big-endian length, ciphertext, 16-byte tag. The length is
//! bound into the AAD. Nonces are implicit per-direction counters, so
//! reordering/replay/injection fail to authenticate. Approval uses the same
//! layout with a distinct AAD. Secrets are never logged or included in errors.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{compiler_fence, Ordering};
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};

use super::proto::MAX_MESSAGE;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SESSION_READ_TIMEOUT: Duration = Duration::from_secs(2);
const SPAKE_MSG_LEN: usize = 33;
const COMMIT_LEN: usize = 32;
const TAG_LEN: usize = 16;
pub const SECRET_LEN: usize = 32;
// Version 5: protocol v2 records (variable length, symmetric arrangement).
const HELLO_MAGIC: &[u8; 4] = b"SWB5";
const HELLO_LEN: usize = 4 + 1 + 32;
const FIRST_PASSWORD: &[u8] = b"software-kvm/v2 first pairing, authenticated by SAS";
const ID_A: &[u8] = b"software-kvm/sender";
const ID_B: &[u8] = b"software-kvm/receiver";
const PEER_ID_LABEL: &[u8] = b"software-kvm v2 peer id";
const COMMIT_LABEL: &[u8] = b"software-kvm v2 commit";
const TRANSCRIPT_LABEL: &[u8] = b"software-kvm v2 transcript";
const HKDF_INFO_KEYS: &[u8] = b"software-kvm v2 directional keys";
const HKDF_INFO_SAS: &[u8] = b"software-kvm v2 sas";
const HKDF_INFO_REMEMBER: &[u8] = b"software-kvm v2 remembered secret";
const AAD_CONFIRM: &[u8] = b"software-kvm v2 confirm";
const AAD_APPROVE: &[u8] = b"software-kvm v2 approve";
const AAD_FRAME: &[u8] = b"software-kvm v2 frame";
const APPROVE_PAYLOAD: [u8; 4] = *b"OKAY";

/// Overwrites `buf` with zeros in a way the optimizer will not elide.
pub fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, exclusive reference.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// A 256-bit remembered pairing secret. Zeroed on drop; never printed.
pub struct Secret(pub(crate) [u8; SECRET_LEN]);

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Public identifier of a remembered secret; safe to send in the hello.
fn peer_id(secret: &Secret) -> [u8; 32] {
    Sha256::new()
        .chain_update(PEER_ID_LABEL)
        .chain_update(secret.0)
        .finalize()
        .into()
}

pub struct Writer {
    stream: TcpStream,
    cipher: ChaCha20Poly1305,
    counter: u64,
}

pub struct Reader {
    stream: TcpStream,
    cipher: ChaCha20Poly1305,
    counter: u64,
}

pub struct Handshake {
    pub writer: Writer,
    pub reader: Reader,
    /// First pairing only: the 6-digit code (0..1_000_000) to compare.
    pub sas: Option<u32>,
    /// First pairing only: the secret to store once both sides approve.
    pub remember: Option<Secret>,
}

fn nonce_for(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    Nonce::from(n)
}

fn auth_failed() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "secure channel authentication failed",
    )
}

fn next_counter(counter: &mut u64) -> io::Result<u64> {
    let c = *counter;
    *counter = c
        .checked_add(1)
        .ok_or_else(|| io::Error::other("secure channel nonce exhausted"))?;
    Ok(c)
}

fn commitment(hello_a: &[u8], hello_b: &[u8], msg_a: &[u8]) -> [u8; COMMIT_LEN] {
    Sha256::new()
        .chain_update(COMMIT_LABEL)
        .chain_update(hello_a)
        .chain_update(hello_b)
        .chain_update(msg_a)
        .finalize()
        .into()
}

/// Performs the handshake over `stream`. `receiver` must be `true` on exactly
/// one side. `known` is this user's remembered secret, if any.
pub fn pair(stream: TcpStream, receiver: bool, known: Option<&Secret>) -> io::Result<Handshake> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let mut s = &stream;

    // 1. Hello.
    let mut hello = [0u8; HELLO_LEN];
    hello[..4].copy_from_slice(HELLO_MAGIC);
    if let Some(secret) = known {
        hello[4] = 1;
        hello[5..].copy_from_slice(&peer_id(secret));
    }
    s.write_all(&hello)?;
    let mut peer_hello = [0u8; HELLO_LEN];
    s.read_exact(&mut peer_hello)?;
    if &peer_hello[..4] != HELLO_MAGIC || peer_hello[4] > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incompatible peer version",
        ));
    }
    let trusted = hello[4] == 1 && peer_hello[4] == 1 && hello[5..] == peer_hello[5..];
    // A discovery beacon is only an address hint. Never silently turn a
    // remembered connection into a new pairing, even on a manual connection.
    if !trusted && (hello[4] == 1 || peer_hello[4] == 1) {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "different paired computer",
        ));
    }
    let (hello_a, hello_b) = if receiver {
        (peer_hello, hello)
    } else {
        (hello, peer_hello)
    };

    // 2./3. SPAKE2.
    let password = match (trusted, known) {
        (true, Some(secret)) => Password::new(&secret.0[..]),
        _ => Password::new(FIRST_PASSWORD),
    };
    let (id_a, id_b) = (Identity::new(ID_A), Identity::new(ID_B));
    let (state, outbound) = if receiver {
        Spake2::<Ed25519Group>::start_b(&password, &id_a, &id_b)
    } else {
        Spake2::<Ed25519Group>::start_a(&password, &id_a, &id_b)
    };
    drop(password);
    if outbound.len() != SPAKE_MSG_LEN {
        return Err(io::Error::other("unexpected spake2 message size"));
    }
    let mut inbound = [0u8; SPAKE_MSG_LEN];
    if trusted {
        s.write_all(&outbound)?;
        s.read_exact(&mut inbound)?;
    } else if !receiver {
        // A: commit, learn B, reveal.
        s.write_all(&commitment(&hello_a, &hello_b, &outbound))?;
        s.read_exact(&mut inbound)?;
        s.write_all(&outbound)?;
    } else {
        // B: take the commitment before answering, then check the reveal.
        let mut commit = [0u8; COMMIT_LEN];
        s.read_exact(&mut commit)?;
        s.write_all(&outbound)?;
        s.read_exact(&mut inbound)?;
        if commitment(&hello_a, &hello_b, &inbound) != commit {
            return Err(auth_failed());
        }
    }
    let mut shared = state.finish(&inbound).map_err(|_| auth_failed())?;

    // Transcript in canonical A, B order, including the negotiated mode.
    let (msg_a, msg_b): (&[u8], &[u8]) = if receiver {
        (&inbound[..], &outbound[..])
    } else {
        (&outbound[..], &inbound[..])
    };
    let transcript = Sha256::new()
        .chain_update(TRANSCRIPT_LABEL)
        .chain_update([trusted as u8])
        .chain_update(hello_a)
        .chain_update(hello_b)
        .chain_update(msg_a)
        .chain_update(msg_b)
        .finalize();

    // 4. Key schedule.
    let hk = Hkdf::<Sha256>::new(Some(transcript.as_slice()), &shared);
    wipe(&mut shared);
    let kdf_failed = || io::Error::other("key derivation failed");
    let mut okm = [0u8; 64];
    hk.expand(HKDF_INFO_KEYS, &mut okm)
        .map_err(|_| kdf_failed())?;
    let a2b = ChaCha20Poly1305::new(Key::from_slice(&okm[..32]));
    let b2a = ChaCha20Poly1305::new(Key::from_slice(&okm[32..]));
    wipe(&mut okm);
    let (send_cipher, recv_cipher) = if receiver { (b2a, a2b) } else { (a2b, b2a) };
    let (sas, remember) = if trusted {
        (None, None)
    } else {
        let mut raw = [0u8; 8];
        hk.expand(HKDF_INFO_SAS, &mut raw)
            .map_err(|_| kdf_failed())?;
        let mut secret = Secret([0u8; SECRET_LEN]);
        hk.expand(HKDF_INFO_REMEMBER, &mut secret.0)
            .map_err(|_| kdf_failed())?;
        (
            Some((u64::from_be_bytes(raw) % 1_000_000) as u32),
            Some(secret),
        )
    };

    // 5. Key confirmation: counter 0 in each direction, bound to the transcript.
    let mut confirm_aad = Vec::with_capacity(AAD_CONFIRM.len() + transcript.len());
    confirm_aad.extend_from_slice(AAD_CONFIRM);
    confirm_aad.extend_from_slice(&transcript);
    let my_tag = send_cipher
        .encrypt_in_place_detached(&nonce_for(0), &confirm_aad, &mut [])
        .map_err(|_| auth_failed())?;
    s.write_all(&my_tag)?;
    let mut peer_tag = [0u8; TAG_LEN];
    s.read_exact(&mut peer_tag)?;
    recv_cipher
        .decrypt_in_place_detached(
            &nonce_for(0),
            &confirm_aad,
            &mut [],
            Tag::from_slice(&peer_tag),
        )
        .map_err(|_| auth_failed())?;

    stream.set_read_timeout(Some(SESSION_READ_TIMEOUT))?;
    let write_stream = stream.try_clone()?;
    Ok(Handshake {
        writer: Writer {
            stream: write_stream,
            cipher: send_cipher,
            counter: 1,
        },
        reader: Reader {
            stream,
            cipher: recv_cipher,
            counter: 1,
        },
        sas,
        remember,
    })
}

impl Writer {
    fn seal(&mut self, aad: &[u8], payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "record too large",
            ));
        }
        let counter = next_counter(&mut self.counter)?;
        let len = (payload.len() as u16).to_be_bytes();
        let mut wire = Vec::with_capacity(2 + payload.len() + TAG_LEN);
        wire.extend_from_slice(&len);
        wire.extend_from_slice(payload);
        let tag = self
            .cipher
            .encrypt_in_place_detached(&nonce_for(counter), &record_aad(aad, len), &mut wire[2..])
            .map_err(|_| io::Error::other("encryption failed"))?;
        wire.extend_from_slice(&tag);
        self.stream.write_all(&wire)
    }

    pub fn send(&mut self, record: &[u8]) -> io::Result<()> {
        self.seal(AAD_FRAME, record)
    }

    /// Tells the peer this user approved the compared code.
    pub fn send_approval(&mut self) -> io::Result<()> {
        self.seal(AAD_APPROVE, &APPROVE_PAYLOAD)
    }
}

fn record_aad(label: &[u8], len: [u8; 2]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(label.len() + 2);
    aad.extend_from_slice(label);
    aad.extend_from_slice(&len);
    aad
}

impl Reader {
    fn open(&mut self, aad: &[u8]) -> io::Result<Vec<u8>> {
        let mut len = [0u8; 2];
        self.stream.read_exact(&mut len)?;
        let n = u16::from_be_bytes(len) as usize;
        if n > MAX_MESSAGE {
            return Err(auth_failed());
        }
        let mut payload = vec![0u8; n];
        self.stream.read_exact(&mut payload)?;
        let mut tag = [0u8; TAG_LEN];
        self.stream.read_exact(&mut tag)?;
        let counter = next_counter(&mut self.counter)?;
        self.cipher
            .decrypt_in_place_detached(
                &nonce_for(counter),
                &record_aad(aad, len),
                &mut payload,
                Tag::from_slice(&tag),
            )
            .map_err(|_| auth_failed())?;
        Ok(payload)
    }

    /// Any read failure ends the session, including a partially received record.
    pub fn recv(&mut self) -> io::Result<Vec<u8>> {
        self.open(AAD_FRAME)
    }

    /// Waits until `deadline` for the peer user's approval.
    pub fn recv_approval(&mut self, deadline: Instant) -> io::Result<()> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        let payload = self.open(AAD_APPROVE)?;
        self.stream.set_read_timeout(Some(SESSION_READ_TIMEOUT))?;
        if payload != APPROVE_PAYLOAD {
            return Err(auth_failed());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
