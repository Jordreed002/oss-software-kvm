//! The one remembered peer: a 256-bit secret stored per OS user.
//!
//! Location: `%APPDATA%\Switchboard\peer.key` (Windows, user-only profile ACL)
//! or `~/Library/Application Support/Switchboard/peer.key` (macOS, dir 0700,
//! file 0600). The secret never leaves this file except as a SPAKE2 password;
//! paths and errors never contain it. Written atomically via a temp file.

use super::secure::{wipe, Secret, SECRET_LEN};
use std::{
    fs,
    io::{self, Read, Write},
    path::PathBuf,
};

const MAGIC: &[u8; 4] = b"SWT1";
const FILE: &str = "peer.key";
const TEMP: &str = "peer.key.tmp";

/// Per-user Switchboard folder (pairing secret, settings, layouts).
pub fn dir() -> io::Result<PathBuf> {
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA").map(PathBuf::from);
    #[cfg(target_os = "macos")]
    let base =
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Application Support"));
    #[cfg(not(any(windows, target_os = "macos")))]
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
    base.filter(|p| p.is_absolute())
        .map(|p| p.join("Switchboard"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no per-user config directory"))
}

/// `Ok(None)` when no peer is remembered. A damaged or over-permissive file is
/// an error rather than silently treated as absent.
pub fn load() -> io::Result<Option<Secret>> {
    let mut file = match fs::File::open(dir()?.join(FILE)) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if file.metadata()?.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "remembered peer file is readable by other users",
            ));
        }
    }
    let mut raw = Vec::with_capacity(64);
    let read = (&mut file).take(64).read_to_end(&mut raw);
    let result = match read {
        Ok(_) if raw.len() == MAGIC.len() + SECRET_LEN && raw[..4] == MAGIC[..] => {
            let mut secret = Secret([0u8; SECRET_LEN]);
            secret.0.copy_from_slice(&raw[4..]);
            Ok(Some(secret))
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "remembered peer file is damaged",
        )),
        Err(e) => Err(e),
    };
    wipe(&mut raw);
    result
}

pub fn save(secret: &Secret) -> io::Result<()> {
    let dir = dir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(&dir)?;

    let temp = dir.join(TEMP);
    let _ = fs::remove_file(&temp);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut raw = [0u8; 4 + SECRET_LEN];
    raw[..4].copy_from_slice(MAGIC);
    raw[4..].copy_from_slice(&secret.0);
    let result = options.open(&temp).and_then(|mut file| {
        file.write_all(&raw)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, dir.join(FILE))
    });
    wipe(&mut raw);
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

pub fn forget() -> io::Result<()> {
    let dir = dir()?;
    let _ = fs::remove_file(dir.join(TEMP));
    match fs::remove_file(dir.join(FILE)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}
