//! Shared foundation primitives for `a2a-runtime` (`L0Error`, identifier
//! validation, passphrase environment constants, and atomic filesystem helpers).
//!
//! Kept strictly below the three runtime layers (`kernel`, `surfaces`,
//! `storage`) so every layer can depend on `support` without introducing
//! upward or circular dependencies.

use a2a_crypto::sign_jcs;
use a2a_identity_policy::signature_value;
use a2a_protocol::Signature;
use ed25519_dalek::SigningKey;
use serde::Serialize;
use std::fmt;
use std::fs;
use std::path::Path;

pub const DEFAULT_PASSPHRASE_ENV: &str = "A2A_KEY_PASSPHRASE";
pub const PASSPHRASE_ENV_SELECTOR: &str = "A2A_KEY_PASSPHRASE_ENV";

#[derive(Debug)]
pub enum L0Error {
    Io(std::io::Error),
    Json(serde_json::Error),
    Protocol(a2a_protocol::ErrorCode),
    State(String),
    /// B/C (or otherwise unsupported) operation: L0 fails closed.
    Unsupported(String),
}

impl fmt::Display for L0Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "io error: {error}"),
            Self::Json(error) => write!(f, "json error: {error}"),
            Self::Protocol(code) => write!(f, "protocol error: {code:?}"),
            Self::State(message) => write!(f, "{message}"),
            Self::Unsupported(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for L0Error {}

impl From<std::io::Error> for L0Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for L0Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

impl From<a2a_protocol::ErrorCode> for L0Error {
    fn from(code: a2a_protocol::ErrorCode) -> Self {
        Self::Protocol(code)
    }
}

pub type L0Result<T> = Result<T, L0Error>;

pub(crate) fn sign_excluding<T: Serialize>(
    record: &T,
    excluded: &[&str],
    key: &SigningKey,
    key_id: &str,
) -> L0Result<Signature> {
    let mut value = serde_json::to_value(record)?;
    for field in excluded {
        value
            .as_object_mut()
            .ok_or_else(|| L0Error::State("record is not an object".into()))?
            .remove(*field);
    }
    let signature =
        sign_jcs(key, &value).map_err(|_| a2a_protocol::ErrorCode::EnvInvalidSignature)?;
    Ok(signature_value(key_id, signature))
}

pub(crate) fn empty_signature(key_id: &str) -> Signature {
    Signature {
        key_id: key_id.into(),
        algorithm: "Ed25519".into(),
        value: String::new(),
    }
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn validate_identifier(label: &str, value: &str) -> L0Result<()> {
    let valid = !value.is_empty()
        && value != "."
        && value != ".."
        && !value.contains("..")
        && value.len() <= 64
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'));
    if valid {
        Ok(())
    } else {
        Err(L0Error::State(format!(
            "invalid {label} `{value}`: use 1-64 chars of [A-Za-z0-9._-] without `..`"
        )))
    }
}

#[cfg(unix)]
pub(crate) fn restrict_dir(path: &Path) -> L0Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let permissions = fs::Permissions::from_mode(0o700);
    fs::set_permissions(path, permissions)?;
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn restrict_dir(_path: &Path) -> L0Result<()> {
    Ok(())
}

/// Write `bytes` to a uniquely named sibling temp file, fsync it, then replace
/// `target` atomically. The temp file is removed on any failure.
pub(crate) fn write_atomic_file(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic_file_inner(target, bytes, false)
}

pub(crate) fn write_atomic_file_restricted(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic_file_inner(target, bytes, true)
}

fn write_atomic_file_inner(target: &Path, bytes: &[u8], restricted: bool) -> std::io::Result<()> {
    use std::io::Write;
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("state");
    let temporary = parent.join(format!(
        ".{name}.{}.{:016x}.tmp",
        std::process::id(),
        rand08::random::<u64>()
    ));
    let result = (|| {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        if restricted {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        replace_file(&temporary, target)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    let _ = restricted;
    result
}

/// Replace `target` with `source`. On Unix this is a single atomic rename. On
/// Windows, sharing violations are retried with backoff and the existing
/// target is never removed before the replacement is ready: the fallback for
/// non-replacing filesystems renames the old target to a unique backup, moves
/// the new file in, and rolls the backup back on failure.
pub(crate) fn replace_file(source: &Path, target: &Path) -> std::io::Result<()> {
    match fs::rename(source, target) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if !fs::metadata(target).is_ok_and(|metadata| metadata.is_file()) {
                return Err(error);
            }
            replace_file_with_backup(source, target)
        }
        #[cfg(windows)]
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            let mut last_error = error;
            for attempt in 1..=20u64 {
                std::thread::sleep(std::time::Duration::from_millis(5 * attempt));
                match fs::rename(source, target) {
                    Ok(()) => return Ok(()),
                    Err(retry_error)
                        if retry_error.kind() == std::io::ErrorKind::PermissionDenied =>
                    {
                        last_error = retry_error;
                    }
                    Err(retry_error) => return Err(retry_error),
                }
            }
            Err(last_error)
        }
        Err(error) => Err(error),
    }
}

fn replace_file_with_backup(source: &Path, target: &Path) -> std::io::Result<()> {
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("state");
    let backup = parent.join(format!(
        ".{name}.{}.{:016x}.bak",
        std::process::id(),
        rand08::random::<u64>()
    ));
    fs::rename(target, &backup)?;
    match fs::rename(source, target) {
        Ok(()) => {
            let _ = fs::remove_file(&backup);
            Ok(())
        }
        Err(error) => {
            let _ = fs::rename(&backup, target);
            Err(error)
        }
    }
}

#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_file_overwrites_existing_target() {
        let dir = std::env::temp_dir().join(format!(
            "a2a-replace-file-{}-{:016x}",
            std::process::id(),
            rand08::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target.json");
        let source = dir.join("source.tmp");
        fs::write(&target, b"old").unwrap();
        fs::write(&source, b"new").unwrap();
        replace_file(&source, &target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert!(!source.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_atomic_file_uses_unique_temp_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!(
            "a2a-write-atomic-{}-{:016x}",
            std::process::id(),
            rand08::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("state.json");
        fs::write(&target, b"old").unwrap();
        write_atomic_file(&target, b"new").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .filter(|name| name != "state.json")
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_file_backup_fallback_restores_target_on_failure() {
        let dir = std::env::temp_dir().join(format!(
            "a2a-replace-backup-{}-{:016x}",
            std::process::id(),
            rand08::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("state.json");
        let missing_source = dir.join("missing.tmp");
        fs::write(&target, b"old").unwrap();
        assert!(replace_file_with_backup(&missing_source, &target).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"old");
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from("state.json")]);
        let _ = fs::remove_dir_all(&dir);
    }
}
