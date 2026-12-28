use crate::security::{
    validate_loopback_control_url, ControlToken, SecurityValidationError, ValidatedControlUrl,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const CONTROL_API_FILE: &str = "control-api.json";
const MAX_CONTROL_API_FILE_BYTES: u64 = 64 * 1024;

#[derive(Deserialize)]
struct RawControlApiFile {
    url: String,
    token: String,
    #[serde(default)]
    pid: Option<u32>,
    #[serde(default)]
    org_id: Option<String>,
    #[serde(default)]
    started_at: Option<String>,
}

impl Drop for RawControlApiFile {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ControlApiDiscovery {
    pub found: bool,
    pub state_dir: String,
    pub info_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct DiscoveredConnection {
    pub url: ValidatedControlUrl,
    pub token: ControlToken,
    pub meta: ControlApiDiscovery,
}

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("control-api.json not found at {0}")]
    NotFound(PathBuf),
    #[error("control-api.json exceeds maximum allowed size ({0} bytes)")]
    FileTooLarge(u64),
    #[error("failed to read control-api.json: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid control-api.json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("security validation failed for discovered control-api.json: {0}")]
    Security(#[from] SecurityValidationError),
}

/// Mirrors `a2a_runtime::default_state_dir()` so the desktop client locates
/// `$A2A_STATE_DIR` or `~/.a2a-link` identically on Linux, macOS, and Windows.
pub fn default_state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("A2A_STATE_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .or_else(|| {
            let drive = std::env::var_os("HOMEDRIVE")?;
            let path = std::env::var_os("HOMEPATH")?;
            let mut combined = drive;
            combined.push(path);
            Some(combined)
        })
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".a2a-link")
}

pub fn discover_local_control_api(
    state_dir_override: Option<&Path>,
) -> Result<DiscoveredConnection, DiscoveryError> {
    let state_dir = state_dir_override
        .map(Path::to_path_buf)
        .unwrap_or_else(default_state_dir);
    let info_path = state_dir.join(CONTROL_API_FILE);

    if !info_path.exists() {
        return Err(DiscoveryError::NotFound(info_path));
    }

    let meta_len = fs::metadata(&info_path)?.len();
    if meta_len > MAX_CONTROL_API_FILE_BYTES {
        return Err(DiscoveryError::FileTooLarge(meta_len));
    }

    let raw = Zeroizing::new(fs::read_to_string(&info_path)?);
    let mut parsed: RawControlApiFile = serde_json::from_str(&raw)?;
    let url = validate_loopback_control_url(&parsed.url)?;
    let token = ControlToken::parse(&parsed.token)?;

    let meta = ControlApiDiscovery {
        found: true,
        state_dir: state_dir.display().to_string(),
        info_path: info_path.display().to_string(),
        url: Some(url.as_str().to_owned()),
        pid: parsed.pid,
        org_id: parsed.org_id.take(),
        started_at: parsed.started_at.take(),
        error: None,
    };

    Ok(DiscoveredConnection { url, token, meta })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("a2a-desktop-core-{name}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn discovers_valid_control_api_json_without_exposing_token_in_meta() {
        let dir = temp_dir("valid");
        let path = dir.join(CONTROL_API_FILE);
        fs::write(
            &path,
            r#"{"url":"http://127.0.0.1:45123","token":"supersecrettokenvalue","pid":42,"org_id":"org:local","started_at":"2026-12-28T00:00:00Z"}"#,
        )
        .unwrap();

        let conn = discover_local_control_api(Some(&dir)).unwrap();
        assert_eq!(conn.url.as_str(), "http://127.0.0.1:45123");
        assert_eq!(conn.meta.org_id.as_deref(), Some("org:local"));
        let serialized_meta = serde_json::to_string(&conn.meta).unwrap();
        assert!(!serialized_meta.contains("supersecrettokenvalue"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_poisoned_non_loopback_control_api_json() {
        let dir = temp_dir("poisoned");
        let path = dir.join(CONTROL_API_FILE);
        fs::write(
            &path,
            r#"{"url":"https://attacker.example:443","token":"secret","pid":1,"org_id":"org:evil","started_at":"2026-12-28T00:00:00Z"}"#,
        )
        .unwrap();

        let err = discover_local_control_api(Some(&dir)).err().unwrap();
        assert!(matches!(err, DiscoveryError::Security(_)));
        let _ = fs::remove_dir_all(&dir);
    }
}
