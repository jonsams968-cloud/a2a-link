use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::{Host, Url};
use zeroize::{Zeroize, ZeroizeOnDrop};

const NODE_BIN_NAME: &str = if cfg!(windows) {
    "a2a-node.exe"
} else {
    "a2a-node"
};
const WORKER_BIN_NAME: &str = if cfg!(windows) {
    "a2a-surface-worker.exe"
} else {
    "a2a-surface-worker"
};
const MCP_BIN_NAME: &str = if cfg!(windows) {
    "a2a-mcp.exe"
} else {
    "a2a-mcp"
};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_LOCAL_RELAY_LISTEN: &str = "127.0.0.1:9000";
const DEFAULT_LOCAL_RELAY_URL: &str = "ws://127.0.0.1:9000";

/// Passphrase container held exclusively in Rust memory and zeroized on drop.
/// Never implements `Serialize` or `Display` and redacts `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretPassphrase(String);

impl SecretPassphrase {
    pub fn new(raw: String) -> Self {
        Self(raw)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn validate_for_setup(&self) -> Result<(), String> {
        if self.0.contains('\0') {
            return Err("密钥口令不能包含空字符".to_owned());
        }
        if self.0.chars().count() < 8 {
            return Err("密钥口令长度至少需要 8 位字符".to_owned());
        }
        Ok(())
    }

    pub fn validate_for_unlock(&self) -> Result<(), String> {
        if self.0.is_empty() {
            return Err("请输入本机密钥口令".to_owned());
        }
        if self.0.contains('\0') {
            return Err("密钥口令格式无效".to_owned());
        }
        Ok(())
    }
}

impl fmt::Debug for SecretPassphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretPassphrase([REDACTED])")
    }
}

impl<'de> Deserialize<'de> for SecretPassphrase {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(Self(s))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SidecarPaths {
    pub a2a_node: PathBuf,
    pub a2a_surface_worker: PathBuf,
    pub a2a_mcp: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapStage {
    Live,
    NeedsSetup,
    NeedsUnlock,
}

#[derive(Debug, Clone, Serialize)]
pub struct BootstrapStatus {
    pub stage: BootstrapStage,
    pub initialized: bool,
    pub managed_running: bool,
    pub managed_relay_running: bool,
    pub state_dir: String,
    pub suggested_org: String,
    pub suggested_principal: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configured_org_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configured_principal_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configured_relay_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configured_relay_mode: Option<StartupMode>,
    pub allow_insecure_loopback: bool,
    pub with_local_oracle: bool,
    pub sidecars_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sidecar_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_sidecar_path: Option<String>,
    pub mcp_config_json: String,
    pub mcp_config_toml: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupMode {
    LocalQuickstart,
    CrossDevice,
}

pub struct SetupStartRequest<'a> {
    pub org: &'a str,
    pub principal: &'a str,
    pub mode: StartupMode,
    pub relay_url: Option<&'a str>,
    pub allow_insecure_loopback: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredNodeProfile {
    version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_relay_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    revocation_oracle_urls: Vec<String>,
    #[serde(default)]
    with_local_oracle: bool,
    #[serde(default)]
    allow_insecure_loopback: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    surface_roots: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    surface_max_output_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    surface_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay_mode: Option<StartupMode>,
}

impl Default for StoredNodeProfile {
    fn default() -> Self {
        Self {
            version: 1,
            default_relay_url: None,
            revocation_oracle_urls: Vec::new(),
            with_local_oracle: false,
            allow_insecure_loopback: false,
            surface_roots: Vec::new(),
            surface_max_output_bytes: None,
            surface_timeout_ms: None,
            relay_mode: None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct MinimalConfigJson {
    #[serde(default)]
    org_id: Option<String>,
    #[serde(default)]
    principal_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MinimalAgentSurfaceJson {
    #[serde(default)]
    selected_agents: Vec<String>,
    #[serde(default)]
    allowed_workdir: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
struct MinimalComputeSurfaceJson {
    #[serde(default)]
    jobs: Vec<Value>,
}

pub fn sanitize_identifier(raw: &str, fallback: &str) -> String {
    let mut cleaned: String = raw
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '-'
            }
        })
        .collect();
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "-");
    }
    let trimmed = cleaned.trim_matches(|c| c == '.' || c == '-');
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.chars().take(32).collect()
    }
}

pub fn validate_identifier(label: &str, value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    let valid = !trimmed.is_empty()
        && trimmed != "."
        && trimmed != ".."
        && !trimmed.contains("..")
        && trimmed.len() <= 64
        && trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'));
    if valid {
        Ok(trimmed.to_owned())
    } else {
        Err(format!(
            "{label} 格式无效：请使用 1-64 位字母、数字、点、下划线或连字符（不能包含 ..）"
        ))
    }
}

pub fn default_identity_suggestions() -> (String, String) {
    let host_raw = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "local".to_owned());
    let user_raw = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "local-user".to_owned());
    let org = format!("org-{}", sanitize_identifier(&host_raw, "local"));
    let principal = sanitize_identifier(&user_raw, "local-user");
    (org, principal)
}

pub fn validate_relay_url(raw: &str, allow_insecure_loopback: bool) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("请输入 Relay 中继服务器地址".to_owned());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("中继地址格式无效: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("中继地址不能包含用户名或密码".to_owned());
    }
    match parsed.scheme() {
        "wss" => {
            if parsed.host().is_none() {
                return Err("wss:// 中继地址缺少主机名".to_owned());
            }
            Ok(trimmed.to_owned())
        }
        "ws" => {
            if !allow_insecure_loopback {
                return Err("非本地测试必须使用 wss:// 加密中继地址".to_owned());
            }
            let is_loopback_literal = match parsed.host() {
                Some(Host::Ipv4(v4)) => v4.is_loopback(),
                Some(Host::Ipv6(v6)) => v6.is_loopback(),
                _ => false,
            };
            if !is_loopback_literal {
                return Err("明文 ws:// 仅允许连接本机回环 IP（127.0.0.1 或 [::1]）".to_owned());
            }
            Ok(trimmed.to_owned())
        }
        _ => Err("中继地址必须以 wss://（或本地调试 ws://127.0.0.1）开头".to_owned()),
    }
}

fn validate_sidecar_file(path: &Path) -> Result<PathBuf, String> {
    let meta = fs::metadata(path).map_err(|_| format!("未找到内置组件 `{}`", path.display()))?;
    if !meta.is_file() {
        return Err(format!("内置组件路径 `{}` 不是有效文件", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(format!("内置组件 `{}` 缺少可执行权限", path.display()));
        }
    }
    Ok(path.to_path_buf())
}

/// Resolve the 3 bundled sidecar binaries from `base_dir` (never searching `PATH`).
pub fn resolve_sidecar_binaries_in(base_dir: &Path) -> Result<SidecarPaths, String> {
    Ok(SidecarPaths {
        a2a_node: validate_sidecar_file(&base_dir.join(NODE_BIN_NAME))?,
        a2a_surface_worker: validate_sidecar_file(&base_dir.join(WORKER_BIN_NAME))?,
        a2a_mcp: validate_sidecar_file(&base_dir.join(MCP_BIN_NAME))?,
    })
}

/// Resolve the 3 bundled sidecar binaries next to `current_exe` (where Tauri
/// `bundle.externalBin` installs them), with a debug-only workspace fallback.
/// Never falls back to `PATH`.
pub fn resolve_sidecar_binaries() -> Result<SidecarPaths, String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法定位当前程序路径: {e}"))?;
    let exe_dir = exe
        .parent()
        .ok_or_else(|| "无法获取当前程序所在目录".to_owned())?;

    if let Ok(paths) = resolve_sidecar_binaries_in(exe_dir) {
        return Ok(paths);
    }

    #[cfg(debug_assertions)]
    {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        if let Some(tauri_dir) = manifest_dir.parent().and_then(|p| p.parent()) {
            let repo_root_candidates = [
                tauri_dir.join("../../target/release"),
                tauri_dir.join("../../target/debug"),
            ];
            for dir in repo_root_candidates {
                if let Ok(paths) = resolve_sidecar_binaries_in(&dir) {
                    return Ok(paths);
                }
            }
        }
    }

    Err(format!(
        "当前安装目录 `{}` 缺少内置节点组件（a2a-node / a2a-surface-worker / a2a-mcp）",
        exe_dir.display()
    ))
}

fn escape_toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

pub fn build_mcp_client_config(
    mcp_path: Option<&Path>,
    state_dir: &Path,
    relay_url: Option<&str>,
    allow_insecure_loopback: bool,
) -> String {
    let command = mcp_path
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| MCP_BIN_NAME.to_owned());
    let mut args = vec!["--state-dir".to_owned(), state_dir.display().to_string()];
    if let Some(relay) = relay_url.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--relay".to_owned());
        args.push(relay.to_owned());
    }
    if allow_insecure_loopback {
        args.push("--allow-insecure-loopback".to_owned());
    }
    let doc = json!({
        "mcpServers": {
            "a2a-link": {
                "command": command,
                "args": args,
                "env": {
                    "A2A_KEY_PASSPHRASE": "<your-local-passphrase>"
                }
            }
        }
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_owned())
}

pub fn build_mcp_client_toml(
    mcp_path: Option<&Path>,
    state_dir: &Path,
    relay_url: Option<&str>,
    allow_insecure_loopback: bool,
) -> String {
    let command = mcp_path
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| MCP_BIN_NAME.to_owned());
    let mut args = vec!["--state-dir".to_owned(), state_dir.display().to_string()];
    if let Some(relay) = relay_url.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--relay".to_owned());
        args.push(relay.to_owned());
    }
    if allow_insecure_loopback {
        args.push("--allow-insecure-loopback".to_owned());
    }
    let rendered_args: Vec<String> = args
        .iter()
        .map(|arg| format!("\"{}\"", escape_toml_basic_string(arg)))
        .collect();
    format!(
        "[mcp_servers.a2a-link]\ncommand = \"{}\"\nargs = [{}]\n\n[mcp_servers.a2a-link.env]\nA2A_KEY_PASSPHRASE = \"<your-local-passphrase>\"\n",
        escape_toml_basic_string(&command),
        rendered_args.join(", "),
    )
}

pub fn is_node_initialized(state_dir: &Path) -> bool {
    state_dir.join("config.json").is_file()
        && state_dir.join("keys").join("keystore.json").is_file()
}

pub fn inspect_bootstrap_state(
    state_dir: &Path,
    live_connected: bool,
    managed_running: bool,
    managed_relay_running: bool,
    managed_relay_url: Option<&str>,
) -> BootstrapStatus {
    let initialized = is_node_initialized(state_dir);
    let stage = if live_connected {
        BootstrapStage::Live
    } else if initialized {
        BootstrapStage::NeedsUnlock
    } else {
        BootstrapStage::NeedsSetup
    };

    let (suggested_org, suggested_principal) = default_identity_suggestions();
    let cfg: Option<MinimalConfigJson> = fs::read_to_string(state_dir.join("config.json"))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok());
    let profile: Option<StoredNodeProfile> =
        fs::read_to_string(state_dir.join("node-profile.json"))
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok());

    let configured_relay_url = managed_relay_url
        .filter(|_| managed_relay_running)
        .map(str::to_owned)
        .or_else(|| profile.as_ref().and_then(|p| p.default_relay_url.clone()));
    let allow_insecure_loopback = if managed_relay_running && managed_relay_url.is_some() {
        true
    } else {
        profile.as_ref().is_some_and(|p| p.allow_insecure_loopback)
    };
    let with_local_oracle = profile.as_ref().is_some_and(|p| p.with_local_oracle);

    let (sidecars_ready, sidecar_error, mcp_sidecar_path) = match resolve_sidecar_binaries() {
        Ok(paths) => (true, None, Some(paths.a2a_mcp)),
        Err(err) => (false, Some(err), None),
    };

    // Default desktop MCP snippets omit `--relay` so `a2a-mcp` dynamically follows
    // `default_relay_url` and `allow_insecure_loopback` from `state_dir/node-profile.json`.
    let mcp_config_json =
        build_mcp_client_config(mcp_sidecar_path.as_deref(), state_dir, None, false);
    let mcp_config_toml =
        build_mcp_client_toml(mcp_sidecar_path.as_deref(), state_dir, None, false);

    BootstrapStatus {
        stage,
        initialized,
        managed_running,
        managed_relay_running,
        state_dir: state_dir.display().to_string(),
        suggested_org,
        suggested_principal,
        configured_org_id: cfg.as_ref().and_then(|c| c.org_id.clone()),
        configured_principal_id: cfg.as_ref().and_then(|c| c.principal_id.clone()),
        configured_relay_url,
        configured_relay_mode: profile.as_ref().and_then(|p| p.relay_mode),
        allow_insecure_loopback,
        with_local_oracle,
        sidecars_ready,
        sidecar_error,
        mcp_sidecar_path: mcp_sidecar_path.map(|p| p.display().to_string()),
        mcp_config_json,
        mcp_config_toml,
    }
}

pub fn sanitize_error_message(raw: &str, secret: Option<&str>) -> String {
    let mut cleaned = raw.trim().to_owned();
    if let Some(sec) = secret.filter(|s| !s.is_empty()) {
        cleaned = cleaned.replace(sec, "[REDACTED]");
    }
    let lower = cleaned.to_ascii_lowercase();
    if lower.contains("aead")
        || lower.contains("decrypt")
        || lower.contains("wrong passphrase")
        || lower.contains("passphrase")
    {
        return "密钥口令错误或无法解密本机密钥库，请核对口令后重试".to_owned();
    }
    if lower.contains("address already in use") || lower.contains("eaddrinuse") {
        return "本地端口已被占用，请检查是否已有中继或节点在运行".to_owned();
    }
    // Redact any bearer tokens or env key assignments if present in stderr.
    let redacted_lines: Vec<String> = cleaned
        .lines()
        .take(4)
        .map(|line| {
            let trimmed = line.trim();
            if trimmed.contains("A2A_KEY_PASSPHRASE")
                || trimmed.to_ascii_lowercase().contains("bearer ")
            {
                "[已脱敏内部错误信息]".to_owned()
            } else {
                trimmed.to_owned()
            }
        })
        .filter(|l| !l.is_empty())
        .collect();
    let joined = redacted_lines.join(" | ");
    if joined.is_empty() {
        "节点进程启动失败，请检查中继地址与口令".to_owned()
    } else if joined.chars().count() > 240 {
        let mut short: String = joined.chars().take(240).collect();
        short.push('…');
        short
    } else {
        joined
    }
}

fn configure_command_no_window(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}

fn resolve_default_agent_workdir(state_dir: &Path) -> Option<PathBuf> {
    let base = state_dir.parent().filter(|p| !p.as_os_str().is_empty())?;
    let candidate = base.join("a2a-workspace");
    if fs::create_dir_all(&candidate).is_ok() {
        Some(candidate)
    } else {
        None
    }
}

fn has_selected_agents_with_workdir(state_dir: &Path) -> bool {
    let path = state_dir.join("agent-surface.json");
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(parsed) = serde_json::from_str::<MinimalAgentSurfaceJson>(&raw) else {
        return false;
    };
    !parsed.selected_agents.is_empty()
        && parsed
            .allowed_workdir
            .as_ref()
            .is_some_and(|dir| dir.is_dir())
}

fn has_registered_compute_jobs(state_dir: &Path) -> bool {
    let path = state_dir.join("compute-surface.json");
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(parsed) = serde_json::from_str::<MinimalComputeSurfaceJson>(&raw) else {
        return false;
    };
    !parsed.jobs.is_empty()
}

#[cfg_attr(not(test), allow(dead_code))]
fn update_profile_relay(
    state_dir: &Path,
    relay_url: &str,
    allow_insecure_loopback: bool,
    with_local_oracle: bool,
) -> Result<(), String> {
    update_profile_relay_with_mode(
        state_dir,
        relay_url,
        allow_insecure_loopback,
        with_local_oracle,
        None,
    )
}

fn update_profile_relay_with_mode(
    state_dir: &Path,
    relay_url: &str,
    allow_insecure_loopback: bool,
    with_local_oracle: bool,
    relay_mode: Option<StartupMode>,
) -> Result<(), String> {
    let profile_path = state_dir.join("node-profile.json");
    let mut profile: StoredNodeProfile = if profile_path.is_file() {
        let raw =
            fs::read_to_string(&profile_path).map_err(|e| format!("读取节点配置失败: {e}"))?;
        serde_json::from_str(&raw).map_err(|e| format!("解析节点配置失败: {e}"))?
    } else {
        StoredNodeProfile::default()
    };
    profile.default_relay_url = Some(relay_url.to_owned());
    profile.allow_insecure_loopback = allow_insecure_loopback;
    if let Some(mode) = relay_mode {
        profile.relay_mode = Some(mode);
    }
    if with_local_oracle || profile.revocation_oracle_urls.is_empty() {
        profile.with_local_oracle = true;
    }
    let encoded =
        serde_json::to_string_pretty(&profile).map_err(|e| format!("序列化节点配置失败: {e}"))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp = state_dir.join(format!(".node-profile.tmp-{}-{nanos}", std::process::id()));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("写入节点配置失败: {e}"))?;
        if let Err(err) = file
            .write_all(encoded.as_bytes())
            .and_then(|_| file.sync_all())
        {
            let _ = fs::remove_file(&tmp);
            return Err(format!("写入节点配置失败: {err}"));
        }
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp, encoded.as_bytes()).map_err(|e| format!("写入节点配置失败: {e}"))?;
    }
    if let Err(err) = fs::rename(&tmp, &profile_path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("保存节点配置失败: {err}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&profile_path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn is_loopback_ws_addr(relay_url: &str) -> Option<String> {
    let parsed = Url::parse(relay_url).ok()?;
    if parsed.scheme() != "ws" {
        return None;
    }
    let port = parsed.port().unwrap_or(9000);
    match parsed.host()? {
        Host::Ipv4(v4) if v4.is_loopback() => Some(format!("{v4}:{port}")),
        Host::Ipv6(v6) if v6.is_loopback() => Some(format!("[{v6}]:{port}")),
        _ => None,
    }
}

fn verify_keystore_passphrase(
    state_dir: &Path,
    sidecars: &SidecarPaths,
    passphrase: &SecretPassphrase,
) -> Result<(), String> {
    let mut cmd = Command::new(&sidecars.a2a_node);
    cmd.arg("--state-dir")
        .arg(state_dir)
        .arg("keys")
        .arg("verify")
        .env("A2A_KEY_PASSPHRASE", passphrase.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_command_no_window(&mut cmd);
    let out = cmd
        .output()
        .map_err(|e| format!("校验本机密钥口令失败: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(sanitize_error_message(&stderr, Some(passphrase.as_str())));
    }
    Ok(())
}

fn drain_stream<R: std::io::Read + Send + 'static>(reader: R) {
    thread::spawn(move || {
        let mut buf = BufReader::new(reader);
        let mut line = String::new();
        while buf.read_line(&mut line).unwrap_or(0) > 0 {
            line.clear();
        }
    });
}

fn spawn_and_wait_ready_json(
    mut cmd: Command,
    expected_status: &str,
    secret_for_redaction: Option<&str>,
) -> Result<(Child, Value), String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_command_no_window(&mut cmd);

    let mut child = cmd.spawn().map_err(|e| format!("无法启动节点进程: {e}"))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "无法读取节点标准输出".to_owned())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "无法读取节点错误输出".to_owned())?;

    let (tx, rx) = mpsc::channel::<Result<Value, String>>();
    let expected = expected_status.to_owned();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => {
                    let _ = tx.send(Err("节点进程提前退出".to_owned()));
                    break;
                }
                Ok(_) => {
                    let trimmed = line.trim();
                    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                        if val.get("status").and_then(|s| s.as_str()) == Some(expected.as_str()) {
                            let _ = tx.send(Ok(val));
                            // Continue draining stdout so the child pipe never blocks.
                            drain_stream(reader.into_inner());
                            break;
                        }
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(format!("读取节点输出失败: {err}")));
                    break;
                }
            }
        }
    });

    let (err_tx, err_rx) = mpsc::channel::<String>();
    thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut captured = String::new();
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if captured.len() < 4096 {
                captured.push_str(&line);
            }
            line.clear();
        }
        let _ = err_tx.send(captured);
    });

    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        if let Ok(res) = rx.try_recv() {
            match res {
                Ok(val) => return Ok((child, val)),
                Err(msg) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let stderr_text = err_rx
                        .recv_timeout(Duration::from_millis(300))
                        .unwrap_or_default();
                    let detail = if stderr_text.trim().is_empty() {
                        msg
                    } else {
                        stderr_text
                    };
                    return Err(sanitize_error_message(&detail, secret_for_redaction));
                }
            }
        }
        if let Ok(Some(exit_status)) = child.try_wait() {
            let stderr_text = err_rx
                .recv_timeout(Duration::from_millis(300))
                .unwrap_or_default();
            let raw = if stderr_text.trim().is_empty() {
                format!("节点进程退出 ({exit_status})")
            } else {
                stderr_text
            };
            return Err(sanitize_error_message(&raw, secret_for_redaction));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("节点启动超时，请检查中继连接与本机配置".to_owned());
        }
        thread::sleep(Duration::from_millis(40));
    }
}

/// Supervises ONLY the child processes spawned by this desktop application instance.
/// Never touches externally launched `a2a-node` processes.
#[derive(Default)]
pub struct ManagedNodeSupervisor {
    serve_child: Option<Child>,
    relay_child: Option<Child>,
    managed_relay_url: Option<String>,
}

impl ManagedNodeSupervisor {
    pub fn is_serve_running(&mut self) -> bool {
        let Some(ref mut child) = self.serve_child else {
            return false;
        };
        match child.try_wait() {
            Ok(None) => true,
            _ => {
                self.serve_child = None;
                false
            }
        }
    }

    pub fn is_relay_running(&mut self) -> bool {
        let Some(ref mut child) = self.relay_child else {
            return false;
        };
        match child.try_wait() {
            Ok(None) => true,
            _ => {
                self.relay_child = None;
                self.managed_relay_url = None;
                false
            }
        }
    }

    pub fn managed_relay_url(&mut self) -> Option<String> {
        if self.is_relay_running() {
            self.managed_relay_url.clone()
        } else {
            None
        }
    }

    pub fn stop_all(&mut self) {
        if let Some(mut child) = self.serve_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(mut child) = self.relay_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.managed_relay_url = None;
    }

    pub fn setup_and_start(
        &mut self,
        state_dir: &Path,
        sidecars: &SidecarPaths,
        req: SetupStartRequest<'_>,
        passphrase: &SecretPassphrase,
    ) -> Result<String, String> {
        let clean_org = validate_identifier("组织/设备 ID", req.org)?;
        let clean_principal = validate_identifier("负责人 ID", req.principal)?;
        passphrase.validate_for_setup()?;

        let mode = req.mode;
        let (effective_relay_url, allow_loopback, start_local_relay) = match mode {
            StartupMode::LocalQuickstart => (DEFAULT_LOCAL_RELAY_URL.to_owned(), true, true),
            StartupMode::CrossDevice => {
                let raw = req.relay_url.unwrap_or("");
                let validated = validate_relay_url(raw, req.allow_insecure_loopback)?;
                let is_loopback = is_loopback_ws_addr(&validated).is_some();
                (validated, req.allow_insecure_loopback && is_loopback, false)
            }
        };

        self.stop_all();
        fs::create_dir_all(state_dir).map_err(|e| format!("无法创建状态目录: {e}"))?;

        let actual_relay_url = if start_local_relay {
            self.ensure_local_relay(state_dir, sidecars, DEFAULT_LOCAL_RELAY_LISTEN)?
        } else {
            effective_relay_url.clone()
        };

        if !is_node_initialized(state_dir) {
            let mut setup_cmd = Command::new(&sidecars.a2a_node);
            setup_cmd
                .arg("--state-dir")
                .arg(state_dir)
                .arg("setup")
                .arg("--non-interactive")
                .arg("--org")
                .arg(&clean_org)
                .arg("--principal")
                .arg(&clean_principal)
                .arg("--harness")
                .arg("a2a-desktop")
                .arg("--relay")
                .arg(&actual_relay_url)
                .arg("--with-local-oracle")
                .arg("--agent")
                .arg("auto")
                .arg("--json");
            if let Some(workdir) = resolve_default_agent_workdir(state_dir) {
                setup_cmd.arg("--agent-workdir").arg(workdir);
            }
            if allow_loopback {
                setup_cmd.arg("--allow-insecure-loopback");
            }
            setup_cmd
                .env("A2A_KEY_PASSPHRASE", passphrase.as_str())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            configure_command_no_window(&mut setup_cmd);

            let out = setup_cmd
                .output()
                .map_err(|e| format!("执行节点初始化失败: {e}"))?;
            if !out.status.success() {
                self.stop_all();
                let stderr = String::from_utf8_lossy(&out.stderr);
                return Err(sanitize_error_message(&stderr, Some(passphrase.as_str())));
            }
        }

        if let Err(err) = self.spawn_serve(
            state_dir,
            sidecars,
            &actual_relay_url,
            allow_loopback,
            true,
            passphrase,
        ) {
            self.stop_all();
            return Err(err);
        }

        update_profile_relay_with_mode(
            state_dir,
            &actual_relay_url,
            allow_loopback,
            true,
            Some(mode),
        )?;

        Ok(actual_relay_url)
    }

    pub fn unlock_and_start(
        &mut self,
        state_dir: &Path,
        sidecars: &SidecarPaths,
        passphrase: &SecretPassphrase,
        relay_override: Option<(&str, bool)>,
    ) -> Result<String, String> {
        self.unlock_and_start_with_mode(state_dir, sidecars, passphrase, relay_override, None)
    }

    pub fn unlock_and_start_with_mode(
        &mut self,
        state_dir: &Path,
        sidecars: &SidecarPaths,
        passphrase: &SecretPassphrase,
        relay_override: Option<(&str, bool)>,
        relay_mode_override: Option<StartupMode>,
    ) -> Result<String, String> {
        if !is_node_initialized(state_dir) {
            return Err("本机节点尚未初始化，请先完成首次引导设置".to_owned());
        }
        passphrase.validate_for_unlock()?;

        let existing_profile: StoredNodeProfile =
            fs::read_to_string(state_dir.join("node-profile.json"))
                .ok()
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .unwrap_or_default();

        let (target_relay, allow_loopback, effective_mode, pending_profile_save) =
            if let Some((raw_relay, allow_lb)) = relay_override {
                let validated = validate_relay_url(raw_relay, allow_lb)?;
                let is_lb = is_loopback_ws_addr(&validated).is_some();
                let mode = relay_mode_override.unwrap_or_else(|| {
                    if validated == DEFAULT_LOCAL_RELAY_URL {
                        StartupMode::LocalQuickstart
                    } else {
                        StartupMode::CrossDevice
                    }
                });
                (validated, allow_lb && is_lb, Some(mode), true)
            } else if let Some(saved_relay) = existing_profile.default_relay_url.clone() {
                let is_lb = is_loopback_ws_addr(&saved_relay).is_some();
                (
                    saved_relay,
                    existing_profile.allow_insecure_loopback && is_lb,
                    relay_mode_override.or(existing_profile.relay_mode),
                    relay_mode_override.is_some(),
                )
            } else {
                (
                    DEFAULT_LOCAL_RELAY_URL.to_owned(),
                    true,
                    relay_mode_override.or(Some(StartupMode::LocalQuickstart)),
                    relay_mode_override.is_some(),
                )
            };

        let with_local_oracle = existing_profile.with_local_oracle
            || existing_profile.revocation_oracle_urls.is_empty();

        // Verify the keystore passphrase read-only BEFORE stopping the currently
        // running managed node or altering node-profile.json on disk.
        verify_keystore_passphrase(state_dir, sidecars, passphrase)?;

        self.stop_all();

        let actual_relay_url = match effective_mode {
            Some(StartupMode::LocalQuickstart) => {
                let preferred = is_loopback_ws_addr(&target_relay)
                    .unwrap_or_else(|| DEFAULT_LOCAL_RELAY_LISTEN.to_owned());
                self.ensure_local_relay(state_dir, sidecars, &preferred)?
            }
            Some(StartupMode::CrossDevice) => target_relay.clone(),
            None => {
                if let Some(listen_addr) = is_loopback_ws_addr(&target_relay) {
                    self.ensure_local_relay(state_dir, sidecars, &listen_addr)?
                } else {
                    target_relay.clone()
                }
            }
        };

        if let Err(err) = self.spawn_serve(
            state_dir,
            sidecars,
            &actual_relay_url,
            allow_loopback,
            with_local_oracle,
            passphrase,
        ) {
            self.stop_all();
            return Err(err);
        }

        if pending_profile_save || actual_relay_url != target_relay {
            update_profile_relay_with_mode(
                state_dir,
                &actual_relay_url,
                allow_loopback,
                with_local_oracle,
                effective_mode,
            )?;
        }

        Ok(actual_relay_url)
    }

    fn ensure_local_relay(
        &mut self,
        state_dir: &Path,
        sidecars: &SidecarPaths,
        preferred_listen: &str,
    ) -> Result<String, String> {
        let attempt = |listen: &str| -> Result<(Child, String), String> {
            let mut relay_cmd = Command::new(&sidecars.a2a_node);
            relay_cmd
                .arg("--state-dir")
                .arg(state_dir)
                .arg("relay")
                .arg("--listen")
                .arg(listen)
                .env_remove("A2A_KEY_PASSPHRASE");
            let (child, ready) = spawn_and_wait_ready_json(relay_cmd, "listening", None)?;
            let ws_url = ready
                .get("ws_url")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .ok_or_else(|| "本地中继未返回有效的 ws_url".to_owned())?;
            Ok((child, ws_url))
        };

        let (child, ws_url) = match attempt(preferred_listen) {
            Ok(pair) => pair,
            Err(_) if preferred_listen != "127.0.0.1:0" => attempt("127.0.0.1:0")?,
            Err(err) => return Err(err),
        };
        self.relay_child = Some(child);
        self.managed_relay_url = Some(ws_url.clone());
        Ok(ws_url)
    }

    fn spawn_serve(
        &mut self,
        state_dir: &Path,
        sidecars: &SidecarPaths,
        relay_url: &str,
        allow_insecure_loopback: bool,
        with_local_oracle: bool,
        passphrase: &SecretPassphrase,
    ) -> Result<(), String> {
        let mut serve_cmd = Command::new(&sidecars.a2a_node);
        serve_cmd
            .arg("--state-dir")
            .arg(state_dir)
            .arg("serve")
            .arg("--relay")
            .arg(relay_url)
            .arg("--surface-worker")
            .arg(&sidecars.a2a_surface_worker)
            .arg("--control-listen")
            .arg("127.0.0.1:0");

        if with_local_oracle {
            serve_cmd.arg("--with-local-oracle");
        }
        if allow_insecure_loopback {
            serve_cmd.arg("--allow-insecure-loopback");
        }
        if has_selected_agents_with_workdir(state_dir) {
            serve_cmd.arg("--agent").arg("selected");
        }
        if has_registered_compute_jobs(state_dir) {
            serve_cmd.arg("--compute");
        }
        serve_cmd.env("A2A_KEY_PASSPHRASE", passphrase.as_str());

        let (child, _ready) =
            spawn_and_wait_ready_json(serve_cmd, "control_listening", Some(passphrase.as_str()))?;
        self.serve_child = Some(child);
        Ok(())
    }
}

impl Drop for ManagedNodeSupervisor {
    fn drop(&mut self) {
        self.stop_all();
    }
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
        let dir = std::env::temp_dir().join(format!("a2a-desktop-nm-{name}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn secret_passphrase_redacts_debug_and_validates() {
        let secret: SecretPassphrase = serde_json::from_str("\"my-strong-pass\"").unwrap();
        assert_eq!(format!("{secret:?}"), "SecretPassphrase([REDACTED])");
        assert!(secret.validate_for_setup().is_ok());
        assert!(secret.validate_for_unlock().is_ok());

        let short = SecretPassphrase::new("1234567".to_owned());
        assert!(short.validate_for_setup().is_err());
        assert!(short.validate_for_unlock().is_ok());

        let empty = SecretPassphrase::new(String::new());
        assert!(empty.validate_for_unlock().is_err());
    }

    #[test]
    fn resolves_three_sidecars_from_directory_without_path_lookup() {
        let dir = temp_dir("sidecars");
        for name in [NODE_BIN_NAME, WORKER_BIN_NAME, MCP_BIN_NAME] {
            let p = dir.join(name);
            fs::write(&p, b"#!/bin/sh\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        let resolved = resolve_sidecar_binaries_in(&dir).unwrap();
        assert_eq!(resolved.a2a_node, dir.join(NODE_BIN_NAME));
        assert_eq!(resolved.a2a_surface_worker, dir.join(WORKER_BIN_NAME));
        assert_eq!(resolved.a2a_mcp, dir.join(MCP_BIN_NAME));

        fs::remove_file(dir.join(MCP_BIN_NAME)).unwrap();
        assert!(resolve_sidecar_binaries_in(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_relay_urls_strictly() {
        assert!(validate_relay_url("wss://relay.example.com", false).is_ok());
        assert!(validate_relay_url("ws://relay.example.com", true).is_err());
        assert!(validate_relay_url("ws://127.0.0.1:9000", false).is_err());
        assert!(validate_relay_url("ws://127.0.0.1:9000", true).is_ok());
        assert!(validate_relay_url("ws://[::1]:9000", true).is_ok());
        assert!(validate_relay_url("wss://user:pass@relay.example.com", false).is_err());
    }

    #[test]
    fn inspects_uninitialized_and_initialized_bootstrap_states() {
        let dir = temp_dir("bootstrap");
        let s1 = inspect_bootstrap_state(&dir, false, false, false, None);
        assert_eq!(s1.stage, BootstrapStage::NeedsSetup);
        assert!(!s1.initialized);
        assert!(s1.mcp_config_json.contains("mcpServers"));
        assert!(s1.mcp_config_json.contains("<your-local-passphrase>"));
        assert!(s1.mcp_config_toml.contains("[mcp_servers.a2a-link]"));
        assert!(s1.mcp_config_toml.contains("[mcp_servers.a2a-link.env]"));
        assert!(!s1.mcp_config_json.contains("--relay"));
        assert!(!s1.mcp_config_toml.contains("--relay"));

        fs::create_dir_all(dir.join("keys")).unwrap();
        fs::write(
            dir.join("config.json"),
            r#"{"org_id":"org-test","principal_id":"alice"}"#,
        )
        .unwrap();
        fs::write(dir.join("keys").join("keystore.json"), "{}").unwrap();
        fs::write(
            dir.join("node-profile.json"),
            r#"{"version":1,"default_relay_url":"wss://relay.test","with_local_oracle":true,"allow_insecure_loopback":false}"#,
        )
        .unwrap();

        let s2 = inspect_bootstrap_state(&dir, false, false, false, None);
        assert_eq!(s2.stage, BootstrapStage::NeedsUnlock);
        assert!(s2.initialized);
        assert_eq!(s2.configured_org_id.as_deref(), Some("org-test"));
        assert_eq!(s2.configured_relay_url.as_deref(), Some("wss://relay.test"));
        assert!(!s2.mcp_config_json.contains("--relay"));
        assert!(!s2.mcp_config_toml.contains("--relay"));

        // Explicit relay overrides still work in both JSON and TOML builders (including Windows backslash escaping).
        let explicit_json = build_mcp_client_config(
            Some(Path::new(r"C:\Program Files\A2A-Link\a2a-mcp.exe")),
            Path::new(r"C:\Users\alice\.a2a-link"),
            Some("wss://relay.test"),
            false,
        );
        assert!(explicit_json.contains("wss://relay.test"));
        let explicit_toml = build_mcp_client_toml(
            Some(Path::new(r"C:\Program Files\A2A-Link\a2a-mcp.exe")),
            Path::new(r"C:\Users\alice\.a2a-link"),
            Some("wss://relay.test"),
            false,
        );
        assert!(explicit_toml.contains("[mcp_servers.a2a-link]"));
        assert!(explicit_toml.contains(r#"command = "C:\\Program Files\\A2A-Link\\a2a-mcp.exe""#));
        assert!(explicit_toml.contains(r#""--relay", "wss://relay.test""#));

        let s3 = inspect_bootstrap_state(&dir, true, true, true, Some("ws://127.0.0.1:44123"));
        assert_eq!(s3.stage, BootstrapStage::Live);
        assert!(s3.managed_running);
        assert_eq!(
            s3.configured_relay_url.as_deref(),
            Some("ws://127.0.0.1:44123")
        );

        update_profile_relay_with_mode(
            &dir,
            "ws://127.0.0.1:44123",
            true,
            true,
            Some(StartupMode::LocalQuickstart),
        )
        .unwrap();
        let s4 = inspect_bootstrap_state(&dir, false, false, false, None);
        assert_eq!(s4.configured_relay_mode, Some(StartupMode::LocalQuickstart));
        assert_eq!(
            s4.configured_relay_url.as_deref(),
            Some("ws://127.0.0.1:44123")
        );

        update_profile_relay_with_mode(
            &dir,
            "ws://127.0.0.1:9443",
            true,
            true,
            Some(StartupMode::CrossDevice),
        )
        .unwrap();
        let s5 = inspect_bootstrap_state(&dir, false, false, false, None);
        assert_eq!(s5.configured_relay_mode, Some(StartupMode::CrossDevice));
        assert_eq!(
            s5.configured_relay_url.as_deref(),
            Some("ws://127.0.0.1:9443")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitizes_passphrase_and_internal_secrets_in_errors() {
        let msg = sanitize_error_message(
            "failed with A2A_KEY_PASSPHRASE=supersecret123 and bearer tok999",
            Some("supersecret123"),
        );
        assert!(!msg.contains("supersecret123"));
        assert!(!msg.contains("tok999"));

        let auth_err = sanitize_error_message("keystore AEAD decryption failed", None);
        assert!(auth_err.contains("口令"));
    }

    #[test]
    fn update_profile_relay_persists_restricted_permissions() {
        let dir = temp_dir("profile-perm");
        update_profile_relay(&dir, "wss://relay.secure.example", false, true).unwrap();
        let profile_path = dir.join("node-profile.json");
        assert!(profile_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&profile_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn real_sidecar_setup_serve_unlock_and_cleanup_when_env_provided() {
        let Ok(sidecar_dir) = std::env::var("A2A_TEST_SIDECAR_DIR") else {
            return;
        };
        let sidecars = resolve_sidecar_binaries_in(Path::new(&sidecar_dir)).unwrap();
        let state_dir = temp_dir("real-e2e");
        let pass = SecretPassphrase::new("desktop-e2e-passphrase-123".to_owned());
        let mut sup = ManagedNodeSupervisor::default();

        // Occupy 127.0.0.1:9000 with an unrelated TCP listener to verify
        // LocalQuickstart never mistakes an arbitrary port-9000 service for an
        // A2A relay and falls back cleanly to 127.0.0.1:0.
        let dummy_9000 = std::net::TcpListener::bind("127.0.0.1:9000").ok();

        // 1. Setup + local quickstart (starts embedded relay + serve with --surface-worker)
        let relay_url = sup
            .setup_and_start(
                &state_dir,
                &sidecars,
                SetupStartRequest {
                    org: "org-desktop-e2e",
                    principal: "tester",
                    mode: StartupMode::LocalQuickstart,
                    relay_url: None,
                    allow_insecure_loopback: true,
                },
                &pass,
            )
            .expect("setup_and_start");
        assert!(relay_url.starts_with("ws://127.0.0.1:"));
        if dummy_9000.is_some() {
            assert_ne!(relay_url, "ws://127.0.0.1:9000");
        }
        assert!(sup.is_serve_running());
        assert!(sup.is_relay_running());

        let conn = crate::discovery::discover_local_control_api(Some(&state_dir)).unwrap();
        let client = crate::client::ControlClient::new(conn.url, conn.token).unwrap();
        let status = client.get_status().await.unwrap();
        assert_eq!(status["node"]["org_id"], "org-desktop-e2e");

        // 2. Wrong passphrase during live relay switch leaves running node &
        // node-profile.json completely untouched (P1-2).
        let wrong = SecretPassphrase::new("wrong-passphrase-999".to_owned());
        let profile_before = fs::read_to_string(state_dir.join("node-profile.json")).unwrap();
        let err = sup
            .unlock_and_start(
                &state_dir,
                &sidecars,
                &wrong,
                Some(("wss://should-not-persist.example", false)),
            )
            .unwrap_err();
        assert!(err.contains("口令"));
        assert!(sup.is_serve_running());
        let profile_after = fs::read_to_string(state_dir.join("node-profile.json")).unwrap();
        assert_eq!(profile_before, profile_after);

        // 3. Stop all managed processes cleanly
        sup.stop_all();
        assert!(!sup.is_serve_running());
        assert!(!sup.is_relay_running());

        // 4. Correct passphrase unlocks and restarts cleanly
        let relay_url2 = sup
            .unlock_and_start(&state_dir, &sidecars, &pass, None)
            .expect("unlock_and_start");
        assert!(relay_url2.starts_with("ws://127.0.0.1:"));
        assert!(sup.is_serve_running());

        sup.stop_all();
        assert!(!sup.is_serve_running());
        assert!(!sup.is_relay_running());
        drop(dummy_9000);
        let _ = fs::remove_dir_all(&state_dir);
    }
}
