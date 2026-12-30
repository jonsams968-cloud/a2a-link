//! Controlled Agent Surface & Four Deterministic Security Guardrails (`guardrails.rs`).
//!
//! 1. Built-in Local Controlled Egress Policy Proxy (`LocalEgressProxy`):
//!    binds ephemeral loopback proxy with random one-time auth token, enforces
//!    domain allowlist + anti-LAN/anti-SSRF/anti-DNS-Rebinding + Control API
//!    port block, injects `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` & `NO_PROXY=""`.
//! 2. Isolated Profile & Sandbox Workspace validation:
//!    hard-rejects system default browser profile directories (Chrome, Edge,
//!    Chromium, Brave, Firefox, Safari across Linux/macOS/Windows), filesystem
//!    root, home dir, and state dir.
//! 3. High-sensitivity Human Approval Gate (`require_approval`, enforced `true`
//!    for `friend` and `guest` circles).
//! 4. Deterministic Output Credential Redaction:
//!    strips `Cookie:`, `Set-Cookie:`, `Authorization: Bearer ...`, JWTs, API
//!    keys, and session tokens from text and structured JSON responses and
//!    reports `redaction_count`.

use crate::storage::pairing::load_peer_metadata;
use crate::storage::trust::TrustCircle;
use crate::support::{validate_identifier, write_atomic_file_restricted, L0Error, L0Result};
use crate::surfaces::agents::{
    load_agent_surface_config, resolve_direct_execution_target, resolve_executable,
    validate_controlled_workdir, LocalAgentRegistry, ProbeContext, DEFAULT_AGENT_MAX_OUTPUT_BYTES,
    DEFAULT_AGENT_TIMEOUT_MS, MAX_AGENT_OUTPUT_BYTES, MAX_AGENT_TIMEOUT_MS,
};
use crate::surfaces::approval::HumanApprovalGate;
use crate::surfaces::compute::ComputeApprovalGate;
use crate::surfaces::egress_proxy::{
    validate_domain_pattern, DnsResolver, EgressAuditSink, EgressPolicy, LocalEgressProxy,
    SystemDnsResolver,
};
use crate::surfaces::executor::{SurfaceExecutionRequest, SurfaceExecutor, SurfaceKind};
use a2a_protocol::ErrorCode;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

pub const CONTROLLED_AGENTS_CONFIG_FILE: &str = "controlled-agents.json";
pub const CONTROLLED_AGENTS_VERSION: &str = "a2a-controlled-agents/v1";
pub const MAX_CONTROLLED_AGENT_PROFILES: usize = 32;
pub const MAX_INTENT_BYTES: usize = 64 * 1024;

/// Persisted profile binding a local CLI agent to an isolated workspace,
/// optional dedicated browser profile directory, and strict outbound domain
/// allowlist enforced by [`LocalEgressProxy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlledAgentProfile {
    pub id: String,
    pub agent_id: String,
    pub workdir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolated_profile_dir: Option<PathBuf>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default = "default_require_approval")]
    pub require_approval: bool,
    #[serde(default)]
    pub public_discoverable: bool,
    #[serde(default = "default_profile_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_profile_max_output_bytes")]
    pub max_output_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

fn default_require_approval() -> bool {
    true
}

fn default_profile_timeout_ms() -> u64 {
    DEFAULT_AGENT_TIMEOUT_MS
}

fn default_profile_max_output_bytes() -> u64 {
    DEFAULT_AGENT_MAX_OUTPUT_BYTES
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlledAgentsConfig {
    pub version: String,
    #[serde(default)]
    pub profiles: Vec<ControlledAgentProfile>,
}

impl Default for ControlledAgentsConfig {
    fn default() -> Self {
        Self {
            version: CONTROLLED_AGENTS_VERSION.into(),
            profiles: Vec::new(),
        }
    }
}

pub fn controlled_agents_config_path(state_dir: &Path) -> PathBuf {
    state_dir.join(CONTROLLED_AGENTS_CONFIG_FILE)
}

/// Hard-reject system default browser user-data directories, filesystem root,
/// home directory, and A2A state directory as `isolated_profile_dir`.
pub fn validate_isolated_profile_dir(
    profile_dir: &Path,
    state_dir: Option<&Path>,
) -> L0Result<PathBuf> {
    if profile_dir.as_os_str().is_empty() {
        return Err(L0Error::State(
            "isolated_profile_dir must not be empty".into(),
        ));
    }
    let raw_str = profile_dir.to_string_lossy();
    if is_forbidden_default_browser_path_str(&raw_str) {
        return Err(L0Error::State(format!(
            "refusing system default browser profile directory `{}`: bind a dedicated isolated profile directory instead",
            profile_dir.display()
        )));
    }

    // Reject parent traversal `..` components outright.
    if profile_dir
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(L0Error::State(
            "isolated_profile_dir must not contain `..` path traversal".into(),
        ));
    }

    // Resolve canonical path (or canonical existing ancestor + remainder).
    let canonical = if profile_dir.exists() {
        let meta = fs::symlink_metadata(profile_dir)?;
        if meta.file_type().is_symlink() {
            return Err(L0Error::State(
                "isolated_profile_dir must not be a symbolic link".into(),
            ));
        }
        fs::canonicalize(profile_dir)?
    } else if profile_dir.is_absolute() {
        profile_dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(profile_dir)
    };

    if canonical.parent().is_none() {
        return Err(L0Error::State(
            "refusing filesystem root as isolated_profile_dir".into(),
        ));
    }
    if is_forbidden_default_browser_path_str(&canonical.to_string_lossy()) {
        return Err(L0Error::State(format!(
            "refusing system default browser profile directory `{}`",
            canonical.display()
        )));
    }

    if let Some(home) = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
    {
        let canonical_home = fs::canonicalize(&home).unwrap_or(home);
        if canonical == canonical_home {
            return Err(L0Error::State(
                "refusing home directory as isolated_profile_dir".into(),
            ));
        }
        for forbidden_rel in [
            ".config/google-chrome",
            ".config/chromium",
            ".config/BraveSoftware",
            ".config/microsoft-edge",
            ".mozilla/firefox",
            "Library/Application Support/Google/Chrome",
            "Library/Application Support/Chromium",
            "Library/Application Support/BraveSoftware",
            "Library/Application Support/Microsoft Edge",
            "Library/Application Support/Firefox",
            "Library/Safari",
            "AppData/Local/Google/Chrome/User Data",
            "AppData/Local/Microsoft/Edge/User Data",
            "AppData/Local/BraveSoftware/Brave-Browser/User Data",
            "AppData/Roaming/Mozilla/Firefox",
        ] {
            let candidate = canonical_home.join(forbidden_rel);
            let canonical_cand = fs::canonicalize(&candidate).unwrap_or(candidate);
            if canonical == canonical_cand
                || canonical.starts_with(&canonical_cand)
                || canonical_cand.starts_with(&canonical)
            {
                return Err(L0Error::State(format!(
                    "refusing system browser directory `{}` as isolated_profile_dir",
                    canonical.display()
                )));
            }
        }
    }

    if let Some(sd) = state_dir {
        let canonical_sd = fs::canonicalize(sd).unwrap_or_else(|_| sd.to_path_buf());
        if canonical == canonical_sd
            || canonical.starts_with(&canonical_sd)
            || canonical_sd.starts_with(&canonical)
        {
            return Err(L0Error::State(
                "refusing A2A state directory overlap as isolated_profile_dir".into(),
            ));
        }
    }

    Ok(canonical)
}

/// Cross-platform pattern match against known system default browser profile
/// paths (works even when inspecting Windows/macOS paths on Linux).
pub fn is_forbidden_default_browser_path_str(raw: &str) -> bool {
    let normalized = raw.replace('\\', "/").to_ascii_lowercase();
    let forbidden_markers = [
        "/.config/google-chrome",
        "/.config/chromium",
        "/.config/bravesoftware",
        "/.config/microsoft-edge",
        "/.mozilla/firefox",
        "/library/application support/google/chrome",
        "/library/application support/chromium",
        "/library/application support/bravesoftware",
        "/library/application support/microsoft edge",
        "/library/application support/firefox",
        "/library/safari",
        "/appdata/local/google/chrome/user data",
        "/appdata/local/microsoft/edge/user data",
        "/appdata/local/bravesoftware/",
        "/appdata/roaming/mozilla/firefox",
        "%localappdata%/google/chrome/user data",
        "%localappdata%/microsoft/edge/user data",
    ];
    for marker in forbidden_markers {
        if normalized.contains(marker) {
            return true;
        }
    }
    false
}

pub fn validate_controlled_agent_profile(
    profile: &ControlledAgentProfile,
    state_dir: Option<&Path>,
) -> L0Result<()> {
    validate_identifier("profile_id", &profile.id)?;
    validate_identifier("agent_id", &profile.agent_id)?;
    validate_controlled_workdir(&profile.workdir, state_dir)
        .map_err(|e| L0Error::State(e.to_string()))?;
    if let Some(ref iso) = profile.isolated_profile_dir {
        validate_isolated_profile_dir(iso, state_dir)?;
    }
    for domain in &profile.allowed_domains {
        validate_domain_pattern(domain).map_err(L0Error::State)?;
    }
    if profile.timeout_ms == 0 || profile.timeout_ms > MAX_AGENT_TIMEOUT_MS {
        return Err(L0Error::State(format!(
            "controlled agent timeout_ms must be between 1 and {MAX_AGENT_TIMEOUT_MS}"
        )));
    }
    if profile.max_output_bytes == 0 || profile.max_output_bytes > MAX_AGENT_OUTPUT_BYTES {
        return Err(L0Error::State(format!(
            "controlled agent max_output_bytes must be between 1 and {MAX_AGENT_OUTPUT_BYTES}"
        )));
    }
    if let Some(ref desc) = profile.description {
        if desc.len() > 512 || desc.chars().any(char::is_control) {
            return Err(L0Error::State(
                "invalid controlled agent description".into(),
            ));
        }
    }
    Ok(())
}

pub fn load_controlled_agents_config(state_dir: &Path) -> L0Result<ControlledAgentsConfig> {
    let path = controlled_agents_config_path(state_dir);
    if !path.exists() {
        return Ok(ControlledAgentsConfig::default());
    }
    let bytes = fs::read(&path)?;
    let cfg: ControlledAgentsConfig = serde_json::from_slice(&bytes)?;
    if cfg.version != CONTROLLED_AGENTS_VERSION {
        return Err(L0Error::State(format!(
            "unsupported controlled-agents.json version `{}`",
            cfg.version
        )));
    }
    Ok(cfg)
}

pub fn save_controlled_agents_config(
    state_dir: &Path,
    mut cfg: ControlledAgentsConfig,
) -> L0Result<ControlledAgentsConfig> {
    cfg.version = CONTROLLED_AGENTS_VERSION.into();
    if cfg.profiles.len() > MAX_CONTROLLED_AGENT_PROFILES {
        return Err(L0Error::State(format!(
            "too many controlled agent profiles (max {MAX_CONTROLLED_AGENT_PROFILES})"
        )));
    }
    let mut seen = BTreeSet::new();
    for profile in &mut cfg.profiles {
        if !seen.insert(profile.id.clone()) {
            return Err(L0Error::State(format!(
                "duplicate controlled agent profile `{}`",
                profile.id
            )));
        }
        profile.allowed_domains = profile
            .allowed_domains
            .iter()
            .map(|d| validate_domain_pattern(d).map_err(L0Error::State))
            .collect::<L0Result<Vec<_>>>()?;
        validate_controlled_agent_profile(profile, Some(state_dir))?;
    }
    fs::create_dir_all(state_dir)?;
    let bytes = serde_json::to_vec_pretty(&cfg)?;
    write_atomic_file_restricted(&controlled_agents_config_path(state_dir), &bytes)?;
    Ok(cfg)
}

/// Deterministically scrub sensitive credentials (`Cookie:`, `Set-Cookie:`,
/// `Authorization: Bearer/Basic/Token ...`, JWTs, API keys, and session tokens)
/// from arbitrary output text. Returns `(redacted_text, redaction_count)`.
pub fn redact_sensitive_output(input: &str) -> (String, usize) {
    let mut total_redactions = 0usize;
    let mut out_lines = Vec::new();

    for line in input.split('\n') {
        let mut current = line.to_string();
        // 1. Header-style Cookie / Set-Cookie / Authorization lines
        let lower = current.to_ascii_lowercase();
        if let Some(colon_pos) = current.find(':') {
            let hdr = lower[..colon_pos].trim();
            if matches!(
                hdr,
                "cookie" | "set-cookie" | "authorization" | "proxy-authorization" | "x-api-key"
            ) {
                let prefix = &current[..=colon_pos];
                current = format!("{prefix} [REDACTED]");
                total_redactions += 1;
                out_lines.push(current);
                continue;
            }
        }
        // 2. Inline `Authorization: Bearer ...` / `Cookie: ...` / `Set-Cookie: ...`
        current = redact_inline_header(&current, "Authorization:", &mut total_redactions);
        current = redact_inline_header(&current, "Set-Cookie:", &mut total_redactions);
        current = redact_inline_header(&current, "Cookie:", &mut total_redactions);
        // 3. Inline `Bearer <token>`
        current = redact_bearer_tokens(&current, &mut total_redactions);
        // 4. JWTs (`eyJ... . eyJ... . ...`)
        current = redact_jwts(&current, &mut total_redactions);
        // 5. Known API key prefixes (`sk-`, `ghp_`, `gho_`, `xoxb-`, `xoxp-`, `AKIA`)
        current = redact_prefixed_secrets(&current, &mut total_redactions);
        // 6. Query/kv secret parameters (`access_token=`, `session_token=`, `refresh_token=`, `api_key=`)
        current = redact_kv_secrets(&current, &mut total_redactions);
        out_lines.push(current);
    }

    (out_lines.join("\n"), total_redactions)
}

/// Recursively redact sensitive string values and sensitive JSON keys inside a
/// structured [`serde_json::Value`], returning total redaction count.
pub fn redact_json_value(value: &mut Value) -> usize {
    match value {
        Value::String(s) => {
            let (clean, count) = redact_sensitive_output(s);
            if count > 0 {
                *s = clean;
            }
            count
        }
        Value::Array(items) => items.iter_mut().map(redact_json_value).sum(),
        Value::Object(map) => {
            let mut count = 0;
            for (k, v) in map.iter_mut() {
                let lower = k.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "cookie"
                        | "cookies"
                        | "set-cookie"
                        | "set_cookie"
                        | "authorization"
                        | "proxy_authorization"
                        | "access_token"
                        | "refresh_token"
                        | "session_token"
                        | "session_id"
                        | "api_key"
                        | "apikey"
                ) {
                    if !matches!(v, Value::Null) {
                        *v = Value::String("[REDACTED]".into());
                        count += 1;
                    }
                } else {
                    count += redact_json_value(v);
                }
            }
            count
        }
        _ => 0,
    }
}

fn redact_inline_header(input: &str, needle: &str, count: &mut usize) -> String {
    let lower_needle = needle.to_ascii_lowercase();
    let needle_len = needle.len();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    while cursor < input.len() {
        let rest_lower = input[cursor..].to_ascii_lowercase();
        let Some(rel_pos) = rest_lower.find(&lower_needle) else {
            out.push_str(&input[cursor..]);
            break;
        };
        let match_end = cursor + rel_pos + needle_len;
        out.push_str(&input[cursor..match_end]);

        let after = &input[match_end..];
        let leading_ws = after
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        let val_slice = &after[leading_ws..];
        if val_slice.starts_with("[REDACTED]") {
            out.push_str(&after[..leading_ws + "[REDACTED]".len()]);
            cursor = match_end + leading_ws + "[REDACTED]".len();
            continue;
        }
        // Consume ONLY the credential value up to a structural delimiter so
        // single-line JSON (e.g. `{"note":"Authorization: Bearer x","ok":true}`)
        // remains syntactically valid and trailing fields are never truncated.
        let val_len = val_slice
            .bytes()
            .take_while(|b| !matches!(b, b'"' | b'\'' | b',' | b'}' | b']' | b'\n' | b'\r'))
            .count();
        if val_len > 0 {
            out.push_str(" [REDACTED]");
            *count += 1;
            cursor = match_end + leading_ws + val_len;
        } else {
            cursor = match_end;
        }
    }
    out
}

fn redact_bearer_tokens(input: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 7 <= bytes.len() && input[i..i + 7].eq_ignore_ascii_case("bearer ") {
            let tok_start = i + 7;
            let rest = &input[tok_start..];
            if rest.starts_with("[REDACTED]") {
                out.push_str(&input[i..tok_start]);
                i = tok_start;
                continue;
            }
            let tok_len = rest
                .bytes()
                .take_while(|b| {
                    !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b';' | b'}')
                })
                .count();
            if tok_len >= 6 {
                out.push_str(&input[i..tok_start]);
                out.push_str("[REDACTED]");
                *count += 1;
                i = tok_start + tok_len;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_jwts(input: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i..].starts_with("eyJ") {
            let rest = &input[i..];
            let tok_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                .count();
            let candidate = &rest[..tok_len];
            let segments: Vec<&str> = candidate.split('.').collect();
            if segments.len() == 3 && segments.iter().all(|s| s.len() >= 8) {
                out.push_str("[REDACTED_JWT]");
                *count += 1;
                i += tok_len;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_prefixed_secrets(input: &str, count: &mut usize) -> String {
    const PREFIXES: &[(&str, usize)] = &[
        ("sk-", 16),
        ("ghp_", 16),
        ("gho_", 16),
        ("xoxb-", 12),
        ("xoxp-", 12),
        ("AKIA", 16),
    ];
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let mut matched = false;
        for &(prefix, min_total) in PREFIXES {
            if input[i..].starts_with(prefix) {
                let rest = &input[i..];
                let tok_len = rest
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    .count();
                if tok_len >= min_total {
                    out.push_str("[REDACTED_KEY]");
                    *count += 1;
                    i += tok_len;
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_kv_secrets(input: &str, count: &mut usize) -> String {
    const KEYS: &[&str] = &[
        "access_token=",
        "refresh_token=",
        "session_token=",
        "session_id=",
        "api_key=",
    ];
    let mut current = input.to_string();
    for &key in KEYS {
        let mut out = String::with_capacity(current.len());
        let lower = current.to_ascii_lowercase();
        let mut i = 0;
        while i < current.len() {
            if lower[i..].starts_with(key) {
                let val_start = i + key.len();
                let rest = &current[val_start..];
                if rest.starts_with("[REDACTED]") {
                    out.push_str(&current[i..val_start]);
                    i = val_start;
                    continue;
                }
                let val_len = rest
                    .bytes()
                    .take_while(|b| {
                        !b.is_ascii_whitespace()
                            && !matches!(b, b'&' | b';' | b'"' | b'\'' | b',' | b'}')
                    })
                    .count();
                if val_len > 0 {
                    out.push_str(&current[i..val_start]);
                    out.push_str("[REDACTED]");
                    *count += 1;
                    i = val_start + val_len;
                    continue;
                }
            }
            let ch = current[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        current = out;
    }
    current
}

/// Live `SurfaceExecutor` implementing the Universal Controlled Agent Surface
/// (`op = "operate"`).
pub struct ControlledAgentExecutor {
    state_dir: PathBuf,
    profiles: RwLock<BTreeMap<String, ControlledAgentProfile>>,
    probe_ctx: ProbeContext,
    dns_resolver: Arc<dyn DnsResolver>,
    forbidden_control_ports: RwLock<BTreeSet<u16>>,
    egress_audit_sink: Option<Arc<dyn EgressAuditSink>>,
    approval_gate: Option<Arc<HumanApprovalGate>>,
}

impl ControlledAgentExecutor {
    pub fn new(
        state_dir: PathBuf,
        config: ControlledAgentsConfig,
        probe_ctx: ProbeContext,
        forbidden_control_ports: BTreeSet<u16>,
        egress_audit_sink: Option<Arc<dyn EgressAuditSink>>,
        approval_gate: Option<Arc<HumanApprovalGate>>,
    ) -> L0Result<Self> {
        let mut map = BTreeMap::new();
        for profile in config.profiles {
            validate_controlled_agent_profile(&profile, Some(&state_dir))?;
            map.insert(profile.id.clone(), profile);
        }
        Ok(Self {
            state_dir,
            profiles: RwLock::new(map),
            probe_ctx,
            dns_resolver: Arc::new(SystemDnsResolver),
            forbidden_control_ports: RwLock::new(forbidden_control_ports),
            egress_audit_sink,
            approval_gate,
        })
    }

    pub fn with_dns_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.dns_resolver = resolver;
        self
    }

    pub fn add_forbidden_control_port(&self, port: u16) {
        self.forbidden_control_ports
            .write()
            .expect("control ports lock")
            .insert(port);
    }

    pub fn reload_profiles(&self, config: ControlledAgentsConfig) -> L0Result<()> {
        let mut map = BTreeMap::new();
        for profile in config.profiles {
            validate_controlled_agent_profile(&profile, Some(&self.state_dir))?;
            map.insert(profile.id.clone(), profile);
        }
        *self.profiles.write().expect("controlled profiles lock") = map;
        Ok(())
    }

    pub fn list_profiles(&self) -> Vec<ControlledAgentProfile> {
        self.profiles
            .read()
            .expect("controlled profiles lock")
            .values()
            .cloned()
            .collect()
    }

    /// Execute one controlled operation under the full 4-guardrail pipeline.
    pub async fn execute_operate(
        &self,
        profile_id: &str,
        intent: &str,
        output_schema: Option<&Value>,
        request: Option<&SurfaceExecutionRequest<'_>>,
    ) -> Result<Value, ErrorCode> {
        if intent.trim().is_empty() || intent.contains('\0') || intent.len() > MAX_INTENT_BYTES {
            return Err(ErrorCode::PolicyDenied);
        }
        let profile = self
            .profiles
            .read()
            .map_err(|_| ErrorCode::PolicyDenied)?
            .get(profile_id)
            .cloned()
            .ok_or(ErrorCode::PolicyDenied)?;

        // Guardrail 3: Human Approval Gate (enforced for friend/guest or when
        // profile.require_approval is enabled).
        let caller_circle = request
            .and_then(|r| r.caller.as_ref())
            .map(|c| load_peer_metadata(&self.state_dir, c.org_id).circle)
            .unwrap_or(TrustCircle::SelfDevice);
        let needs_approval = profile.require_approval
            || matches!(caller_circle, TrustCircle::Friend | TrustCircle::Guest);
        if needs_approval {
            let Some(ref gate) = self.approval_gate else {
                return Err(ErrorCode::ApprovalRequired);
            };
            let mut params = BTreeMap::new();
            params.insert("profile_id".into(), Value::String(profile.id.clone()));
            params.insert("intent".into(), Value::String(intent.to_string()));
            params.insert(
                "allowed_domains".into(),
                serde_json::to_value(&profile.allowed_domains).unwrap_or(Value::Array(vec![])),
            );
            params.insert(
                "caller_circle".into(),
                Value::String(caller_circle.as_str().into()),
            );
            let synthetic_job = crate::surfaces::compute::ComputeJobSpec {
                id: profile.id.clone(),
                executable: PathBuf::from(&profile.agent_id),
                args_template: Vec::new(),
                workdir: profile.workdir.clone(),
                device: crate::surfaces::compute::ComputeDevice::Cpu,
                device_label: Some(format!("controlled_agent:{}", profile.agent_id)),
                approval_policy: crate::surfaces::compute::ComputeApprovalPolicy::RequireApproval,
                params: Vec::new(),
                env: BTreeMap::new(),
                timeout_ms: profile.timeout_ms,
                max_output_bytes: profile.max_output_bytes,
                description: profile.description.clone(),
            };
            gate.authorize_job(request, &synthetic_job, &params).await?;
        }

        // Guardrail 1: Spin up deterministic Local Controlled Egress Policy Proxy.
        let forbidden_ports = self
            .forbidden_control_ports
            .read()
            .map_err(|_| ErrorCode::PolicyDenied)?
            .clone();
        let egress_policy = EgressPolicy::strict_allowlist(
            profile.id.clone(),
            profile.allowed_domains.clone(),
            forbidden_ports,
        );
        let proxy = LocalEgressProxy::start(
            egress_policy,
            Arc::clone(&self.dns_resolver),
            self.egress_audit_sink.clone(),
        )
        .await
        .map_err(|_| ErrorCode::PolicyDenied)?;

        // Guardrail 2: Resolve agent executable & execute directly without shell,
        // scrubbing A2A_* and host secrets while injecting proxy env vars.
        let agent_cfg = load_agent_surface_config(&self.state_dir)
            .ok()
            .flatten()
            .unwrap_or_default();
        let registry = LocalAgentRegistry::from_config(&agent_cfg, self.probe_ctx.clone())
            .map_err(|_| ErrorCode::PolicyDenied)?;
        let custom_spec = agent_cfg
            .custom_agents
            .iter()
            .find(|c| c.id == profile.agent_id)
            .cloned();
        let binary_name = custom_spec
            .as_ref()
            .map(|c| c.command.as_str())
            .unwrap_or(profile.agent_id.as_str());
        if registry.get(&profile.agent_id).is_none() {
            return Err(ErrorCode::PolicyDenied);
        }
        let exe =
            resolve_executable(binary_name, &self.probe_ctx).ok_or(ErrorCode::PolicyDenied)?;
        let target = resolve_direct_execution_target(&exe, &self.probe_ctx)
            .map_err(|_| ErrorCode::PolicyDenied)?;

        let mut args = target.prefix_args;
        let mut stdin_payload: Option<Vec<u8>> = None;
        let composed_prompt = match output_schema {
            Some(schema) => format!("{intent}\n\nRequired JSON output schema:\n{schema}"),
            None => intent.to_string(),
        };
        if let Some(spec) = custom_spec {
            args.extend(spec.args);
            match spec.prompt_mode {
                crate::surfaces::agents::CustomPromptMode::Arg => {
                    if composed_prompt.starts_with('-') {
                        args.push("--".into());
                    }
                    args.push(composed_prompt);
                }
                crate::surfaces::agents::CustomPromptMode::Flag { flag } => {
                    args.push(flag);
                    args.push(if composed_prompt.starts_with('-') {
                        format!(" {composed_prompt}")
                    } else {
                        composed_prompt
                    });
                }
                crate::surfaces::agents::CustomPromptMode::Stdin => {
                    stdin_payload = Some(composed_prompt.into_bytes());
                }
            }
        } else {
            match profile.agent_id.as_str() {
                "codex" => {
                    args.push("exec".into());
                    args.push("--skip-git-repo-check".into());
                    if composed_prompt.starts_with('-') {
                        args.push("--".into());
                    }
                    args.push(composed_prompt);
                }
                "opencode" => {
                    args.push("run".into());
                    if composed_prompt.starts_with('-') {
                        args.push("--".into());
                    }
                    args.push(composed_prompt);
                }
                _ => {
                    args.push("-p".into());
                    args.push(if composed_prompt.starts_with('-') {
                        format!(" {composed_prompt}")
                    } else {
                        composed_prompt
                    });
                }
            }
        }

        let proxy_envs = proxy.proxy_env_vars();
        let isolated_profile_dir = profile.isolated_profile_dir.clone();
        let workdir = profile.workdir.clone();
        let timeout = Duration::from_millis(profile.timeout_ms);
        let max_output_bytes = profile.max_output_bytes;

        let started = Instant::now();
        let raw_stdout = tokio::task::spawn_blocking(move || {
            run_controlled_subprocess(
                &target.program,
                &args,
                &workdir,
                isolated_profile_dir.as_deref(),
                &proxy_envs,
                stdin_payload.as_deref(),
                timeout,
                max_output_bytes,
            )
        })
        .await
        .map_err(|_| ErrorCode::PolicyDenied)??;
        let duration_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;

        let blocked_attempts = proxy.blocked_count();
        let allowed_attempts = proxy.allowed_count();
        proxy.shutdown();

        // Guardrail 4: Deterministic Output Credential Redaction (text + JSON).
        let (redacted_text, mut redaction_count) = redact_sensitive_output(&raw_stdout);
        let structured_output = match serde_json::from_str::<Value>(redacted_text.trim()) {
            Ok(mut parsed) => {
                redaction_count += redact_json_value(&mut parsed);
                Some(parsed)
            }
            Err(_) => None,
        };

        Ok(json!({
            "operation": "operate",
            "profile_id": profile.id,
            "agent": profile.agent_id,
            "output": redacted_text,
            "structured": structured_output,
            "redaction_count": redaction_count,
            "duration_ms": duration_ms,
            "egress_proxy": {
                "enforced": true,
                "allowed_domains": profile.allowed_domains,
                "allowed_attempts": allowed_attempts,
                "blocked_attempts": blocked_attempts,
            },
            "sandbox": {
                "isolated_profile": profile.isolated_profile_dir.is_some(),
                "a2a_env_scrubbed": true,
                "host_secrets_scrubbed": true,
                "direct_exec": true,
            }
        }))
    }
}

#[allow(clippy::too_many_arguments)]
fn run_controlled_subprocess(
    program: &Path,
    args: &[String],
    workdir: &Path,
    isolated_profile_dir: Option<&Path>,
    proxy_envs: &[(String, String)],
    stdin_payload: Option<&[u8]>,
    timeout: Duration,
    max_output_bytes: u64,
) -> Result<String, ErrorCode> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(workdir)
        .stdin(if stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Scrub A2A_* and common host credential environment variables.
    let scrubbed_prefixes = [
        "A2A_",
        "AWS_SECRET",
        "AWS_SESSION",
        "GITHUB_TOKEN",
        "GH_TOKEN",
    ];
    for (key, _) in std::env::vars_os() {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if scrubbed_prefixes.iter().any(|p| upper.starts_with(p))
            || matches!(
                upper.as_str(),
                "HTTP_PROXY"
                    | "HTTPS_PROXY"
                    | "ALL_PROXY"
                    | "NO_PROXY"
                    | "NPM_TOKEN"
                    | "DOCKER_AUTH_CONFIG"
            )
        {
            cmd.env_remove(&key);
        }
    }

    // Force-inject deterministic local egress proxy env vars.
    for (k, v) in proxy_envs {
        cmd.env(k, v);
    }
    if let Some(dir) = isolated_profile_dir {
        cmd.env("A2A_ISOLATED_PROFILE_DIR", dir);
    }

    let mut child = cmd.spawn().map_err(|_| ErrorCode::PolicyDenied)?;
    if let Some(input) = stdin_payload {
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(input);
        }
    }

    let mut stdout = child.stdout.take().ok_or(ErrorCode::PolicyDenied)?;
    let (tx, rx) = mpsc::channel();
    let max_bytes = max_output_bytes as usize;
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len().saturating_add(n) > max_bytes {
                        let _ = tx.send(Err(ErrorCode::EnvPayloadTooLarge));
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(_) => {
                    let _ = tx.send(Err(ErrorCode::PolicyDenied));
                    return;
                }
            }
        }
        let _ = tx.send(Ok(buf));
    });

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let bytes = rx
                    .recv_timeout(Duration::from_millis(500))
                    .map_err(|_| ErrorCode::PolicyDenied)??;
                if !status.success() {
                    return Err(ErrorCode::PolicyDenied);
                }
                return Ok(String::from_utf8_lossy(&bytes).into_owned());
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(ErrorCode::EnvDeadlineExceeded);
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ErrorCode::PolicyDenied);
            }
        }
    }
}

#[async_trait]
impl SurfaceExecutor for ControlledAgentExecutor {
    fn kind(&self) -> SurfaceKind {
        SurfaceKind::ControlledAgent
    }

    fn supports_request(&self, parameters: &Value) -> bool {
        parameters.get("op").and_then(Value::as_str) == Some("operate")
    }

    async fn execute_surface(
        &self,
        request: &SurfaceExecutionRequest<'_>,
    ) -> Result<Value, ErrorCode> {
        let obj = request
            .parameters
            .as_object()
            .ok_or(ErrorCode::PolicyDenied)?;
        for key in obj.keys() {
            if !matches!(
                key.as_str(),
                "op" | "profile_id" | "intent" | "output_schema"
            ) {
                return Err(ErrorCode::PolicyDenied);
            }
        }
        let profile_id = obj
            .get("profile_id")
            .and_then(Value::as_str)
            .ok_or(ErrorCode::PolicyDenied)?;
        let intent = obj
            .get("intent")
            .and_then(Value::as_str)
            .ok_or(ErrorCode::PolicyDenied)?;
        let output_schema = obj.get("output_schema").filter(|v| !v.is_null());
        self.execute_operate(profile_id, intent, output_schema, Some(request))
            .await
    }
}
