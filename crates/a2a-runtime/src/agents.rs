//! Pluggable local CLI agent discovery, manual selection, and sandboxed
//! non-interactive execution (`Agent Surface`).
//!
//! Built around the BYOS ("bring your own subscription") model: users discover
//! CLI agents already installed on their host (`codex`, `agy`, `gemini`,
//! `opencode`, `claude`, or allowlisted `custom` commands), manually select
//! which ones may be exposed, and bind them to a controlled working directory.
//! Remote callers can only request an allowlisted agent ID and prompt; they can
//! never supply executable paths, working directories, or extra CLI flags.

use crate::l0::{restrict_dir, validate_identifier, write_atomic_file, L0Error, L0Result};
use a2a_protocol::ErrorCode;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

pub const AGENT_SURFACE_CONFIG_FILE: &str = "agent-surface.json";
pub const AGENT_SURFACE_VERSION: &str = "a2a-agent-surface/v1";
pub const DEFAULT_AGENT_TIMEOUT_MS: u64 = 60_000;
pub const MAX_AGENT_TIMEOUT_MS: u64 = 600_000;
pub const DEFAULT_AGENT_MAX_OUTPUT_BYTES: u64 = 64 * 1024;
pub const MAX_AGENT_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_AGENT_PROMPT_BYTES: usize = 64 * 1024;
const PROBE_VERSION_TIMEOUT: Duration = Duration::from_millis(1500);
const PROBE_VERSION_MAX_BYTES: usize = 4096;
const MAX_STDERR_BYTES: usize = 16 * 1024;

pub const BUILTIN_AGENT_IDS: &[&str] = &["codex", "agy", "gemini", "opencode", "claude"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentAdapterKind {
    Builtin,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentReadiness {
    Ready,
    InstalledUnverified,
    Missing,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CustomPromptMode {
    Arg,
    Flag { flag: String },
    Stdin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomAgentSpec {
    pub id: String,
    pub command: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    pub prompt_mode: CustomPromptMode,
    #[serde(default = "default_version_args")]
    pub version_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

fn default_version_args() -> Vec<String> {
    vec!["--version".to_string()]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSurfaceConfig {
    pub version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selected_agents: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_workdir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_agents: Vec<CustomAgentSpec>,
}

impl Default for AgentSurfaceConfig {
    fn default() -> Self {
        Self {
            version: AGENT_SURFACE_VERSION.into(),
            selected_agents: Vec::new(),
            default_agent: None,
            allowed_workdir: None,
            custom_agents: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentProbeResult {
    pub id: String,
    pub display_name: String,
    pub kind: AgentAdapterKind,
    pub installed: bool,
    pub readiness: AgentReadiness,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub selected: bool,
    pub default: bool,
}

#[derive(Debug, Clone)]
pub struct ProbeContext {
    pub path_env: Option<OsString>,
    pub extra_dirs: Vec<PathBuf>,
    pub home_dir: Option<PathBuf>,
    pub appdata_dir: Option<PathBuf>,
    pub local_appdata_dir: Option<PathBuf>,
    pub run_version_check: bool,
    pub version_timeout: Duration,
}

impl ProbeContext {
    pub fn from_env() -> Self {
        let extra_dirs = std::env::var_os("A2A_AGENT_SEARCH_PATH")
            .map(|value| std::env::split_paths(&value).collect())
            .unwrap_or_default();
        let home_dir = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        Self {
            path_env: std::env::var_os("PATH"),
            extra_dirs,
            home_dir,
            appdata_dir: std::env::var_os("APPDATA").map(PathBuf::from),
            local_appdata_dir: std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
            run_version_check: true,
            version_timeout: PROBE_VERSION_TIMEOUT,
        }
    }

    /// Collect candidate binary directories (`PATH`, explicit extra dirs, and
    /// common Unix/macOS/Windows installation locations) without duplicates.
    pub fn search_dirs_for_platform(&self, windows_layout: bool) -> Vec<PathBuf> {
        collect_search_dirs(
            self.path_env.as_deref(),
            &self.extra_dirs,
            self.home_dir.as_deref(),
            self.appdata_dir.as_deref(),
            self.local_appdata_dir.as_deref(),
            windows_layout,
        )
    }

    pub fn search_dirs(&self) -> Vec<PathBuf> {
        self.search_dirs_for_platform(cfg!(windows))
    }
}

pub fn collect_search_dirs(
    path_env: Option<&std::ffi::OsStr>,
    extra_dirs: &[PathBuf],
    home_dir: Option<&Path>,
    appdata_dir: Option<&Path>,
    local_appdata_dir: Option<&Path>,
    windows_layout: bool,
) -> Vec<PathBuf> {
    let mut seen = BTreeSet::new();
    let mut dirs = Vec::new();
    let mut push_dir = |dir: PathBuf| {
        if !dir.as_os_str().is_empty() && seen.insert(dir.clone()) {
            dirs.push(dir);
        }
    };

    for dir in extra_dirs {
        push_dir(dir.clone());
    }
    if let Some(raw_path) = path_env {
        for dir in std::env::split_paths(raw_path) {
            push_dir(dir);
        }
    }
    if let Some(home) = home_dir {
        push_dir(home.join(".local").join("bin"));
        push_dir(home.join(".opencode").join("bin"));
        push_dir(home.join(".npm-global").join("bin"));
        push_dir(home.join(".cargo").join("bin"));
        push_dir(home.join(".bun").join("bin"));
        push_dir(home.join(".volta").join("bin"));
    }
    if windows_layout {
        if let Some(appdata) = appdata_dir {
            push_dir(appdata.join("npm"));
        }
        if let Some(local_appdata) = local_appdata_dir {
            push_dir(local_appdata.join("pnpm"));
            push_dir(local_appdata.join("Microsoft").join("WinGet").join("Links"));
            push_dir(local_appdata.join("Programs"));
        }
    } else {
        push_dir(PathBuf::from("/opt/homebrew/bin"));
        push_dir(PathBuf::from("/usr/local/bin"));
        push_dir(PathBuf::from("/usr/bin"));
    }
    dirs
}

#[derive(Debug, Clone)]
pub struct AgentInvokeRequest {
    pub prompt: String,
    pub workdir: PathBuf,
    pub timeout: Duration,
    pub max_output_bytes: u64,
    pub scrubbed_env_vars: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInvokeResponse {
    pub agent_id: String,
    pub answer: String,
    pub truncated: bool,
    pub duration_ms: u64,
}

#[derive(Debug)]
pub enum AgentSurfaceError {
    InvalidRequest(String),
    UnknownAgent(String),
    AgentNotAllowed(String),
    AgentNotInstalled(String),
    InvalidWorkdir(String),
    OutputTooLarge,
    Timeout,
    AdapterFailed(String),
    Io(std::io::Error),
}

impl std::fmt::Display for AgentSurfaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRequest(msg) => write!(f, "invalid agent request: {msg}"),
            Self::UnknownAgent(id) => write!(f, "unknown local agent `{id}`"),
            Self::AgentNotAllowed(id) => write!(f, "local agent `{id}` is not allowlisted"),
            Self::AgentNotInstalled(id) => write!(f, "local agent `{id}` is not installed"),
            Self::InvalidWorkdir(msg) => write!(f, "invalid agent workdir: {msg}"),
            Self::OutputTooLarge => write!(f, "local agent output exceeds byte limit"),
            Self::Timeout => write!(f, "local agent execution timed out"),
            Self::AdapterFailed(msg) => write!(f, "local agent failed: {msg}"),
            Self::Io(error) => write!(f, "local agent io error: {error}"),
        }
    }
}

impl std::error::Error for AgentSurfaceError {}

impl From<std::io::Error> for AgentSurfaceError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl AgentSurfaceError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::OutputTooLarge => ErrorCode::EnvPayloadTooLarge,
            Self::Timeout => ErrorCode::EnvDeadlineExceeded,
            Self::InvalidRequest(_)
            | Self::UnknownAgent(_)
            | Self::AgentNotAllowed(_)
            | Self::AgentNotInstalled(_)
            | Self::InvalidWorkdir(_)
            | Self::AdapterFailed(_)
            | Self::Io(_) => ErrorCode::PolicyDenied,
        }
    }
}

#[async_trait]
pub trait LocalAgentAdapter: Send + Sync {
    fn id(&self) -> &str;
    fn display_name(&self) -> &str;
    fn kind(&self) -> AgentAdapterKind;
    fn probe(&self, ctx: &ProbeContext) -> AgentProbeResult;
    async fn invoke(
        &self,
        req: &AgentInvokeRequest,
    ) -> Result<AgentInvokeResponse, AgentSurfaceError>;
}

#[derive(Debug, Clone)]
enum InvocationStyle {
    /// Append positional arguments then prompt (inserting `--` if prompt starts with `-`).
    Positional {
        prefix_args: &'static [&'static str],
    },
    /// Pass `<flag> <prompt>` (prefixing a leading space if prompt starts with `-` so CLI flag parsers cannot misread it).
    Flag {
        prefix_args: &'static [&'static str],
        flag: &'static str,
    },
}

#[derive(Debug, Clone)]
struct BuiltinCliSpec {
    id: &'static str,
    display_name: &'static str,
    binary: &'static str,
    style: InvocationStyle,
    detail: &'static str,
}

const BUILTIN_SPECS: &[BuiltinCliSpec] = &[
    BuiltinCliSpec {
        id: "codex",
        display_name: "OpenAI Codex CLI",
        binary: "codex",
        style: InvocationStyle::Positional {
            prefix_args: &["exec", "--skip-git-repo-check"],
        },
        detail: "BYOS local OpenAI Codex CLI (`codex exec`)",
    },
    BuiltinCliSpec {
        id: "agy",
        display_name: "Antigravity CLI",
        binary: "agy",
        style: InvocationStyle::Flag {
            prefix_args: &[],
            flag: "-p",
        },
        detail: "BYOS local Antigravity CLI (`agy -p`)",
    },
    BuiltinCliSpec {
        id: "gemini",
        display_name: "Gemini CLI",
        binary: "gemini",
        style: InvocationStyle::Flag {
            prefix_args: &[],
            flag: "-p",
        },
        detail: "BYOS local Gemini CLI (`gemini -p`)",
    },
    BuiltinCliSpec {
        id: "opencode",
        display_name: "OpenCode CLI",
        binary: "opencode",
        style: InvocationStyle::Positional {
            prefix_args: &["run"],
        },
        detail: "BYOS local OpenCode CLI (`opencode run`)",
    },
    BuiltinCliSpec {
        id: "claude",
        display_name: "Claude Code CLI (external optional)",
        binary: "claude",
        style: InvocationStyle::Flag {
            prefix_args: &[],
            flag: "-p",
        },
        detail: "Optional external CLI adapter declaration (zero vendor SDK)",
    },
];

struct BuiltinCliAdapter {
    spec: &'static BuiltinCliSpec,
    probe_ctx: ProbeContext,
}

#[async_trait]
impl LocalAgentAdapter for BuiltinCliAdapter {
    fn id(&self) -> &str {
        self.spec.id
    }

    fn display_name(&self) -> &str {
        self.spec.display_name
    }

    fn kind(&self) -> AgentAdapterKind {
        AgentAdapterKind::Builtin
    }

    fn probe(&self, ctx: &ProbeContext) -> AgentProbeResult {
        probe_command(
            self.spec.id,
            self.spec.display_name,
            AgentAdapterKind::Builtin,
            self.spec.binary,
            &["--version".to_string()],
            Some(self.spec.detail.to_string()),
            ctx,
        )
    }

    async fn invoke(
        &self,
        req: &AgentInvokeRequest,
    ) -> Result<AgentInvokeResponse, AgentSurfaceError> {
        let exe = resolve_executable(self.spec.binary, &self.probe_ctx)
            .ok_or_else(|| AgentSurfaceError::AgentNotInstalled(self.spec.id.into()))?;
        let mut args = Vec::new();
        match &self.spec.style {
            InvocationStyle::Positional { prefix_args } => {
                args.extend(prefix_args.iter().map(|s| (*s).to_string()));
                if req.prompt.starts_with('-') {
                    args.push("--".to_string());
                }
                args.push(req.prompt.clone());
            }
            InvocationStyle::Flag { prefix_args, flag } => {
                args.extend(prefix_args.iter().map(|s| (*s).to_string()));
                args.push((*flag).to_string());
                args.push(guard_flag_prompt(&req.prompt));
            }
        }
        run_agent_async(self.spec.id, exe, args, None, req).await
    }
}

struct CustomCliAdapter {
    spec: CustomAgentSpec,
    probe_ctx: ProbeContext,
}

#[async_trait]
impl LocalAgentAdapter for CustomCliAdapter {
    fn id(&self) -> &str {
        &self.spec.id
    }

    fn display_name(&self) -> &str {
        self.spec
            .description
            .as_deref()
            .unwrap_or(self.spec.id.as_str())
    }

    fn kind(&self) -> AgentAdapterKind {
        AgentAdapterKind::Custom
    }

    fn probe(&self, ctx: &ProbeContext) -> AgentProbeResult {
        probe_command(
            &self.spec.id,
            self.display_name(),
            AgentAdapterKind::Custom,
            &self.spec.command,
            &self.spec.version_args,
            Some(format!(
                "Custom allowlisted adapter (`{}`)",
                self.spec.command
            )),
            ctx,
        )
    }

    async fn invoke(
        &self,
        req: &AgentInvokeRequest,
    ) -> Result<AgentInvokeResponse, AgentSurfaceError> {
        let exe = resolve_executable(&self.spec.command, &self.probe_ctx)
            .ok_or_else(|| AgentSurfaceError::AgentNotInstalled(self.spec.id.clone()))?;
        let mut args = self.spec.args.clone();
        let mut stdin_bytes = None;
        match &self.spec.prompt_mode {
            CustomPromptMode::Arg => {
                if req.prompt.starts_with('-') {
                    args.push("--".to_string());
                }
                args.push(req.prompt.clone());
            }
            CustomPromptMode::Flag { flag } => {
                args.push(flag.clone());
                args.push(guard_flag_prompt(&req.prompt));
            }
            CustomPromptMode::Stdin => {
                stdin_bytes = Some(req.prompt.as_bytes().to_vec());
            }
        }
        run_agent_async(&self.spec.id, exe, args, stdin_bytes, req).await
    }
}

fn guard_flag_prompt(prompt: &str) -> String {
    if prompt.starts_with('-') {
        format!(" {prompt}")
    } else {
        prompt.to_string()
    }
}

pub struct LocalAgentRegistry {
    adapters: Vec<Arc<dyn LocalAgentAdapter>>,
}

impl LocalAgentRegistry {
    pub fn with_builtins(ctx: ProbeContext) -> Self {
        let adapters: Vec<Arc<dyn LocalAgentAdapter>> = BUILTIN_SPECS
            .iter()
            .map(|spec| {
                Arc::new(BuiltinCliAdapter {
                    spec,
                    probe_ctx: ctx.clone(),
                }) as Arc<dyn LocalAgentAdapter>
            })
            .collect();
        Self { adapters }
    }

    pub fn from_config(config: &AgentSurfaceConfig, ctx: ProbeContext) -> L0Result<Self> {
        validate_agent_surface_config(config)?;
        let mut registry = Self::with_builtins(ctx.clone());
        for custom in &config.custom_agents {
            registry.adapters.push(Arc::new(CustomCliAdapter {
                spec: custom.clone(),
                probe_ctx: ctx.clone(),
            }));
        }
        Ok(registry)
    }

    pub fn get(&self, id: &str) -> Option<Arc<dyn LocalAgentAdapter>> {
        self.adapters
            .iter()
            .find(|adapter| adapter.id() == id)
            .cloned()
    }

    pub fn known_ids(&self) -> Vec<String> {
        self.adapters
            .iter()
            .map(|adapter| adapter.id().to_string())
            .collect()
    }

    pub fn discover(
        &self,
        ctx: &ProbeContext,
        config: Option<&AgentSurfaceConfig>,
    ) -> Vec<AgentProbeResult> {
        let selected: BTreeSet<&str> = config
            .map(|cfg| cfg.selected_agents.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let default_id = config.and_then(|cfg| cfg.default_agent.as_deref());
        let mut results: Vec<AgentProbeResult> = self
            .adapters
            .iter()
            .map(|adapter| {
                let mut probed = adapter.probe(ctx);
                probed.selected = selected.contains(probed.id.as_str());
                probed.default = default_id == Some(probed.id.as_str());
                probed
            })
            .collect();

        // Always advertise the `custom` slot during discovery if the user has not
        // yet registered a custom entry with id `"custom"`.
        if !results.iter().any(|item| item.id == "custom") {
            results.push(AgentProbeResult {
                id: "custom".into(),
                display_name: "Custom Local CLI Adapter".into(),
                kind: AgentAdapterKind::Custom,
                installed: false,
                readiness: AgentReadiness::Missing,
                executable: None,
                version: None,
                detail: Some(
                    "Register any local CLI (Qoder, Grok, Ollama, etc.) via `a2a-node agents custom add`".into(),
                ),
                selected: false,
                default: false,
            });
        }
        results
    }
}

#[derive(Clone)]
pub struct AgentSurfaceRuntime {
    allowed: BTreeMap<String, Arc<dyn LocalAgentAdapter>>,
    default_agent: String,
    workdir: PathBuf,
    timeout: Duration,
    max_output_bytes: u64,
    scrubbed_env_vars: Vec<String>,
}

impl AgentSurfaceRuntime {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        registry: &LocalAgentRegistry,
        agent_ids: &[String],
        default_agent: Option<&str>,
        workdir: &Path,
        state_dir: Option<&Path>,
        timeout: Duration,
        max_output_bytes: u64,
        scrubbed_env_vars: Vec<String>,
        probe_ctx: &ProbeContext,
    ) -> Result<Self, AgentSurfaceError> {
        if agent_ids.is_empty() {
            return Err(AgentSurfaceError::InvalidRequest(
                "at least one local agent ID must be enabled".into(),
            ));
        }
        if timeout.is_zero() || timeout > Duration::from_millis(MAX_AGENT_TIMEOUT_MS) {
            return Err(AgentSurfaceError::InvalidRequest(format!(
                "agent timeout must be between 1ms and {MAX_AGENT_TIMEOUT_MS}ms"
            )));
        }
        if max_output_bytes == 0 || max_output_bytes > MAX_AGENT_OUTPUT_BYTES {
            return Err(AgentSurfaceError::InvalidRequest(format!(
                "agent max_output_bytes must be between 1 and {MAX_AGENT_OUTPUT_BYTES}"
            )));
        }
        let canonical_workdir = fs::canonicalize(workdir).map_err(|_| {
            AgentSurfaceError::InvalidWorkdir(format!(
                "workdir `{}` does not exist",
                workdir.display()
            ))
        })?;
        let meta = fs::metadata(&canonical_workdir).map_err(|_| {
            AgentSurfaceError::InvalidWorkdir(format!(
                "cannot stat workdir `{}`",
                workdir.display()
            ))
        })?;
        if !meta.is_dir() {
            return Err(AgentSurfaceError::InvalidWorkdir(format!(
                "`{}` is not a directory",
                workdir.display()
            )));
        }
        if let Some(state_dir) = state_dir {
            if let Ok(canonical_state) = fs::canonicalize(state_dir) {
                if canonical_workdir == canonical_state
                    || canonical_workdir.starts_with(&canonical_state)
                {
                    return Err(AgentSurfaceError::InvalidWorkdir(
                        "agent workdir must not be inside or equal to A2A state_dir".into(),
                    ));
                }
            }
        }

        let mut allowed = BTreeMap::new();
        for id in agent_ids {
            let adapter = registry
                .get(id)
                .ok_or_else(|| AgentSurfaceError::UnknownAgent(id.clone()))?;
            let probed = adapter.probe(probe_ctx);
            if !probed.installed {
                return Err(AgentSurfaceError::AgentNotInstalled(id.clone()));
            }
            allowed.insert(id.clone(), adapter);
        }

        let resolved_default = match default_agent {
            Some(id) if allowed.contains_key(id) => id.to_string(),
            Some(id) => return Err(AgentSurfaceError::AgentNotAllowed(id.to_string())),
            None => agent_ids[0].clone(),
        };

        Ok(Self {
            allowed,
            default_agent: resolved_default,
            workdir: canonical_workdir,
            timeout,
            max_output_bytes,
            scrubbed_env_vars,
        })
    }

    pub fn allowed_agents(&self) -> Vec<&str> {
        self.allowed.keys().map(String::as_str).collect()
    }

    pub fn default_agent(&self) -> &str {
        &self.default_agent
    }

    pub fn workdir(&self) -> &Path {
        &self.workdir
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn max_output_bytes(&self) -> u64 {
        self.max_output_bytes
    }

    pub async fn ask(
        &self,
        requested_agent: Option<&str>,
        prompt: &str,
    ) -> Result<AgentInvokeResponse, AgentSurfaceError> {
        validate_prompt(prompt)?;
        let target_id = match requested_agent {
            Some(id) => {
                if id.is_empty() || id.contains('\0') {
                    return Err(AgentSurfaceError::InvalidRequest(
                        "agent id must not be empty".into(),
                    ));
                }
                id
            }
            None => self.default_agent.as_str(),
        };
        let adapter = self
            .allowed
            .get(target_id)
            .ok_or_else(|| AgentSurfaceError::AgentNotAllowed(target_id.to_string()))?;

        let req = AgentInvokeRequest {
            prompt: prompt.to_string(),
            workdir: self.workdir.clone(),
            timeout: self.timeout,
            max_output_bytes: self.max_output_bytes,
            scrubbed_env_vars: self.scrubbed_env_vars.clone(),
        };
        adapter.invoke(&req).await
    }
}

pub fn validate_prompt(prompt: &str) -> Result<(), AgentSurfaceError> {
    if prompt.trim().is_empty() {
        return Err(AgentSurfaceError::InvalidRequest(
            "prompt must not be empty".into(),
        ));
    }
    if prompt.contains('\0') {
        return Err(AgentSurfaceError::InvalidRequest(
            "prompt must not contain NUL bytes".into(),
        ));
    }
    if prompt.len() > MAX_AGENT_PROMPT_BYTES {
        return Err(AgentSurfaceError::InvalidRequest(format!(
            "prompt exceeds {MAX_AGENT_PROMPT_BYTES} bytes"
        )));
    }
    Ok(())
}

pub fn agent_surface_config_path(state_dir: &Path) -> PathBuf {
    state_dir.join(AGENT_SURFACE_CONFIG_FILE)
}

pub fn load_agent_surface_config(state_dir: &Path) -> L0Result<Option<AgentSurfaceConfig>> {
    let path = agent_surface_config_path(state_dir);
    match fs::read(&path) {
        Ok(bytes) => {
            let cfg: AgentSurfaceConfig = serde_json::from_slice(&bytes)?;
            validate_agent_surface_config(&cfg)?;
            Ok(Some(cfg))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(L0Error::Io(error)),
    }
}

pub fn save_agent_surface_config(
    state_dir: &Path,
    config: &AgentSurfaceConfig,
) -> L0Result<PathBuf> {
    validate_agent_surface_config(config)?;
    fs::create_dir_all(state_dir)?;
    restrict_dir(state_dir)?;
    let path = agent_surface_config_path(state_dir);
    let mut bytes = serde_json::to_vec_pretty(config)?;
    bytes.push(b'\n');
    write_atomic_file(&path, &bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(path)
}

pub fn validate_custom_agent_spec(spec: &CustomAgentSpec) -> L0Result<()> {
    validate_identifier("agent", &spec.id)?;
    if BUILTIN_AGENT_IDS.contains(&spec.id.as_str()) {
        return Err(L0Error::State(format!(
            "custom agent id `{}` conflicts with a built-in adapter",
            spec.id
        )));
    }
    if spec.command.trim().is_empty()
        || spec.command.contains('\0')
        || spec.command.contains('\n')
        || spec.command.contains('\r')
    {
        return Err(L0Error::State(
            "custom agent command must be a non-empty executable name or path without control characters"
                .into(),
        ));
    }
    if is_disallowed_shell_wrapper(&spec.command) {
        return Err(L0Error::State(format!(
            "custom agent command `{}` cannot be a shell wrapper; specify the agent executable directly",
            spec.command
        )));
    }
    for arg in &spec.args {
        if arg.contains('\0') {
            return Err(L0Error::State(
                "custom agent args must not contain NUL bytes".into(),
            ));
        }
    }
    for arg in &spec.version_args {
        if arg.contains('\0') {
            return Err(L0Error::State(
                "custom agent version_args must not contain NUL bytes".into(),
            ));
        }
    }
    if let CustomPromptMode::Flag { flag } = &spec.prompt_mode {
        if flag.trim().is_empty() || flag.contains('\0') {
            return Err(L0Error::State(
                "custom agent prompt flag must not be empty".into(),
            ));
        }
    }
    Ok(())
}

fn is_disallowed_shell_wrapper(command: &str) -> bool {
    let base = Path::new(command)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(command)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "fish"
            | "cmd"
            | "cmd.exe"
            | "powershell"
            | "powershell.exe"
            | "pwsh"
            | "pwsh.exe"
    )
}

pub fn validate_agent_surface_config(config: &AgentSurfaceConfig) -> L0Result<()> {
    if config.version != AGENT_SURFACE_VERSION {
        return Err(L0Error::State(format!(
            "unsupported agent-surface.json version `{}`",
            config.version
        )));
    }
    let mut custom_ids = BTreeSet::new();
    for spec in &config.custom_agents {
        validate_custom_agent_spec(spec)?;
        if !custom_ids.insert(spec.id.as_str()) {
            return Err(L0Error::State(format!(
                "duplicate custom agent `{}` in agent-surface.json",
                spec.id
            )));
        }
    }
    let mut selected_set = BTreeSet::new();
    for id in &config.selected_agents {
        validate_identifier("agent", id)?;
        if !BUILTIN_AGENT_IDS.contains(&id.as_str()) && !custom_ids.contains(id.as_str()) {
            return Err(L0Error::State(format!(
                "selected agent `{id}` is neither built-in nor registered in custom_agents"
            )));
        }
        if !selected_set.insert(id.as_str()) {
            return Err(L0Error::State(format!(
                "duplicate selected agent `{id}` in agent-surface.json"
            )));
        }
    }
    if let Some(default_id) = &config.default_agent {
        if !selected_set.contains(default_id.as_str()) {
            return Err(L0Error::State(format!(
                "default_agent `{default_id}` must be included in selected_agents"
            )));
        }
    }
    if let Some(workdir) = &config.allowed_workdir {
        if workdir.as_os_str().is_empty() {
            return Err(L0Error::State("allowed_workdir must not be empty".into()));
        }
    }
    Ok(())
}

/// Find an executable across `PATH` and common OS installation directories.
pub fn resolve_executable(command: &str, ctx: &ProbeContext) -> Option<PathBuf> {
    resolve_executable_for_platform(command, ctx, cfg!(windows))
}

pub fn resolve_executable_for_platform(
    command: &str,
    ctx: &ProbeContext,
    windows_layout: bool,
) -> Option<PathBuf> {
    if command.trim().is_empty() || command.contains('\0') {
        return None;
    }
    let candidate = Path::new(command);
    if command.contains('/') || command.contains('\\') || candidate.is_absolute() {
        return check_candidate_file(candidate, windows_layout);
    }
    for dir in ctx.search_dirs_for_platform(windows_layout) {
        if windows_layout && candidate.extension().is_none() {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = dir.join(format!("{command}.{ext}"));
                if let Some(found) = check_candidate_file(&with_ext, windows_layout) {
                    return Some(found);
                }
            }
        }
        let joined = dir.join(command);
        if let Some(found) = check_candidate_file(&joined, windows_layout) {
            return Some(found);
        }
    }
    None
}

fn check_candidate_file(path: &Path, windows_layout: bool) -> Option<PathBuf> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    if !windows_layout {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return None;
        }
    }
    let _ = windows_layout;
    Some(path.to_path_buf())
}

fn probe_command(
    id: &str,
    display_name: &str,
    kind: AgentAdapterKind,
    command: &str,
    version_args: &[String],
    detail: Option<String>,
    ctx: &ProbeContext,
) -> AgentProbeResult {
    let Some(exe) = resolve_executable(command, ctx) else {
        return AgentProbeResult {
            id: id.into(),
            display_name: display_name.into(),
            kind,
            installed: false,
            readiness: AgentReadiness::Missing,
            executable: None,
            version: None,
            detail,
            selected: false,
            default: false,
        };
    };

    if !ctx.run_version_check || version_args.is_empty() {
        return AgentProbeResult {
            id: id.into(),
            display_name: display_name.into(),
            kind,
            installed: true,
            readiness: AgentReadiness::Ready,
            executable: Some(exe),
            version: None,
            detail,
            selected: false,
            default: false,
        };
    }

    let probe_workdir = std::env::temp_dir();
    match run_command_bounded(
        &exe,
        version_args,
        &probe_workdir,
        None,
        ctx.version_timeout,
        PROBE_VERSION_MAX_BYTES as u64,
        &[],
    ) {
        Ok((stdout, _)) => {
            let version = sanitize_version_line(&stdout);
            AgentProbeResult {
                id: id.into(),
                display_name: display_name.into(),
                kind,
                installed: true,
                readiness: AgentReadiness::Ready,
                executable: Some(exe),
                version,
                detail,
                selected: false,
                default: false,
            }
        }
        Err(_) => AgentProbeResult {
            id: id.into(),
            display_name: display_name.into(),
            kind,
            installed: true,
            readiness: AgentReadiness::InstalledUnverified,
            executable: Some(exe),
            version: None,
            detail: Some("executable found, but --version probe did not succeed".into()),
            selected: false,
            default: false,
        },
    }
}

fn sanitize_version_line(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let line = text.lines().find(|line| !line.trim().is_empty())?.trim();
    let cleaned: String = line
        .chars()
        .filter(|ch| !ch.is_control())
        .take(128)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

async fn run_agent_async(
    agent_id: &str,
    executable: PathBuf,
    args: Vec<String>,
    stdin_bytes: Option<Vec<u8>>,
    req: &AgentInvokeRequest,
) -> Result<AgentInvokeResponse, AgentSurfaceError> {
    let agent_id = agent_id.to_string();
    let workdir = req.workdir.clone();
    let timeout = req.timeout;
    let max_output_bytes = req.max_output_bytes;
    let scrubbed = req.scrubbed_env_vars.clone();
    let started = Instant::now();

    let (stdout, _truncated_stderr) = tokio::task::spawn_blocking(move || {
        run_command_bounded(
            &executable,
            &args,
            &workdir,
            stdin_bytes.as_deref(),
            timeout,
            max_output_bytes,
            &scrubbed,
        )
    })
    .await
    .map_err(|_| AgentSurfaceError::AdapterFailed("agent worker task panicked".into()))??;

    let answer = String::from_utf8_lossy(&stdout).trim().to_string();
    Ok(AgentInvokeResponse {
        agent_id,
        answer,
        truncated: false,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

enum StreamRead {
    Stdout(Result<Vec<u8>, ()>),
    Stderr(Vec<u8>),
}

fn read_stdout_capped<R: Read>(mut reader: R, cap: usize, sender: mpsc::Sender<StreamRead>) {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut overflow = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                let remaining = cap.saturating_sub(bytes.len());
                if read > remaining {
                    bytes.extend_from_slice(&chunk[..remaining]);
                    overflow = true;
                    break;
                }
                bytes.extend_from_slice(&chunk[..read]);
            }
        }
    }
    let result = if overflow { Err(()) } else { Ok(bytes) };
    let _ = sender.send(StreamRead::Stdout(result));
}

fn read_stderr_drained<R: Read>(mut reader: R, cap: usize, sender: mpsc::Sender<StreamRead>) {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                if bytes.len() < cap {
                    let keep = (cap - bytes.len()).min(read);
                    bytes.extend_from_slice(&chunk[..keep]);
                }
            }
        }
    }
    let _ = sender.send(StreamRead::Stderr(bytes));
}

fn collect_scrubbed_env_names(extra_scrubbed: &[String]) -> Vec<OsString> {
    let mut remove_keys: Vec<OsString> = Vec::new();
    if let Ok(selector_var) = std::env::var(crate::keystore::PASSPHRASE_ENV_SELECTOR) {
        if !selector_var.trim().is_empty() {
            remove_keys.push(OsString::from(selector_var));
        }
    }
    for var in extra_scrubbed {
        if !var.trim().is_empty() {
            remove_keys.push(OsString::from(var));
        }
    }
    for (key, _) in std::env::vars_os() {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("A2A_") {
            remove_keys.push(key);
        }
    }
    remove_keys
}

/// Execute a local agent executable directly (`Command::new`) without a shell,
/// stripping all `A2A_*` and passphrase/admin environment variables while keeping
/// the host agent's own runtime environment intact.
fn run_command_bounded(
    executable: &Path,
    args: &[String],
    workdir: &Path,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_output_bytes: u64,
    extra_scrubbed_env_vars: &[String],
) -> Result<(Vec<u8>, Vec<u8>), AgentSurfaceError> {
    let mut command = Command::new(executable);
    command.args(args).current_dir(workdir);

    // Strip all A2A_* variables and any configured passphrase/admin env vars so
    // the local agent subprocess can never read A2A key passphrases or tokens.
    for key in collect_scrubbed_env_names(extra_scrubbed_env_vars) {
        command.env_remove(key);
    }

    // Isolate the child into its own process group so timeout/overflow cleanup
    // terminates any grandchild processes as well.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        command.creation_flags(CREATE_NEW_PROCESS_GROUP);
    }

    if stdin_bytes.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = command.spawn().map_err(AgentSurfaceError::Io)?;
    if let Some(input) = stdin_bytes {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| AgentSurfaceError::AdapterFailed("missing child stdin".into()))?;
        let write_res = stdin.write_all(input).and_then(|_| stdin.flush());
        drop(stdin);
        if let Err(error) = write_res {
            kill_process_tree(&mut child);
            return Err(AgentSurfaceError::Io(error));
        }
    }

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AgentSurfaceError::AdapterFailed("missing child stdout".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| AgentSurfaceError::AdapterFailed("missing child stderr".into()))?;

    let (sender, receiver) = mpsc::channel();
    let stdout_sender = sender.clone();
    let stdout_cap = usize::try_from(max_output_bytes).unwrap_or(usize::MAX);
    let stdout_thread =
        thread::spawn(move || read_stdout_capped(stdout, stdout_cap, stdout_sender));
    let stderr_thread =
        thread::spawn(move || read_stderr_drained(stderr, MAX_STDERR_BYTES, sender));

    let deadline = Instant::now() + timeout;
    let mut stdout_result: Option<Result<Vec<u8>, ()>> = None;
    let mut stderr_result: Option<Vec<u8>> = None;
    let mut status = None;
    let mut overflow = false;
    let mut timed_out = false;

    loop {
        while let Ok(message) = receiver.try_recv() {
            match message {
                StreamRead::Stdout(result) => {
                    overflow |= result.is_err();
                    stdout_result = Some(result);
                }
                StreamRead::Stderr(bytes) => stderr_result = Some(bytes),
            }
        }
        if status.is_none() {
            status = child.try_wait().map_err(AgentSurfaceError::Io)?;
        }
        if overflow {
            break;
        }
        if status.is_some() && stdout_result.is_some() && stderr_result.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    if overflow || timed_out || status.is_none() || !status.as_ref().is_some_and(|s| s.success()) {
        kill_process_tree(&mut child);
        while let Ok(message) = receiver.try_recv() {
            match message {
                StreamRead::Stdout(result) => {
                    overflow |= result.is_err();
                    stdout_result = Some(result);
                }
                StreamRead::Stderr(bytes) => stderr_result = Some(bytes),
            }
        }
    }
    let _ = stdout_thread.join();
    let _ = stderr_thread.join();

    if timed_out {
        return Err(AgentSurfaceError::Timeout);
    }
    if overflow {
        return Err(AgentSurfaceError::OutputTooLarge);
    }
    let stderr_bytes = stderr_result.unwrap_or_default();
    match status {
        Some(exit_status) if exit_status.success() => {
            let stdout_bytes = stdout_result.and_then(Result::ok).unwrap_or_default();
            Ok((stdout_bytes, stderr_bytes))
        }
        Some(exit_status) => {
            let msg = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
            Err(AgentSurfaceError::AdapterFailed(if msg.is_empty() {
                format!("exited with status {exit_status}")
            } else {
                format!("exited with status {exit_status}: {msg}")
            }))
        }
        None => Err(AgentSurfaceError::AdapterFailed(
            "process did not terminate cleanly".into(),
        )),
    }
}

fn kill_process_tree(child: &mut Child) {
    let pid = child.id();
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-KILL", &format!("-{pid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "a2a-agents-unit-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    fn write_executable(path: &Path, script: &str) {
        use std::os::unix::fs::PermissionsExt;
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn collect_search_dirs_includes_unix_and_windows_common_paths_without_duplicates() {
        let home = PathBuf::from("/home/tester");
        let extra = PathBuf::from("/opt/custom/bin");
        let unix_dirs = collect_search_dirs(
            Some(std::ffi::OsStr::new(
                "/usr/local/bin:/home/tester/.local/bin",
            )),
            std::slice::from_ref(&extra),
            Some(&home),
            None,
            None,
            false,
        );
        assert_eq!(unix_dirs[0], extra);
        assert!(unix_dirs.contains(&PathBuf::from("/home/tester/.local/bin")));
        assert!(unix_dirs.contains(&PathBuf::from("/home/tester/.opencode/bin")));
        assert!(unix_dirs.contains(&PathBuf::from("/opt/homebrew/bin")));
        assert_eq!(
            unix_dirs
                .iter()
                .filter(|d| d.as_path() == Path::new("/home/tester/.local/bin"))
                .count(),
            1
        );

        let win_home = PathBuf::from(r"C:\Users\tester");
        let win_appdata = PathBuf::from(r"C:\Users\tester\AppData\Roaming");
        let win_local = PathBuf::from(r"C:\Users\tester\AppData\Local");
        let win_dirs = collect_search_dirs(
            None,
            &[],
            Some(&win_home),
            Some(&win_appdata),
            Some(&win_local),
            true,
        );
        assert!(win_dirs.contains(&win_appdata.join("npm")));
        assert!(win_dirs.contains(&win_local.join("Microsoft").join("WinGet").join("Links")));
        assert!(win_dirs.contains(&win_local.join("Programs")));
        assert!(win_dirs.contains(&win_home.join(".opencode").join("bin")));
    }

    #[test]
    fn probe_detects_windows_style_executables_and_missing_tools() {
        let dir = temp_dir("win-probe");
        let npm_dir = dir.join("appdata").join("npm");
        fs::create_dir_all(&npm_dir).unwrap();
        let codex_cmd = npm_dir.join("codex.cmd");
        fs::write(&codex_cmd, "@echo off\r\necho codex 0.1.0\r\n").unwrap();

        let ctx = ProbeContext {
            path_env: None,
            extra_dirs: vec![],
            home_dir: Some(dir.join("home")),
            appdata_dir: Some(dir.join("appdata")),
            local_appdata_dir: Some(dir.join("localappdata")),
            run_version_check: false,
            version_timeout: Duration::from_millis(500),
        };
        let resolved = resolve_executable_for_platform("codex", &ctx, true);
        assert_eq!(resolved, Some(codex_cmd));
        assert_eq!(resolve_executable_for_platform("gemini", &ctx, true), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn discover_reports_installed_missing_and_non_executable_without_leaking_secrets() {
        let dir = temp_dir("discover");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        write_executable(
            &bin_dir.join("codex"),
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"codex-cli 1.2.3\"\n  exit 0\nfi\n",
        );
        // Non-executable file with matching name must be treated as missing.
        fs::write(bin_dir.join("gemini"), "#!/bin/sh\necho 0.0.1\n").unwrap();

        std::env::set_var("A2A_KEY_PASSPHRASE", "super-secret-passphrase-never-leak");
        let ctx = ProbeContext {
            path_env: Some(bin_dir.as_os_str().to_os_string()),
            extra_dirs: vec![],
            home_dir: Some(dir.join("empty-home")),
            appdata_dir: None,
            local_appdata_dir: None,
            run_version_check: true,
            version_timeout: Duration::from_millis(1000),
        };
        let registry = LocalAgentRegistry::with_builtins(ctx.clone());
        let results = registry.discover(&ctx, None);
        let json = serde_json::to_string(&results).unwrap();
        assert!(!json.contains("super-secret-passphrase-never-leak"));

        let codex = results.iter().find(|r| r.id == "codex").unwrap();
        assert!(codex.installed);
        assert_eq!(codex.readiness, AgentReadiness::Ready);
        assert_eq!(codex.version.as_deref(), Some("codex-cli 1.2.3"));

        let gemini = results.iter().find(|r| r.id == "gemini").unwrap();
        assert!(!gemini.installed);
        assert_eq!(gemini.readiness, AgentReadiness::Missing);

        let custom = results.iter().find(|r| r.id == "custom").unwrap();
        assert_eq!(custom.kind, AgentAdapterKind::Custom);
        assert!(!custom.installed);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_surface_config_validates_selection_and_rejects_shell_wrappers() {
        let dir = temp_dir("config");
        let state = dir.join("state");
        let workdir = dir.join("docs");
        fs::create_dir_all(&workdir).unwrap();

        let bad_shell = CustomAgentSpec {
            id: "ollama".into(),
            command: "/bin/sh".into(),
            args: vec![],
            prompt_mode: CustomPromptMode::Arg,
            version_args: vec!["--version".into()],
            description: None,
        };
        assert!(validate_custom_agent_spec(&bad_shell).is_err());

        let valid = AgentSurfaceConfig {
            version: AGENT_SURFACE_VERSION.into(),
            selected_agents: vec!["codex".into(), "ollama".into()],
            default_agent: Some("ollama".into()),
            allowed_workdir: Some(workdir.clone()),
            custom_agents: vec![CustomAgentSpec {
                id: "ollama".into(),
                command: "ollama".into(),
                args: vec!["run".into(), "llama3.2".into()],
                prompt_mode: CustomPromptMode::Arg,
                version_args: vec!["--version".into()],
                description: Some("Local Ollama".into()),
            }],
        };
        save_agent_surface_config(&state, &valid).unwrap();
        let loaded = load_agent_surface_config(&state).unwrap().unwrap();
        assert_eq!(loaded, valid);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn runtime_invokes_allowed_agent_scrubs_a2a_env_and_enforces_limits() {
        let dir = temp_dir("runtime");
        let bin_dir = dir.join("bin");
        let workdir = dir.join("workdir");
        let state_dir = dir.join("state");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&workdir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::write(workdir.join("script.txt"), "act 1 scene 1").unwrap();

        write_executable(
            &bin_dir.join("codex"),
            "#!/bin/sh\n\
            if [ \"$1\" = \"--version\" ]; then echo \"codex 1.0\"; exit 0; fi\n\
            printf 'cwd=%s|a2a_pass=%s|a2a_adm=%s|custom_pass=%s|byos_key=%s|args=%s\\n' \\\n\
              \"$(pwd)\" \"${A2A_KEY_PASSPHRASE:-SCRUBBED}\" \"${A2A_ORACLE_ADMIN_TOKEN:-SCRUBBED}\" \\\n\
              \"${MY_CUSTOM_A2A_PASS:-SCRUBBED}\" \"${OPENAI_API_KEY:-MISSING}\" \"$*\"\n",
        );
        write_executable(
            &bin_dir.join("gemini"),
            "#!/bin/sh\n\
            if [ \"$1\" = \"--version\" ]; then echo \"gemini 1.0\"; exit 0; fi\n\
            sleep 5\n",
        );
        write_executable(
            &bin_dir.join("agy"),
            "#!/bin/sh\n\
            if [ \"$1\" = \"--version\" ]; then echo \"agy 1.0\"; exit 0; fi\n\
            head -c 5000 /dev/zero | tr '\\0' 'A'\n",
        );

        std::env::set_var("A2A_KEY_PASSPHRASE", "secret-passphrase");
        std::env::set_var("A2A_ORACLE_ADMIN_TOKEN", "secret-admin");
        std::env::set_var("MY_CUSTOM_A2A_PASS", "secret-custom-pass");
        std::env::set_var("OPENAI_API_KEY", "byos-openai-token");

        let ctx = ProbeContext {
            path_env: Some(bin_dir.as_os_str().to_os_string()),
            extra_dirs: vec![],
            home_dir: Some(dir.join("empty-home")),
            appdata_dir: None,
            local_appdata_dir: None,
            run_version_check: true,
            version_timeout: Duration::from_millis(1000),
        };
        let registry = LocalAgentRegistry::with_builtins(ctx.clone());

        // Reject workdir equal to state_dir.
        assert!(matches!(
            AgentSurfaceRuntime::new(
                &registry,
                &["codex".into()],
                None,
                &state_dir,
                Some(&state_dir),
                Duration::from_millis(500),
                1024,
                vec![],
                &ctx,
            ),
            Err(AgentSurfaceError::InvalidWorkdir(_))
        ));

        let runtime = AgentSurfaceRuntime::new(
            &registry,
            &["codex".into()],
            None,
            &workdir,
            Some(&state_dir),
            Duration::from_millis(2000),
            1024,
            vec!["MY_CUSTOM_A2A_PASS".into()],
            &ctx,
        )
        .unwrap();

        // Allowed agent executes directly with scrubbed A2A env & preserved BYOS env.
        let reply = runtime
            .ask(Some("codex"), "read script.txt $(echo pwned) --flag")
            .await
            .unwrap();
        assert!(reply.answer.contains("a2a_pass=SCRUBBED"));
        assert!(reply.answer.contains("a2a_adm=SCRUBBED"));
        assert!(reply.answer.contains("custom_pass=SCRUBBED"));
        assert!(reply.answer.contains("byos_key=byos-openai-token"));
        assert!(reply.answer.contains("$(echo pwned)"));
        assert!(!reply.answer.contains("secret-passphrase"));
        assert!(!reply.answer.contains("secret-admin"));
        assert!(!reply.answer.contains("secret-custom-pass"));

        // Prompt starting with `-` is safely isolated behind `--`.
        let dash_reply = runtime.ask(None, "--help").await.unwrap();
        assert!(dash_reply
            .answer
            .contains("exec --skip-git-repo-check -- --help"));

        // Unallowlisted agent fails closed.
        assert!(matches!(
            runtime.ask(Some("gemini"), "hi").await,
            Err(AgentSurfaceError::AgentNotAllowed(_))
        ));

        // Timeout kills process tree.
        let slow_runtime = AgentSurfaceRuntime::new(
            &registry,
            &["gemini".into()],
            None,
            &workdir,
            Some(&state_dir),
            Duration::from_millis(120),
            1024,
            vec![],
            &ctx,
        )
        .unwrap();
        assert!(matches!(
            slow_runtime.ask(None, "slow").await,
            Err(AgentSurfaceError::Timeout)
        ));

        // Output byte limit fails closed.
        let noisy_runtime = AgentSurfaceRuntime::new(
            &registry,
            &["agy".into()],
            None,
            &workdir,
            Some(&state_dir),
            Duration::from_millis(1000),
            512,
            vec![],
            &ctx,
        )
        .unwrap();
        assert!(matches!(
            noisy_runtime.ask(None, "noisy").await,
            Err(AgentSurfaceError::OutputTooLarge)
        ));

        // Process tree termination on timeout kills background grandchild processes too.
        let marker = dir.join("grandchild-survived");
        write_executable(
            &bin_dir.join("claude"),
            &format!(
                "#!/bin/sh\n\
                if [ \"$1\" = \"--version\" ]; then echo \"claude 1.0\"; exit 0; fi\n\
                (sleep 0.4 && touch '{}') &\n\
                wait\n",
                marker.display()
            ),
        );
        let tree_runtime = AgentSurfaceRuntime::new(
            &registry,
            &["claude".into()],
            None,
            &workdir,
            Some(&state_dir),
            Duration::from_millis(100),
            1024,
            vec![],
            &ctx,
        )
        .unwrap();
        assert!(matches!(
            tree_runtime.ask(None, "spawn-child").await,
            Err(AgentSurfaceError::Timeout)
        ));
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            !marker.exists(),
            "timeout must terminate the entire child process group"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn custom_adapter_supports_stdin_flag_and_arg_prompt_modes() {
        let dir = temp_dir("custom-modes");
        let bin_dir = dir.join("bin");
        let workdir = dir.join("workdir");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&workdir).unwrap();

        write_executable(
            &bin_dir.join("ollama"),
            "#!/bin/sh\n\
            if [ \"$1\" = \"--version\" ]; then echo \"ollama 0.5\"; exit 0; fi\n\
            printf 'args:%s|stdin:%s\\n' \"$*\" \"$(cat)\"\n",
        );

        let cfg = AgentSurfaceConfig {
            version: AGENT_SURFACE_VERSION.into(),
            selected_agents: vec!["ollama-stdin".into(), "ollama-flag".into()],
            default_agent: Some("ollama-stdin".into()),
            allowed_workdir: Some(workdir.clone()),
            custom_agents: vec![
                CustomAgentSpec {
                    id: "ollama-stdin".into(),
                    command: "ollama".into(),
                    args: vec!["run".into(), "llama3".into()],
                    prompt_mode: CustomPromptMode::Stdin,
                    version_args: vec!["--version".into()],
                    description: None,
                },
                CustomAgentSpec {
                    id: "ollama-flag".into(),
                    command: "ollama".into(),
                    args: vec![],
                    prompt_mode: CustomPromptMode::Flag {
                        flag: "--prompt".into(),
                    },
                    version_args: vec!["--version".into()],
                    description: None,
                },
            ],
        };
        let ctx = ProbeContext {
            path_env: Some(bin_dir.as_os_str().to_os_string()),
            extra_dirs: vec![],
            home_dir: Some(dir.join("empty-home")),
            appdata_dir: None,
            local_appdata_dir: None,
            run_version_check: true,
            version_timeout: Duration::from_millis(1000),
        };
        let registry = LocalAgentRegistry::from_config(&cfg, ctx.clone()).unwrap();
        let runtime = AgentSurfaceRuntime::new(
            &registry,
            &cfg.selected_agents,
            cfg.default_agent.as_deref(),
            &workdir,
            None,
            Duration::from_millis(1000),
            4096,
            vec![],
            &ctx,
        )
        .unwrap();

        let stdin_res = runtime.ask(None, "hello via stdin").await.unwrap();
        assert_eq!(stdin_res.agent_id, "ollama-stdin");
        assert!(stdin_res
            .answer
            .contains("args:run llama3|stdin:hello via stdin"));

        let flag_res = runtime.ask(Some("ollama-flag"), "--help").await.unwrap();
        assert_eq!(flag_res.agent_id, "ollama-flag");
        assert!(flag_res.answer.contains("args:--prompt  --help"));

        let _ = fs::remove_dir_all(&dir);
    }
}
