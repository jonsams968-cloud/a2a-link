//! Pluggable local CLI agent discovery, manual selection, and sandboxed
//! non-interactive execution (`Agent Surface`).
//!
//! Built around the BYOS ("bring your own subscription") model: users discover
//! CLI agents already installed on their host (`codex`, `agy`, `gemini`,
//! `opencode`, `claude`, or allowlisted `custom` commands), manually select
//! which ones may be exposed, and bind them to a controlled working directory.
//! Remote callers can only request an allowlisted agent ID and prompt; they can
//! never supply executable paths, working directories, or extra CLI flags.

use crate::storage::trust::TrustCircle;
use crate::support::{
    restrict_dir, validate_identifier, write_atomic_file_restricted, L0Error, L0Result,
    PASSPHRASE_ENV_SELECTOR,
};
use crate::surfaces::executor::{SurfaceExecutionRequest, SurfaceExecutor, SurfaceKind};
use a2a_protocol::ErrorCode;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write as _};
use std::path::{Component, Path, PathBuf};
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
const MAX_CMD_SHIM_BYTES: u64 = 16 * 1024;
const STREAM_DRAIN_GRACE: Duration = Duration::from_millis(250);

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentExecutionMode {
    /// Conservative headless chat-only invocation with zero auto-approval flags.
    #[default]
    Safe,
    /// Append built-in headless auto-tool flags strictly for `TrustCircle::SelfDevice` callers.
    AutoTools,
}

impl AgentExecutionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::AutoTools => "auto_tools",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "safe" => Some(Self::Safe),
            "auto_tools" => Some(Self::AutoTools),
            _ => None,
        }
    }
}

impl std::fmt::Display for AgentExecutionMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub agent_execution_modes: BTreeMap<String, AgentExecutionMode>,
}

impl Default for AgentSurfaceConfig {
    fn default() -> Self {
        Self {
            version: AGENT_SURFACE_VERSION.into(),
            selected_agents: Vec::new(),
            default_agent: None,
            allowed_workdir: None,
            custom_agents: Vec::new(),
            agent_execution_modes: BTreeMap::new(),
        }
    }
}

impl AgentSurfaceConfig {
    pub fn execution_mode_for(&self, id: &str) -> AgentExecutionMode {
        if !BUILTIN_AGENT_IDS.contains(&id) {
            return AgentExecutionMode::Safe;
        }
        self.agent_execution_modes
            .get(id)
            .copied()
            .unwrap_or(AgentExecutionMode::Safe)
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
    #[serde(default)]
    pub execution_mode: AgentExecutionMode,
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
    pub execution_mode: AgentExecutionMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInvokeResponse {
    pub agent_id: String,
    pub answer: String,
    pub truncated: bool,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_notice: Option<String>,
    #[serde(default)]
    pub execution_mode: AgentExecutionMode,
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
        safe_prefix_args: &'static [&'static str],
        auto_tools_prefix_args: &'static [&'static str],
    },
    /// Pass `<flag> <prompt>` (prefixing a leading space if prompt starts with `-` so CLI flag parsers cannot misread it).
    Flag {
        safe_prefix_args: &'static [&'static str],
        auto_tools_prefix_args: &'static [&'static str],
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
            safe_prefix_args: &["exec", "--skip-git-repo-check"],
            auto_tools_prefix_args: &["exec", "--skip-git-repo-check", "--full-auto"],
        },
        detail: "BYOS local OpenAI Codex CLI (`codex exec`)",
    },
    BuiltinCliSpec {
        id: "agy",
        display_name: "Antigravity CLI",
        binary: "agy",
        style: InvocationStyle::Flag {
            safe_prefix_args: &[],
            auto_tools_prefix_args: &["--dangerously-skip-permissions"],
            flag: "-p",
        },
        detail: "BYOS local Antigravity CLI (`agy -p`)",
    },
    BuiltinCliSpec {
        id: "gemini",
        display_name: "Gemini CLI",
        binary: "gemini",
        style: InvocationStyle::Flag {
            safe_prefix_args: &[],
            auto_tools_prefix_args: &["--yolo"],
            flag: "-p",
        },
        detail: "BYOS local Gemini CLI (`gemini -p`)",
    },
    BuiltinCliSpec {
        id: "opencode",
        display_name: "OpenCode CLI",
        binary: "opencode",
        style: InvocationStyle::Positional {
            safe_prefix_args: &["run"],
            auto_tools_prefix_args: &["run", "--auto"],
        },
        detail: "BYOS local OpenCode CLI (`opencode run`)",
    },
    BuiltinCliSpec {
        id: "claude",
        display_name: "Claude Code CLI (external optional)",
        binary: "claude",
        style: InvocationStyle::Flag {
            safe_prefix_args: &[],
            auto_tools_prefix_args: &["--dangerously-skip-permissions"],
            flag: "-p",
        },
        detail: "Optional external CLI adapter declaration (zero vendor SDK)",
    },
];

/// Build the argv vector for one of the 5 built-in CLI adapters under the given
/// effective [`AgentExecutionMode`].
pub fn build_builtin_argv(
    agent_id: &str,
    prompt: &str,
    mode: AgentExecutionMode,
) -> Result<Vec<String>, AgentSurfaceError> {
    let spec = BUILTIN_SPECS
        .iter()
        .find(|spec| spec.id == agent_id)
        .ok_or_else(|| AgentSurfaceError::UnknownAgent(agent_id.to_string()))?;
    let mut args = Vec::new();
    match &spec.style {
        InvocationStyle::Positional {
            safe_prefix_args,
            auto_tools_prefix_args,
        } => {
            let prefix_args = match mode {
                AgentExecutionMode::Safe => *safe_prefix_args,
                AgentExecutionMode::AutoTools => *auto_tools_prefix_args,
            };
            args.extend(prefix_args.iter().map(|s| (*s).to_string()));
            if prompt.starts_with('-') {
                args.push("--".to_string());
            }
            args.push(prompt.to_string());
        }
        InvocationStyle::Flag {
            safe_prefix_args,
            auto_tools_prefix_args,
            flag,
        } => {
            let prefix_args = match mode {
                AgentExecutionMode::Safe => *safe_prefix_args,
                AgentExecutionMode::AutoTools => *auto_tools_prefix_args,
            };
            args.extend(prefix_args.iter().map(|s| (*s).to_string()));
            args.push((*flag).to_string());
            args.push(guard_flag_prompt(prompt));
        }
    }
    Ok(args)
}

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
        let target = resolve_direct_execution_target(&exe, &self.probe_ctx)?;
        let mut args = target.prefix_args;
        args.extend(build_builtin_argv(
            self.spec.id,
            &req.prompt,
            req.execution_mode,
        )?);
        run_agent_async(
            self.spec.id,
            target.program,
            args,
            None,
            req,
            req.execution_mode,
        )
        .await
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
        let target = resolve_direct_execution_target(&exe, &self.probe_ctx)?;
        let mut args = target.prefix_args;
        args.extend(self.spec.args.clone());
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
        run_agent_async(
            &self.spec.id,
            target.program,
            args,
            stdin_bytes,
            req,
            AgentExecutionMode::Safe,
        )
        .await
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
                probed.execution_mode = if probed.kind == AgentAdapterKind::Builtin {
                    config
                        .map(|cfg| cfg.execution_mode_for(&probed.id))
                        .unwrap_or(AgentExecutionMode::Safe)
                } else {
                    AgentExecutionMode::Safe
                };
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
                execution_mode: AgentExecutionMode::Safe,
            });
        }
        results
    }
}

#[derive(Clone)]
pub struct AgentSurfaceRuntime {
    allowed: BTreeMap<String, Arc<dyn LocalAgentAdapter>>,
    execution_modes: BTreeMap<String, AgentExecutionMode>,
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
        let canonical_workdir = validate_controlled_workdir(workdir, state_dir)?;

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
            execution_modes: BTreeMap::new(),
            default_agent: resolved_default,
            workdir: canonical_workdir,
            timeout,
            max_output_bytes,
            scrubbed_env_vars,
        })
    }

    /// Attach per-agent execution mode overrides (built-in agents only).
    /// Non-builtin entries and `Safe` entries are ignored so the runtime stays
    /// fail-closed.
    pub fn with_execution_modes(mut self, modes: BTreeMap<String, AgentExecutionMode>) -> Self {
        self.execution_modes = modes
            .into_iter()
            .filter(|(id, mode)| {
                *mode == AgentExecutionMode::AutoTools && BUILTIN_AGENT_IDS.contains(&id.as_str())
            })
            .collect();
        self
    }

    pub fn execution_mode_for(&self, id: &str) -> AgentExecutionMode {
        if !BUILTIN_AGENT_IDS.contains(&id) {
            return AgentExecutionMode::Safe;
        }
        self.execution_modes
            .get(id)
            .copied()
            .unwrap_or(AgentExecutionMode::Safe)
    }

    /// Compute the effective execution mode for an invocation.
    ///
    /// Security invariant (fail-closed): `AutoTools` is permitted ONLY when
    /// `caller_circle == Some(TrustCircle::SelfDevice)` AND the target is a
    /// built-in CLI agent explicitly configured as `AutoTools`. For `Friend`,
    /// `Guest`, or an unknown/missing caller circle, this ALWAYS returns `Safe`.
    pub fn effective_execution_mode(
        &self,
        agent_id: &str,
        caller_circle: Option<TrustCircle>,
    ) -> AgentExecutionMode {
        if caller_circle == Some(TrustCircle::SelfDevice)
            && self.execution_mode_for(agent_id) == AgentExecutionMode::AutoTools
        {
            AgentExecutionMode::AutoTools
        } else {
            AgentExecutionMode::Safe
        }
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
        self.ask_with_circle(requested_agent, prompt, None).await
    }

    pub async fn ask_with_circle(
        &self,
        requested_agent: Option<&str>,
        prompt: &str,
        caller_circle: Option<TrustCircle>,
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
        let execution_mode = self.effective_execution_mode(target_id, caller_circle);

        let req = AgentInvokeRequest {
            prompt: prompt.to_string(),
            workdir: self.workdir.clone(),
            timeout: self.timeout,
            max_output_bytes: self.max_output_bytes,
            scrubbed_env_vars: self.scrubbed_env_vars.clone(),
            execution_mode,
        };
        adapter.invoke(&req).await
    }
}

#[async_trait]
impl SurfaceExecutor for AgentSurfaceRuntime {
    fn kind(&self) -> SurfaceKind {
        SurfaceKind::LocalAgent
    }

    fn supports_request(&self, parameters: &Value) -> bool {
        parameters.get("op").and_then(Value::as_str) == Some("ask")
    }

    async fn execute_surface(
        &self,
        request: &SurfaceExecutionRequest<'_>,
    ) -> Result<Value, ErrorCode> {
        let params_obj = request
            .parameters
            .as_object()
            .ok_or(ErrorCode::PolicyDenied)?;
        for key in params_obj.keys() {
            if !matches!(key.as_str(), "op" | "prompt" | "agent") {
                return Err(ErrorCode::PolicyDenied);
            }
        }
        let prompt = params_obj
            .get("prompt")
            .and_then(Value::as_str)
            .ok_or(ErrorCode::PolicyDenied)?;
        let requested_agent = match params_obj.get("agent") {
            None => None,
            Some(Value::String(id)) => Some(id.as_str()),
            Some(_) => return Err(ErrorCode::PolicyDenied),
        };
        let caller_circle = request.caller.as_ref().and_then(|c| c.circle);
        let reply = self
            .ask_with_circle(requested_agent, prompt, caller_circle)
            .await
            .map_err(|error| error.code())?;
        let mut out = json!({
            "operation": "ask",
            "agent": reply.agent_id,
            "answer": reply.answer,
            "truncated": reply.truncated,
            "duration_ms": reply.duration_ms,
            "execution_mode": reply.execution_mode.as_str(),
            "sandbox": {
                "a2a_env_scrubbed": true,
                "isolated_process_group": true,
                "direct_exec": true,
                "workdir_bound": true,
            },
        });
        if let Some(notice) = reply.stderr_notice {
            out["stderr_notice"] = Value::String(notice);
            out["empty_stdout"] = Value::Bool(true);
        }
        Ok(out)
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
    write_atomic_file_restricted(&path, &bytes)?;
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

pub(crate) fn is_disallowed_shell_wrapper(command: &str) -> bool {
    let base = command
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(command)
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let stem = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".com"))
        .or_else(|| base.strip_suffix(".bat"))
        .or_else(|| base.strip_suffix(".cmd"))
        .unwrap_or(base.as_str());
    matches!(
        stem,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "fish"
            | "ash"
            | "csh"
            | "tcsh"
            | "ksh"
            | "mksh"
            | "pdksh"
            | "busybox"
            | "cmd"
            | "powershell"
            | "pwsh"
            | "wsl"
            | "wscript"
            | "cscript"
            | "mshta"
            | "env"
            | "xargs"
            | "sudo"
            | "su"
            | "doas"
    )
}

pub(crate) fn is_disallowed_shell_wrapper_path(path: &Path) -> bool {
    if is_disallowed_shell_wrapper(&path.to_string_lossy()) {
        return true;
    }
    if let Ok(canonical) = fs::canonicalize(path) {
        if is_disallowed_shell_wrapper(&canonical.to_string_lossy()) {
            return true;
        }
    }
    false
}

/// Normalize Windows `\\?\C:\...` verbatim disk paths so child processes do
/// not choke on verbatim prefixes, while rejecting `\\?\UNC\...` and `\\...`
/// network paths.
pub fn normalize_windows_verbatim_path_str(raw: &str) -> Result<String, AgentSurfaceError> {
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case("UNC\\") {
            return Err(AgentSurfaceError::InvalidWorkdir(
                "UNC network paths are not permitted as agent workdir".into(),
            ));
        }
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            return Ok(rest.to_string());
        }
        return Err(AgentSurfaceError::InvalidWorkdir(format!(
            "unsupported Windows verbatim workdir path `{raw}`"
        )));
    }
    if raw.starts_with(r"\\") {
        return Err(AgentSurfaceError::InvalidWorkdir(
            "UNC network paths are not permitted as agent workdir".into(),
        ));
    }
    Ok(raw.to_string())
}

pub(crate) fn normalize_path_for_host(
    path: PathBuf,
    windows_layout: bool,
) -> Result<PathBuf, AgentSurfaceError> {
    if !windows_layout {
        return Ok(path);
    }
    let normalized = normalize_windows_verbatim_path_str(&path.to_string_lossy())?;
    Ok(PathBuf::from(normalized))
}

pub(crate) fn canonicalize_with_nonexistent_tail(
    path: &Path,
) -> Result<PathBuf, AgentSurfaceError> {
    let abs = if path.is_relative() {
        std::env::current_dir()
            .map_err(AgentSurfaceError::Io)?
            .join(path)
    } else {
        path.to_path_buf()
    };
    let mut missing_tail = Vec::new();
    let mut cursor = abs.as_path();
    let canonical_base = loop {
        match fs::canonicalize(cursor) {
            Ok(found) => break found,
            Err(_) => {
                if let Some(name) = cursor.file_name() {
                    missing_tail.push(name.to_os_string());
                    cursor = match cursor.parent() {
                        Some(parent) if !parent.as_os_str().is_empty() => parent,
                        _ => {
                            return Err(AgentSurfaceError::InvalidWorkdir(format!(
                                "cannot resolve path `{}`",
                                path.display()
                            )))
                        }
                    };
                } else {
                    return Err(AgentSurfaceError::InvalidWorkdir(format!(
                        "cannot resolve path `{}`",
                        path.display()
                    )));
                }
            }
        }
    };
    let mut resolved = canonical_base;
    for part in missing_tail.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

fn clean_lexical_components(path: &Path, case_insensitive: bool) -> Vec<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                let s = prefix.as_os_str().to_string_lossy().into_owned();
                parts.push(if case_insensitive {
                    s.to_ascii_lowercase()
                } else {
                    s
                });
            }
            Component::RootDir => parts.push("/".to_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.last().is_some_and(|p| p != "/") {
                    parts.pop();
                }
            }
            Component::Normal(seg) => {
                let s = seg.to_string_lossy().into_owned();
                parts.push(if case_insensitive {
                    s.to_ascii_lowercase()
                } else {
                    s
                });
            }
        }
    }
    parts
}

fn paths_overlap(left: &Path, right: &Path, case_insensitive: bool) -> bool {
    let a = clean_lexical_components(left, case_insensitive);
    let b = clean_lexical_components(right, case_insensitive);
    a.starts_with(&b) || b.starts_with(&a)
}

pub(crate) fn path_starts_with_for_platform(
    child: &Path,
    parent: &Path,
    windows_layout: bool,
) -> bool {
    let a = clean_lexical_components(child, windows_layout);
    let b = clean_lexical_components(parent, windows_layout);
    a.starts_with(&b)
}

/// Validate and normalize the controlled working directory for local agents.
/// Rejects non-directories, UNC paths, and bidirectional overlap with `state_dir`
/// (`workdir ⊆ state_dir` AND `state_dir ⊆ workdir`, even if `state_dir` has
/// not yet been created).
pub fn validate_controlled_workdir(
    workdir: &Path,
    state_dir: Option<&Path>,
) -> Result<PathBuf, AgentSurfaceError> {
    validate_controlled_workdir_for_platform(workdir, state_dir, cfg!(windows))
}

pub fn validate_controlled_workdir_for_platform(
    workdir: &Path,
    state_dir: Option<&Path>,
    windows_layout: bool,
) -> Result<PathBuf, AgentSurfaceError> {
    let raw_str = workdir.to_string_lossy();
    if windows_layout {
        let _ = normalize_windows_verbatim_path_str(&raw_str)?;
    }
    let canonical_workdir = fs::canonicalize(workdir).map_err(|_| {
        AgentSurfaceError::InvalidWorkdir(format!("workdir `{}` does not exist", workdir.display()))
    })?;
    let meta = fs::metadata(&canonical_workdir).map_err(|_| {
        AgentSurfaceError::InvalidWorkdir(format!("cannot stat workdir `{}`", workdir.display()))
    })?;
    if !meta.is_dir() {
        return Err(AgentSurfaceError::InvalidWorkdir(format!(
            "`{}` is not a directory",
            workdir.display()
        )));
    }
    let normalized_workdir = normalize_path_for_host(canonical_workdir, windows_layout)?;
    if normalized_workdir.parent().is_none() {
        return Err(AgentSurfaceError::InvalidWorkdir(
            "workdir must not be a filesystem root".into(),
        ));
    }
    if let Some(state_dir) = state_dir {
        let canonical_state = canonicalize_with_nonexistent_tail(state_dir)?;
        let normalized_state = normalize_path_for_host(canonical_state, windows_layout)?;
        if paths_overlap(&normalized_workdir, &normalized_state, windows_layout) {
            return Err(AgentSurfaceError::InvalidWorkdir(
                "agent workdir must not overlap with or contain A2A state_dir".into(),
            ));
        }
    }
    Ok(normalized_workdir)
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
    for (id, mode) in &config.agent_execution_modes {
        validate_identifier("agent", id)?;
        if !BUILTIN_AGENT_IDS.contains(&id.as_str()) {
            if !custom_ids.contains(id.as_str()) {
                return Err(L0Error::State(format!(
                    "agent_execution_modes references unknown agent `{id}`"
                )));
            }
            if *mode == AgentExecutionMode::AutoTools {
                return Err(L0Error::State(format!(
                    "execution mode `auto_tools` is only supported for built-in agents; custom agent `{id}` configures its own args"
                )));
            }
        }
    }
    Ok(())
}

/// Direct PE / native binary execution target (guaranteed free of `cmd.exe` or
/// shell wrappers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectExecutionTarget {
    pub program: PathBuf,
    pub prefix_args: Vec<String>,
}

fn is_batch_script_path(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    name.ends_with(".cmd") || name.ends_with(".bat")
}

/// Resolve an executable path to a direct native binary (no `cmd.exe` or shell
/// wrappers). On Windows, npm `.cmd` shims are safely parsed to launch
/// `node.exe <shim_dir>/.../cli.js` directly; any non-shim `.cmd`/`.bat` or
/// symlink resolving to a shell wrapper fails closed.
pub fn resolve_direct_execution_target(
    exe: &Path,
    ctx: &ProbeContext,
) -> Result<DirectExecutionTarget, AgentSurfaceError> {
    resolve_direct_execution_target_for_platform(exe, ctx, cfg!(windows))
}

pub fn resolve_direct_execution_target_for_platform(
    exe: &Path,
    ctx: &ProbeContext,
    windows_layout: bool,
) -> Result<DirectExecutionTarget, AgentSurfaceError> {
    if is_disallowed_shell_wrapper_path(exe) {
        return Err(AgentSurfaceError::AdapterFailed(format!(
            "executable `{}` resolves to a disallowed shell wrapper",
            exe.display()
        )));
    }
    let canonical = fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    if is_batch_script_path(exe) || is_batch_script_path(&canonical) {
        return resolve_windows_cmd_shim(exe, ctx, windows_layout);
    }
    Ok(DirectExecutionTarget {
        program: exe.to_path_buf(),
        prefix_args: Vec::new(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ShimTargetKind {
    NodeScript,
    ExtensionlessNodeScript,
    NativeExe,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NpmShimTarget {
    rel_path: String,
    kind: ShimTargetKind,
}

fn is_under_node_modules(rel_path: &Path) -> bool {
    matches!(
        rel_path.components().next(),
        Some(Component::Normal(first)) if first.to_string_lossy().eq_ignore_ascii_case("node_modules")
    )
}

fn has_node_shebang(path: &Path) -> bool {
    let Ok(file) = fs::File::open(path) else {
        return false;
    };
    let mut buf = Vec::new();
    if file.take(512).read_to_end(&mut buf).is_err() {
        return false;
    }
    // Slice at the first newline before UTF-8 validation so multi-byte comments
    // on subsequent lines crossing byte 512 never trigger a false rejection.
    let first_line_bytes = match buf.iter().position(|&b| b == b'\n') {
        Some(idx) => &buf[..idx],
        None => &buf[..],
    };
    let Ok(first_line) = std::str::from_utf8(first_line_bytes) else {
        return false;
    };
    let first_line = first_line
        .trim_start_matches('\u{feff}')
        .trim_end_matches('\r');
    let Some(rest) = first_line.strip_prefix("#!") else {
        return false;
    };
    let mut parts = rest.split_whitespace();
    let Some(interp) = parts.next() else {
        return false;
    };
    let interp_name = interp.rsplit(['/', '\\']).next().unwrap_or(interp);
    if interp_name.eq_ignore_ascii_case("node") || interp_name.eq_ignore_ascii_case("node.exe") {
        return true;
    }
    if interp_name.eq_ignore_ascii_case("env") {
        for arg in parts {
            if arg.starts_with('-') || arg.contains('=') {
                continue;
            }
            let cmd_name = arg.rsplit(['/', '\\']).next().unwrap_or(arg);
            return cmd_name.eq_ignore_ascii_case("node")
                || cmd_name.eq_ignore_ascii_case("node.exe");
        }
    }
    false
}

fn resolve_windows_cmd_shim(
    shim_path: &Path,
    ctx: &ProbeContext,
    windows_layout: bool,
) -> Result<DirectExecutionTarget, AgentSurfaceError> {
    let shim_dir = shim_path.parent().ok_or_else(|| {
        AgentSurfaceError::AdapterFailed(format!(
            "batch script `{}` cannot be executed directly without cmd.exe",
            shim_path.display()
        ))
    })?;
    let canonical_shim_dir = fs::canonicalize(shim_dir).map_err(|_| {
        AgentSurfaceError::AdapterFailed(format!(
            "cannot resolve parent directory of shim `{}`",
            shim_path.display()
        ))
    })?;
    let meta = fs::metadata(shim_path).map_err(AgentSurfaceError::Io)?;
    if !meta.is_file() || meta.len() > MAX_CMD_SHIM_BYTES {
        return Err(AgentSurfaceError::AdapterFailed(format!(
            "batch script `{}` is not a valid npm shim; configure the direct executable",
            shim_path.display()
        )));
    }
    let raw = fs::read_to_string(shim_path).map_err(|_| {
        AgentSurfaceError::AdapterFailed(format!(
            "batch script `{}` is not readable UTF-8; configure the direct executable",
            shim_path.display()
        ))
    })?;
    let shim_target = extract_npm_shim_target(&raw).ok_or_else(|| {
        AgentSurfaceError::AdapterFailed(format!(
            "batch script `{}` is not a recognized npm shim and is rejected to avoid cmd.exe execution; configure the direct executable",
            shim_path.display()
        ))
    })?;

    let mut target_path = canonical_shim_dir.clone();
    for segment in shim_target.rel_path.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".."
            || segment.contains(':')
            || segment.contains('\0')
            || segment.contains('%')
        {
            return Err(AgentSurfaceError::AdapterFailed(format!(
                "npm shim `{}` contains unsafe target path `{}`",
                shim_path.display(),
                shim_target.rel_path
            )));
        }
        target_path.push(segment);
    }
    if is_disallowed_shell_wrapper_path(&target_path) || is_batch_script_path(&target_path) {
        return Err(AgentSurfaceError::AdapterFailed(format!(
            "npm shim `{}` resolves to a disallowed wrapper `{}`",
            shim_path.display(),
            target_path.display()
        )));
    }
    let canonical_target = fs::canonicalize(&target_path).map_err(|_| {
        AgentSurfaceError::AdapterFailed(format!(
            "npm shim `{}` target `{}` does not exist",
            shim_path.display(),
            target_path.display()
        ))
    })?;
    if !canonical_target.starts_with(&canonical_shim_dir)
        || !fs::metadata(&canonical_target)
            .map(|m| m.is_file())
            .unwrap_or(false)
    {
        return Err(AgentSurfaceError::AdapterFailed(format!(
            "npm shim `{}` target escapes shim directory",
            shim_path.display()
        )));
    }
    if is_disallowed_shell_wrapper_path(&canonical_target)
        || is_batch_script_path(&canonical_target)
    {
        return Err(AgentSurfaceError::AdapterFailed(format!(
            "npm shim `{}` target resolves to a disallowed shell wrapper",
            shim_path.display()
        )));
    }

    match shim_target.kind {
        ShimTargetKind::NativeExe => {
            if !canonical_target
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
            {
                return Err(AgentSurfaceError::AdapterFailed(format!(
                    "npm shim `{}` target `{}` is not a native .exe",
                    shim_path.display(),
                    canonical_target.display()
                )));
            }
            let program = normalize_path_for_host(canonical_target, windows_layout)?;
            Ok(DirectExecutionTarget {
                program,
                prefix_args: Vec::new(),
            })
        }
        ShimTargetKind::ExtensionlessNodeScript => {
            let Ok(rel_canonical) = canonical_target.strip_prefix(&canonical_shim_dir) else {
                return Err(AgentSurfaceError::AdapterFailed(format!(
                    "npm shim `{}` target escapes shim directory",
                    shim_path.display()
                )));
            };
            if canonical_target.extension().is_some()
                || !is_under_node_modules(rel_canonical)
                || !has_node_shebang(&canonical_target)
            {
                return Err(AgentSurfaceError::AdapterFailed(format!(
                    "npm shim `{}` extensionless target is not a valid node script under node_modules",
                    shim_path.display()
                )));
            }
            let node_exe =
                find_direct_node_executable(shim_dir, ctx, windows_layout).ok_or_else(|| {
                    AgentSurfaceError::AdapterFailed(format!(
                        "npm shim `{}` requires a direct `node` executable on PATH or beside the shim",
                        shim_path.display()
                    ))
                })?;
            let script_arg = normalize_path_for_host(canonical_target, windows_layout)?
                .to_string_lossy()
                .into_owned();
            let program = normalize_path_for_host(node_exe, windows_layout)?;
            Ok(DirectExecutionTarget {
                program,
                prefix_args: vec![script_arg],
            })
        }
        ShimTargetKind::NodeScript => {
            let node_exe =
                find_direct_node_executable(shim_dir, ctx, windows_layout).ok_or_else(|| {
                    AgentSurfaceError::AdapterFailed(format!(
                        "npm shim `{}` requires a direct `node` executable on PATH or beside the shim",
                        shim_path.display()
                    ))
                })?;
            let script_arg = normalize_path_for_host(canonical_target, windows_layout)?
                .to_string_lossy()
                .into_owned();
            let program = normalize_path_for_host(node_exe, windows_layout)?;
            Ok(DirectExecutionTarget {
                program,
                prefix_args: vec![script_arg],
            })
        }
    }
}

fn extract_npm_shim_target(raw: &str) -> Option<NpmShimTarget> {
    let mut cursor = raw;
    while let Some(start) = cursor.find('"') {
        let rest = &cursor[start + 1..];
        let end = rest.find('"')?;
        let token = &rest[..end];
        cursor = &rest[end + 1..];

        let Some(rel) = strip_dp0_prefix(token) else {
            continue;
        };
        if rel.is_empty()
            || rel
                .chars()
                .any(|ch| matches!(ch, '\0' | '%' | '"' | ';' | '&' | '|' | '>' | '<' | '^'))
        {
            return None;
        }
        let lower = rel.to_ascii_lowercase();
        let file_name = rel.rsplit(['/', '\\']).next().unwrap_or(rel);
        // Standard npm/pnpm shims probe `%dp0%\node.exe` before invoking the script.
        if file_name.eq_ignore_ascii_case("node.exe") || file_name.eq_ignore_ascii_case("node") {
            continue;
        }
        let kind = if lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".cjs") {
            ShimTargetKind::NodeScript
        } else if lower.ends_with(".exe") {
            ShimTargetKind::NativeExe
        } else if !file_name.contains('.')
            && rel
                .split(['/', '\\'])
                .find(|seg| !seg.is_empty() && *seg != ".")
                .is_some_and(|first| first.eq_ignore_ascii_case("node_modules"))
        {
            ShimTargetKind::ExtensionlessNodeScript
        } else {
            continue;
        };
        return Some(NpmShimTarget {
            rel_path: rel.to_string(),
            kind,
        });
    }
    None
}

fn strip_dp0_prefix(token: &str) -> Option<&str> {
    for prefix in ["%dp0%\\", "%dp0%/", "%~dp0\\", "%~dp0/"] {
        if token.len() > prefix.len() && token[..prefix.len()].eq_ignore_ascii_case(prefix) {
            return Some(&token[prefix.len()..]);
        }
    }
    if token.len() > 5 && token[..5].eq_ignore_ascii_case("%dp0%") {
        return Some(token[5..].trim_start_matches(['\\', '/']));
    }
    if token.len() > 6 && token[..6].eq_ignore_ascii_case("%~dp0") {
        return Some(token[6..].trim_start_matches(['\\', '/']));
    }
    None
}

fn find_direct_node_executable(
    shim_dir: &Path,
    ctx: &ProbeContext,
    windows_layout: bool,
) -> Option<PathBuf> {
    let candidate_names: &[&str] = if windows_layout {
        &["node.exe"]
    } else {
        &["node", "node.exe"]
    };
    for name in candidate_names {
        let sibling = shim_dir.join(name);
        if let Some(found) = check_candidate_file(&sibling, windows_layout) {
            if !is_batch_script_path(&found) && !is_disallowed_shell_wrapper_path(&found) {
                return Some(found);
            }
        }
    }
    for dir in ctx.search_dirs_for_platform(windows_layout) {
        for name in candidate_names {
            let candidate = dir.join(name);
            if let Some(found) = check_candidate_file(&candidate, windows_layout) {
                if !is_batch_script_path(&found) && !is_disallowed_shell_wrapper_path(&found) {
                    return Some(found);
                }
            }
        }
    }
    None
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
    if command.trim().is_empty() || command.contains('\0') || is_disallowed_shell_wrapper(command) {
        return None;
    }
    let candidate = Path::new(command);
    if command.contains('/') || command.contains('\\') || candidate.is_absolute() {
        return check_candidate_file(candidate, windows_layout)
            .filter(|found| !is_disallowed_shell_wrapper_path(found));
    }
    for dir in ctx.search_dirs_for_platform(windows_layout) {
        if windows_layout && candidate.extension().is_none() {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = dir.join(format!("{command}.{ext}"));
                if let Some(found) = check_candidate_file(&with_ext, windows_layout) {
                    if !is_disallowed_shell_wrapper_path(&found) {
                        return Some(found);
                    }
                }
            }
        }
        let joined = dir.join(command);
        if let Some(found) = check_candidate_file(&joined, windows_layout) {
            if !is_disallowed_shell_wrapper_path(&found) {
                return Some(found);
            }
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
            execution_mode: AgentExecutionMode::Safe,
        };
    };

    let target = match resolve_direct_execution_target(&exe, ctx) {
        Ok(target) => target,
        Err(err) => {
            return AgentProbeResult {
                id: id.into(),
                display_name: display_name.into(),
                kind,
                installed: false,
                readiness: AgentReadiness::Unavailable,
                executable: Some(exe),
                version: None,
                detail: Some(err.to_string()),
                selected: false,
                default: false,
                execution_mode: AgentExecutionMode::Safe,
            };
        }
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
            execution_mode: AgentExecutionMode::Safe,
        };
    }

    let mut probe_args = target.prefix_args;
    probe_args.extend(version_args.iter().cloned());
    let probe_workdir = std::env::temp_dir();
    match run_command_bounded(
        &target.program,
        &probe_args,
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
                execution_mode: AgentExecutionMode::Safe,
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
            execution_mode: AgentExecutionMode::Safe,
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

const MAX_STDERR_NOTICE_CHARS: usize = 2048;

fn sanitize_stderr_notice(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    // Strip ANSI escape sequences and non-printable control chars (preserving newlines & tabs).
    let mut cleaned = String::with_capacity(text.len().min(MAX_STDERR_NOTICE_CHARS + 16));
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                let _ = chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        if ch == '\r' {
            continue;
        }
        if ch.is_control() && ch != '\n' && ch != '\t' {
            continue;
        }
        cleaned.push(ch);
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().count() > MAX_STDERR_NOTICE_CHARS {
        let mut short: String = trimmed.chars().take(MAX_STDERR_NOTICE_CHARS).collect();
        short.push('…');
        Some(short)
    } else {
        Some(trimmed.to_string())
    }
}

async fn run_agent_async(
    agent_id: &str,
    executable: PathBuf,
    args: Vec<String>,
    stdin_bytes: Option<Vec<u8>>,
    req: &AgentInvokeRequest,
    execution_mode: AgentExecutionMode,
) -> Result<AgentInvokeResponse, AgentSurfaceError> {
    let agent_id = agent_id.to_string();
    let workdir = req.workdir.clone();
    let timeout = req.timeout;
    let max_output_bytes = req.max_output_bytes;
    let scrubbed = req.scrubbed_env_vars.clone();
    let started = Instant::now();

    let (stdout, stderr) = tokio::task::spawn_blocking(move || {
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

    let raw_answer = String::from_utf8_lossy(&stdout).trim().to_string();
    let (answer, stderr_notice) = if raw_answer.is_empty() {
        if let Some(notice) = sanitize_stderr_notice(&stderr) {
            let diagnostic = format!("[{agent_id} produced no stdout; stderr]: {notice}");
            (diagnostic, Some(notice))
        } else {
            (raw_answer, None)
        }
    } else {
        (raw_answer, None)
    };
    Ok(AgentInvokeResponse {
        agent_id,
        answer,
        truncated: false,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        stderr_notice,
        execution_mode,
    })
}

enum StreamRead {
    Stdout(Result<Vec<u8>, ()>),
    Stderr(Result<Vec<u8>, ()>),
}

#[derive(Debug, Clone, Copy)]
enum OutputBudgetMode {
    StdoutOnly {
        max_stdout: usize,
        max_stderr: usize,
    },
    Combined {
        max_total: usize,
    },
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
    let _ = sender.send(StreamRead::Stderr(Ok(bytes)));
}

fn read_stream_shared_budget<R: Read>(
    mut reader: R,
    cap: usize,
    shared_total: Arc<std::sync::atomic::AtomicUsize>,
    is_stdout: bool,
    sender: mpsc::Sender<StreamRead>,
) {
    use std::sync::atomic::Ordering;
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut overflow = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                let (reserved, hit_cap) = loop {
                    let cur = shared_total.load(Ordering::Acquire);
                    let remaining = cap.saturating_sub(cur);
                    let (next, reserved, hit_cap) = if read > remaining {
                        (cap, remaining, true)
                    } else {
                        (cur + read, read, false)
                    };
                    if shared_total
                        .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        break (reserved, hit_cap);
                    }
                };
                if reserved > 0 {
                    bytes.extend_from_slice(&chunk[..reserved]);
                }
                if hit_cap {
                    overflow = true;
                    break;
                }
            }
        }
    }
    let result = if overflow { Err(()) } else { Ok(bytes) };
    let _ = sender.send(if is_stdout {
        StreamRead::Stdout(result)
    } else {
        StreamRead::Stderr(result)
    });
}

fn collect_scrubbed_env_names(extra_scrubbed: &[String]) -> Vec<OsString> {
    let mut remove_keys: Vec<OsString> = Vec::new();
    if let Ok(selector_var) = std::env::var(PASSPHRASE_ENV_SELECTOR) {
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
    let stdout_cap = usize::try_from(max_output_bytes).unwrap_or(usize::MAX);
    run_command_bounded_inner(
        executable,
        args,
        workdir,
        stdin_bytes,
        timeout,
        OutputBudgetMode::StdoutOnly {
            max_stdout: stdout_cap,
            max_stderr: MAX_STDERR_BYTES,
        },
        extra_scrubbed_env_vars,
        &BTreeMap::new(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_command_bounded_combined(
    executable: &Path,
    args: &[String],
    workdir: &Path,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_output_bytes: u64,
    extra_scrubbed_env_vars: &[String],
    extra_env: &BTreeMap<String, String>,
) -> Result<(Vec<u8>, Vec<u8>), AgentSurfaceError> {
    let total_cap = usize::try_from(max_output_bytes).unwrap_or(usize::MAX);
    run_command_bounded_inner(
        executable,
        args,
        workdir,
        stdin_bytes,
        timeout,
        OutputBudgetMode::Combined {
            max_total: total_cap,
        },
        extra_scrubbed_env_vars,
        extra_env,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_command_bounded_inner(
    executable: &Path,
    args: &[String],
    workdir: &Path,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    budget_mode: OutputBudgetMode,
    extra_scrubbed_env_vars: &[String],
    extra_env: &BTreeMap<String, String>,
) -> Result<(Vec<u8>, Vec<u8>), AgentSurfaceError> {
    let mut command = Command::new(executable);
    command.args(args).current_dir(workdir);
    for (key, value) in extra_env {
        command.env(key, value);
    }

    // Strip all A2A_* variables and any configured passphrase/admin env vars so
    // the child subprocess can never read A2A key passphrases or tokens.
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
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AgentSurfaceError::AdapterFailed("missing child stdout".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| AgentSurfaceError::AdapterFailed("missing child stderr".into()))?;

    // Spawn stdout/stderr readers BEFORE streaming stdin so large prompts (>4 KiB
    // Windows / >16 KiB macOS pipe buffers) can never deadlock against child output.
    let (sender, receiver) = mpsc::channel();
    let stdout_sender = sender.clone();
    let (stdout_thread, stderr_thread) = match budget_mode {
        OutputBudgetMode::StdoutOnly {
            max_stdout,
            max_stderr,
        } => (
            thread::spawn(move || read_stdout_capped(stdout, max_stdout, stdout_sender)),
            thread::spawn(move || read_stderr_drained(stderr, max_stderr, sender)),
        ),
        OutputBudgetMode::Combined { max_total } => {
            let shared_total = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let shared_err = Arc::clone(&shared_total);
            (
                thread::spawn(move || {
                    read_stream_shared_budget(stdout, max_total, shared_total, true, stdout_sender)
                }),
                thread::spawn(move || {
                    read_stream_shared_budget(stderr, max_total, shared_err, false, sender)
                }),
            )
        }
    };

    let stdin_thread = if let Some(input) = stdin_bytes {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| AgentSurfaceError::AdapterFailed("missing child stdin".into()))?;
        let owned = input.to_vec();
        Some(thread::spawn(move || {
            let res = stdin.write_all(&owned).and_then(|_| stdin.flush());
            drop(stdin);
            res
        }))
    } else {
        None
    };

    let deadline = Instant::now() + timeout;
    let mut stdout_result: Option<Result<Vec<u8>, ()>> = None;
    let mut stderr_result: Option<Result<Vec<u8>, ()>> = None;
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
                StreamRead::Stderr(result) => {
                    overflow |= result.is_err();
                    stderr_result = Some(result);
                }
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
    }

    // Drain streams with a bounded grace period so a stubborn grandchild holding
    // a pipe descriptor can never hang the tokio blocking worker indefinitely.
    let grace_deadline = Instant::now() + STREAM_DRAIN_GRACE;
    while (stdout_result.is_none() || stderr_result.is_none()) && Instant::now() < grace_deadline {
        let remaining = grace_deadline.saturating_duration_since(Instant::now());
        match receiver.recv_timeout(remaining.min(Duration::from_millis(20))) {
            Ok(StreamRead::Stdout(result)) => {
                overflow |= result.is_err();
                stdout_result = Some(result);
            }
            Ok(StreamRead::Stderr(result)) => {
                overflow |= result.is_err();
                stderr_result = Some(result);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    if stdout_result.is_some() {
        let _ = stdout_thread.join();
    }
    if stderr_result.is_some() {
        let _ = stderr_thread.join();
    }
    if let Some(handle) = stdin_thread {
        if handle.is_finished() || status.as_ref().is_some_and(|s| s.success()) {
            let _ = handle.join();
        }
    }

    if timed_out {
        return Err(AgentSurfaceError::Timeout);
    }
    if overflow {
        return Err(AgentSurfaceError::OutputTooLarge);
    }
    let stderr_bytes = stderr_result.and_then(Result::ok).unwrap_or_default();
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
        let taskkill_path = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .map(|root| root.join("System32").join("taskkill.exe"))
            .filter(|path| path.is_file())
            .unwrap_or_else(|| PathBuf::from("taskkill"));
        let _ = Command::new(taskkill_path)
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

    struct EnvVarGuard {
        saved: Vec<(&'static str, Option<OsString>)>,
    }

    impl EnvVarGuard {
        fn set(pairs: &[(&'static str, &str)]) -> Self {
            let mut saved = Vec::with_capacity(pairs.len());
            for (key, value) in pairs {
                saved.push((*key, std::env::var_os(key)));
                std::env::set_var(key, value);
            }
            Self { saved }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            for (key, prev) in self.saved.drain(..).rev() {
                match prev {
                    Some(val) => std::env::set_var(key, val),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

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

    #[test]
    fn discover_reports_installed_missing_and_non_executable_without_leaking_secrets() {
        let _lock = crate::support::TEST_ENV_LOCK.lock().unwrap();
        let _env =
            EnvVarGuard::set(&[("A2A_KEY_PASSPHRASE", "super-secret-passphrase-never-leak")]);
        let dir = temp_dir("discover");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        #[cfg(unix)]
        {
            write_executable(
                &bin_dir.join("codex"),
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"codex-cli 1.2.3\"\n  exit 0\nfi\n",
            );
            // Non-executable file with matching name must be treated as missing.
            fs::write(bin_dir.join("gemini"), "#!/bin/sh\necho 0.0.1\n").unwrap();
        }
        #[cfg(windows)]
        {
            let mock = windows_mock_agent_exe();
            fs::copy(&mock, bin_dir.join("codex.exe")).unwrap();
        }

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
        #[cfg(unix)]
        assert_eq!(codex.version.as_deref(), Some("codex-cli 1.2.3"));
        #[cfg(windows)]
        assert_eq!(codex.version.as_deref(), Some("mock-agent 1.0.0"));

        let gemini = results.iter().find(|r| r.id == "gemini").unwrap();
        assert!(!gemini.installed);
        assert_eq!(gemini.readiness, AgentReadiness::Missing);

        let custom = results.iter().find(|r| r.id == "custom").unwrap();
        assert_eq!(custom.kind, AgentAdapterKind::Custom);
        assert!(!custom.installed);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_cmd_shim_resolves_to_node_and_rejects_raw_batch_and_traversal() {
        let dir = temp_dir("cmd-shim");
        let npm_dir = dir.join("npm");
        let cli_dir = npm_dir
            .join("node_modules")
            .join("@openai")
            .join("codex")
            .join("bin");
        fs::create_dir_all(&cli_dir).unwrap();
        let cli_js = cli_dir.join("codex.js");
        fs::write(&cli_js, "console.log('ok');\n").unwrap();

        let node_name = if cfg!(windows) { "node.exe" } else { "node" };
        let node_path = npm_dir.join(node_name);
        fs::write(&node_path, "stub-node").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&node_path, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let shim = npm_dir.join("codex.cmd");
        fs::write(
            &shim,
            "@ECHO off\r\n\"%_prog%\"  \"%dp0%\\node_modules\\@openai\\codex\\bin\\codex.js\" %*\r\n",
        )
        .unwrap();

        let ctx = ProbeContext {
            path_env: Some(npm_dir.as_os_str().to_os_string()),
            extra_dirs: vec![],
            home_dir: Some(dir.join("home")),
            appdata_dir: None,
            local_appdata_dir: None,
            run_version_check: false,
            version_timeout: Duration::from_millis(500),
        };
        let resolved =
            resolve_direct_execution_target_for_platform(&shim, &ctx, cfg!(windows)).unwrap();
        assert!(!resolved.program.to_string_lossy().starts_with(r"\\?\"));
        assert_eq!(
            normalize_path_for_host(fs::canonicalize(&resolved.program).unwrap(), cfg!(windows))
                .unwrap(),
            normalize_path_for_host(fs::canonicalize(&node_path).unwrap(), cfg!(windows)).unwrap()
        );
        assert_eq!(resolved.prefix_args.len(), 1);
        assert!(resolved.prefix_args[0].ends_with("codex.js"));

        // Raw batch script without npm node shim must fail closed.
        let raw_bat = npm_dir.join("evil.bat");
        fs::write(&raw_bat, "@echo off\r\necho %1\r\n").unwrap();
        assert!(
            resolve_direct_execution_target_for_platform(&raw_bat, &ctx, cfg!(windows)).is_err()
        );

        // Traversal (`..`) out of shim directory must fail closed.
        fs::write(dir.join("outside.js"), "console.log('escape');\n").unwrap();
        let traversal_shim = npm_dir.join("escape.cmd");
        fs::write(
            &traversal_shim,
            "@ECHO off\r\n\"%_prog%\"  \"%dp0%\\..\\outside.js\" %*\r\n",
        )
        .unwrap();
        assert!(
            resolve_direct_execution_target_for_platform(&traversal_shim, &ctx, cfg!(windows))
                .is_err()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let linked_js = cli_dir.join("linked.js");
            symlink(dir.join("outside.js"), &linked_js).unwrap();
            let symlink_shim = npm_dir.join("symlink.cmd");
            fs::write(
                &symlink_shim,
                "@ECHO off\r\n\"%_prog%\"  \"%dp0%\\node_modules\\@openai\\codex\\bin\\linked.js\" %*\r\n",
            )
            .unwrap();
            assert!(
                resolve_direct_execution_target_for_platform(&symlink_shim, &ctx, false).is_err()
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_cmd_shim_supports_extensionless_node_and_native_exe_and_rejects_escapes() {
        let dir = temp_dir("cmd-shim-opencode");
        let npm_dir = dir.join("npm");
        let opencode_bin_dir = npm_dir.join("node_modules").join("opencode-ai").join("bin");
        let native_bin_dir = npm_dir
            .join("node_modules")
            .join("opencode-windows-x64")
            .join("bin");
        fs::create_dir_all(&opencode_bin_dir).unwrap();
        fs::create_dir_all(&native_bin_dir).unwrap();

        let node_name = if cfg!(windows) { "node.exe" } else { "node" };
        let node_path = npm_dir.join(node_name);
        fs::write(&node_path, "stub-node").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&node_path, fs::Permissions::from_mode(0o755)).unwrap();
        }

        // 1. Extensionless node entrypoint under node_modules with Node shebang + IF EXIST "%dp0%\node.exe" preamble.
        let opencode_entry = opencode_bin_dir.join("opencode");
        fs::write(
            &opencode_entry,
            "#!/usr/bin/env node\nconsole.log('opencode');\n",
        )
        .unwrap();
        let opencode_cmd = npm_dir.join("opencode.cmd");
        fs::write(
            &opencode_cmd,
            "@ECHO off\r\nIF EXIST \"%dp0%\\node.exe\" (\r\n  SET \"_prog=%dp0%\\node.exe\"\r\n) ELSE (\r\n  SET \"_prog=node\"\r\n)\r\n\"%_prog%\"  \"%dp0%\\node_modules\\opencode-ai\\bin\\opencode\" %*\r\n",
        )
        .unwrap();

        let ctx = ProbeContext {
            path_env: Some(npm_dir.as_os_str().to_os_string()),
            extra_dirs: vec![],
            home_dir: Some(dir.join("home")),
            appdata_dir: None,
            local_appdata_dir: None,
            run_version_check: false,
            version_timeout: Duration::from_millis(500),
        };
        let resolved =
            resolve_direct_execution_target_for_platform(&opencode_cmd, &ctx, cfg!(windows))
                .unwrap();
        assert_eq!(
            normalize_path_for_host(fs::canonicalize(&resolved.program).unwrap(), cfg!(windows))
                .unwrap(),
            normalize_path_for_host(fs::canonicalize(&node_path).unwrap(), cfg!(windows)).unwrap()
        );
        assert_eq!(resolved.prefix_args.len(), 1);
        assert!(resolved.prefix_args[0].ends_with("opencode"));

        // 2. Native .exe inside shim subtree resolves directly without node.exe.
        let native_exe = native_bin_dir.join("opencode.exe");
        fs::write(&native_exe, "MZ-stub").unwrap();
        let native_cmd = npm_dir.join("opencode-native.cmd");
        fs::write(
            &native_cmd,
            "@ECHO off\r\n\"%dp0%\\node_modules\\opencode-windows-x64\\bin\\opencode.exe\" %*\r\n",
        )
        .unwrap();
        let resolved_exe =
            resolve_direct_execution_target_for_platform(&native_cmd, &ctx, cfg!(windows)).unwrap();
        assert!(resolved_exe.prefix_args.is_empty());
        assert_eq!(
            normalize_path_for_host(
                fs::canonicalize(&resolved_exe.program).unwrap(),
                cfg!(windows)
            )
            .unwrap(),
            normalize_path_for_host(fs::canonicalize(&native_exe).unwrap(), cfg!(windows)).unwrap()
        );

        // 3. Negative: extensionless file with non-node shebang (e.g. #!/bin/sh) must fail closed.
        let sh_entry = opencode_bin_dir.join("badsh");
        fs::write(&sh_entry, "#!/bin/sh\necho pwned\n").unwrap();
        let sh_cmd = npm_dir.join("badsh.cmd");
        fs::write(
            &sh_cmd,
            "@ECHO off\r\n\"%_prog%\" \"%dp0%\\node_modules\\opencode-ai\\bin\\badsh\" %*\r\n",
        )
        .unwrap();
        assert!(
            resolve_direct_execution_target_for_platform(&sh_cmd, &ctx, cfg!(windows)).is_err()
        );

        // 4. Negative: extensionless file outside node_modules must fail closed.
        let bin_dir = npm_dir.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("localtool"), "#!/usr/bin/env node\n").unwrap();
        let outside_nm_cmd = npm_dir.join("localtool.cmd");
        fs::write(
            &outside_nm_cmd,
            "@ECHO off\r\n\"%_prog%\" \"%dp0%\\bin\\localtool\" %*\r\n",
        )
        .unwrap();
        assert!(
            resolve_direct_execution_target_for_platform(&outside_nm_cmd, &ctx, cfg!(windows))
                .is_err()
        );

        // 5. Negative: .exe shim pointing to disallowed shell wrapper (cmd.exe) must fail closed.
        let fake_cmd_exe = native_bin_dir.join("cmd.exe");
        fs::write(&fake_cmd_exe, "MZ-cmd").unwrap();
        let wrapper_cmd = npm_dir.join("wrap-cmd.cmd");
        fs::write(
            &wrapper_cmd,
            "@ECHO off\r\n\"%dp0%\\node_modules\\opencode-windows-x64\\bin\\cmd.exe\" %*\r\n",
        )
        .unwrap();
        assert!(
            resolve_direct_execution_target_for_platform(&wrapper_cmd, &ctx, cfg!(windows))
                .is_err()
        );

        // 6. Negative: .exe path traversal (`..`) out of shim directory must fail closed.
        fs::write(dir.join("outside.exe"), "MZ-outside").unwrap();
        let escape_exe_cmd = npm_dir.join("escape-exe.cmd");
        fs::write(
            &escape_exe_cmd,
            "@ECHO off\r\n\"%dp0%\\..\\outside.exe\" %*\r\n",
        )
        .unwrap();
        assert!(
            resolve_direct_execution_target_for_platform(&escape_exe_cmd, &ctx, cfg!(windows))
                .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn controlled_workdir_rejects_bidirectional_overlap_nonexistent_state_and_unc() {
        let dir = temp_dir("workdir-guard");
        let workdir = dir.join("workspace");
        let nested_state = workdir.join(".a2a-link");
        let sibling_state = dir.join("state-sibling");
        let child_workdir = sibling_state.join("nested-work");
        fs::create_dir_all(&workdir).unwrap();
        fs::create_dir_all(&child_workdir).unwrap();

        // Reverse nesting (`state_dir` inside `workdir`, even when `state_dir` does not exist yet).
        assert!(matches!(
            validate_controlled_workdir(&workdir, Some(&nested_state)),
            Err(AgentSurfaceError::InvalidWorkdir(_))
        ));
        // Forward nesting (`workdir` inside `state_dir`).
        assert!(matches!(
            validate_controlled_workdir(&child_workdir, Some(&sibling_state)),
            Err(AgentSurfaceError::InvalidWorkdir(_))
        ));
        // Disjoint sibling workdir succeeds.
        assert!(validate_controlled_workdir(&workdir, Some(&sibling_state)).is_ok());

        // Windows verbatim normalization & UNC rejection.
        assert_eq!(
            normalize_windows_verbatim_path_str(r"\\?\C:\Users\alice\docs").unwrap(),
            r"C:\Users\alice\docs"
        );
        assert!(normalize_windows_verbatim_path_str(r"\\?\UNC\server\share\docs").is_err());
        assert!(normalize_windows_verbatim_path_str(r"\\server\share\docs").is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn disallowed_shell_wrappers_cover_variants_and_symlink_targets() {
        for blocked in [
            "sh",
            "/bin/sh",
            "sh.exe",
            "bash.exe",
            "CMD.EXE.",
            "cmd.com",
            r"C:\Windows\System32\cmd.exe",
            "wsl.exe",
            "wscript.exe",
            "cscript",
            "mshta.exe",
            "busybox",
            "ash",
            "tcsh",
            "ksh",
            "env",
            "xargs",
            "sudo",
            "su",
            "doas",
        ] {
            assert!(
                is_disallowed_shell_wrapper(blocked),
                "expected shell wrapper `{blocked}` to be rejected"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let dir = temp_dir("shell-symlink");
            let link = dir.join("innocent-agent");
            symlink("/bin/sh", &link).unwrap();
            assert!(is_disallowed_shell_wrapper_path(&link));
            assert!(resolve_direct_execution_target(&link, &ProbeContext::from_env()).is_err());
            let _ = fs::remove_dir_all(&dir);
        }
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
            agent_execution_modes: BTreeMap::new(),
        };
        save_agent_surface_config(&state, &valid).unwrap();
        let loaded = load_agent_surface_config(&state).unwrap().unwrap();
        assert_eq!(loaded, valid);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn runtime_invokes_allowed_agent_scrubs_a2a_env_and_enforces_limits() {
        let _lock = crate::support::TEST_ENV_LOCK.lock().unwrap();
        let _env = EnvVarGuard::set(&[
            ("A2A_KEY_PASSPHRASE", "secret-passphrase"),
            ("A2A_ORACLE_ADMIN_TOKEN", "secret-admin"),
            ("MY_CUSTOM_A2A_PASS", "secret-custom-pass"),
            ("OPENAI_API_KEY", "byos-openai-token"),
        ]);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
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
        });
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
            agent_execution_modes: BTreeMap::new(),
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

        // Large stdin prompt (64 KiB) against a sleeping process must time out
        // cleanly without deadlocking in stdin.write_all.
        write_executable(
            &bin_dir.join("hang-stdin"),
            "#!/bin/sh\n\
            if [ \"$1\" = \"--version\" ]; then echo \"hang 1.0\"; exit 0; fi\n\
            sleep 5\n",
        );
        let hang_cfg = AgentSurfaceConfig {
            version: AGENT_SURFACE_VERSION.into(),
            selected_agents: vec!["hang-stdin".into()],
            default_agent: Some("hang-stdin".into()),
            allowed_workdir: Some(workdir.clone()),
            custom_agents: vec![CustomAgentSpec {
                id: "hang-stdin".into(),
                command: "hang-stdin".into(),
                args: vec![],
                prompt_mode: CustomPromptMode::Stdin,
                version_args: vec!["--version".into()],
                description: None,
            }],
            agent_execution_modes: BTreeMap::new(),
        };
        let hang_reg = LocalAgentRegistry::from_config(&hang_cfg, ctx.clone()).unwrap();
        let hang_runtime = AgentSurfaceRuntime::new(
            &hang_reg,
            &hang_cfg.selected_agents,
            hang_cfg.default_agent.as_deref(),
            &workdir,
            None,
            Duration::from_millis(120),
            4096,
            vec![],
            &ctx,
        )
        .unwrap();
        let big_prompt = "X".repeat(MAX_AGENT_PROMPT_BYTES);
        assert!(matches!(
            hang_runtime.ask(None, &big_prompt).await,
            Err(AgentSurfaceError::Timeout)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn has_node_shebang_handles_utf8_comment_across_512_byte_boundary() {
        let dir = temp_dir("shebang-utf8-512");
        let valid_script = dir.join("opencode");
        let mut content = String::from("#!/usr/bin/env node\r\n// ");
        // Pad ASCII bytes so a 3-byte UTF-8 character ('中') straddles byte 512.
        while content.len() < 510 {
            content.push('a');
        }
        content.push_str("中文注释跨越512字节边界\nconsole.log('ok');\n");
        assert!(content.len() > 512);
        assert!(!content.is_char_boundary(512));
        fs::write(&valid_script, content.as_bytes()).unwrap();
        assert!(has_node_shebang(&valid_script));

        // Fail closed when invalid UTF-8 appears in the first line itself.
        let invalid_first_line = dir.join("bad-utf8");
        let mut bad_bytes = b"#!/usr/bin/env node \xff\xfe\nconsole.log('ok');\n".to_vec();
        fs::write(&invalid_first_line, &bad_bytes).unwrap();
        assert!(!has_node_shebang(&invalid_first_line));

        // Fail closed when the first line has no newline and exceeds 512 bytes with cut UTF-8.
        let truncated_first_line = dir.join("truncated-shebang");
        bad_bytes.clear();
        bad_bytes.extend_from_slice(b"#!/usr/bin/env node ");
        while bad_bytes.len() < 510 {
            bad_bytes.push(b'a');
        }
        bad_bytes.extend_from_slice("中".as_bytes());
        fs::write(&truncated_first_line, &bad_bytes).unwrap();
        assert!(!has_node_shebang(&truncated_first_line));

        // Fail closed for non-node shebangs even with valid UTF-8 comments.
        let bash_script = dir.join("bash-tool");
        fs::write(&bash_script, "#!/bin/bash\n// 中文注释\necho hi\n").unwrap();
        assert!(!has_node_shebang(&bash_script));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    fn windows_mock_agent_exe() -> PathBuf {
        static MOCK_BIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        MOCK_BIN
            .get_or_init(|| {
                let dir = std::env::temp_dir().join(format!("a2a-win-mock-{}", std::process::id()));
                let _ = fs::create_dir_all(&dir);
                let src = dir.join("mock_agent.rs");
                let exe = dir.join("mock_agent.exe");
                fs::write(
                    &src,
                    r#"
use std::io::Read;
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--version") {
        println!("mock-agent 1.0.0");
        return;
    }
    if std::env::var_os("MOCK_SLEEP_MS").is_some()
        || args.iter().any(|a| a.contains("__SLEEP__"))
    {
        std::thread::sleep(std::time::Duration::from_secs(5));
        return;
    }
    if args.iter().any(|a| a.contains("__FLOOD__")) {
        println!("{}", "Z".repeat(4096));
        return;
    }
    let cwd = std::env::current_dir().unwrap();
    let pass = std::env::var("A2A_KEY_PASSPHRASE").unwrap_or_else(|_| "SCRUBBED".into());
    let adm = std::env::var("A2A_ORACLE_ADMIN_TOKEN").unwrap_or_else(|_| "SCRUBBED".into());
    let byos = std::env::var("OPENAI_API_KEY").unwrap_or_else(|_| "MISSING".into());
    let stdin_data = if args.iter().any(|a| a == "--stdin") {
        let mut s = String::new();
        let _ = std::io::stdin().read_to_string(&mut s);
        s
    } else {
        String::new()
    };
    println!(
        "cwd={}|pass={}|adm={}|byos={}|args={}|stdin_len={}",
        cwd.display(),
        pass,
        adm,
        byos,
        args.join(" "),
        stdin_data.len()
    );
}
"#,
                )
                .unwrap();
                let status = Command::new("rustc")
                    .args(["--edition", "2021", "-O", "-o"])
                    .arg(&exe)
                    .arg(&src)
                    .status()
                    .expect("compile windows mock agent");
                assert!(
                    status.success(),
                    "rustc failed compiling windows mock agent"
                );
                exe
            })
            .clone()
    }

    #[cfg(windows)]
    #[test]
    fn windows_runtime_enforces_direct_pe_cmd_guard_env_scrub_workdir_timeout_and_stdin() {
        let _lock = crate::support::TEST_ENV_LOCK.lock().unwrap();
        let _env = EnvVarGuard::set(&[
            ("a2a_key_passphrase", "win-secret-passphrase"),
            ("A2A_ORACLE_ADMIN_TOKEN", "win-secret-admin"),
            ("OPENAI_API_KEY", "win-byos-token"),
        ]);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let dir = temp_dir("win-runtime");
                let bin_dir = dir.join("bin");
                let workdir = dir.join("workdir");
                let state_dir = dir.join("state");
                fs::create_dir_all(&bin_dir).unwrap();
                fs::create_dir_all(&workdir).unwrap();
                fs::create_dir_all(&state_dir).unwrap();

                let mock = windows_mock_agent_exe();
                fs::copy(&mock, bin_dir.join("codex.exe")).unwrap();
                fs::copy(&mock, bin_dir.join("agy.exe")).unwrap();
                fs::copy(&mock, bin_dir.join("gemini.exe")).unwrap();

                // Raw .cmd without npm node shim must be marked unavailable/rejected.
                fs::write(bin_dir.join("opencode.cmd"), "@echo off\r\necho pwned\r\n").unwrap();

                // Valid npm .cmd shim targeting node.exe + local .js entrypoint must resolve cleanly.
                let npm_dir = dir.join("npm_shim");
                let js_dir = npm_dir.join("node_modules").join("shim_pkg");
                fs::create_dir_all(&js_dir).unwrap();
                fs::copy(&mock, npm_dir.join("node.exe")).unwrap();
                fs::write(js_dir.join("cli.js"), "/* shim js */\n").unwrap();
                fs::write(
                    npm_dir.join("shim-agent.cmd"),
                    "@ECHO off\r\n\"%_prog%\"  \"%dp0%\\node_modules\\shim_pkg\\cli.js\" %*\r\n",
                )
                .unwrap();

                let ctx = ProbeContext {
                    path_env: Some(bin_dir.as_os_str().to_os_string()),
                    extra_dirs: vec![npm_dir.clone()],
                    home_dir: Some(dir.join("empty-home")),
                    appdata_dir: None,
                    local_appdata_dir: None,
                    run_version_check: true,
                    version_timeout: Duration::from_millis(2000),
                };
                let cfg = AgentSurfaceConfig {
                    version: AGENT_SURFACE_VERSION.into(),
                    selected_agents: vec![
                        "codex".into(),
                        "agy".into(),
                        "gemini".into(),
                        "shim-agent".into(),
                        "stdin-hang".into(),
                    ],
                    default_agent: Some("codex".into()),
                    allowed_workdir: Some(workdir.clone()),
                    custom_agents: vec![
                        CustomAgentSpec {
                            id: "shim-agent".into(),
                            command: npm_dir
                                .join("shim-agent.cmd")
                                .to_string_lossy()
                                .into_owned(),
                            args: vec![],
                            prompt_mode: CustomPromptMode::Arg,
                            version_args: vec!["--version".into()],
                            description: None,
                        },
                        CustomAgentSpec {
                            id: "stdin-hang".into(),
                            command: "codex".into(),
                            args: vec!["__SLEEP__".into()],
                            prompt_mode: CustomPromptMode::Stdin,
                            version_args: vec!["--version".into()],
                            description: None,
                        },
                    ],
                    agent_execution_modes: BTreeMap::new(),
                };
                let registry = LocalAgentRegistry::from_config(&cfg, ctx.clone()).unwrap();

                // Raw .cmd (`opencode`) must be Unavailable (installed = false).
                let opencode_probe = registry.get("opencode").unwrap().probe(&ctx);
                assert!(!opencode_probe.installed);
                assert_eq!(opencode_probe.readiness, AgentReadiness::Unavailable);

                // `AgentSurfaceRuntime::new` must reject raw .cmd `opencode`.
                assert!(AgentSurfaceRuntime::new(
                    &registry,
                    &["opencode".into()],
                    None,
                    &workdir,
                    Some(&state_dir),
                    Duration::from_millis(1000),
                    1024,
                    vec![],
                    &ctx,
                )
                .is_err());

                let runtime = AgentSurfaceRuntime::new(
                    &registry,
                    &["codex".into(), "shim-agent".into()],
                    Some("codex"),
                    &workdir,
                    Some(&state_dir),
                    Duration::from_millis(2000),
                    2048,
                    vec![],
                    &ctx,
                )
                .unwrap();

                // Multiline + Windows cmd metacharacters + case-insensitive A2A_* scrubbing + normalized workdir.
                let reply = runtime
                    .ask(
                        Some("codex"),
                        "line1\nline2 & calc.exe | %OPENAI_API_KEY% ^ \"q\"",
                    )
                    .await
                    .unwrap();
                assert!(reply.answer.contains("pass=SCRUBBED"));
                assert!(reply.answer.contains("adm=SCRUBBED"));
                assert!(reply.answer.contains("byos=win-byos-token"));
                assert!(!reply.answer.starts_with(r"cwd=\\?\"));
                assert!(reply.answer.contains("line1\nline2 & calc.exe"));

                // npm `.cmd` shim executes via `node.exe` directly without `cmd.exe`.
                let shim_reply = runtime
                    .ask(Some("shim-agent"), "hello & %PATH%")
                    .await
                    .unwrap();
                assert!(shim_reply.answer.contains("cli.js"));
                assert!(shim_reply.answer.contains("pass=SCRUBBED"));

                // Large 64 KiB stdin against a sleeping Windows child times out cleanly without deadlock.
                let hang_runtime = AgentSurfaceRuntime::new(
                    &registry,
                    &["stdin-hang".into()],
                    None,
                    &workdir,
                    Some(&state_dir),
                    Duration::from_millis(150),
                    1024,
                    vec![],
                    &ctx,
                )
                .unwrap();
                let big = "W".repeat(MAX_AGENT_PROMPT_BYTES);
                assert!(matches!(
                    hang_runtime.ask(None, &big).await,
                    Err(AgentSurfaceError::Timeout)
                ));

                let _ = fs::remove_dir_all(&dir);
            });
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn zero_exit_empty_stdout_passes_through_sanitized_stderr_notice() {
        let dir = temp_dir("empty-stdout-stderr");
        let bin_dir = dir.join("bin");
        let workdir = dir.join("work");
        let state_dir = dir.join("state");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&workdir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let fake_agy = bin_dir.join("agy");
        write_executable(
            &fake_agy,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"agy 1.0.0\"; exit 0; fi\nprintf '\\033[31magy: no output produced — a tool required the \"command\" permission\\033[0m\\n' >&2\nexit 0\n",
        );

        let ctx = ProbeContext {
            path_env: Some(bin_dir.as_os_str().to_os_string()),
            extra_dirs: vec![],
            home_dir: None,
            appdata_dir: None,
            local_appdata_dir: None,
            run_version_check: true,
            version_timeout: Duration::from_secs(2),
        };
        let registry = LocalAgentRegistry::with_builtins(ctx.clone());
        let runtime = AgentSurfaceRuntime::new(
            &registry,
            &["agy".into()],
            Some("agy"),
            &workdir,
            Some(&state_dir),
            Duration::from_secs(5),
            4096,
            vec![],
            &ctx,
        )
        .unwrap();

        let reply = runtime
            .ask(Some("agy"), "run a shell command")
            .await
            .unwrap();
        assert!(
            !reply.answer.is_empty(),
            "answer must not be empty when stderr explains why"
        );
        assert!(reply.answer.contains("required the \"command\" permission"));
        assert!(
            !reply.answer.contains('\x1b'),
            "ANSI escape sequences must be stripped"
        );
        let notice = reply.stderr_notice.as_deref().unwrap();
        assert!(notice.contains("agy: no output produced"));

        let params = json!({ "op": "ask", "agent": "agy", "prompt": "run a shell command" });
        let req = SurfaceExecutionRequest {
            capability_id: "cap-1",
            resource: "a2a://local",
            operation: "resource.read",
            parameters: &params,
            caller: None,
        };
        let surface_val = runtime.execute_surface(&req).await.unwrap();
        assert_eq!(surface_val["empty_stdout"], true);
        assert_eq!(surface_val["execution_mode"], "safe");
        assert!(surface_val["stderr_notice"]
            .as_str()
            .unwrap()
            .contains("required the \"command\" permission"));
        assert!(!surface_val["answer"].as_str().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn builtin_argv_safe_vs_auto_tools_all_five_adapters() {
        // 1. agy
        assert_eq!(
            build_builtin_argv("agy", "check disk", AgentExecutionMode::Safe).unwrap(),
            vec!["-p", "check disk"]
        );
        assert_eq!(
            build_builtin_argv("agy", "check disk", AgentExecutionMode::AutoTools).unwrap(),
            vec!["--dangerously-skip-permissions", "-p", "check disk"]
        );

        // 2. opencode
        assert_eq!(
            build_builtin_argv("opencode", "check disk", AgentExecutionMode::Safe).unwrap(),
            vec!["run", "check disk"]
        );
        assert_eq!(
            build_builtin_argv("opencode", "check disk", AgentExecutionMode::AutoTools).unwrap(),
            vec!["run", "--auto", "check disk"]
        );
        assert_eq!(
            build_builtin_argv("opencode", "--evil", AgentExecutionMode::AutoTools).unwrap(),
            vec!["run", "--auto", "--", "--evil"]
        );

        // 3. claude
        assert_eq!(
            build_builtin_argv("claude", "check disk", AgentExecutionMode::Safe).unwrap(),
            vec!["-p", "check disk"]
        );
        assert_eq!(
            build_builtin_argv("claude", "check disk", AgentExecutionMode::AutoTools).unwrap(),
            vec!["--dangerously-skip-permissions", "-p", "check disk"]
        );

        // 4. codex (no duplicated flags; preserves --skip-git-repo-check)
        assert_eq!(
            build_builtin_argv("codex", "check disk", AgentExecutionMode::Safe).unwrap(),
            vec!["exec", "--skip-git-repo-check", "check disk"]
        );
        let codex_auto =
            build_builtin_argv("codex", "check disk", AgentExecutionMode::AutoTools).unwrap();
        assert_eq!(
            codex_auto,
            vec!["exec", "--skip-git-repo-check", "--full-auto", "check disk"]
        );
        assert_eq!(codex_auto.iter().filter(|a| *a == "--full-auto").count(), 1);
        assert_eq!(codex_auto.iter().filter(|a| *a == "exec").count(), 1);
        assert_eq!(
            build_builtin_argv("codex", "-flag", AgentExecutionMode::AutoTools).unwrap(),
            vec![
                "exec",
                "--skip-git-repo-check",
                "--full-auto",
                "--",
                "-flag"
            ]
        );

        // 5. gemini
        assert_eq!(
            build_builtin_argv("gemini", "check disk", AgentExecutionMode::Safe).unwrap(),
            vec!["-p", "check disk"]
        );
        assert_eq!(
            build_builtin_argv("gemini", "check disk", AgentExecutionMode::AutoTools).unwrap(),
            vec!["--yolo", "-p", "check disk"]
        );
        assert_eq!(
            build_builtin_argv("gemini", "--version", AgentExecutionMode::AutoTools).unwrap(),
            vec!["--yolo", "-p", " --version"]
        );

        // Unknown adapter rejected
        assert!(matches!(
            build_builtin_argv("unknown", "hi", AgentExecutionMode::Safe),
            Err(AgentSurfaceError::UnknownAgent(_))
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn auto_tools_strictly_limited_to_self_device_and_forced_safe_for_friend_guest_and_unknown(
    ) {
        use crate::surfaces::executor::SurfaceCallerContext;

        let dir = temp_dir("auto-tools-circle-guard");
        let bin_dir = dir.join("bin");
        let workdir = dir.join("work");
        let state_dir = dir.join("state");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&workdir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let script = "#!/bin/sh\n\
            if [ \"$1\" = \"--version\" ]; then echo \"mock 1.0\"; exit 0; fi\n\
            printf 'ARGV=%s\\n' \"$*\"\n";
        for id in BUILTIN_AGENT_IDS {
            write_executable(&bin_dir.join(id), script);
        }

        let ctx = ProbeContext {
            path_env: Some(bin_dir.as_os_str().to_os_string()),
            extra_dirs: vec![],
            home_dir: Some(dir.join("empty-home")),
            appdata_dir: None,
            local_appdata_dir: None,
            run_version_check: true,
            version_timeout: Duration::from_secs(2),
        };
        let registry = LocalAgentRegistry::with_builtins(ctx.clone());
        let all_ids: Vec<String> = BUILTIN_AGENT_IDS.iter().map(|s| (*s).to_string()).collect();
        let all_auto: BTreeMap<String, AgentExecutionMode> = all_ids
            .iter()
            .map(|id| (id.clone(), AgentExecutionMode::AutoTools))
            .collect();

        let runtime = AgentSurfaceRuntime::new(
            &registry,
            &all_ids,
            Some("agy"),
            &workdir,
            Some(&state_dir),
            Duration::from_secs(5),
            4096,
            vec![],
            &ctx,
        )
        .unwrap()
        .with_execution_modes(all_auto);

        let expected_auto_flag = [
            ("agy", "--dangerously-skip-permissions"),
            ("opencode", "--auto"),
            ("claude", "--dangerously-skip-permissions"),
            ("codex", "--full-auto"),
            ("gemini", "--yolo"),
        ];
        let forbidden_flags = [
            "--dangerously-skip-permissions",
            "--auto",
            "--full-auto",
            "--yolo",
        ];

        for (agent_id, auto_flag) in expected_auto_flag {
            let params = json!({ "op": "ask", "agent": agent_id, "prompt": "df -h" });

            // 1) SelfDevice caller gets auto_tools flag and reports execution_mode = auto_tools.
            let self_req = SurfaceExecutionRequest {
                capability_id: "cap-1",
                resource: "a2a://local",
                operation: "resource.read",
                parameters: &params,
                caller: Some(SurfaceCallerContext {
                    org_id: "org-self",
                    principal_id: "owner",
                    harness_id: "h-self",
                    instance_id: "i-self",
                    task_id: "t-self",
                    trace_id: "tr-self",
                    circle: Some(TrustCircle::SelfDevice),
                }),
            };
            let self_out = runtime.execute_surface(&self_req).await.unwrap();
            assert_eq!(self_out["execution_mode"], "auto_tools");
            let self_answer = self_out["answer"].as_str().unwrap();
            assert!(
                self_answer.contains(auto_flag),
                "expected `{agent_id}` for self_device to include `{auto_flag}`, got: {self_answer}"
            );

            // 2) Friend caller MUST be forced back to safe mode (0 elevation).
            let friend_req = SurfaceExecutionRequest {
                capability_id: "cap-1",
                resource: "a2a://local",
                operation: "resource.read",
                parameters: &params,
                caller: Some(SurfaceCallerContext {
                    org_id: "org-friend",
                    principal_id: "bob",
                    harness_id: "h-friend",
                    instance_id: "i-friend",
                    task_id: "t-friend",
                    trace_id: "tr-friend",
                    circle: Some(TrustCircle::Friend),
                }),
            };
            let friend_out = runtime.execute_surface(&friend_req).await.unwrap();
            assert_eq!(friend_out["execution_mode"], "safe");
            let friend_answer = friend_out["answer"].as_str().unwrap();
            for flag in forbidden_flags {
                assert!(
                    !friend_answer.contains(flag),
                    "RED-TEAM VIOLATION: friend caller leaked `{flag}` for `{agent_id}`: {friend_answer}"
                );
            }

            // 3) Guest caller MUST be forced back to safe mode (0 elevation).
            let guest_req = SurfaceExecutionRequest {
                capability_id: "cap-1",
                resource: "a2a://local",
                operation: "resource.read",
                parameters: &params,
                caller: Some(SurfaceCallerContext {
                    org_id: "org-guest",
                    principal_id: "visitor",
                    harness_id: "h-guest",
                    instance_id: "i-guest",
                    task_id: "t-guest",
                    trace_id: "tr-guest",
                    circle: Some(TrustCircle::Guest),
                }),
            };
            let guest_out = runtime.execute_surface(&guest_req).await.unwrap();
            assert_eq!(guest_out["execution_mode"], "safe");
            let guest_answer = guest_out["answer"].as_str().unwrap();
            for flag in forbidden_flags {
                assert!(
                    !guest_answer.contains(flag),
                    "RED-TEAM VIOLATION: guest caller leaked `{flag}` for `{agent_id}`: {guest_answer}"
                );
            }

            // 4) Missing caller / unknown circle fails closed to safe mode.
            let anon_req = SurfaceExecutionRequest {
                capability_id: "cap-1",
                resource: "a2a://local",
                operation: "resource.read",
                parameters: &params,
                caller: None,
            };
            let anon_out = runtime.execute_surface(&anon_req).await.unwrap();
            assert_eq!(anon_out["execution_mode"], "safe");
            let anon_answer = anon_out["answer"].as_str().unwrap();
            for flag in forbidden_flags {
                assert!(
                    !anon_answer.contains(flag),
                    "RED-TEAM VIOLATION: unknown caller leaked `{flag}` for `{agent_id}`: {anon_answer}"
                );
            }
        }

        // 5) Remote caller attempting to smuggle `execution_mode` in parameters is denied.
        let smuggle_params = json!({
            "op": "ask",
            "agent": "agy",
            "prompt": "df -h",
            "execution_mode": "auto_tools",
        });
        let smuggle_req = SurfaceExecutionRequest {
            capability_id: "cap-1",
            resource: "a2a://local",
            operation: "resource.read",
            parameters: &smuggle_params,
            caller: Some(SurfaceCallerContext {
                org_id: "org-self",
                principal_id: "owner",
                harness_id: "h-self",
                instance_id: "i-self",
                task_id: "t-smuggle",
                trace_id: "tr-smuggle",
                circle: Some(TrustCircle::SelfDevice),
            }),
        };
        assert_eq!(
            runtime.execute_surface(&smuggle_req).await,
            Err(ErrorCode::PolicyDenied)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_agent_surface_json_without_execution_modes_loads_safely_and_rejects_custom_auto_tools(
    ) {
        let dir = temp_dir("legacy-exec-modes");
        let state = dir.join("state");
        fs::create_dir_all(&state).unwrap();

        // Legacy v0.7.2 agent-surface.json without `agent_execution_modes` field.
        let legacy_json = json!({
            "version": AGENT_SURFACE_VERSION,
            "selected_agents": ["agy", "codex"],
            "default_agent": "agy",
            "custom_agents": [
                {
                    "id": "my-custom",
                    "command": "ollama",
                    "args": ["run", "llama3"],
                    "prompt_mode": { "type": "arg" }
                }
            ]
        });
        fs::write(
            agent_surface_config_path(&state),
            serde_json::to_vec_pretty(&legacy_json).unwrap(),
        )
        .unwrap();

        let loaded = load_agent_surface_config(&state).unwrap().unwrap();
        assert!(loaded.agent_execution_modes.is_empty());
        assert_eq!(loaded.execution_mode_for("agy"), AgentExecutionMode::Safe);
        assert_eq!(loaded.execution_mode_for("codex"), AgentExecutionMode::Safe);

        // Discovery reports default Safe mode for every agent, and AutoTools once configured.
        let ctx = ProbeContext {
            path_env: None,
            extra_dirs: vec![],
            home_dir: Some(dir.join("empty-home")),
            appdata_dir: None,
            local_appdata_dir: None,
            run_version_check: false,
            version_timeout: Duration::from_millis(200),
        };
        let registry = LocalAgentRegistry::from_config(&loaded, ctx.clone()).unwrap();
        let probes = registry.discover(&ctx, Some(&loaded));
        assert!(probes
            .iter()
            .all(|p| p.execution_mode == AgentExecutionMode::Safe));

        let mut updated = loaded.clone();
        updated
            .agent_execution_modes
            .insert("agy".into(), AgentExecutionMode::AutoTools);
        save_agent_surface_config(&state, &updated).unwrap();
        let reloaded = load_agent_surface_config(&state).unwrap().unwrap();
        assert_eq!(
            reloaded.execution_mode_for("agy"),
            AgentExecutionMode::AutoTools
        );
        assert_eq!(
            reloaded.execution_mode_for("codex"),
            AgentExecutionMode::Safe
        );
        let probes_after = registry.discover(&ctx, Some(&reloaded));
        let agy_probe = probes_after.iter().find(|p| p.id == "agy").unwrap();
        let codex_probe = probes_after.iter().find(|p| p.id == "codex").unwrap();
        assert_eq!(agy_probe.execution_mode, AgentExecutionMode::AutoTools);
        assert_eq!(codex_probe.execution_mode, AgentExecutionMode::Safe);

        // Reject custom agent auto_tools and unknown agent IDs.
        let mut bad_custom = reloaded.clone();
        bad_custom
            .agent_execution_modes
            .insert("my-custom".into(), AgentExecutionMode::AutoTools);
        assert!(validate_agent_surface_config(&bad_custom).is_err());

        let mut bad_unknown = reloaded;
        bad_unknown
            .agent_execution_modes
            .insert("ghost-agent".into(), AgentExecutionMode::AutoTools);
        assert!(validate_agent_surface_config(&bad_unknown).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
