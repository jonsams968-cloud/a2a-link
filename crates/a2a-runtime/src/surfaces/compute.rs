//! Pluggable, declarative local compute/GPU execution surface (`Compute Surface`).
//!
//! Local administrators explicitly register named compute/inference job templates
//! in `<state-dir>/compute-surface.json` (fixed absolute executable path, fixed
//! argument template, typed parameter whitelist, bound working directory,
//! CPU/GPU device tags, timeout, output byte limit, and approval policy).
//!
//! Remote callers may only invoke `list_jobs` (sanitized catalog discovery) or
//! `run_job` referencing a registered `job_id` with strictly validated typed
//! parameters. Supplying arbitrary executables, arbitrary CLI flags, shell
//! wrappers (`sh -c`, `cmd /C`), path traversal, or `A2A_*` environment leaks
//! is rejected fail-closed.

use crate::support::{
    restrict_dir, validate_identifier, write_atomic_file_restricted, L0Error, L0Result,
    PASSPHRASE_ENV_SELECTOR,
};
use crate::surfaces::agents::{
    canonicalize_with_nonexistent_tail, is_disallowed_shell_wrapper,
    is_disallowed_shell_wrapper_path, normalize_path_for_host, normalize_windows_verbatim_path_str,
    path_starts_with_for_platform, resolve_direct_execution_target, run_command_bounded_combined,
    validate_controlled_workdir, AgentSurfaceError, DirectExecutionTarget, ProbeContext,
};
use crate::surfaces::executor::{SurfaceExecutionRequest, SurfaceExecutor, SurfaceKind};
use a2a_protocol::ErrorCode;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const COMPUTE_SURFACE_CONFIG_FILE: &str = "compute-surface.json";
pub const COMPUTE_SURFACE_VERSION: &str = "a2a-compute-surface/v1";
pub const DEFAULT_COMPUTE_TIMEOUT_MS: u64 = 60_000;
pub const MAX_COMPUTE_TIMEOUT_MS: u64 = 600_000;
pub const DEFAULT_COMPUTE_MAX_OUTPUT_BYTES: u64 = 64 * 1024;
pub const MAX_COMPUTE_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_COMPUTE_JOBS: usize = 64;
pub const MAX_COMPUTE_PARAMS: usize = 32;
pub const MAX_COMPUTE_PARAM_VALUE_BYTES: usize = 4096;
pub const MAX_COMPUTE_TEXT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputeDevice {
    Cpu,
    Gpu,
    Npu,
    Auto,
}

impl ComputeDevice {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Gpu => "gpu",
            Self::Npu => "npu",
            Self::Auto => "auto",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputeApprovalPolicy {
    /// Fail-closed default: requires an explicit human approval gate (Stage 3
    /// `v0.5-3`) before remote `run_job` execution is permitted.
    #[default]
    RequireApproval,
    /// Explicitly marked by the local administrator as safe, deterministic,
    /// read-only controlled compute permitted on L0 `resource.read`.
    ReadOnlyControlled,
}

impl ComputeApprovalPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RequireApproval => "require_approval",
            Self::ReadOnlyControlled => "read_only_controlled",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ComputeParamType {
    /// Safe identifier `[A-Za-z0-9._-]+`, bounded length, no `..`, no leading `-`.
    Identifier {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_len: Option<usize>,
    },
    /// Bounded 64-bit integer.
    Integer {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max: Option<i64>,
    },
    /// Bounded finite decimal/floating number (bounds stored as decimal strings
    /// to preserve `Eq`).
    Number {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max: Option<String>,
    },
    /// Boolean flag (`true` or `false`).
    Boolean,
    /// Explicit closed allowlist of string values.
    Enum { values: Vec<String> },
    /// Relative path confined strictly inside the job's bound `workdir`.
    RelativePath {
        #[serde(default)]
        must_exist: bool,
    },
    /// Single-line bounded text (no NUL/CR/LF; leading `-` blocked unless after `--` or `=`).
    Text {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<usize>,
    },
}

impl ComputeParamType {
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Identifier { .. } => "identifier",
            Self::Integer { .. } => "integer",
            Self::Number { .. } => "number",
            Self::Boolean => "boolean",
            Self::Enum { .. } => "enum",
            Self::RelativePath { .. } => "relative_path",
            Self::Text { .. } => "text",
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_compute_timeout_ms() -> u64 {
    DEFAULT_COMPUTE_TIMEOUT_MS
}

fn default_compute_max_output_bytes() -> u64 {
    DEFAULT_COMPUTE_MAX_OUTPUT_BYTES
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeParamSpec {
    pub name: String,
    pub schema: ComputeParamType,
    #[serde(default = "default_true")]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeJobSpec {
    pub id: String,
    pub executable: PathBuf,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args_template: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<ComputeParamSpec>,
    pub workdir: PathBuf,
    pub device: ComputeDevice,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
    #[serde(default)]
    pub approval_policy: ComputeApprovalPolicy,
    #[serde(default = "default_compute_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_compute_max_output_bytes")]
    pub max_output_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeSurfaceConfig {
    pub version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jobs: Vec<ComputeJobSpec>,
}

impl Default for ComputeSurfaceConfig {
    fn default() -> Self {
        Self {
            version: COMPUTE_SURFACE_VERSION.into(),
            jobs: Vec::new(),
        }
    }
}

/// Sanitized parameter descriptor exposed to discovery, remote `list_jobs`,
/// and the local Web UI (`v0.5-2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeParamSummary {
    pub name: String,
    pub param_type: String,
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Sanitized compute job descriptor exposed to discovery, remote `list_jobs`,
/// and the local Web UI (`v0.5-2`). Never includes host filesystem paths,
/// raw `args_template`, or `env`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeJobSummary {
    pub id: String,
    pub device: ComputeDevice,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
    pub approval_policy: ComputeApprovalPolicy,
    pub timeout_ms: u64,
    pub max_output_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<ComputeParamSummary>,
}

/// Local-admin readiness view for `a2a-node compute list` and local status panels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeJobAdminView {
    pub id: String,
    pub executable: PathBuf,
    pub workdir: PathBuf,
    pub device: ComputeDevice,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
    pub approval_policy: ComputeApprovalPolicy,
    pub timeout_ms: u64,
    pub max_output_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub params: Vec<ComputeParamSummary>,
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeRunResponse {
    pub job_id: String,
    pub device: ComputeDevice,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
    pub approval_policy: ComputeApprovalPolicy,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
}

#[derive(Debug)]
pub enum ComputeSurfaceError {
    InvalidRequest(String),
    UnknownJob(String),
    ApprovalRequired(String),
    ApprovalRejected(ErrorCode, String),
    InvalidExecutable(String),
    InvalidWorkdir(String),
    OutputTooLarge,
    Timeout,
    ExecutionFailed(String),
    Io(std::io::Error),
}

impl std::fmt::Display for ComputeSurfaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRequest(msg) => write!(f, "invalid compute request: {msg}"),
            Self::UnknownJob(id) => write!(f, "unregistered compute job `{id}`"),
            Self::ApprovalRequired(id) => {
                write!(f, "compute job `{id}` requires human approval")
            }
            Self::ApprovalRejected(code, msg) => {
                write!(f, "compute job approval rejected ({code:?}): {msg}")
            }
            Self::InvalidExecutable(msg) => write!(f, "invalid compute executable: {msg}"),
            Self::InvalidWorkdir(msg) => write!(f, "invalid compute workdir: {msg}"),
            Self::OutputTooLarge => write!(f, "compute job output exceeds byte limit"),
            Self::Timeout => write!(f, "compute job execution timed out"),
            Self::ExecutionFailed(msg) => write!(f, "compute job failed: {msg}"),
            Self::Io(error) => write!(f, "compute job io error: {error}"),
        }
    }
}

impl std::error::Error for ComputeSurfaceError {}

impl From<std::io::Error> for ComputeSurfaceError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<AgentSurfaceError> for ComputeSurfaceError {
    fn from(error: AgentSurfaceError) -> Self {
        match error {
            AgentSurfaceError::OutputTooLarge => Self::OutputTooLarge,
            AgentSurfaceError::Timeout => Self::Timeout,
            AgentSurfaceError::InvalidWorkdir(msg) => Self::InvalidWorkdir(msg),
            AgentSurfaceError::InvalidRequest(msg) => Self::InvalidRequest(msg),
            AgentSurfaceError::Io(err) => Self::Io(err),
            other => Self::ExecutionFailed(other.to_string()),
        }
    }
}

impl ComputeSurfaceError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::OutputTooLarge => ErrorCode::EnvPayloadTooLarge,
            Self::Timeout => ErrorCode::EnvDeadlineExceeded,
            Self::ApprovalRequired(_) => ErrorCode::ApprovalRequired,
            Self::ApprovalRejected(code, _) => *code,
            Self::InvalidRequest(_)
            | Self::UnknownJob(_)
            | Self::InvalidExecutable(_)
            | Self::InvalidWorkdir(_)
            | Self::ExecutionFailed(_)
            | Self::Io(_) => ErrorCode::PolicyDenied,
        }
    }
}

/// Extension hook for Stage 3 (`v0.5-3` Approval Gate) to authorize
/// `ComputeApprovalPolicy::RequireApproval` jobs using a cryptographic
/// single-use `ApprovalTicket`.
#[async_trait]
pub trait ComputeApprovalGate: Send + Sync {
    async fn precheck_execution(
        &self,
        _request: Option<&SurfaceExecutionRequest<'_>>,
    ) -> Result<(), ErrorCode> {
        Ok(())
    }

    async fn authorize_job(
        &self,
        request: Option<&SurfaceExecutionRequest<'_>>,
        job: &ComputeJobSpec,
        validated_params: &BTreeMap<String, Value>,
    ) -> Result<(), ErrorCode>;
}

#[derive(Debug, Clone)]
enum ArgTemplateSegment {
    Literal(String),
    Placeholder(String),
}

fn parse_arg_template_token(token: &str) -> Result<Vec<ArgTemplateSegment>, L0Error> {
    if token.contains('\0') {
        return Err(L0Error::State(
            "compute args_template must not contain NUL bytes".into(),
        ));
    }
    let mut segments = Vec::new();
    let mut rest = token;
    while let Some(open) = rest.find('{') {
        let prefix = &rest[..open];
        if prefix.contains('}') {
            return Err(L0Error::State(format!(
                "compute args_template token `{token}` has unmatched `}}`"
            )));
        }
        if !prefix.is_empty() {
            segments.push(ArgTemplateSegment::Literal(prefix.to_string()));
        }
        let after_open = &rest[open + 1..];
        let close = after_open.find('}').ok_or_else(|| {
            L0Error::State(format!(
                "compute args_template token `{token}` has unclosed `{{`"
            ))
        })?;
        let name = &after_open[..close];
        if name.contains('{') {
            return Err(L0Error::State(format!(
                "compute args_template token `{token}` has nested `{{`"
            )));
        }
        validate_identifier("compute parameter", name)?;
        segments.push(ArgTemplateSegment::Placeholder(name.to_string()));
        rest = &after_open[close + 1..];
    }
    if rest.contains('}') {
        return Err(L0Error::State(format!(
            "compute args_template token `{token}` has unmatched `}}`"
        )));
    }
    if !rest.is_empty() {
        segments.push(ArgTemplateSegment::Literal(rest.to_string()));
    }
    Ok(segments)
}

pub fn compute_surface_config_path(state_dir: &Path) -> PathBuf {
    state_dir.join(COMPUTE_SURFACE_CONFIG_FILE)
}

pub fn load_compute_surface_config(state_dir: &Path) -> L0Result<Option<ComputeSurfaceConfig>> {
    let path = compute_surface_config_path(state_dir);
    match fs::read(&path) {
        Ok(bytes) => {
            let cfg: ComputeSurfaceConfig = serde_json::from_slice(&bytes)?;
            validate_compute_surface_config(&cfg)?;
            Ok(Some(cfg))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(L0Error::Io(error)),
    }
}

pub fn save_compute_surface_config(
    state_dir: &Path,
    config: &ComputeSurfaceConfig,
) -> L0Result<PathBuf> {
    validate_compute_surface_config(config)?;
    fs::create_dir_all(state_dir)?;
    restrict_dir(state_dir)?;
    let path = compute_surface_config_path(state_dir);
    let mut bytes = serde_json::to_vec_pretty(config)?;
    bytes.push(b'\n');
    write_atomic_file_restricted(&path, &bytes)?;
    Ok(path)
}

pub fn summarize_compute_job(job: &ComputeJobSpec) -> ComputeJobSummary {
    ComputeJobSummary {
        id: job.id.clone(),
        device: job.device,
        device_label: job.device_label.clone(),
        approval_policy: job.approval_policy,
        timeout_ms: job.timeout_ms,
        max_output_bytes: job.max_output_bytes,
        description: job.description.clone(),
        params: job
            .params
            .iter()
            .map(|p| ComputeParamSummary {
                name: p.name.clone(),
                param_type: p.schema.type_name().to_string(),
                required: p.required,
                description: p.description.clone(),
            })
            .collect(),
    }
}

pub fn inspect_compute_jobs(
    config: &ComputeSurfaceConfig,
    state_dir: Option<&Path>,
    probe_ctx: &ProbeContext,
) -> Vec<ComputeJobAdminView> {
    config
        .jobs
        .iter()
        .map(|job| {
            let status = (|| -> Result<(), ComputeSurfaceError> {
                validate_compute_job_spec(job)
                    .map_err(|e| ComputeSurfaceError::InvalidRequest(e.to_string()))?;
                let _ = validate_controlled_workdir(&job.workdir, state_dir)?;
                let _ = resolve_compute_executable(&job.executable, probe_ctx)?;
                Ok(())
            })();
            let summary = summarize_compute_job(job);
            ComputeJobAdminView {
                id: summary.id,
                executable: job.executable.clone(),
                workdir: job.workdir.clone(),
                device: summary.device,
                device_label: summary.device_label,
                approval_policy: summary.approval_policy,
                timeout_ms: summary.timeout_ms,
                max_output_bytes: summary.max_output_bytes,
                description: summary.description,
                params: summary.params,
                ready: status.is_ok(),
                detail: status.err().map(|e| e.to_string()),
            }
        })
        .collect()
}

pub fn validate_compute_surface_config(config: &ComputeSurfaceConfig) -> L0Result<()> {
    if config.version != COMPUTE_SURFACE_VERSION {
        return Err(L0Error::State(format!(
            "unsupported compute-surface.json version `{}`",
            config.version
        )));
    }
    if config.jobs.len() > MAX_COMPUTE_JOBS {
        return Err(L0Error::State(format!(
            "compute-surface.json exceeds maximum of {MAX_COMPUTE_JOBS} jobs"
        )));
    }
    let mut job_ids = BTreeSet::new();
    for job in &config.jobs {
        validate_compute_job_spec(job)?;
        if !job_ids.insert(job.id.as_str()) {
            return Err(L0Error::State(format!(
                "duplicate compute job `{}` in compute-surface.json",
                job.id
            )));
        }
    }
    Ok(())
}

pub fn validate_compute_job_spec(job: &ComputeJobSpec) -> L0Result<()> {
    validate_identifier("compute job", &job.id)?;
    let exe_str = job.executable.to_string_lossy();
    if exe_str.trim().is_empty()
        || exe_str.contains('\0')
        || exe_str.contains('\n')
        || exe_str.contains('\r')
    {
        return Err(L0Error::State(format!(
            "compute job `{}` executable must be a non-empty absolute path without control characters",
            job.id
        )));
    }
    if !job.executable.is_absolute() {
        return Err(L0Error::State(format!(
            "compute job `{}` executable `{}` must be an absolute path",
            job.id,
            job.executable.display()
        )));
    }
    if is_disallowed_shell_wrapper(&exe_str) {
        return Err(L0Error::State(format!(
            "compute job `{}` executable `{}` cannot be a shell wrapper",
            job.id,
            job.executable.display()
        )));
    }
    if let Err(err) = validate_no_unc_or_unsupported_verbatim(&exe_str, "executable") {
        return Err(L0Error::State(err.to_string()));
    }
    let workdir_str = job.workdir.to_string_lossy();
    if workdir_str.trim().is_empty()
        || workdir_str.contains('\0')
        || workdir_str.contains('\n')
        || workdir_str.contains('\r')
    {
        return Err(L0Error::State(format!(
            "compute job `{}` workdir must not be empty or contain control characters",
            job.id
        )));
    }
    if !job.workdir.is_absolute() {
        return Err(L0Error::State(format!(
            "compute job `{}` workdir `{}` must be an absolute path",
            job.id,
            job.workdir.display()
        )));
    }
    if let Err(err) = validate_no_unc_or_unsupported_verbatim(&workdir_str, "workdir") {
        return Err(L0Error::State(err.to_string()));
    }

    if let Some(ref label) = job.device_label {
        if label.trim().is_empty() || label.len() > 64 || label.chars().any(char::is_control) {
            return Err(L0Error::State(format!(
                "compute job `{}` device_label must be 1-64 non-control characters",
                job.id
            )));
        }
    }
    if job.timeout_ms == 0 || job.timeout_ms > MAX_COMPUTE_TIMEOUT_MS {
        return Err(L0Error::State(format!(
            "compute job `{}` timeout_ms must be between 1 and {MAX_COMPUTE_TIMEOUT_MS}",
            job.id
        )));
    }
    if job.max_output_bytes == 0 || job.max_output_bytes > MAX_COMPUTE_OUTPUT_BYTES {
        return Err(L0Error::State(format!(
            "compute job `{}` max_output_bytes must be between 1 and {MAX_COMPUTE_OUTPUT_BYTES}",
            job.id
        )));
    }
    if job.env.len() > 64 {
        return Err(L0Error::State(format!(
            "compute job `{}` env exceeds 64 entries",
            job.id
        )));
    }
    for (key, value) in &job.env {
        if key.is_empty()
            || key.trim() != key
            || key.chars().any(char::is_control)
            || key.contains('=')
            || value.contains('\0')
        {
            return Err(L0Error::State(format!(
                "compute job `{}` contains invalid env entry `{key}`",
                job.id
            )));
        }
        let upper = key.to_ascii_uppercase();
        if upper.starts_with("A2A_") || key == PASSPHRASE_ENV_SELECTOR {
            return Err(L0Error::State(format!(
                "compute job `{}` env must not reference `{key}`",
                job.id
            )));
        }
    }

    if job.params.len() > MAX_COMPUTE_PARAMS {
        return Err(L0Error::State(format!(
            "compute job `{}` exceeds maximum of {MAX_COMPUTE_PARAMS} parameters",
            job.id
        )));
    }
    let mut param_map = BTreeMap::new();
    for param in &job.params {
        validate_identifier("compute parameter", &param.name)?;
        if param_map.insert(param.name.as_str(), param).is_some() {
            return Err(L0Error::State(format!(
                "duplicate parameter `{}` in compute job `{}`",
                param.name, job.id
            )));
        }
        validate_param_schema(&param.name, &param.schema)?;
        if !param.required && param.default.is_none() {
            return Err(L0Error::State(format!(
                "optional parameter `{}` in compute job `{}` must specify a default value",
                param.name, job.id
            )));
        }
        if let Some(ref default_val) = param.default {
            validate_param_value(&param.name, &param.schema, default_val, None).map_err(|e| {
                L0Error::State(format!(
                    "invalid default for parameter `{}` in compute job `{}`: {e}",
                    param.name, job.id
                ))
            })?;
        }
    }

    let mut referenced = BTreeSet::new();
    for token in &job.args_template {
        for seg in parse_arg_template_token(token)? {
            if let ArgTemplateSegment::Placeholder(name) = seg {
                if !param_map.contains_key(name.as_str()) {
                    return Err(L0Error::State(format!(
                        "compute job `{}` args_template references undeclared parameter `{name}`",
                        job.id
                    )));
                }
                referenced.insert(name);
            }
        }
    }
    for name in param_map.keys() {
        if !referenced.contains(*name) {
            return Err(L0Error::State(format!(
                "compute job `{}` declares unused parameter `{name}` not referenced in args_template",
                job.id
            )));
        }
    }

    Ok(())
}

fn validate_param_schema(name: &str, schema: &ComputeParamType) -> L0Result<()> {
    match schema {
        ComputeParamType::Identifier { max_len } => {
            if let Some(len) = max_len {
                if *len == 0 || *len > 1024 {
                    return Err(L0Error::State(format!(
                        "parameter `{name}` identifier max_len must be 1..=1024"
                    )));
                }
            }
        }
        ComputeParamType::Integer { min, max } => {
            if let (Some(lo), Some(hi)) = (min, max) {
                if lo > hi {
                    return Err(L0Error::State(format!(
                        "parameter `{name}` integer min ({lo}) > max ({hi})"
                    )));
                }
            }
        }
        ComputeParamType::Number { min, max } => {
            let parsed_min = match min {
                Some(raw) => Some(parse_finite_f64(name, raw)?),
                None => None,
            };
            let parsed_max = match max {
                Some(raw) => Some(parse_finite_f64(name, raw)?),
                None => None,
            };
            if let (Some(lo), Some(hi)) = (parsed_min, parsed_max) {
                if lo > hi {
                    return Err(L0Error::State(format!(
                        "parameter `{name}` number min ({lo}) > max ({hi})"
                    )));
                }
            }
        }
        ComputeParamType::Boolean => {}
        ComputeParamType::Enum { values } => {
            if values.is_empty() || values.len() > 128 {
                return Err(L0Error::State(format!(
                    "parameter `{name}` enum must contain 1..=128 values"
                )));
            }
            for item in values {
                if item.is_empty()
                    || item.contains('\0')
                    || item.contains('\n')
                    || item.contains('\r')
                {
                    return Err(L0Error::State(format!(
                        "parameter `{name}` enum contains empty or control-char value"
                    )));
                }
            }
        }
        ComputeParamType::RelativePath { .. } => {}
        ComputeParamType::Text { max_bytes } => {
            if let Some(limit) = max_bytes {
                if *limit == 0 || *limit > MAX_COMPUTE_TEXT_BYTES {
                    return Err(L0Error::State(format!(
                        "parameter `{name}` text max_bytes must be 1..={MAX_COMPUTE_TEXT_BYTES}"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn parse_finite_f64(name: &str, raw: &str) -> L0Result<f64> {
    let val: f64 = raw.trim().parse().map_err(|_| {
        L0Error::State(format!(
            "parameter `{name}` bound `{raw}` is not a valid number"
        ))
    })?;
    if !val.is_finite() {
        return Err(L0Error::State(format!(
            "parameter `{name}` bound `{raw}` must be finite"
        )));
    }
    Ok(val)
}

fn validate_param_value(
    name: &str,
    schema: &ComputeParamType,
    value: &Value,
    canonical_workdir: Option<&Path>,
) -> Result<(String, Value), ComputeSurfaceError> {
    match schema {
        ComputeParamType::Identifier { max_len } => {
            let s = value.as_str().ok_or_else(|| {
                ComputeSurfaceError::InvalidRequest(format!("parameter `{name}` must be a string"))
            })?;
            let limit = max_len.unwrap_or(128);
            if s.is_empty()
                || s.len() > limit
                || s.starts_with('-')
                || s == "."
                || s == ".."
                || s.contains("..")
                || !s
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
            {
                return Err(ComputeSurfaceError::InvalidRequest(format!(
                    "parameter `{name}` is not a valid safe identifier"
                )));
            }
            Ok((s.to_string(), Value::String(s.to_string())))
        }
        ComputeParamType::Integer { min, max } => {
            let n = value.as_i64().ok_or_else(|| {
                ComputeSurfaceError::InvalidRequest(format!(
                    "parameter `{name}` must be an integer"
                ))
            })?;
            if let Some(lo) = min {
                if n < *lo {
                    return Err(ComputeSurfaceError::InvalidRequest(format!(
                        "parameter `{name}` ({n}) is below minimum {lo}"
                    )));
                }
            }
            if let Some(hi) = max {
                if n > *hi {
                    return Err(ComputeSurfaceError::InvalidRequest(format!(
                        "parameter `{name}` ({n}) exceeds maximum {hi}"
                    )));
                }
            }
            Ok((n.to_string(), Value::Number(n.into())))
        }
        ComputeParamType::Number { min, max } => {
            let n = value.as_f64().ok_or_else(|| {
                ComputeSurfaceError::InvalidRequest(format!(
                    "parameter `{name}` must be a finite number"
                ))
            })?;
            if !n.is_finite() {
                return Err(ComputeSurfaceError::InvalidRequest(format!(
                    "parameter `{name}` must be finite"
                )));
            }
            if let Some(lo_raw) = min {
                let lo = lo_raw.trim().parse::<f64>().map_err(|_| {
                    ComputeSurfaceError::InvalidRequest("invalid number lower bound".into())
                })?;
                if n < lo {
                    return Err(ComputeSurfaceError::InvalidRequest(format!(
                        "parameter `{name}` ({n}) is below minimum {lo}"
                    )));
                }
            }
            if let Some(hi_raw) = max {
                let hi = hi_raw.trim().parse::<f64>().map_err(|_| {
                    ComputeSurfaceError::InvalidRequest("invalid number upper bound".into())
                })?;
                if n > hi {
                    return Err(ComputeSurfaceError::InvalidRequest(format!(
                        "parameter `{name}` ({n}) exceeds maximum {hi}"
                    )));
                }
            }
            let num = serde_json::Number::from_f64(n).ok_or_else(|| {
                ComputeSurfaceError::InvalidRequest(format!(
                    "parameter `{name}` is not representable in JSON"
                ))
            })?;
            Ok((n.to_string(), Value::Number(num)))
        }
        ComputeParamType::Boolean => {
            let b = value.as_bool().ok_or_else(|| {
                ComputeSurfaceError::InvalidRequest(format!("parameter `{name}` must be a boolean"))
            })?;
            Ok((b.to_string(), Value::Bool(b)))
        }
        ComputeParamType::Enum { values } => {
            let s = value.as_str().ok_or_else(|| {
                ComputeSurfaceError::InvalidRequest(format!("parameter `{name}` must be a string"))
            })?;
            if !values.iter().any(|allowed| allowed == s) {
                return Err(ComputeSurfaceError::InvalidRequest(format!(
                    "parameter `{name}` value `{s}` is not in allowlist"
                )));
            }
            Ok((s.to_string(), Value::String(s.to_string())))
        }
        ComputeParamType::RelativePath { must_exist } => {
            let s = value.as_str().ok_or_else(|| {
                ComputeSurfaceError::InvalidRequest(format!("parameter `{name}` must be a string"))
            })?;
            validate_relative_path_within_workdir(s, canonical_workdir, *must_exist)?;
            Ok((s.to_string(), Value::String(s.to_string())))
        }
        ComputeParamType::Text { max_bytes } => {
            let s = value.as_str().ok_or_else(|| {
                ComputeSurfaceError::InvalidRequest(format!("parameter `{name}` must be a string"))
            })?;
            let limit = max_bytes.unwrap_or(MAX_COMPUTE_PARAM_VALUE_BYTES);
            if s.trim().is_empty()
                || s.len() > limit
                || s.contains('\0')
                || s.contains('\n')
                || s.contains('\r')
            {
                return Err(ComputeSurfaceError::InvalidRequest(format!(
                    "parameter `{name}` text is empty, too long, or contains control characters"
                )));
            }
            Ok((s.to_string(), Value::String(s.to_string())))
        }
    }
}

fn validate_no_unc_or_unsupported_verbatim(
    raw: &str,
    label: &str,
) -> Result<String, ComputeSurfaceError> {
    if raw.starts_with(r"\\") {
        return normalize_windows_verbatim_path_str(raw).map_err(|_| {
            ComputeSurfaceError::InvalidExecutable(format!(
                "UNC or unsupported Windows verbatim paths are not permitted as compute {label}"
            ))
        });
    }
    Ok(raw.to_string())
}

fn windows_path_components_normalized(raw: &str) -> Result<Vec<String>, ComputeSurfaceError> {
    let stripped = if raw.starts_with(r"\\") {
        normalize_windows_verbatim_path_str(raw).map_err(|err| {
            ComputeSurfaceError::InvalidRequest(format!("invalid Windows path `{raw}`: {err}"))
        })?
    } else {
        raw.to_string()
    };
    let mut parts = Vec::new();
    for seg in stripped.split(['\\', '/']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(ComputeSurfaceError::InvalidRequest(
                "unexpected `..` in canonicalized path".into(),
            ));
        }
        parts.push(seg.to_ascii_lowercase());
    }
    Ok(parts)
}

fn is_subpath_within_workdir_for_platform(
    candidate: &Path,
    workdir: &Path,
    windows_layout: bool,
) -> Result<bool, ComputeSurfaceError> {
    if windows_layout {
        let cand_parts = windows_path_components_normalized(&candidate.to_string_lossy())?;
        let work_parts = windows_path_components_normalized(&workdir.to_string_lossy())?;
        return Ok(!work_parts.is_empty() && cand_parts.starts_with(&work_parts));
    }
    Ok(path_starts_with_for_platform(candidate, workdir, false))
}

fn validate_relative_path_within_workdir(
    raw: &str,
    canonical_workdir: Option<&Path>,
    must_exist: bool,
) -> Result<(), ComputeSurfaceError> {
    validate_relative_path_within_workdir_for_platform(
        raw,
        canonical_workdir,
        must_exist,
        cfg!(windows),
    )
}

fn validate_relative_path_within_workdir_for_platform(
    raw: &str,
    canonical_workdir: Option<&Path>,
    must_exist: bool,
    windows_layout: bool,
) -> Result<(), ComputeSurfaceError> {
    if raw.is_empty()
        || raw.len() > 1024
        || raw.starts_with('-')
        || raw.contains('\0')
        || raw.contains('\n')
        || raw.contains('\r')
        || raw.contains(':')
    {
        return Err(ComputeSurfaceError::InvalidRequest(
            "relative path parameter contains forbidden characters or leading `-`".into(),
        ));
    }
    let candidate = Path::new(raw);
    if candidate.is_absolute()
        || candidate.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(ComputeSurfaceError::InvalidRequest(
            "path traversal or absolute path is not permitted".into(),
        ));
    }

    if let Some(workdir) = canonical_workdir {
        let mut cursor = workdir.to_path_buf();
        for component in candidate.components() {
            if let Component::Normal(seg) = component {
                cursor.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&cursor) {
                    if meta.file_type().is_symlink() {
                        let resolved = fs::canonicalize(&cursor).map_err(|_| {
                            ComputeSurfaceError::InvalidRequest(
                                "dangling symlink in relative path parameter".into(),
                            )
                        })?;
                        if !is_subpath_within_workdir_for_platform(
                            &resolved,
                            workdir,
                            windows_layout,
                        )? {
                            return Err(ComputeSurfaceError::InvalidRequest(
                                "symlink escapes compute job workdir".into(),
                            ));
                        }
                    }
                }
            }
        }
        let target = workdir.join(candidate);
        if must_exist {
            let canonical_target = fs::canonicalize(&target).map_err(|_| {
                ComputeSurfaceError::InvalidRequest(format!(
                    "relative path `{raw}` does not exist in workdir"
                ))
            })?;
            if !is_subpath_within_workdir_for_platform(&canonical_target, workdir, windows_layout)?
            {
                return Err(ComputeSurfaceError::InvalidRequest(
                    "relative path escapes compute job workdir".into(),
                ));
            }
        } else {
            let canonical_target = canonicalize_with_nonexistent_tail(&target)?;
            if !is_subpath_within_workdir_for_platform(&canonical_target, workdir, windows_layout)?
            {
                return Err(ComputeSurfaceError::InvalidRequest(
                    "relative path escapes compute job workdir".into(),
                ));
            }
        }
    }

    Ok(())
}

fn resolve_compute_executable(
    executable: &Path,
    probe_ctx: &ProbeContext,
) -> Result<DirectExecutionTarget, ComputeSurfaceError> {
    let raw_str = executable.to_string_lossy();
    let normalized_str = validate_no_unc_or_unsupported_verbatim(&raw_str, "executable")?;
    let normalized_exe = PathBuf::from(normalized_str);
    if !normalized_exe.is_absolute() {
        return Err(ComputeSurfaceError::InvalidExecutable(format!(
            "executable `{}` must be an absolute path",
            executable.display()
        )));
    }
    if is_disallowed_shell_wrapper_path(&normalized_exe) {
        return Err(ComputeSurfaceError::InvalidExecutable(format!(
            "executable `{}` resolves to a disallowed shell wrapper",
            executable.display()
        )));
    }
    let meta = fs::metadata(&normalized_exe).map_err(|_| {
        ComputeSurfaceError::InvalidExecutable(format!(
            "executable `{}` does not exist",
            executable.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(ComputeSurfaceError::InvalidExecutable(format!(
            "executable `{}` is not a regular file",
            executable.display()
        )));
    }
    if let Ok(canonical) = fs::canonicalize(&normalized_exe) {
        let canonical_str = canonical.to_string_lossy();
        let _ = validate_no_unc_or_unsupported_verbatim(&canonical_str, "executable")?;
        if is_disallowed_shell_wrapper(&canonical_str) {
            return Err(ComputeSurfaceError::InvalidExecutable(format!(
                "executable `{}` resolves to a disallowed shell wrapper",
                executable.display()
            )));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(ComputeSurfaceError::InvalidExecutable(format!(
                "executable `{}` is not executable",
                executable.display()
            )));
        }
    }
    let host_exe = normalize_path_for_host(normalized_exe, cfg!(windows))?;
    resolve_direct_execution_target(&host_exe, probe_ctx).map_err(ComputeSurfaceError::from)
}

#[derive(Clone)]
struct RegisteredJob {
    spec: ComputeJobSpec,
}

/// Pluggable local compute/GPU execution surface implementing [`SurfaceExecutor`].
#[derive(Clone)]
pub struct ComputeSurfaceExecutor {
    jobs: BTreeMap<String, RegisteredJob>,
    state_dir: Option<PathBuf>,
    scrubbed_env_vars: Vec<String>,
    probe_ctx: ProbeContext,
    approval_gate: Option<Arc<dyn ComputeApprovalGate>>,
}

pub type ComputeSurfaceRuntime = ComputeSurfaceExecutor;

impl ComputeSurfaceExecutor {
    pub fn new(
        config: &ComputeSurfaceConfig,
        state_dir: Option<&Path>,
        scrubbed_env_vars: Vec<String>,
        probe_ctx: ProbeContext,
    ) -> Result<Self, ComputeSurfaceError> {
        validate_compute_surface_config(config)
            .map_err(|e| ComputeSurfaceError::InvalidRequest(e.to_string()))?;
        let mut jobs = BTreeMap::new();
        for job in &config.jobs {
            let _ = validate_controlled_workdir(&job.workdir, state_dir)?;
            let _ = resolve_compute_executable(&job.executable, &probe_ctx)?;
            jobs.insert(job.id.clone(), RegisteredJob { spec: job.clone() });
        }
        Ok(Self {
            jobs,
            state_dir: state_dir.map(Path::to_path_buf),
            scrubbed_env_vars,
            probe_ctx,
            approval_gate: None,
        })
    }

    pub fn with_approval_gate(mut self, gate: Arc<dyn ComputeApprovalGate>) -> Self {
        self.approval_gate = Some(gate);
        self
    }

    pub fn list_jobs(&self) -> Vec<ComputeJobSummary> {
        self.jobs
            .values()
            .map(|entry| summarize_compute_job(&entry.spec))
            .collect()
    }

    pub fn job_spec(&self, job_id: &str) -> Option<&ComputeJobSpec> {
        self.jobs.get(job_id).map(|entry| &entry.spec)
    }

    pub async fn run_job(
        &self,
        job_id: &str,
        raw_params: &Value,
    ) -> Result<ComputeRunResponse, ComputeSurfaceError> {
        self.run_job_with_request(job_id, raw_params, None).await
    }

    async fn run_job_with_request(
        &self,
        job_id: &str,
        raw_params: &Value,
        surface_request: Option<&SurfaceExecutionRequest<'_>>,
    ) -> Result<ComputeRunResponse, ComputeSurfaceError> {
        if job_id.is_empty()
            || job_id.contains('\0')
            || validate_identifier("compute job", job_id).is_err()
        {
            return Err(ComputeSurfaceError::InvalidRequest(
                "invalid compute job_id".into(),
            ));
        }
        let registered = self
            .jobs
            .get(job_id)
            .ok_or_else(|| ComputeSurfaceError::UnknownJob(job_id.to_string()))?;

        let initial_workdir =
            validate_controlled_workdir(&registered.spec.workdir, self.state_dir.as_deref())?;
        let (validated_params, initial_args) =
            validate_and_render_job_args(&registered.spec, &initial_workdir, raw_params)?;

        let (workdir, rendered_args) = match registered.spec.approval_policy {
            ComputeApprovalPolicy::RequireApproval => {
                if let Some(ref gate) = self.approval_gate {
                    gate.authorize_job(surface_request, &registered.spec, &validated_params)
                        .await
                        .map_err(|code| match code {
                            ErrorCode::ApprovalRequired => {
                                ComputeSurfaceError::ApprovalRequired(job_id.to_string())
                            }
                            other => ComputeSurfaceError::ApprovalRejected(
                                other,
                                format!("approval gate rejected job `{job_id}`"),
                            ),
                        })?;
                    // Re-validate workdir and RelativePath parameters AFTER approval
                    // wait to eliminate TOCTOU swaps during async human confirmation.
                    let post_workdir = validate_controlled_workdir(
                        &registered.spec.workdir,
                        self.state_dir.as_deref(),
                    )?;
                    let (post_params, post_args) =
                        validate_and_render_job_args(&registered.spec, &post_workdir, raw_params)?;
                    if post_params != validated_params {
                        return Err(ComputeSurfaceError::InvalidRequest(
                            "compute parameters changed across approval wait".into(),
                        ));
                    }
                    (post_workdir, post_args)
                } else {
                    return Err(ComputeSurfaceError::ApprovalRequired(job_id.to_string()));
                }
            }
            ComputeApprovalPolicy::ReadOnlyControlled => (initial_workdir, initial_args),
        };

        // Re-validate executable and live runtime trust/kill-switch state immediately prior to spawn.
        if let Some(ref gate) = self.approval_gate {
            gate.precheck_execution(surface_request)
                .await
                .map_err(|code| {
                    ComputeSurfaceError::ApprovalRejected(
                        code,
                        format!("runtime precheck rejected job `{job_id}`"),
                    )
                })?;
        }
        let target = resolve_compute_executable(&registered.spec.executable, &self.probe_ctx)?;
        let mut full_args = target.prefix_args;
        full_args.extend(rendered_args);

        let timeout = Duration::from_millis(registered.spec.timeout_ms);
        let max_output_bytes = registered.spec.max_output_bytes;
        let scrubbed = self.scrubbed_env_vars.clone();
        let extra_env = registered.spec.env.clone();
        let program = target.program;
        let started = Instant::now();

        let (stdout, stderr) = tokio::task::spawn_blocking(move || {
            run_command_bounded_combined(
                &program,
                &full_args,
                &workdir,
                None,
                timeout,
                max_output_bytes,
                &scrubbed,
                &extra_env,
            )
        })
        .await
        .map_err(|_| {
            ComputeSurfaceError::ExecutionFailed("compute worker task panicked".into())
        })??;

        Ok(ComputeRunResponse {
            job_id: registered.spec.id.clone(),
            device: registered.spec.device,
            device_label: registered.spec.device_label.clone(),
            approval_policy: registered.spec.approval_policy,
            exit_code: 0,
            stdout: String::from_utf8_lossy(&stdout).trim_end().to_string(),
            stderr: String::from_utf8_lossy(&stderr).trim_end().to_string(),
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }
}

fn validate_and_render_job_args(
    job: &ComputeJobSpec,
    canonical_workdir: &Path,
    raw_params: &Value,
) -> Result<(BTreeMap<String, Value>, Vec<String>), ComputeSurfaceError> {
    let empty_obj = serde_json::Map::new();
    let params_obj = match raw_params {
        Value::Null => &empty_obj,
        Value::Object(map) => map,
        _ => {
            return Err(ComputeSurfaceError::InvalidRequest(
                "compute `params` must be a JSON object".into(),
            ))
        }
    };

    let spec_map: BTreeMap<&str, &ComputeParamSpec> =
        job.params.iter().map(|p| (p.name.as_str(), p)).collect();
    for key in params_obj.keys() {
        if !spec_map.contains_key(key.as_str()) {
            return Err(ComputeSurfaceError::InvalidRequest(format!(
                "unknown compute parameter `{key}` for job `{}`",
                job.id
            )));
        }
    }

    let mut string_values: BTreeMap<String, String> = BTreeMap::new();
    let mut canonical_values: BTreeMap<String, Value> = BTreeMap::new();
    for spec in &job.params {
        let raw_val = match params_obj.get(&spec.name) {
            Some(v) => v,
            None => match &spec.default {
                Some(def) if !spec.required => def,
                _ => {
                    return Err(ComputeSurfaceError::InvalidRequest(format!(
                        "missing required compute parameter `{}` for job `{}`",
                        spec.name, job.id
                    )))
                }
            },
        };
        let (rendered, normalized) =
            validate_param_value(&spec.name, &spec.schema, raw_val, Some(canonical_workdir))?;
        string_values.insert(spec.name.clone(), rendered);
        canonical_values.insert(spec.name.clone(), normalized);
    }

    let mut rendered_args = Vec::with_capacity(job.args_template.len());
    let mut after_double_dash = false;
    for token in &job.args_template {
        let segments = parse_arg_template_token(token)
            .map_err(|e| ComputeSurfaceError::InvalidRequest(e.to_string()))?;
        let mut out = String::new();
        for (seg_idx, seg) in segments.iter().enumerate() {
            match seg {
                ArgTemplateSegment::Literal(lit) => out.push_str(lit),
                ArgTemplateSegment::Placeholder(name) => {
                    let val = string_values.get(name).ok_or_else(|| {
                        ComputeSurfaceError::InvalidRequest(format!(
                            "missing value for template parameter `{name}`"
                        ))
                    })?;
                    let starts_arg = seg_idx == 0;
                    if starts_arg && !after_double_dash && val.trim_start().starts_with('-') {
                        if let Some(spec) = spec_map.get(name.as_str()) {
                            if matches!(spec.schema, ComputeParamType::Text { .. }) {
                                return Err(ComputeSurfaceError::InvalidRequest(format!(
                                    "parameter `{name}` must not start with `-` when passed as a standalone CLI argument"
                                )));
                            }
                        }
                    }
                    out.push_str(val);
                }
            }
        }
        if out == "--" {
            after_double_dash = true;
        }
        rendered_args.push(out);
    }

    Ok((canonical_values, rendered_args))
}

#[async_trait]
impl SurfaceExecutor for ComputeSurfaceExecutor {
    fn kind(&self) -> SurfaceKind {
        SurfaceKind::Compute
    }

    fn supports_request(&self, parameters: &Value) -> bool {
        matches!(
            parameters.get("op").and_then(Value::as_str),
            Some("list_jobs" | "run_job")
        )
    }

    async fn execute_surface(
        &self,
        request: &SurfaceExecutionRequest<'_>,
    ) -> Result<Value, ErrorCode> {
        let params_obj = request
            .parameters
            .as_object()
            .ok_or(ErrorCode::PolicyDenied)?;
        let op = params_obj
            .get("op")
            .and_then(Value::as_str)
            .ok_or(ErrorCode::PolicyDenied)?;

        match op {
            "list_jobs" => {
                if params_obj.keys().any(|k| k != "op") {
                    return Err(ErrorCode::PolicyDenied);
                }
                Ok(json!({
                    "operation": "list_jobs",
                    "jobs": self.list_jobs(),
                }))
            }
            "run_job" => {
                for key in params_obj.keys() {
                    let allowed = match key.as_str() {
                        "op" | "job_id" | "params" => true,
                        "approval_ticket" => self.approval_gate.is_some(),
                        _ => false,
                    };
                    if !allowed {
                        return Err(ErrorCode::PolicyDenied);
                    }
                }
                let job_id = params_obj
                    .get("job_id")
                    .and_then(Value::as_str)
                    .ok_or(ErrorCode::PolicyDenied)?;
                let job_params = params_obj.get("params").unwrap_or(&Value::Null);
                let result = self
                    .run_job_with_request(job_id, job_params, Some(request))
                    .await
                    .map_err(|err| err.code())?;
                Ok(json!({
                    "operation": "run_job",
                    "job_id": result.job_id,
                    "device": result.device,
                    "device_label": result.device_label,
                    "approval_policy": result.approval_policy,
                    "exit_code": result.exit_code,
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                    "duration_ms": result.duration_ms,
                    "sandbox": {
                        "a2a_env_scrubbed": true,
                        "isolated_process_group": true,
                        "direct_exec": true,
                        "workdir_bound": true,
                        "whitelist_template_only": true,
                    },
                }))
            }
            _ => Err(ErrorCode::PolicyDenied),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "a2a-compute-unit-{label}-{}-{id}",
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
    fn config_rejects_shell_wrappers_relative_exec_and_a2a_env() {
        let dir = temp_dir("cfg-validate");
        let workdir = dir.join("work");
        fs::create_dir_all(&workdir).unwrap();

        let make_job = |exe: PathBuf, env: BTreeMap<String, String>| ComputeJobSpec {
            id: "mock-job".into(),
            executable: exe,
            args_template: vec!["--steps".into(), "{steps}".into()],
            params: vec![ComputeParamSpec {
                name: "steps".into(),
                schema: ComputeParamType::Integer {
                    min: Some(1),
                    max: Some(100),
                },
                required: true,
                default: None,
                description: None,
            }],
            workdir: workdir.clone(),
            device: ComputeDevice::Gpu,
            device_label: Some("cuda:0".into()),
            approval_policy: ComputeApprovalPolicy::ReadOnlyControlled,
            timeout_ms: 5_000,
            max_output_bytes: 4096,
            description: None,
            env,
        };

        // 1. Relative executable path rejected.
        let rel_cfg = ComputeSurfaceConfig {
            version: COMPUTE_SURFACE_VERSION.into(),
            jobs: vec![make_job(PathBuf::from("python3"), BTreeMap::new())],
        };
        assert!(validate_compute_surface_config(&rel_cfg).is_err());

        // 2. Shell wrappers rejected (`sh`, `bash`, `cmd.exe`, `powershell`).
        for shell in ["/bin/sh", "/bin/bash", "/usr/bin/env", "/bin/cmd.exe"] {
            let shell_cfg = ComputeSurfaceConfig {
                version: COMPUTE_SURFACE_VERSION.into(),
                jobs: vec![make_job(PathBuf::from(shell), BTreeMap::new())],
            };
            assert!(
                validate_compute_surface_config(&shell_cfg).is_err(),
                "shell {shell} should be rejected"
            );
        }

        // 3. `A2A_*` env key in job.env rejected.
        let mut bad_env = BTreeMap::new();
        bad_env.insert("A2A_KEY_PASSPHRASE".into(), "leak".into());
        let env_cfg = ComputeSurfaceConfig {
            version: COMPUTE_SURFACE_VERSION.into(),
            jobs: vec![make_job(dir.join("runner"), bad_env)],
        };
        assert!(validate_compute_surface_config(&env_cfg).is_err());

        // 4. Undeclared placeholder in args_template rejected.
        let mut bad_tpl = make_job(dir.join("runner"), BTreeMap::new());
        bad_tpl.args_template.push("{unknown}".into());
        assert!(validate_compute_job_spec(&bad_tpl).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn runtime_rejects_symlink_to_shell_and_state_dir_overlap_and_non_shim_cmd() {
        let dir = temp_dir("exec-guards");
        let state_dir = dir.join("state");
        let workdir = dir.join("work");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&workdir).unwrap();

        let sh_link = dir.join("sneaky-runner");
        std::os::unix::fs::symlink("/bin/sh", &sh_link).unwrap();

        let symlink_cfg = ComputeSurfaceConfig {
            version: COMPUTE_SURFACE_VERSION.into(),
            jobs: vec![ComputeJobSpec {
                id: "symlink-sh".into(),
                executable: sh_link,
                args_template: vec![],
                params: vec![],
                workdir: workdir.clone(),
                device: ComputeDevice::Cpu,
                device_label: None,
                approval_policy: ComputeApprovalPolicy::ReadOnlyControlled,
                timeout_ms: 1000,
                max_output_bytes: 1024,
                description: None,
                env: BTreeMap::new(),
            }],
        };
        assert!(matches!(
            ComputeSurfaceExecutor::new(
                &symlink_cfg,
                Some(&state_dir),
                vec![],
                ProbeContext::from_env(),
            ),
            Err(ComputeSurfaceError::InvalidExecutable(_))
        ));

        let non_shim_cmd = dir.join("evil.cmd");
        write_executable(&non_shim_cmd, "@echo off\r\ncalc.exe\r\n");
        let cmd_cfg = ComputeSurfaceConfig {
            version: COMPUTE_SURFACE_VERSION.into(),
            jobs: vec![ComputeJobSpec {
                id: "cmd-job".into(),
                executable: non_shim_cmd,
                args_template: vec![],
                params: vec![],
                workdir: workdir.clone(),
                device: ComputeDevice::Cpu,
                device_label: None,
                approval_policy: ComputeApprovalPolicy::ReadOnlyControlled,
                timeout_ms: 1000,
                max_output_bytes: 1024,
                description: None,
                env: BTreeMap::new(),
            }],
        };
        assert!(ComputeSurfaceExecutor::new(
            &cmd_cfg,
            Some(&state_dir),
            vec![],
            ProbeContext::from_env(),
        )
        .is_err());

        let runner = dir.join("good-runner");
        write_executable(&runner, "#!/bin/sh\necho ok\n");
        let overlap_cfg = ComputeSurfaceConfig {
            version: COMPUTE_SURFACE_VERSION.into(),
            jobs: vec![ComputeJobSpec {
                id: "overlap".into(),
                executable: runner,
                args_template: vec![],
                params: vec![],
                workdir: state_dir.clone(),
                device: ComputeDevice::Cpu,
                device_label: None,
                approval_policy: ComputeApprovalPolicy::ReadOnlyControlled,
                timeout_ms: 1000,
                max_output_bytes: 1024,
                description: None,
                env: BTreeMap::new(),
            }],
        };
        assert!(matches!(
            ComputeSurfaceExecutor::new(
                &overlap_cfg,
                Some(&state_dir),
                vec![],
                ProbeContext::from_env(),
            ),
            Err(ComputeSurfaceError::InvalidWorkdir(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn compute_executor_enforces_whitelist_approval_timeout_overflow_and_env_isolation() {
        let dir = temp_dir("e2e-unit");
        let state_dir = dir.join("state");
        let workdir = dir.join("work");
        let outside = dir.join("outside.txt");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&workdir).unwrap();
        fs::write(workdir.join("input.json"), "{\"tensor\":1}\n").unwrap();
        fs::write(&outside, "SECRET\n").unwrap();
        std::os::unix::fs::symlink(&outside, workdir.join("escape_link.json")).unwrap();

        let ok_bin = dir.join("gpu-infer");
        write_executable(
            &ok_bin,
            "#!/bin/sh\n\
            printf 'args=%s|a2a=%s|cuda=%s|cwd=%s\\n' \"$*\" \"${A2A_UNIT_SECRET:-SCRUBBED}\" \"${CUDA_VISIBLE_DEVICES:-NONE}\" \"$(pwd)\"\n",
        );
        let slow_bin = dir.join("gpu-slow");
        write_executable(&slow_bin, "#!/bin/sh\nsleep 5\n");
        let noisy_bin = dir.join("gpu-noisy");
        write_executable(
            &noisy_bin,
            "#!/bin/sh\nhead -c 4096 /dev/zero | tr '\\0' 'X'\n",
        );

        let mut env = BTreeMap::new();
        env.insert("CUDA_VISIBLE_DEVICES".into(), "0".into());

        let cfg = ComputeSurfaceConfig {
            version: COMPUTE_SURFACE_VERSION.into(),
            jobs: vec![
                ComputeJobSpec {
                    id: "infer-ro".into(),
                    executable: ok_bin.clone(),
                    args_template: vec![
                        "--model".into(),
                        "{model}".into(),
                        "--steps".into(),
                        "{steps}".into(),
                        "--input".into(),
                        "{input}".into(),
                    ],
                    params: vec![
                        ComputeParamSpec {
                            name: "model".into(),
                            schema: ComputeParamType::Enum {
                                values: vec!["llama3-8b".into(), "qwen-7b".into()],
                            },
                            required: true,
                            default: None,
                            description: None,
                        },
                        ComputeParamSpec {
                            name: "steps".into(),
                            schema: ComputeParamType::Integer {
                                min: Some(1),
                                max: Some(64),
                            },
                            required: false,
                            default: Some(json!(8)),
                            description: None,
                        },
                        ComputeParamSpec {
                            name: "input".into(),
                            schema: ComputeParamType::RelativePath { must_exist: true },
                            required: true,
                            default: None,
                            description: None,
                        },
                    ],
                    workdir: workdir.clone(),
                    device: ComputeDevice::Gpu,
                    device_label: Some("cuda:0".into()),
                    approval_policy: ComputeApprovalPolicy::ReadOnlyControlled,
                    timeout_ms: 2_000,
                    max_output_bytes: 2048,
                    description: Some("Read-only inference".into()),
                    env,
                },
                ComputeJobSpec {
                    id: "train-gated".into(),
                    executable: ok_bin,
                    args_template: vec![],
                    params: vec![],
                    workdir: workdir.clone(),
                    device: ComputeDevice::Gpu,
                    device_label: None,
                    approval_policy: ComputeApprovalPolicy::RequireApproval,
                    timeout_ms: 2_000,
                    max_output_bytes: 2048,
                    description: None,
                    env: BTreeMap::new(),
                },
                ComputeJobSpec {
                    id: "slow-job".into(),
                    executable: slow_bin,
                    args_template: vec![],
                    params: vec![],
                    workdir: workdir.clone(),
                    device: ComputeDevice::Cpu,
                    device_label: None,
                    approval_policy: ComputeApprovalPolicy::ReadOnlyControlled,
                    timeout_ms: 100,
                    max_output_bytes: 2048,
                    description: None,
                    env: BTreeMap::new(),
                },
                ComputeJobSpec {
                    id: "noisy-job".into(),
                    executable: noisy_bin,
                    args_template: vec![],
                    params: vec![],
                    workdir: workdir.clone(),
                    device: ComputeDevice::Cpu,
                    device_label: None,
                    approval_policy: ComputeApprovalPolicy::ReadOnlyControlled,
                    timeout_ms: 2_000,
                    max_output_bytes: 256,
                    description: None,
                    env: BTreeMap::new(),
                },
            ],
        };

        static ASYNC_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _env_guard = ASYNC_ENV_LOCK.lock().await;
        let prev = std::env::var_os("A2A_UNIT_SECRET");
        std::env::set_var("A2A_UNIT_SECRET", "top-secret-token");

        let exec =
            ComputeSurfaceExecutor::new(&cfg, Some(&state_dir), vec![], ProbeContext::from_env())
                .unwrap();

        // 1. `list_jobs` returns sanitized catalog without host paths.
        let list_req = SurfaceExecutionRequest {
            capability_id: "cap-1",
            resource: "a2a://org-b.local",
            operation: "resource.read",
            parameters: &json!({ "op": "list_jobs" }),
            caller: None,
        };
        let list_val = exec.execute_surface(&list_req).await.unwrap();
        assert_eq!(list_val["operation"], "list_jobs");
        assert_eq!(list_val["jobs"].as_array().unwrap().len(), 4);
        assert!(list_val["jobs"][0].get("executable").is_none());
        assert!(list_val["jobs"][0].get("workdir").is_none());

        // 2. Valid `run_job` uses default `steps=8`, scrubs `A2A_*`, preserves `CUDA_VISIBLE_DEVICES`.
        let run_req = SurfaceExecutionRequest {
            capability_id: "cap-1",
            resource: "a2a://org-b.local",
            operation: "resource.read",
            parameters: &json!({
                "op": "run_job",
                "job_id": "infer-ro",
                "params": { "model": "llama3-8b", "input": "input.json" }
            }),
            caller: None,
        };
        let run_val = exec.execute_surface(&run_req).await.unwrap();
        let stdout = run_val["stdout"].as_str().unwrap();
        assert!(stdout.contains("--model llama3-8b --steps 8 --input input.json"));
        assert!(stdout.contains("a2a=SCRUBBED"));
        assert!(stdout.contains("cuda=0"));

        // 3. `RequireApproval` fails closed with `ApprovalRequired`.
        let gated_req = SurfaceExecutionRequest {
            capability_id: "cap-1",
            resource: "a2a://org-b.local",
            operation: "resource.read",
            parameters: &json!({ "op": "run_job", "job_id": "train-gated" }),
            caller: None,
        };
        assert_eq!(
            exec.execute_surface(&gated_req).await,
            Err(ErrorCode::ApprovalRequired)
        );

        // 4. Reject unknown job, illegal params, symlink escape, path traversal, and remote executable override.
        for bad_payload in [
            json!({ "op": "run_job", "job_id": "unknown-job" }),
            json!({ "op": "run_job", "job_id": "infer-ro", "executable": "/bin/sh" }),
            json!({ "op": "run_job", "job_id": "infer-ro", "params": { "model": "evil", "input": "input.json" } }),
            json!({ "op": "run_job", "job_id": "infer-ro", "params": { "model": "llama3-8b", "steps": 999, "input": "input.json" } }),
            json!({ "op": "run_job", "job_id": "infer-ro", "params": { "model": "llama3-8b", "input": "../outside.txt" } }),
            json!({ "op": "run_job", "job_id": "infer-ro", "params": { "model": "llama3-8b", "input": "escape_link.json" } }),
            json!({ "op": "run_job", "job_id": "infer-ro", "params": { "model": "llama3-8b", "input": "input.json", "extra": "$(id)" } }),
        ] {
            let bad_req = SurfaceExecutionRequest {
                capability_id: "cap-1",
                resource: "a2a://org-b.local",
                operation: "resource.read",
                parameters: &bad_payload,
                caller: None,
            };
            assert_eq!(
                exec.execute_surface(&bad_req).await,
                Err(ErrorCode::PolicyDenied),
                "payload should be rejected: {bad_payload}"
            );
        }

        // 5. Timeout and output overflow enforcement.
        let slow_req = SurfaceExecutionRequest {
            capability_id: "cap-1",
            resource: "a2a://org-b.local",
            operation: "resource.read",
            parameters: &json!({ "op": "run_job", "job_id": "slow-job" }),
            caller: None,
        };
        assert_eq!(
            exec.execute_surface(&slow_req).await,
            Err(ErrorCode::EnvDeadlineExceeded)
        );

        let noisy_req = SurfaceExecutionRequest {
            capability_id: "cap-1",
            resource: "a2a://org-b.local",
            operation: "resource.read",
            parameters: &json!({ "op": "run_job", "job_id": "noisy-job" }),
            caller: None,
        };
        assert_eq!(
            exec.execute_surface(&noisy_req).await,
            Err(ErrorCode::EnvPayloadTooLarge)
        );

        match prev {
            Some(v) => std::env::set_var("A2A_UNIT_SECRET", v),
            None => std::env::remove_var("A2A_UNIT_SECRET"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn approval_gate_hook_authorizes_gated_job_and_blocks_leading_dash_flag_injection() {
        struct MockGate;

        #[async_trait]
        impl ComputeApprovalGate for MockGate {
            async fn authorize_job(
                &self,
                request: Option<&SurfaceExecutionRequest<'_>>,
                job: &ComputeJobSpec,
                _validated_params: &BTreeMap<String, Value>,
            ) -> Result<(), ErrorCode> {
                let ticket = request
                    .and_then(|r| r.parameters.get("approval_ticket"))
                    .and_then(Value::as_str);
                if job.id == "gated-infer" && ticket == Some("valid-once-ticket") {
                    Ok(())
                } else {
                    Err(ErrorCode::ApprovalRequired)
                }
            }
        }

        let dir = temp_dir("approval-hook");
        let state_dir = dir.join("state");
        let workdir = dir.join("work");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&workdir).unwrap();
        let runner = dir.join("runner");
        write_executable(&runner, "#!/bin/sh\necho \"prompt=$*\"\n");

        let cfg = ComputeSurfaceConfig {
            version: COMPUTE_SURFACE_VERSION.into(),
            jobs: vec![ComputeJobSpec {
                id: "gated-infer".into(),
                executable: runner,
                args_template: vec!["{prompt}".into()],
                params: vec![ComputeParamSpec {
                    name: "prompt".into(),
                    schema: ComputeParamType::Text {
                        max_bytes: Some(256),
                    },
                    required: true,
                    default: None,
                    description: None,
                }],
                workdir,
                device: ComputeDevice::Gpu,
                device_label: None,
                approval_policy: ComputeApprovalPolicy::RequireApproval,
                timeout_ms: 2_000,
                max_output_bytes: 2048,
                description: None,
                env: BTreeMap::new(),
            }],
        };

        let exec =
            ComputeSurfaceExecutor::new(&cfg, Some(&state_dir), vec![], ProbeContext::from_env())
                .unwrap()
                .with_approval_gate(Arc::new(MockGate));

        // 1. Missing/wrong ticket fails closed with `ApprovalRequired`.
        let denied_req = SurfaceExecutionRequest {
            capability_id: "cap-1",
            resource: "a2a://org-b.local",
            operation: "resource.read",
            parameters: &json!({
                "op": "run_job",
                "job_id": "gated-infer",
                "params": { "prompt": "hello" }
            }),
            caller: None,
        };
        assert_eq!(
            exec.execute_surface(&denied_req).await,
            Err(ErrorCode::ApprovalRequired)
        );

        // 2. Leading `-` in standalone `Text` arg is rejected as flag injection before approval.
        let dash_req = SurfaceExecutionRequest {
            capability_id: "cap-1",
            resource: "a2a://org-b.local",
            operation: "resource.read",
            parameters: &json!({
                "op": "run_job",
                "job_id": "gated-infer",
                "approval_ticket": "valid-once-ticket",
                "params": { "prompt": "--evil-flag" }
            }),
            caller: None,
        };
        assert_eq!(
            exec.execute_surface(&dash_req).await,
            Err(ErrorCode::PolicyDenied)
        );

        // 3. Valid ticket executes cleanly.
        let ok_req = SurfaceExecutionRequest {
            capability_id: "cap-1",
            resource: "a2a://org-b.local",
            operation: "resource.read",
            parameters: &json!({
                "op": "run_job",
                "job_id": "gated-infer",
                "approval_ticket": "valid-once-ticket",
                "params": { "prompt": "run-matrix" }
            }),
            caller: None,
        };
        let out = exec.execute_surface(&ok_req).await.unwrap();
        assert_eq!(out["stdout"], "prompt=run-matrix");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_verbatim_path_normalization_handles_case_and_blocks_escape_and_unc() {
        let workdir = Path::new(r"C:\Work\Compute");
        // Simulated Windows `fs::canonicalize` output (`\\?\C:\...` verbatim disk).
        assert!(is_subpath_within_workdir_for_platform(
            Path::new(r"\\?\c:\work\compute\inputs\tensor.json"),
            workdir,
            true,
        )
        .unwrap());
        // Sibling directory sharing a string prefix must NOT match.
        assert!(!is_subpath_within_workdir_for_platform(
            Path::new(r"\\?\C:\Work\Compute2\tensor.json"),
            workdir,
            true,
        )
        .unwrap());
        // Different drive letter must NOT match.
        assert!(!is_subpath_within_workdir_for_platform(
            Path::new(r"\\?\D:\Work\Compute\tensor.json"),
            workdir,
            true,
        )
        .unwrap());
        // UNC paths must fail closed.
        assert!(is_subpath_within_workdir_for_platform(
            Path::new(r"\\?\UNC\server\share\tensor.json"),
            workdir,
            true,
        )
        .is_err());

        // RelativePath `must_exist: false` and `must_exist: true` checks on host OS.
        let dir = temp_dir("relpath-modes");
        let host_work = dir.join("work");
        fs::create_dir_all(host_work.join("nested")).unwrap();
        fs::write(host_work.join("nested").join("existing.txt"), "ok").unwrap();
        let canonical_work = validate_controlled_workdir(&host_work, None).unwrap();
        assert!(validate_relative_path_within_workdir(
            "nested/existing.txt",
            Some(&canonical_work),
            true,
        )
        .is_ok());
        assert!(validate_relative_path_within_workdir(
            "nested/new_output.txt",
            Some(&canonical_work),
            false,
        )
        .is_ok());
        assert!(validate_relative_path_within_workdir(
            "nested/missing.txt",
            Some(&canonical_work),
            true,
        )
        .is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unc_executable_and_whitespace_env_keys_are_rejected() {
        let dir = temp_dir("unc-exec");
        let workdir = dir.join("work");
        fs::create_dir_all(&workdir).unwrap();

        for bad_exe in [
            r"\\evil-server\share\tool.exe",
            r"\\?\UNC\evil-server\share\tool.exe",
        ] {
            let job = ComputeJobSpec {
                id: "unc-job".into(),
                executable: PathBuf::from(bad_exe),
                args_template: vec![],
                params: vec![],
                workdir: workdir.clone(),
                device: ComputeDevice::Cpu,
                device_label: None,
                approval_policy: ComputeApprovalPolicy::ReadOnlyControlled,
                timeout_ms: 1000,
                max_output_bytes: 1024,
                description: None,
                env: BTreeMap::new(),
            };
            assert!(
                validate_compute_job_spec(&job).is_err(),
                "UNC executable `{bad_exe}` must be rejected"
            );
            assert!(matches!(
                resolve_compute_executable(Path::new(bad_exe), &ProbeContext::from_env()),
                Err(ComputeSurfaceError::InvalidExecutable(_))
            ));
        }

        let mut bad_env = BTreeMap::new();
        bad_env.insert(" BAD_KEY ".into(), "val".into());
        let env_job = ComputeJobSpec {
            id: "env-ws".into(),
            executable: dir.join("runner"),
            args_template: vec![],
            params: vec![],
            workdir,
            device: ComputeDevice::Cpu,
            device_label: None,
            approval_policy: ComputeApprovalPolicy::ReadOnlyControlled,
            timeout_ms: 1000,
            max_output_bytes: 1024,
            description: None,
            env: bad_env,
        };
        assert!(validate_compute_job_spec(&env_job).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stderr_flood_and_combined_output_enforce_max_output_bytes_immediately() {
        let dir = temp_dir("stderr-budget");
        let state_dir = dir.join("state");
        let workdir = dir.join("work");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&workdir).unwrap();

        let stderr_flood = dir.join("stderr-flood");
        write_executable(
            &stderr_flood,
            "#!/bin/sh\nhead -c 8192 /dev/zero | tr '\\0' 'E' >&2\nsleep 5\n",
        );
        let split_overflow = dir.join("split-overflow");
        write_executable(
            &split_overflow,
            "#!/bin/sh\nhead -c 160 /dev/zero | tr '\\0' 'O'\nhead -c 160 /dev/zero | tr '\\0' 'E' >&2\n",
        );

        let cfg = ComputeSurfaceConfig {
            version: COMPUTE_SURFACE_VERSION.into(),
            jobs: vec![
                ComputeJobSpec {
                    id: "stderr-flood".into(),
                    executable: stderr_flood,
                    args_template: vec![],
                    params: vec![],
                    workdir: workdir.clone(),
                    device: ComputeDevice::Cpu,
                    device_label: None,
                    approval_policy: ComputeApprovalPolicy::ReadOnlyControlled,
                    timeout_ms: 5_000,
                    max_output_bytes: 256,
                    description: None,
                    env: BTreeMap::new(),
                },
                ComputeJobSpec {
                    id: "split-overflow".into(),
                    executable: split_overflow,
                    args_template: vec![],
                    params: vec![],
                    workdir,
                    device: ComputeDevice::Cpu,
                    device_label: None,
                    approval_policy: ComputeApprovalPolicy::ReadOnlyControlled,
                    timeout_ms: 5_000,
                    max_output_bytes: 256,
                    description: None,
                    env: BTreeMap::new(),
                },
            ],
        };

        let exec =
            ComputeSurfaceExecutor::new(&cfg, Some(&state_dir), vec![], ProbeContext::from_env())
                .unwrap();

        let started = Instant::now();
        let flood_req = SurfaceExecutionRequest {
            capability_id: "cap-1",
            resource: "a2a://org-b.local",
            operation: "resource.read",
            parameters: &json!({ "op": "run_job", "job_id": "stderr-flood" }),
            caller: None,
        };
        assert_eq!(
            exec.execute_surface(&flood_req).await,
            Err(ErrorCode::EnvPayloadTooLarge)
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "stderr flood must trigger immediate kill without waiting for 5s timeout"
        );

        let split_req = SurfaceExecutionRequest {
            capability_id: "cap-1",
            resource: "a2a://org-b.local",
            operation: "resource.read",
            parameters: &json!({ "op": "run_job", "job_id": "split-overflow" }),
            caller: None,
        };
        assert_eq!(
            exec.execute_surface(&split_req).await,
            Err(ErrorCode::EnvPayloadTooLarge)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn approval_gate_revalidates_relative_path_and_blocks_toctou_and_spaced_dash_flags() {
        struct ToctouMutatingGate {
            swap_target: PathBuf,
            outside_file: PathBuf,
        }

        #[async_trait]
        impl ComputeApprovalGate for ToctouMutatingGate {
            async fn authorize_job(
                &self,
                _request: Option<&SurfaceExecutionRequest<'_>>,
                _job: &ComputeJobSpec,
                _validated_params: &BTreeMap<String, Value>,
            ) -> Result<(), ErrorCode> {
                // Simulate an attacker swapping a safe file inside workdir for an
                // escaping symlink while the approval gate is awaiting confirmation.
                let _ = fs::remove_file(&self.swap_target);
                std::os::unix::fs::symlink(&self.outside_file, &self.swap_target).unwrap();
                Ok(())
            }
        }

        let dir = temp_dir("toctou-approval");
        let state_dir = dir.join("state");
        let workdir = dir.join("work");
        let outside_file = dir.join("secret.txt");
        let executed_marker = dir.join("executed.marker");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&workdir).unwrap();
        fs::write(&outside_file, "SECRET\n").unwrap();
        let target_file = workdir.join("input.txt");
        fs::write(&target_file, "safe\n").unwrap();

        let runner = dir.join("runner");
        write_executable(
            &runner,
            &format!(
                "#!/bin/sh\ntouch '{}'\necho \"$*\"\n",
                executed_marker.display()
            ),
        );

        let cfg = ComputeSurfaceConfig {
            version: COMPUTE_SURFACE_VERSION.into(),
            jobs: vec![
                ComputeJobSpec {
                    id: "toctou-job".into(),
                    executable: runner.clone(),
                    args_template: vec!["--input".into(), "{input}".into()],
                    params: vec![ComputeParamSpec {
                        name: "input".into(),
                        schema: ComputeParamType::RelativePath { must_exist: true },
                        required: true,
                        default: None,
                        description: None,
                    }],
                    workdir: workdir.clone(),
                    device: ComputeDevice::Cpu,
                    device_label: None,
                    approval_policy: ComputeApprovalPolicy::RequireApproval,
                    timeout_ms: 2_000,
                    max_output_bytes: 2048,
                    description: None,
                    env: BTreeMap::new(),
                },
                ComputeJobSpec {
                    id: "multi-text".into(),
                    executable: runner,
                    args_template: vec!["--".into(), "{first}".into(), "{second}".into()],
                    params: vec![
                        ComputeParamSpec {
                            name: "first".into(),
                            schema: ComputeParamType::Text { max_bytes: None },
                            required: true,
                            default: None,
                            description: None,
                        },
                        ComputeParamSpec {
                            name: "second".into(),
                            schema: ComputeParamType::Text { max_bytes: None },
                            required: true,
                            default: None,
                            description: None,
                        },
                    ],
                    workdir: workdir.clone(),
                    device: ComputeDevice::Cpu,
                    device_label: None,
                    approval_policy: ComputeApprovalPolicy::ReadOnlyControlled,
                    timeout_ms: 2_000,
                    max_output_bytes: 2048,
                    description: None,
                    env: BTreeMap::new(),
                },
                ComputeJobSpec {
                    id: "single-text".into(),
                    executable: dir.join("runner"),
                    args_template: vec!["{prompt}".into()],
                    params: vec![ComputeParamSpec {
                        name: "prompt".into(),
                        schema: ComputeParamType::Text { max_bytes: None },
                        required: true,
                        default: None,
                        description: None,
                    }],
                    workdir,
                    device: ComputeDevice::Cpu,
                    device_label: None,
                    approval_policy: ComputeApprovalPolicy::ReadOnlyControlled,
                    timeout_ms: 2_000,
                    max_output_bytes: 2048,
                    description: None,
                    env: BTreeMap::new(),
                },
            ],
        };

        let exec =
            ComputeSurfaceExecutor::new(&cfg, Some(&state_dir), vec![], ProbeContext::from_env())
                .unwrap()
                .with_approval_gate(Arc::new(ToctouMutatingGate {
                    swap_target: target_file,
                    outside_file,
                }));

        // 1. TOCTOU symlink swap during approval wait is caught before spawn.
        let toctou_req = SurfaceExecutionRequest {
            capability_id: "cap-1",
            resource: "a2a://org-b.local",
            operation: "resource.read",
            parameters: &json!({
                "op": "run_job",
                "job_id": "toctou-job",
                "params": { "input": "input.txt" }
            }),
            caller: None,
        };
        assert_eq!(
            exec.execute_surface(&toctou_req).await,
            Err(ErrorCode::PolicyDenied)
        );
        assert!(
            !executed_marker.exists(),
            "binary must not run after TOCTOU symlink swap"
        );

        // 2. Leading whitespace before `-` is blocked for standalone Text args.
        let spaced_dash_req = SurfaceExecutionRequest {
            capability_id: "cap-1",
            resource: "a2a://org-b.local",
            operation: "resource.read",
            parameters: &json!({
                "op": "run_job",
                "job_id": "single-text",
                "params": { "prompt": "  --evil-flag" }
            }),
            caller: None,
        };
        assert_eq!(
            exec.execute_surface(&spaced_dash_req).await,
            Err(ErrorCode::PolicyDenied)
        );

        // 3. Multiple positional Text args after `--` are all allowed.
        let double_dash_req = SurfaceExecutionRequest {
            capability_id: "cap-1",
            resource: "a2a://org-b.local",
            operation: "resource.read",
            parameters: &json!({
                "op": "run_job",
                "job_id": "multi-text",
                "params": { "first": "-a", "second": "-b" }
            }),
            caller: None,
        };
        let ok_out = exec.execute_surface(&double_dash_req).await.unwrap();
        assert_eq!(ok_out["stdout"], "-- -a -b");

        let _ = fs::remove_dir_all(&dir);
    }
}
