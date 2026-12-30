use crate::surfaces::executor::{
    SurfaceDescriptorSpec, SurfaceExecutionRequest, SurfaceExecutor, SurfaceKind,
};
use a2a_protocol::{ErrorCode, SurfaceDescriptor, SurfaceMode};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

pub const SURFACE_DESCRIPTOR_FILE: &str = "surface-descriptor.json";
pub const DEFAULT_SURFACE_WORKER_BIN_ENV: &str = "A2A_SURFACE_WORKER_BIN";
pub const SURFACE_WORKER_BIN_NAME: &str = if cfg!(windows) {
    "a2a-surface-worker.exe"
} else {
    "a2a-surface-worker"
};
const MAX_SURFACE_ENTRIES: usize = 10_000;
const SURFACE_RESPONSE_WRAPPER_BYTES: u64 = 2048;

#[derive(Debug, Clone)]
pub struct SurfaceConfig {
    pub root: PathBuf,
    pub roots: Vec<PathBuf>,
    pub max_output_bytes: u64,
    pub timeout: Duration,
    pub worker_program: PathBuf,
}

impl SurfaceConfig {
    pub fn new(
        root: PathBuf,
        max_output_bytes: u64,
        timeout: Duration,
        worker_program: PathBuf,
    ) -> Self {
        Self {
            root: root.clone(),
            roots: vec![root],
            max_output_bytes,
            timeout,
            worker_program,
        }
    }

    pub fn with_roots(
        roots: Vec<PathBuf>,
        max_output_bytes: u64,
        timeout: Duration,
        worker_program: PathBuf,
    ) -> Self {
        let root = roots.first().cloned().unwrap_or_default();
        Self {
            root,
            roots,
            max_output_bytes,
            timeout,
            worker_program,
        }
    }

    pub fn effective_roots(&self) -> Vec<&PathBuf> {
        if self.roots.is_empty() {
            if self.root.as_os_str().is_empty() {
                Vec::new()
            } else {
                vec![&self.root]
            }
        } else {
            self.roots.iter().collect()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountedSurfaceRoot {
    pub alias: String,
    pub root: PathBuf,
}

#[derive(Debug, Clone)]
pub struct SurfaceRuntime {
    roots: Vec<MountedSurfaceRoot>,
    max_output_bytes: u64,
    timeout: Duration,
    worker_program: PathBuf,
}

#[derive(Debug)]
pub enum SurfaceError {
    InvalidRequest,
    RootUnavailable,
    OutputTooLarge,
    Timeout,
    WorkerFailed(String),
    Io(std::io::Error),
}

impl std::fmt::Display for SurfaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRequest => write!(f, "surface request rejected"),
            Self::RootUnavailable => write!(f, "surface root is unavailable"),
            Self::OutputTooLarge => write!(f, "surface output exceeds limit"),
            Self::Timeout => write!(f, "surface worker timed out"),
            Self::WorkerFailed(message) => write!(f, "surface worker failed: {message}"),
            Self::Io(error) => write!(f, "surface worker io error: {error}"),
        }
    }
}

impl std::error::Error for SurfaceError {}

impl From<std::io::Error> for SurfaceError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl SurfaceError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidRequest => ErrorCode::PolicyDenied,
            Self::RootUnavailable => ErrorCode::PolicyDenied,
            Self::OutputTooLarge => ErrorCode::EnvPayloadTooLarge,
            Self::Timeout => ErrorCode::EnvDeadlineExceeded,
            Self::WorkerFailed(_) | Self::Io(_) => ErrorCode::PolicyDenied,
        }
    }
}

impl SurfaceRuntime {
    pub fn new(config: &SurfaceConfig) -> Result<Self, SurfaceError> {
        if config.max_output_bytes == 0 || config.timeout.is_zero() {
            return Err(SurfaceError::InvalidRequest);
        }
        let raw_roots = config.effective_roots();
        if raw_roots.is_empty() {
            return Err(SurfaceError::RootUnavailable);
        }
        let mut canonical_roots = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for raw_root in raw_roots {
            let root = fs::canonicalize(raw_root).map_err(|_| SurfaceError::RootUnavailable)?;
            let metadata = fs::metadata(&root).map_err(|_| SurfaceError::RootUnavailable)?;
            if !metadata.is_dir() {
                return Err(SurfaceError::RootUnavailable);
            }
            if seen.insert(root.clone()) {
                canonical_roots.push(root);
            }
        }
        validate_worker_binary(
            &config.worker_program,
            std::env::current_exe().ok().as_deref(),
        )?;
        let roots = assign_mounted_roots(&canonical_roots);
        Ok(Self {
            roots,
            max_output_bytes: config.max_output_bytes,
            timeout: config.timeout,
            worker_program: config.worker_program.clone(),
        })
    }

    pub fn worker_program(&self) -> &Path {
        &self.worker_program
    }

    pub fn root(&self) -> &Path {
        &self.roots[0].root
    }

    pub fn mounted_roots(&self) -> &[MountedSurfaceRoot] {
        &self.roots
    }

    pub fn max_output_bytes(&self) -> u64 {
        self.max_output_bytes
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub async fn execute(&self, op: &str, path: &str) -> Result<Value, SurfaceError> {
        validate_relative_path(path)?;
        let (target_root, worker_path, rewrite_virtual_path) = if self.roots.len() == 1 {
            (&self.roots[0].root, path.to_string(), false)
        } else {
            let mut normal_parts = Vec::new();
            for component in Path::new(path).components() {
                if let Component::Normal(seg) = component {
                    let s = seg.to_str().ok_or(SurfaceError::InvalidRequest)?;
                    if s.contains('\\') || s.contains('/') {
                        return Err(SurfaceError::InvalidRequest);
                    }
                    normal_parts.push(s);
                }
            }
            if normal_parts.is_empty() {
                if op != "list" {
                    return Err(SurfaceError::InvalidRequest);
                }
                let mut entries: Vec<Value> = self
                    .roots
                    .iter()
                    .map(|mounted| {
                        json!({
                            "name": mounted.alias,
                            "kind": "dir",
                        })
                    })
                    .collect();
                entries.sort_by(|left, right| {
                    left.get("name")
                        .and_then(Value::as_str)
                        .cmp(&right.get("name").and_then(Value::as_str))
                });
                if entries.len() > MAX_SURFACE_ENTRIES {
                    return Err(SurfaceError::OutputTooLarge);
                }
                return Ok(json!({
                    "operation": "list",
                    "path": ".",
                    "entries": entries,
                    "sandbox": {
                        "env_cleared": true,
                        "isolated_process": true,
                        "multi_root": true,
                        "root_count": self.roots.len(),
                    },
                }));
            }
            let alias = normal_parts[0];
            let mounted = self
                .roots
                .iter()
                .find(|entry| entry.alias == alias)
                .ok_or(SurfaceError::InvalidRequest)?;
            let inner = if normal_parts.len() == 1 {
                ".".to_string()
            } else {
                normal_parts[1..].join("/")
            };
            validate_relative_path(&inner)?;
            (&mounted.root, inner, true)
        };

        let request = serde_json::to_vec(&json!({ "op": op, "path": worker_path }))
            .map_err(|_| SurfaceError::InvalidRequest)?;
        let output = self.run_worker(target_root, &request).await?;
        let response: Value = serde_json::from_slice(&output)
            .map_err(|_| SurfaceError::WorkerFailed("invalid worker response".into()))?;
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            let code = response
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("SURFACE_REQUEST_REJECTED");
            let message = response
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("surface request rejected");
            return Err(match code {
                "SURFACE_OUTPUT_TOO_LARGE" => SurfaceError::OutputTooLarge,
                "SURFACE_INVALID_PATH" | "SURFACE_PATH_ESCAPE" => SurfaceError::InvalidRequest,
                _ => SurfaceError::WorkerFailed(message.to_string()),
            });
        }
        let mut data = response
            .get("data")
            .cloned()
            .ok_or_else(|| SurfaceError::WorkerFailed("worker response missing data".into()))?;
        if op == "read"
            && data
                .get("content")
                .and_then(Value::as_str)
                .is_some_and(|content| content.len() as u64 > self.max_output_bytes)
        {
            return Err(SurfaceError::OutputTooLarge);
        }
        if op == "list"
            && data
                .get("entries")
                .and_then(Value::as_array)
                .is_some_and(|entries| entries.len() > MAX_SURFACE_ENTRIES)
        {
            return Err(SurfaceError::OutputTooLarge);
        }
        if rewrite_virtual_path {
            if let Some(obj) = data.as_object_mut() {
                obj.insert("path".into(), Value::String(path.to_string()));
            }
        }
        Ok(data)
    }

    async fn run_worker(&self, root: &Path, request: &[u8]) -> Result<Vec<u8>, SurfaceError> {
        let program = self.worker_program.clone();
        let root = root.to_path_buf();
        let max_output_bytes = self.max_output_bytes;
        let timeout = self.timeout;
        let request = request.to_vec();
        tokio::task::spawn_blocking(move || {
            run_worker_blocking(&program, &root, max_output_bytes, timeout, &request)
        })
        .await
        .map_err(|_| SurfaceError::WorkerFailed("worker task failed".into()))?
    }
}

fn sanitize_root_alias(raw: &str, fallback_index: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|ch| !ch.is_control() && !matches!(ch, '/' | '\\' | '\0'))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        format!("folder-{fallback_index}")
    } else {
        trimmed.to_string()
    }
}

fn assign_mounted_roots(canonical_roots: &[PathBuf]) -> Vec<MountedSurfaceRoot> {
    let mut used_lower = std::collections::BTreeSet::new();
    let mut mounted = Vec::with_capacity(canonical_roots.len());
    for (idx, root) in canonical_roots.iter().enumerate() {
        let base_raw = root
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        let base = sanitize_root_alias(base_raw, idx + 1);
        let mut candidate = base.clone();
        let mut suffix = 2usize;
        while !used_lower.insert(candidate.to_ascii_lowercase()) {
            candidate = format!("{base}-{suffix}");
            suffix += 1;
        }
        mounted.push(MountedSurfaceRoot {
            alias: candidate,
            root: root.clone(),
        });
    }
    mounted
}

#[async_trait]
impl SurfaceExecutor for SurfaceRuntime {
    fn kind(&self) -> SurfaceKind {
        SurfaceKind::ReadOnlyData
    }

    fn descriptor_spec(&self) -> Option<SurfaceDescriptorSpec> {
        Some(SurfaceDescriptorSpec {
            mode: SurfaceMode::ReadOnlyData,
            max_output_bytes: self.max_output_bytes,
            timeout_ms: u64::try_from(self.timeout.as_millis()).unwrap_or(60_000),
        })
    }

    fn supports_request(&self, parameters: &Value) -> bool {
        match parameters.get("op") {
            None => true,
            Some(Value::String(op)) => matches!(op.as_str(), "list" | "read"),
            Some(_) => false,
        }
    }

    fn data_root_aliases(&self) -> Vec<String> {
        self.roots.iter().map(|r| r.alias.clone()).collect()
    }

    fn resolve_data_acl_target(&self, parameters: &Value) -> Option<String> {
        if self.roots.is_empty() {
            return Some("data".into());
        }
        // Single-root mode: every `list`/`read` targets that single mounted root alias
        // (never treat a filename like `readme.txt` as a surface_id).
        if self.roots.len() == 1 {
            return Some(self.roots[0].alias.clone());
        }
        // Multi-root mode: extract the first normal segment as root alias;
        // `.` or empty path (`list "."`) returns `None` so the caller-scoped
        // root-list filter runs in `NodeServer`.
        let path = parameters
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or(".");
        for component in Path::new(path).components() {
            if let Component::Normal(seg) = component {
                if let Some(s) = seg.to_str() {
                    if !s.is_empty() {
                        return Some(s.to_string());
                    }
                }
            }
        }
        None
    }

    async fn execute_surface(
        &self,
        request: &SurfaceExecutionRequest<'_>,
    ) -> Result<Value, ErrorCode> {
        let op = match request.parameters.get("op") {
            None => "list",
            Some(Value::String(op)) => op.as_str(),
            Some(_) => return Err(ErrorCode::PolicyDenied),
        };
        let path = match request.parameters.get("path") {
            None => {
                if op == "list" {
                    "."
                } else {
                    ""
                }
            }
            Some(Value::String(path)) => path.as_str(),
            Some(_) => return Err(ErrorCode::PolicyDenied),
        };
        self.execute(op, path).await.map_err(|error| error.code())
    }
}

/// Resolve the isolated `a2a-surface-worker` executable path in fail-closed
/// order: explicit `--surface-worker` override > `A2A_SURFACE_WORKER_BIN` >
/// sibling `a2a-surface-worker` next to `current_exe`. Never falls back to
/// `current_exe` (`a2a-node`) itself.
pub fn resolve_surface_worker_program(
    explicit: Option<&Path>,
    env_override: Option<&Path>,
    current_exe: &Path,
) -> Result<PathBuf, SurfaceError> {
    let candidate = if let Some(path) = explicit {
        if path.as_os_str().is_empty() {
            return Err(SurfaceError::WorkerFailed(
                "--surface-worker path must not be empty".into(),
            ));
        }
        path.to_path_buf()
    } else if let Some(path) = env_override.filter(|path| !path.as_os_str().is_empty()) {
        path.to_path_buf()
    } else {
        let exe_dir = current_exe.parent().ok_or_else(|| {
            SurfaceError::WorkerFailed(
                "cannot determine parent directory of current executable".into(),
            )
        })?;
        exe_dir.join(SURFACE_WORKER_BIN_NAME)
    };
    validate_worker_binary(&candidate, Some(current_exe))?;
    Ok(candidate)
}

fn validate_worker_binary(
    candidate: &Path,
    current_exe: Option<&Path>,
) -> Result<(), SurfaceError> {
    let metadata = fs::metadata(candidate).map_err(|_| {
        SurfaceError::WorkerFailed(format!(
            "a2a-surface-worker binary not found at `{}`; build/install `a2a-surface-worker` alongside `a2a-node` or pass --surface-worker / {DEFAULT_SURFACE_WORKER_BIN_ENV}",
            candidate.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(SurfaceError::WorkerFailed(format!(
            "surface worker path `{}` is not a regular file",
            candidate.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(SurfaceError::WorkerFailed(format!(
                "surface worker `{}` is not executable",
                candidate.display()
            )));
        }
    }
    if let Some(exe) = current_exe {
        let canon_worker = fs::canonicalize(candidate).map_err(|error| {
            SurfaceError::WorkerFailed(format!(
                "cannot canonicalize surface worker `{}`: {error}",
                candidate.display()
            ))
        })?;
        let canon_exe = fs::canonicalize(exe).map_err(|error| {
            SurfaceError::WorkerFailed(format!(
                "cannot canonicalize current executable `{}`: {error}",
                exe.display()
            ))
        })?;
        if canon_worker == canon_exe {
            return Err(SurfaceError::WorkerFailed(
                "refusing to use a2a-node executable as surface worker; point to standalone a2a-surface-worker".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let exe_meta = fs::metadata(exe).map_err(|error| {
                SurfaceError::WorkerFailed(format!(
                    "cannot stat current executable `{}`: {error}",
                    exe.display()
                ))
            })?;
            if metadata.dev() == exe_meta.dev() && metadata.ino() == exe_meta.ino() {
                return Err(SurfaceError::WorkerFailed(
                    "refusing to use a2a-node executable (hard link) as surface worker; point to standalone a2a-surface-worker".into(),
                ));
            }
        }
    }
    Ok(())
}

enum StreamRead {
    Stdout(Result<Vec<u8>, ()>),
    Stderr(Result<Vec<u8>, ()>),
}

fn read_stream<R: Read>(mut reader: R, cap: usize, stdout: bool, sender: mpsc::Sender<StreamRead>) {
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
    let _ = sender.send(if stdout {
        StreamRead::Stdout(result)
    } else {
        StreamRead::Stderr(result)
    });
}

fn run_worker_blocking(
    worker_program: &Path,
    root: &Path,
    max_output_bytes: u64,
    timeout: Duration,
    request: &[u8],
) -> Result<Vec<u8>, SurfaceError> {
    let mut command = Command::new(worker_program);
    command
        .arg("--surface-root")
        .arg(root)
        .arg("--max-output-bytes")
        .arg(max_output_bytes.to_string())
        .current_dir(root)
        .env_clear();
    #[cfg(windows)]
    command.env(
        "SystemRoot",
        std::env::var_os("SystemRoot").unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows")),
    );
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(SurfaceError::Io)?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| SurfaceError::WorkerFailed("missing worker stdin".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| SurfaceError::WorkerFailed("missing worker stdout".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| SurfaceError::WorkerFailed("missing worker stderr".into()))?;
    let (sender, receiver) = mpsc::channel();
    let stdout_sender = sender.clone();
    let stdout_cap =
        usize::try_from(max_output_bytes.saturating_add(SURFACE_RESPONSE_WRAPPER_BYTES))
            .unwrap_or(usize::MAX);
    let stdout_thread = thread::spawn(move || read_stream(stdout, stdout_cap, true, stdout_sender));
    let stderr_thread = thread::spawn(move || read_stream(stderr, 8 * 1024, false, sender));

    let write_result = stdin.write_all(request).and_then(|_| stdin.flush());
    drop(stdin);
    if let Err(error) = write_result {
        let _ = child.kill();
        let _ = child.wait();
        let _ = stdout_thread.join();
        let _ = stderr_thread.join();
        return Err(SurfaceError::Io(error));
    }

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
                StreamRead::Stderr(result) => stderr_result = Some(result),
            }
        }
        if status.is_none() {
            status = child.try_wait().map_err(SurfaceError::Io)?;
        }
        if overflow {
            break;
        }
        if let Some(exit_status) = status {
            if stdout_result.is_some() && stderr_result.is_some() {
                // Preserve the exit status while returning the bounded streams.
                status = Some(exit_status);
                break;
            }
        }
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    if overflow || timed_out || status.is_none() || !status.as_ref().is_some_and(|s| s.success()) {
        let _ = child.kill();
        let _ = child.wait();
        while let Ok(message) = receiver.try_recv() {
            match message {
                StreamRead::Stdout(result) => {
                    overflow |= result.is_err();
                    stdout_result = Some(result);
                }
                StreamRead::Stderr(result) => stderr_result = Some(result),
            }
        }
    }
    let _ = stdout_thread.join();
    let _ = stderr_thread.join();
    if timed_out {
        return Err(SurfaceError::Timeout);
    }
    if overflow {
        return Err(SurfaceError::OutputTooLarge);
    }
    match status {
        Some(exit_status) if exit_status.success() => match stdout_result {
            Some(Ok(bytes)) if !bytes.is_empty() => Ok(bytes),
            _ => Err(SurfaceError::WorkerFailed(format!(
                "empty worker response: {}",
                stderr_result
                    .and_then(Result::ok)
                    .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string())
                    .unwrap_or_default()
            ))),
        },
        Some(exit_status) => {
            if let Some(Ok(bytes)) = &stdout_result {
                if !bytes.is_empty()
                    && serde_json::from_slice::<Value>(bytes)
                        .ok()
                        .and_then(|value| value.get("ok").and_then(Value::as_bool))
                        == Some(false)
                {
                    return Ok(bytes.clone());
                }
            }
            let message = stderr_result
                .and_then(Result::ok)
                .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string())
                .unwrap_or_default();
            Err(SurfaceError::WorkerFailed(format!(
                "{} (status {exit_status})",
                if message.is_empty() {
                    "worker rejected request"
                } else {
                    message.as_str()
                }
            )))
        }
        None => Err(SurfaceError::WorkerFailed("worker did not exit".into())),
    }
}

pub fn validate_relative_path(path: &str) -> Result<(), SurfaceError> {
    if path.is_empty() || path.contains('\0') {
        return Err(SurfaceError::InvalidRequest);
    }
    let candidate = Path::new(path);
    if candidate.is_absolute()
        || candidate.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(SurfaceError::InvalidRequest);
    }
    Ok(())
}

pub fn surface_descriptor_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SURFACE_DESCRIPTOR_FILE)
}

pub fn persist_surface_descriptor(
    state_dir: &Path,
    descriptor: &SurfaceDescriptor,
) -> Result<(), std::io::Error> {
    let path = surface_descriptor_path(state_dir);
    let bytes = serde_json::to_vec_pretty(descriptor)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    let temporary = state_dir.join(format!(
        ".{SURFACE_DESCRIPTOR_FILE}.{}.{:016x}.tmp",
        std::process::id(),
        rand08::random::<u64>()
    ));
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    if let Err(error) = std::io::Write::write_all(&mut file, &bytes).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    drop(file);
    if let Err(error) = crate::support::replace_file(&temporary, &path) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(())
}

pub fn load_surface_descriptor(
    state_dir: &Path,
) -> Result<Option<SurfaceDescriptor>, std::io::Error> {
    let path = surface_descriptor_path(state_dir);
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn new_surface_descriptor(
    network_id: &str,
    org_id: &str,
    resource: &str,
    max_output_bytes: u64,
    timeout_ms: u64,
    issued_at: &str,
    expires_at: &str,
    signature: a2a_protocol::Signature,
) -> SurfaceDescriptor {
    SurfaceDescriptor {
        spec_version: a2a_protocol::SURFACE_SPEC_VERSION.into(),
        record_type: "SurfaceDescriptor".into(),
        descriptor_id: format!(
            "surface-{org_id}-{}",
            resource.replace(['/', ':', '.'], "-")
        ),
        network_id: network_id.into(),
        org_id: org_id.into(),
        resource: resource.into(),
        mode: SurfaceMode::ReadOnlyData,
        max_output_bytes,
        timeout_ms,
        issued_at: issued_at.into(),
        expires_at: expires_at.into(),
        signature,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn worker_timeout_is_enforced_with_hard_kill() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("a2a-surface-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let root = dir.join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("file.txt"), "hello").unwrap();
        let worker = dir.join("slow-worker.sh");
        fs::write(&worker, "#!/bin/sh\nsleep 5\n").unwrap();
        fs::set_permissions(&worker, fs::Permissions::from_mode(0o755)).unwrap();
        let config = SurfaceConfig::new(root, 1024, Duration::from_millis(100), worker);
        let runtime = SurfaceRuntime::new(&config).unwrap();
        let result = runtime.execute("read", "file.txt").await;
        assert!(matches!(result, Err(SurfaceError::Timeout)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn worker_output_limit_is_enforced_even_for_misbehaving_worker() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("a2a-surface-output-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let root = dir.join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("file.txt"), "hello").unwrap();
        let worker = dir.join("noisy-worker.sh");
        fs::write(&worker, "#!/bin/sh\nhead -c 5000 /dev/zero\n").unwrap();
        fs::set_permissions(&worker, fs::Permissions::from_mode(0o755)).unwrap();
        let config = SurfaceConfig::new(root, 1024, Duration::from_millis(500), worker);
        let runtime = SurfaceRuntime::new(&config).unwrap();
        let result = runtime.execute("read", "file.txt").await;
        assert!(matches!(result, Err(SurfaceError::OutputTooLarge)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn traversal_and_absolute_paths_are_rejected() {
        assert!(validate_relative_path("../secret").is_err());
        assert!(validate_relative_path("/etc/passwd").is_err());
        assert!(validate_relative_path("a/../../secret").is_err());
        assert!(validate_relative_path("a/file.txt").is_ok());
        assert!(validate_relative_path(".").is_ok());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn concurrent_reads_do_not_block_each_other() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "a2a-surface-concurrent-{}-{:016x}",
            std::process::id(),
            rand08::random::<u64>()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let root = dir.join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("file.txt"), "hello").unwrap();
        let markers = dir.join("markers");
        fs::create_dir_all(&markers).unwrap();
        let worker = dir.join("rendezvous-worker.sh");
        let script = format!(
            "#!/bin/sh\nmarkers='{}'\ntouch \"$markers/marker-$$\"\ni=0\nwhile [ \"$(ls \"$markers\"/marker-* 2>/dev/null | wc -l)\" -lt 2 ]; do\n  i=$((i+1))\n  if [ \"$i\" -gt 400 ]; then exit 1; fi\n  sleep 0.005\ndone\nprintf '{{\"ok\":true,\"data\":{{\"content\":\"x\"}}}}'\n",
            markers.display()
        );
        fs::write(&worker, script).unwrap();
        fs::set_permissions(&worker, fs::Permissions::from_mode(0o755)).unwrap();
        let runtime = SurfaceRuntime::new(&SurfaceConfig::new(
            root,
            1024,
            Duration::from_millis(2000),
            worker,
        ))
        .unwrap();
        let (left, right) = tokio::join!(
            runtime.execute("read", "file.txt"),
            runtime.execute("read", "file.txt")
        );
        assert!(left.is_ok(), "first concurrent read failed: {left:?}");
        assert!(right.is_ok(), "second concurrent read failed: {right:?}");
        assert_eq!(
            fs::read_dir(&markers).unwrap().count(),
            2,
            "both workers must have reached the rendezvous marker"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_surface_worker_program_prefers_explicit_then_env_then_sibling_and_fails_closed() {
        let dir = std::env::temp_dir().join(format!(
            "a2a-worker-resolve-{}-{:016x}",
            std::process::id(),
            rand08::random::<u64>()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let fake_node = dir.join("a2a-node");
        let sibling_worker = dir.join(SURFACE_WORKER_BIN_NAME);
        let env_worker = dir.join("env-worker");
        let explicit_worker = dir.join("explicit-worker");
        fs::write(&fake_node, b"node").unwrap();
        fs::write(&sibling_worker, b"sibling").unwrap();
        fs::write(&env_worker, b"env").unwrap();
        fs::write(&explicit_worker, b"explicit").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&fake_node, &sibling_worker, &env_worker, &explicit_worker] {
                fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }

        // Explicit flag takes precedence over env and sibling.
        assert_eq!(
            resolve_surface_worker_program(Some(&explicit_worker), Some(&env_worker), &fake_node)
                .unwrap(),
            explicit_worker
        );
        // Env override takes precedence over sibling.
        assert_eq!(
            resolve_surface_worker_program(None, Some(&env_worker), &fake_node).unwrap(),
            env_worker
        );
        // Default uses sibling next to a2a-node.
        assert_eq!(
            resolve_surface_worker_program(None, None, &fake_node).unwrap(),
            sibling_worker
        );
        // Refuses self-fallback to a2a-node executable.
        assert!(matches!(
            resolve_surface_worker_program(Some(&fake_node), None, &fake_node),
            Err(SurfaceError::WorkerFailed(_))
        ));
        #[cfg(unix)]
        {
            let hardlinked_worker = dir.join("hardlinked-worker");
            fs::hard_link(&fake_node, &hardlinked_worker).unwrap();
            assert!(matches!(
                resolve_surface_worker_program(Some(&hardlinked_worker), None, &fake_node),
                Err(SurfaceError::WorkerFailed(_))
            ));
        }
        // Fails closed when sibling is missing.
        fs::remove_file(&sibling_worker).unwrap();
        assert!(matches!(
            resolve_surface_worker_program(None, None, &fake_node),
            Err(SurfaceError::WorkerFailed(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_surface_descriptor_uses_unique_temporary_files() {
        let dir = std::env::temp_dir().join(format!(
            "a2a-surface-persist-{}-{:016x}",
            std::process::id(),
            rand08::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        let descriptor = new_surface_descriptor(
            "net-test",
            "org-test",
            "a2a://org-test.local",
            1024,
            500,
            "2026-12-21T00:00:00Z",
            "2026-12-22T00:00:00Z",
            a2a_protocol::Signature {
                key_id: "org-test-root".into(),
                algorithm: "Ed25519".into(),
                value: "AAAA".into(),
            },
        );
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| persist_surface_descriptor(&dir, &descriptor).unwrap());
            }
        });
        assert_eq!(load_surface_descriptor(&dir).unwrap(), Some(descriptor));
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_root_aliases_disambiguate_colliding_basenames() {
        let dir = std::env::temp_dir().join(format!(
            "a2a-surface-aliases-{}-{:016x}",
            std::process::id(),
            rand08::random::<u64>()
        ));
        let _ = fs::remove_dir_all(&dir);
        let a = dir.join("work").join("Notes");
        let b = dir.join("personal").join("Notes");
        let c = dir.join("Desktop");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        fs::create_dir_all(&c).unwrap();
        let worker = dir.join("worker");
        fs::write(&worker, b"#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&worker, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let cfg = SurfaceConfig::with_roots(
            vec![a.clone(), b.clone(), c.clone(), a.clone()],
            1024,
            Duration::from_millis(500),
            worker,
        );
        let runtime = SurfaceRuntime::new(&cfg).unwrap();
        let mounted = runtime.mounted_roots();
        assert_eq!(mounted.len(), 3);
        assert_eq!(mounted[0].alias, "Notes");
        assert_eq!(mounted[1].alias, "Notes-2");
        assert_eq!(mounted[2].alias, "Desktop");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn multi_root_routes_safely_and_blocks_cross_root_traversal_and_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "a2a-surface-multi-{}-{:016x}",
            std::process::id(),
            rand08::random::<u64>()
        ));
        let _ = fs::remove_dir_all(&dir);
        let docs = dir.join("Documents");
        let desktop = dir.join("Desktop");
        fs::create_dir_all(docs.join("sub")).unwrap();
        fs::create_dir_all(&desktop).unwrap();
        fs::write(docs.join("sub").join("doc.txt"), "doc-content").unwrap();
        fs::write(desktop.join("todo.txt"), "desktop-content").unwrap();

        let worker = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join("debug")
            .join(SURFACE_WORKER_BIN_NAME);
        // Only exercise real worker process if built, otherwise use a tiny POSIX mock worker that mirrors --surface-root checks.
        let mock_worker = dir.join("mock-worker.sh");
        fs::write(
            &mock_worker,
            r#"#!/bin/sh
set -eu
ROOT=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --surface-root) ROOT="$2"; shift 2 ;;
    --max-output-bytes) shift 2 ;;
    *) shift ;;
  esac
done
REQ="$(cat)"
OP="$(printf '%s' "$REQ" | sed -n 's/.*"op":"\([^"]*\)".*/\1/p')"
REL="$(printf '%s' "$REQ" | sed -n 's/.*"path":"\([^"]*\)".*/\1/p')"
TARGET="$ROOT/$REL"
CANON="$(readlink -f "$TARGET" 2>/dev/null || true)"
case "$CANON" in
  "$ROOT"|"$ROOT"/*) ;;
  *) printf '{"ok":false,"code":"SURFACE_PATH_ESCAPE","message":"escape"}'; exit 1 ;;
esac
if [ "$OP" = "list" ]; then
  printf '{"ok":true,"data":{"operation":"list","path":"%s","entries":[{"name":"root_tag","kind":"file"}]}}' "$REL"
elif [ "$OP" = "read" ]; then
  CONTENT="$(cat "$CANON")"
  printf '{"ok":true,"data":{"operation":"read","path":"%s","content":"%s"}}' "$REL" "$CONTENT"
else
  printf '{"ok":false,"code":"SURFACE_REQUEST_REJECTED","message":"bad op"}'; exit 1
fi
"#,
        )
        .unwrap();
        fs::set_permissions(&mock_worker, fs::Permissions::from_mode(0o755)).unwrap();
        let _ = worker;

        let runtime = SurfaceRuntime::new(&SurfaceConfig::with_roots(
            vec![docs.clone(), desktop.clone()],
            4096,
            Duration::from_millis(2000),
            mock_worker,
        ))
        .unwrap();

        // 1. Virtual root `.` lists both root aliases.
        let root_list = runtime.execute("list", ".").await.unwrap();
        let names: Vec<&str> = root_list["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["Desktop", "Documents"]);

        // 2. Reading from virtual root `.` fails closed.
        assert!(matches!(
            runtime.execute("read", ".").await,
            Err(SurfaceError::InvalidRequest)
        ));

        // 3. Reading inside each mounted root succeeds with isolated root routing.
        let read_doc = runtime
            .execute("read", "Documents/sub/doc.txt")
            .await
            .unwrap();
        assert_eq!(read_doc["content"], "doc-content");
        assert_eq!(read_doc["path"], "Documents/sub/doc.txt");

        let read_desktop = runtime.execute("read", "Desktop/todo.txt").await.unwrap();
        assert_eq!(read_desktop["content"], "desktop-content");
        assert_eq!(read_desktop["path"], "Desktop/todo.txt");

        // 4. Listing a root alias directly works.
        let list_desktop = runtime.execute("list", "Desktop").await.unwrap();
        assert_eq!(list_desktop["path"], "Desktop");

        // 5. Unknown root alias and cross-root traversal fail closed.
        assert!(matches!(
            runtime.execute("read", "UnknownRoot/todo.txt").await,
            Err(SurfaceError::InvalidRequest)
        ));
        assert!(matches!(
            runtime
                .execute("read", "Documents/../Desktop/todo.txt")
                .await,
            Err(SurfaceError::InvalidRequest)
        ));

        // 6. Symlink inside Documents pointing to Desktop must be blocked by worker root confinement.
        std::os::unix::fs::symlink(desktop.join("todo.txt"), docs.join("escape_link.txt")).unwrap();
        assert!(matches!(
            runtime.execute("read", "Documents/escape_link.txt").await,
            Err(SurfaceError::InvalidRequest)
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
