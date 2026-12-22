use a2a_protocol::{ErrorCode, SurfaceDescriptor, SurfaceMode};
use serde::Deserialize;
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

pub const SURFACE_DESCRIPTOR_FILE: &str = "surface-descriptor.json";
const MAX_SURFACE_ENTRIES: usize = 10_000;
const SURFACE_RESPONSE_WRAPPER_BYTES: u64 = 2048;

#[derive(Debug, Clone)]
pub struct SurfaceConfig {
    pub root: PathBuf,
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
            root,
            max_output_bytes,
            timeout,
            worker_program,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SurfaceRuntime {
    root: PathBuf,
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
        let root = fs::canonicalize(&config.root).map_err(|_| SurfaceError::RootUnavailable)?;
        let metadata = fs::metadata(&root).map_err(|_| SurfaceError::RootUnavailable)?;
        if !metadata.is_dir() || !config.worker_program.is_file() {
            return Err(SurfaceError::RootUnavailable);
        }
        Ok(Self {
            root,
            max_output_bytes: config.max_output_bytes,
            timeout: config.timeout,
            worker_program: config.worker_program.clone(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn max_output_bytes(&self) -> u64 {
        self.max_output_bytes
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub async fn execute(&self, op: &str, path: &str) -> Result<Value, SurfaceError> {
        validate_relative_path(path)?;
        let request = serde_json::to_vec(&json!({ "op": op, "path": path }))
            .map_err(|_| SurfaceError::InvalidRequest)?;
        let output = self.run_worker(&request).await?;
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
        let data = response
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
        Ok(data)
    }

    async fn run_worker(&self, request: &[u8]) -> Result<Vec<u8>, SurfaceError> {
        let program = self.worker_program.clone();
        let root = self.root.clone();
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
        .arg("surface-worker")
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

/// Entry point for the isolated `a2a-node surface-worker` process. It has no
/// access to passphrases, keys, state dirs, audit logs, or the network.
pub fn run_worker_stdio(args: &[String]) -> Result<(), (u8, String)> {
    let mut root: Option<PathBuf> = None;
    let mut max_output_bytes: Option<u64> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--surface-root" => {
                root = args.get(index + 1).map(PathBuf::from);
                index += 2;
            }
            "--max-output-bytes" => {
                max_output_bytes = args.get(index + 1).and_then(|value| value.parse().ok());
                index += 2;
            }
            other => return Err((2, format!("surface-worker: unknown option `{other}`"))),
        }
    }
    let root = root.ok_or((2, "surface-worker: missing --surface-root".to_string()))?;
    let max = max_output_bytes
        .filter(|max| *max > 0 && *max <= 4 * 1024 * 1024)
        .ok_or((2, "surface-worker: invalid --max-output-bytes".to_string()))?;
    let root = fs::canonicalize(root).map_err(|error| (1, error.to_string()))?;
    if !fs::metadata(&root)
        .map(|metadata| metadata.is_dir())
        .unwrap_or(false)
    {
        return Err((1, "surface-worker: surface root is not a directory".into()));
    }
    let mut input = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)
        .map_err(|error| (1, error.to_string()))?;
    match worker_request(&root, max, &input) {
        Ok(data) => {
            println!("{}", json!({ "ok": true, "data": data }));
            Ok(())
        }
        Err((code, message)) => {
            println!(
                "{}",
                json!({ "ok": false, "code": code, "message": message })
            );
            Err((1, message))
        }
    }
}

fn worker_request(root: &Path, max: u64, input: &str) -> Result<Value, (&'static str, String)> {
    let env_vars_seen = std::env::vars_os()
        .filter(|(key, _)| {
            !(cfg!(windows) && key.to_string_lossy().eq_ignore_ascii_case("SystemRoot"))
        })
        .count();
    let env_cleared = env_vars_seen == 0;
    let request: WorkerRequest = serde_json::from_str(input).map_err(|_| {
        (
            "SURFACE_INVALID_PATH",
            "invalid surface request".to_string(),
        )
    })?;
    validate_relative_path(&request.path)
        .map_err(|_| ("SURFACE_INVALID_PATH", "invalid surface path".to_string()))?;
    let target = root.join(&request.path);
    let canonical = fs::canonicalize(&target).map_err(|_| {
        (
            "SURFACE_PATH_ESCAPE",
            "surface path does not exist".to_string(),
        )
    })?;
    if !canonical.starts_with(root) {
        return Err((
            "SURFACE_PATH_ESCAPE",
            "surface path escapes the configured root".to_string(),
        ));
    }
    match request.op.as_str() {
        "list" => {
            let metadata = fs::metadata(&canonical).map_err(|_| {
                (
                    "SURFACE_REQUEST_REJECTED",
                    "cannot stat surface path".to_string(),
                )
            })?;
            if !metadata.is_dir() {
                return Err((
                    "SURFACE_REQUEST_REJECTED",
                    "list requires a directory".to_string(),
                ));
            }
            let mut entries = Vec::new();
            let mut entries_seen = 0usize;
            for entry in fs::read_dir(&canonical).map_err(|_| {
                (
                    "SURFACE_REQUEST_REJECTED",
                    "cannot list directory".to_string(),
                )
            })? {
                let entry = entry.map_err(|_| {
                    (
                        "SURFACE_REQUEST_REJECTED",
                        "cannot read directory".to_string(),
                    )
                })?;
                entries_seen += 1;
                if entries_seen > MAX_SURFACE_ENTRIES {
                    return Err((
                        "SURFACE_OUTPUT_TOO_LARGE",
                        "surface directory has too many entries".to_string(),
                    ));
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                let file_type = entry
                    .file_type()
                    .map_err(|_| ("SURFACE_REQUEST_REJECTED", "cannot stat entry".to_string()))?;
                // Never advertise links or special files through the read-only data surface.
                if !file_type.is_dir() && !file_type.is_file() {
                    continue;
                }
                entries.push(json!({
                    "name": name,
                    "kind": if file_type.is_dir() { "dir" } else { "file" },
                }));
            }
            entries.sort_by(|left, right| {
                left.get("name")
                    .and_then(Value::as_str)
                    .cmp(&right.get("name").and_then(Value::as_str))
            });
            Ok(json!({
                "operation": "list",
                "path": request.path,
                "entries": entries,
                "sandbox": {
                    "env_cleared": env_cleared,
                    "isolated_process": true,
                    "env_vars_seen": env_vars_seen,
                },
            }))
        }
        "read" => {
            let metadata = fs::metadata(&canonical).map_err(|_| {
                (
                    "SURFACE_REQUEST_REJECTED",
                    "cannot stat surface path".to_string(),
                )
            })?;
            if !metadata.is_file() {
                return Err((
                    "SURFACE_REQUEST_REJECTED",
                    "read requires a regular file".to_string(),
                ));
            }
            if metadata.len() > max {
                return Err((
                    "SURFACE_OUTPUT_TOO_LARGE",
                    "surface file exceeds max_output_bytes".to_string(),
                ));
            }
            let file = fs::File::open(&canonical).map_err(|_| {
                (
                    "SURFACE_REQUEST_REJECTED",
                    "cannot open surface file".to_string(),
                )
            })?;
            let opened = file.metadata().map_err(|_| {
                (
                    "SURFACE_REQUEST_REJECTED",
                    "cannot stat opened surface file".to_string(),
                )
            })?;
            if !opened.is_file() || opened.len() > max {
                return Err((
                    if opened.is_file() {
                        "SURFACE_OUTPUT_TOO_LARGE"
                    } else {
                        "SURFACE_REQUEST_REJECTED"
                    },
                    if opened.is_file() {
                        "surface file exceeds max_output_bytes".to_string()
                    } else {
                        "read requires a regular file".to_string()
                    },
                ));
            }
            let mut bytes = Vec::new();
            std::io::Read::take(file, max + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| {
                    (
                        "SURFACE_REQUEST_REJECTED",
                        "cannot read surface file".to_string(),
                    )
                })?;
            if bytes.len() as u64 > max {
                return Err((
                    "SURFACE_OUTPUT_TOO_LARGE",
                    "surface file exceeds max_output_bytes".to_string(),
                ));
            }
            let content = String::from_utf8(bytes).map_err(|_| {
                (
                    "SURFACE_REQUEST_REJECTED",
                    "surface file is not UTF-8 text".to_string(),
                )
            })?;
            Ok(json!({
                "operation": "read",
                "path": request.path,
                "content": content,
                "sandbox": {
                    "env_cleared": env_cleared,
                    "isolated_process": true,
                    "env_vars_seen": env_vars_seen,
                },
            }))
        }
        _ => Err((
            "SURFACE_REQUEST_REJECTED",
            "only read-only list/read operations are supported".to_string(),
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerRequest {
    op: String,
    path: String,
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
    if let Err(error) = crate::l0::replace_file(&temporary, &path) {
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

    #[cfg(unix)]
    #[test]
    fn worker_rejects_fifo_and_symlink_escape_variants() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("a2a-surface-guards-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let root = dir.join("root");
        let root_prefix_sibling = dir.join("root2");
        let outside = dir.join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&root_prefix_sibling).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(root_prefix_sibling.join("secret.txt"), "prefix-secret").unwrap();
        fs::write(outside.join("secret.txt"), "outside-secret").unwrap();
        symlink(
            root_prefix_sibling.join("secret.txt"),
            root.join("prefix-escape.txt"),
        )
        .unwrap();
        symlink(&outside, root.join("linked-dir")).unwrap();

        let fifo = root.join("pipe.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo available");
        assert!(status.success());
        assert_eq!(
            worker_request(&root, 1024, r#"{"op":"read","path":"pipe.fifo"}"#)
                .unwrap_err()
                .0,
            "SURFACE_REQUEST_REJECTED"
        );
        let listed = worker_request(&root, 4096, r#"{"op":"list","path":"."}"#).unwrap();
        let names: Vec<&str> = listed["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| entry["name"].as_str())
            .collect();
        assert!(!names.contains(&"pipe.fifo"));
        assert!(!names.contains(&"linked-dir"));

        assert_eq!(
            worker_request(&root, 1024, r#"{"op":"read","path":"prefix-escape.txt"}"#)
                .unwrap_err()
                .0,
            "SURFACE_PATH_ESCAPE"
        );
        assert_eq!(
            worker_request(
                &root,
                1024,
                r#"{"op":"read","path":"linked-dir/secret.txt"}"#
            )
            .unwrap_err()
            .0,
            "SURFACE_PATH_ESCAPE"
        );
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

    #[cfg(unix)]
    #[test]
    fn worker_rejects_symlink_escape() {
        let dir = std::env::temp_dir().join(format!("a2a-surface-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let root = dir.join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(dir.join("secret.txt"), "top-secret").unwrap();
        std::os::unix::fs::symlink(dir.join("secret.txt"), root.join("escape.txt")).unwrap();
        let error =
            worker_request(&root, 1024, r#"{"op":"read","path":"escape.txt"}"#).unwrap_err();
        assert_eq!(error.0, "SURFACE_PATH_ESCAPE");
        let _ = fs::remove_dir_all(&dir);
    }
}
