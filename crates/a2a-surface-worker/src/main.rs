#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
mod sandbox_linux;

use serde::Deserialize;
use serde_json::{json, Value};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

const MAX_SURFACE_ENTRIES: usize = 10_000;
const MAX_ALLOWED_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_STDIN_REQUEST_BYTES: u64 = 64 * 1024;

const HELP: &str = "\
a2a-surface-worker - isolated read-only data surface worker

USAGE:
  a2a-surface-worker --version
  a2a-surface-worker --surface-root <dir> --max-output-bytes <n>
";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerRequest {
    op: String,
    path: String,
}

#[derive(Debug, Clone, Copy, Default)]
struct AppliedLimitsMeta {
    #[cfg(target_os = "linux")]
    linux: Option<sandbox_linux::AppliedLinuxLimits>,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run_worker_stdio(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, message)) => {
            eprintln!("{message}");
            ExitCode::from(code)
        }
    }
}

fn run_worker_stdio(args: &[String]) -> Result<(), (u8, String)> {
    if args.is_empty() {
        print!("{HELP}");
        return Ok(());
    }
    if matches!(args[0].as_str(), "--help" | "-h") {
        print!("{HELP}");
        return Ok(());
    }
    if matches!(args[0].as_str(), "--version" | "-V") {
        println!("a2a-surface-worker {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let mut root: Option<PathBuf> = None;
    let mut max_output_bytes: Option<u64> = None;
    #[cfg(target_os = "linux")]
    let mut linux_limits = sandbox_linux::LinuxSandboxLimits::default();

    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--surface-root" => {
                let value = args
                    .get(index + 1)
                    .ok_or((2, "surface-worker: --surface-root requires a path".into()))?;
                root = Some(PathBuf::from(value));
                index += 2;
            }
            "--max-output-bytes" => {
                let value = args.get(index + 1).ok_or((
                    2,
                    "surface-worker: --max-output-bytes requires a number".into(),
                ))?;
                max_output_bytes = value.parse().ok();
                index += 2;
            }
            #[cfg(target_os = "linux")]
            "--rlimit-as-bytes" => {
                let value = parse_bounded_limit(
                    args.get(index + 1),
                    "--rlimit-as-bytes",
                    1,
                    sandbox_linux::DEFAULT_RLIMIT_AS_BYTES,
                )?;
                linux_limits.as_bytes = value;
                index += 2;
            }
            #[cfg(target_os = "linux")]
            "--rlimit-cpu-secs" => {
                let value = parse_bounded_limit(
                    args.get(index + 1),
                    "--rlimit-cpu-secs",
                    1,
                    sandbox_linux::DEFAULT_RLIMIT_CPU_SECS,
                )?;
                linux_limits.cpu_secs = value;
                index += 2;
            }
            #[cfg(target_os = "linux")]
            "--rlimit-nofile" => {
                let value = parse_bounded_limit(
                    args.get(index + 1),
                    "--rlimit-nofile",
                    4,
                    sandbox_linux::DEFAULT_RLIMIT_NOFILE,
                )?;
                linux_limits.nofile = value;
                index += 2;
            }
            other => return Err((2, format!("surface-worker: unknown option `{other}`"))),
        }
    }

    let root = root.ok_or((2, "surface-worker: missing --surface-root".to_string()))?;
    let max = max_output_bytes
        .filter(|max| *max > 0 && *max <= MAX_ALLOWED_OUTPUT_BYTES)
        .ok_or((2, "surface-worker: invalid --max-output-bytes".to_string()))?;
    let root = fs::canonicalize(root).map_err(|error| (1, error.to_string()))?;
    if !fs::metadata(&root)
        .map(|metadata| metadata.is_dir())
        .unwrap_or(false)
    {
        return Err((1, "surface-worker: surface root is not a directory".into()));
    }

    #[cfg(target_os = "linux")]
    let limits_meta = AppliedLimitsMeta {
        linux: Some(
            sandbox_linux::apply_sandbox_hardening(&root, &linux_limits)
                .map_err(|message| (1, message))?,
        ),
    };
    #[cfg(not(target_os = "linux"))]
    let limits_meta = AppliedLimitsMeta::default();

    let mut input_bytes = Vec::new();
    std::io::stdin()
        .take(MAX_STDIN_REQUEST_BYTES + 1)
        .read_to_end(&mut input_bytes)
        .map_err(|error| (1, error.to_string()))?;
    if input_bytes.len() as u64 > MAX_STDIN_REQUEST_BYTES {
        println!(
            "{}",
            json!({
                "ok": false,
                "code": "SURFACE_INVALID_PATH",
                "message": "surface request exceeds stdin limit"
            })
        );
        return Err((1, "surface request exceeds stdin limit".into()));
    }
    let input = match String::from_utf8(input_bytes) {
        Ok(text) => text,
        Err(_) => {
            println!(
                "{}",
                json!({
                    "ok": false,
                    "code": "SURFACE_INVALID_PATH",
                    "message": "invalid surface request"
                })
            );
            return Err((1, "invalid surface request".into()));
        }
    };

    match worker_request(&root, max, &input, limits_meta) {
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

#[cfg(target_os = "linux")]
fn parse_bounded_limit(
    raw: Option<&String>,
    flag: &str,
    min: u64,
    max: u64,
) -> Result<u64, (u8, String)> {
    let raw = raw.ok_or_else(|| (2, format!("surface-worker: {flag} requires a value")))?;
    let parsed = raw
        .parse::<u64>()
        .ok()
        .filter(|value| *value >= min)
        .ok_or_else(|| (2, format!("surface-worker: invalid {flag} `{raw}`")))?;
    Ok(parsed.min(max))
}

fn validate_relative_path(path: &str) -> Result<(), ()> {
    if path.is_empty() || path.contains('\0') {
        return Err(());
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
        return Err(());
    }
    Ok(())
}

fn sandbox_metadata(
    env_cleared: bool,
    env_vars_seen: usize,
    limits_meta: AppliedLimitsMeta,
) -> Value {
    #[cfg(target_os = "linux")]
    if let Some(applied) = limits_meta.linux {
        return json!({
            "env_cleared": env_cleared,
            "isolated_process": true,
            "env_vars_seen": env_vars_seen,
            "rlimits": {
                "as_bytes": applied.as_bytes,
                "cpu_secs": applied.cpu_secs,
                "nofile": applied.nofile,
                "landlock": applied.landlock.as_str(),
            },
        });
    }
    let _ = limits_meta;
    json!({
        "env_cleared": env_cleared,
        "isolated_process": true,
        "env_vars_seen": env_vars_seen,
    })
}

fn worker_request(
    root: &Path,
    max: u64,
    input: &str,
    limits_meta: AppliedLimitsMeta,
) -> Result<Value, (&'static str, String)> {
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
        .map_err(|()| ("SURFACE_INVALID_PATH", "invalid surface path".to_string()))?;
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
    let sandbox = sandbox_metadata(env_cleared, env_vars_seen, limits_meta);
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
                "sandbox": sandbox,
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
                "sandbox": sandbox,
            }))
        }
        _ => Err((
            "SURFACE_REQUEST_REJECTED",
            "only read-only list/read operations are supported".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traversal_and_absolute_paths_are_rejected() {
        assert!(validate_relative_path("../secret").is_err());
        assert!(validate_relative_path("/etc/passwd").is_err());
        assert!(validate_relative_path("a/../../secret").is_err());
        assert!(validate_relative_path("a/file.txt").is_ok());
        assert!(validate_relative_path(".").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn worker_rejects_fifo_and_symlink_escape_variants() {
        use std::os::unix::fs::symlink;
        let dir =
            std::env::temp_dir().join(format!("a2a-surface-worker-guards-{}", std::process::id()));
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

        let canonical_root = fs::canonicalize(&root).unwrap();
        assert_eq!(
            worker_request(
                &canonical_root,
                1024,
                r#"{"op":"read","path":"pipe.fifo"}"#,
                AppliedLimitsMeta::default()
            )
            .unwrap_err()
            .0,
            "SURFACE_REQUEST_REJECTED"
        );
        let listed = worker_request(
            &canonical_root,
            4096,
            r#"{"op":"list","path":"."}"#,
            AppliedLimitsMeta::default(),
        )
        .unwrap();
        let names: Vec<&str> = listed["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| entry["name"].as_str())
            .collect();
        assert!(!names.contains(&"pipe.fifo"));
        assert!(!names.contains(&"linked-dir"));

        assert_eq!(
            worker_request(
                &canonical_root,
                1024,
                r#"{"op":"read","path":"prefix-escape.txt"}"#,
                AppliedLimitsMeta::default()
            )
            .unwrap_err()
            .0,
            "SURFACE_PATH_ESCAPE"
        );
        assert_eq!(
            worker_request(
                &canonical_root,
                1024,
                r#"{"op":"read","path":"linked-dir/secret.txt"}"#,
                AppliedLimitsMeta::default()
            )
            .unwrap_err()
            .0,
            "SURFACE_PATH_ESCAPE"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bounded_rlimit_flags_clamp_to_hard_defaults() {
        let val = Some("999999999999".to_string());
        let clamped = parse_bounded_limit(
            val.as_ref(),
            "--rlimit-as-bytes",
            1,
            sandbox_linux::DEFAULT_RLIMIT_AS_BYTES,
        )
        .unwrap();
        assert_eq!(clamped, sandbox_linux::DEFAULT_RLIMIT_AS_BYTES);
        assert!(parse_bounded_limit(
            Some(&"0".to_string()),
            "--rlimit-as-bytes",
            1,
            sandbox_linux::DEFAULT_RLIMIT_AS_BYTES,
        )
        .is_err());
    }
}
