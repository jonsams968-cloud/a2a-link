#[cfg(target_os = "linux")]
#[test]
fn linux_rlimit_hard_quotas_are_applied_and_enforced() {
    use serde_json::Value;
    use std::fs;
    use std::io::Write;
    use std::process::{Command, Stdio};

    let dir = std::env::temp_dir().join(format!(
        "a2a-surface-worker-rlimit-it-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("hello.txt"), "rlimit ok\n").unwrap();
    fs::write(dir.join("big.txt"), "A".repeat(3 * 1024 * 1024)).unwrap();

    let worker_exe = env!("CARGO_BIN_EXE_a2a-surface-worker");

    // 1. Default limits: verify hard quotas are applied and observable.
    let mut child = Command::new(worker_exe)
        .arg("--surface-root")
        .arg(&dir)
        .arg("--max-output-bytes")
        .arg("4096")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(br#"{"op":"read","path":"hello.txt"}"#)
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["data"]["content"], "rlimit ok\n");
    assert_eq!(payload["data"]["sandbox"]["env_cleared"], true);
    assert_eq!(payload["data"]["sandbox"]["env_vars_seen"], 0);
    let rlimits = &payload["data"]["sandbox"]["rlimits"];
    assert!(rlimits["as_bytes"].as_u64().unwrap() <= 256 * 1024 * 1024);
    assert!(rlimits["cpu_secs"].as_u64().unwrap() <= 10);
    assert!(rlimits["nofile"].as_u64().unwrap() <= 64);
    assert_eq!(rlimits["landlock"], "reserved");

    // 2. Tightened RLIMIT_AS must fail-closed if allocations exceed cap.
    let mut oom_child = Command::new(worker_exe)
        .arg("--surface-root")
        .arg(&dir)
        .arg("--max-output-bytes")
        .arg("4194304")
        .arg("--rlimit-as-bytes")
        .arg("1048576")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    match oom_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(br#"{"op":"read","path":"big.txt"}"#)
    {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(err) => panic!("unexpected stdin write error: {err}"),
    }
    let oom_output = oom_child.wait_with_output().unwrap();
    assert!(
        !oom_output.status.success(),
        "worker with 1 MiB RLIMIT_AS must fail closed on large allocation"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn worker_version_flag_succeeds() {
    use std::process::Command;
    let output = Command::new(env!("CARGO_BIN_EXE_a2a-surface-worker"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.starts_with("a2a-surface-worker "));
}
