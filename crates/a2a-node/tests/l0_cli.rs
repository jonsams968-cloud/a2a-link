use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);
const TEST_PASSPHRASE: &str = "l0-cli-test-passphrase";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_a2a-node")
}

fn state_dir(label: &str) -> PathBuf {
    let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "a2a-l0-test-{label}-{}-{nanos}-{unique}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn run(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(dir)
        .args(args)
        .output()
        .expect("run a2a-node")
}

fn run_ok(dir: &Path, args: &[&str]) -> Value {
    let output = run(dir, args);
    assert!(
        output.status.success(),
        "command {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("json output")
}

fn init(dir: &Path) -> Value {
    run_ok(
        dir,
        &[
            "init",
            "--org",
            "org-a",
            "--principal",
            "alice",
            "--harness",
            "harness-a",
        ],
    )
}

#[test]
fn version_reports_protocol_and_crate_versions() {
    let output = Command::new(bin()).arg("--version").output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("a2a-node 0.2.1"));
    assert!(text.contains("protocol 0.2.1"));
}

#[test]
fn init_find_call_audit_roundtrip_writes_signed_receipt_and_chain() {
    let dir = state_dir("roundtrip");
    let summary = init(&dir);
    let capability = summary["capability_id"].as_str().unwrap().to_string();
    assert_eq!(
        summary["state_dir"].as_str().unwrap(),
        dir.to_str().unwrap()
    );

    let cards = run_ok(&dir, &["find", "--format", "json"]);
    let cards = cards.as_array().unwrap();
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0]["card_id"], capability.as_str());

    let agent_card = run_ok(&dir, &["find", "--format", "a2a-agent-card"]);
    assert_eq!(agent_card["x-a2a-link"]["discoveryOnly"], true);
    assert!(agent_card["x-a2a-link"]["notice"]
        .as_str()
        .unwrap()
        .contains("not an execution grant"));
    assert_eq!(agent_card["skills"][0]["id"], "resource.read");

    let call = run_ok(
        &dir,
        &[
            "call",
            "--capability",
            &capability,
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-a.local",
            "--params",
            r#"{"entry_id":"e1"}"#,
        ],
    );
    assert_eq!(call["receipt"]["task_state"], "succeeded");
    assert_eq!(call["result"]["status"], "ok");
    assert_eq!(call["result"]["parameters"]["entry_id"], "e1");

    let audit = run_ok(&dir, &["audit", "--verify"]);
    assert_eq!(audit["verified"], true);
    assert_eq!(audit["events"], 2);
    let names: Vec<_> = audit["log"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["event_name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["cap.grant_issued", "policy.decision_recorded"]);

    for plaintext in ["org.key", "human.key", "instance.key", "encryption.key"] {
        assert!(!dir.join("keys").join(plaintext).exists());
    }
    let keystore = fs::read_to_string(dir.join("keys/keystore.json")).unwrap();
    assert!(keystore.contains("local-encrypted-scrypt-chacha20poly1305"));
    assert!(!keystore.contains("PRIVATE KEY"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.join("keys/keystore.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "encrypted keystore must be 0600");
    }
}

#[test]
fn missing_wrong_or_inline_passphrases_fail_closed() {
    let dir = state_dir("passphrase");
    let args = [
        "init",
        "--org",
        "org-a",
        "--principal",
        "alice",
        "--harness",
        "harness-a",
    ];
    let missing = Command::new(bin())
        .env_remove("A2A_KEY_PASSPHRASE")
        .env_remove("A2A_KEY_PASSPHRASE_ENV")
        .arg("--state-dir")
        .arg(&dir)
        .args(args)
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("passphrase not set"));

    let inline = Command::new(bin())
        .arg("--state-dir")
        .arg(&dir)
        .args(args)
        .args(["--passphrase", "secret"])
        .output()
        .unwrap();
    assert!(!inline.status.success());
    assert!(String::from_utf8_lossy(&inline.stderr).contains("--passphrase is not accepted"));

    let custom = Command::new(bin())
        .env_remove("A2A_KEY_PASSPHRASE")
        .env("CUSTOM_A2A_PASSPHRASE", "custom-secret")
        .arg("--state-dir")
        .arg(&dir)
        .args(args)
        .args(["--passphrase-env", "CUSTOM_A2A_PASSPHRASE"])
        .output()
        .unwrap();
    assert!(
        custom.status.success(),
        "{}",
        String::from_utf8_lossy(&custom.stderr)
    );

    let wrong = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", "wrong-secret")
        .arg("--state-dir")
        .arg(&dir)
        .args(["find", "--format", "json"])
        .output()
        .unwrap();
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("authentication failed"));

    let right = Command::new(bin())
        .env_remove("A2A_KEY_PASSPHRASE")
        .env("CUSTOM_A2A_PASSPHRASE", "custom-secret")
        .arg("--state-dir")
        .arg(&dir)
        .args(["find", "--format", "json"])
        .args(["--passphrase-env", "CUSTOM_A2A_PASSPHRASE"])
        .output()
        .unwrap();
    assert!(
        right.status.success(),
        "{}",
        String::from_utf8_lossy(&right.stderr)
    );
}

#[test]
fn b_and_c_operations_fail_closed_without_executing() {
    let dir = state_dir("dangerous");
    let summary = init(&dir);
    let capability = summary["capability_id"].as_str().unwrap();

    for operation in ["resource.commit", "resource.prepare", "resource.compensate"] {
        let output = run(
            &dir,
            &[
                "call",
                "--capability",
                capability,
                "--operation",
                operation,
                "--resource",
                "a2a://org-a.local",
            ],
        );
        assert!(!output.status.success(), "{operation} must be refused");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("L1 dual-human approval path"), "{stderr}");
    }

    let audit = run_ok(&dir, &["audit", "--verify"]);
    assert_eq!(audit["events"], 0);
}

#[test]
fn audit_verify_detects_tampered_event() {
    let dir = state_dir("tamper");
    let summary = init(&dir);
    let capability = summary["capability_id"].as_str().unwrap();
    for _ in 0..2 {
        run_ok(
            &dir,
            &[
                "call",
                "--capability",
                capability,
                "--operation",
                "resource.read",
                "--resource",
                "a2a://org-a.local",
            ],
        );
    }
    let audit = run_ok(&dir, &["audit", "--verify"]);
    assert_eq!(audit["events"], 4);

    let path = dir.join("audit.jsonl");
    let text = fs::read_to_string(&path).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut event: Value = serde_json::from_str(&lines[0]).unwrap();
    event["event_payload_hash"] = Value::String("sha256:tampered".into());
    lines[0] = serde_json::to_string(&event).unwrap();
    fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();

    let output = run(&dir, &["audit", "--verify"]);
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stderr).is_empty());
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn legacy_plaintext_keys_fail_closed_and_migrate_losslessly() {
    let dir = state_dir("legacy-migrate");
    let summary = init(&dir);
    let capability = summary["capability_id"].as_str().unwrap();
    std::env::set_var("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE);
    let keys = a2a_runtime::load_stored_keys(&dir).unwrap();
    let keys_dir = dir.join("keys");
    fs::write(keys_dir.join("org.key"), hex(&keys.org_key().to_bytes())).unwrap();
    fs::write(
        keys_dir.join("human.key"),
        hex(&keys.human_key().to_bytes()),
    )
    .unwrap();
    fs::write(
        keys_dir.join("instance.key"),
        hex(&keys.instance_key().to_bytes()),
    )
    .unwrap();
    fs::write(
        keys_dir.join("encryption.key"),
        hex(keys.encryption_private().as_slice()),
    )
    .unwrap();
    fs::remove_file(keys_dir.join("keystore.json")).unwrap();

    let blocked = run(&dir, &["find", "--format", "json"]);
    assert!(!blocked.status.success());
    let stderr = String::from_utf8_lossy(&blocked.stderr);
    assert!(
        stderr.contains("legacy plaintext private keys detected"),
        "{stderr}"
    );
    assert!(stderr.contains("keys migrate"), "{stderr}");

    let migrated = run_ok(&dir, &["keys", "migrate"]);
    assert_eq!(
        migrated["backend"],
        "local-encrypted-scrypt-chacha20poly1305"
    );
    assert_eq!(migrated["legacy_files_removed"], true);
    for plaintext in ["org.key", "human.key", "instance.key", "encryption.key"] {
        assert!(!keys_dir.join(plaintext).exists());
    }
    assert!(keys_dir.join("keystore.json").exists());

    let found = run_ok(&dir, &["find", "--format", "json"]);
    assert_eq!(found.as_array().unwrap().len(), 1);
    let call = run_ok(
        &dir,
        &[
            "call",
            "--capability",
            capability,
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-a.local",
        ],
    );
    assert_eq!(call["receipt"]["task_state"], "succeeded");

    let incomplete = state_dir("legacy-incomplete");
    let _ = init(&incomplete);
    let incomplete_keys = a2a_runtime::load_stored_keys(&incomplete).unwrap();
    fs::write(
        incomplete.join("keys/org.key"),
        hex(&incomplete_keys.org_key().to_bytes()),
    )
    .unwrap();
    fs::remove_file(incomplete.join("keys/keystore.json")).unwrap();
    let output = run(&incomplete, &["keys", "migrate"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("incomplete"));
    assert!(incomplete.join("keys/org.key").exists());
    assert!(!incomplete.join("keys/keystore.json").exists());
}
