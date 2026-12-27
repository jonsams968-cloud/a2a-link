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
    assert!(text.contains(concat!("a2a-node ", env!("CARGO_PKG_VERSION"))));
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

#[test]
fn partial_migration_crash_recovery_and_inconsistent_residual_rejected() {
    let dir = state_dir("partial-migrate");
    let summary = init(&dir);
    let capability = summary["capability_id"].as_str().unwrap();
    std::env::set_var("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE);
    let keys = a2a_runtime::load_stored_keys(&dir).unwrap();
    let keys_dir = dir.join("keys");

    // Simulate crash after writing keystore.json and deleting org/instance, leaving human.key + encryption.key.
    fs::write(
        keys_dir.join("human.key"),
        hex(&keys.human_key().to_bytes()),
    )
    .unwrap();
    fs::write(
        keys_dir.join("encryption.key"),
        hex(keys.encryption_private().as_slice()),
    )
    .unwrap();

    // Any residual keys/*.key must fail closed even when keystore.json exists.
    let blocked = run(&dir, &["find", "--format", "json"]);
    assert!(!blocked.status.success());
    assert!(
        String::from_utf8_lossy(&blocked.stderr).contains("legacy plaintext private keys detected")
    );

    // Re-running `keys migrate` recovers idempotently after verifying match with keystore.json.
    let recovered = run_ok(&dir, &["keys", "migrate"]);
    assert_eq!(recovered["legacy_files_removed"], true);
    assert!(!keys_dir.join("human.key").exists());
    assert!(!keys_dir.join("encryption.key").exists());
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

    // Inconsistent residual plaintext key must fail closed and refuse removal.
    fs::write(keys_dir.join("human.key"), hex(&[0x55u8; 32])).unwrap();
    let rejected = run(&dir, &["keys", "migrate"]);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("does not match encrypted keystore"));
    assert!(keys_dir.join("human.key").exists());
    assert!(keys_dir.join("keystore.json").exists());
}

#[test]
fn keystore_passphrase_rotation_reencrypts_and_invalidates_old_passphrase() {
    let dir = state_dir("keys-rotate");
    let summary = init(&dir);
    let capability = summary["capability_id"].as_str().unwrap();
    let keystore_file = dir.join("keys/keystore.json");
    let before: Value = serde_json::from_str(&fs::read_to_string(&keystore_file).unwrap()).unwrap();

    let rotated_env = "ROTATED_TEST_KEY_PASSPHRASE";
    let rotated_secret = "rotated-passphrase-2026";
    let rotate_output = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .env(rotated_env, rotated_secret)
        .arg("--state-dir")
        .arg(&dir)
        .args(["keys", "rotate", "--new-passphrase-env", rotated_env])
        .output()
        .expect("run keys rotate");
    assert!(
        rotate_output.status.success(),
        "keys rotate failed: {}",
        String::from_utf8_lossy(&rotate_output.stderr)
    );
    let rotate_json: Value = serde_json::from_slice(&rotate_output.stdout).unwrap();
    assert_eq!(rotate_json["verified"], true);

    let after_raw = fs::read_to_string(&keystore_file).unwrap();
    let after: Value = serde_json::from_str(&after_raw).unwrap();
    assert_ne!(before["salt"], after["salt"]);
    assert_ne!(before["nonce"], after["nonce"]);
    assert_ne!(before["ciphertext"], after["ciphertext"]);
    assert!(!after_raw.contains("PRIVATE KEY"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&keystore_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Old passphrase must fail closed after rotation.
    let old_rejected = run(&dir, &["find", "--format", "json"]);
    assert!(!old_rejected.status.success());

    // New passphrase succeeds end-to-end.
    let call_output = Command::new(bin())
        .env_remove("A2A_KEY_PASSPHRASE")
        .env(rotated_env, rotated_secret)
        .arg("--state-dir")
        .arg(&dir)
        .args([
            "call",
            "--passphrase-env",
            rotated_env,
            "--capability",
            capability,
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-a.local",
        ])
        .output()
        .expect("call with rotated passphrase");
    assert!(
        call_output.status.success(),
        "call with new passphrase failed: {}",
        String::from_utf8_lossy(&call_output.stderr)
    );
    let call_json: Value = serde_json::from_slice(&call_output.stdout).unwrap();
    assert_eq!(call_json["receipt"]["task_state"], "succeeded");
}

#[test]
fn setup_initializes_discovers_agents_and_persists_profile_idempotently() {
    let dir = state_dir("setup-flow");
    let surface_dir = state_dir("setup-surface");
    fs::create_dir_all(&surface_dir).unwrap();

    let first = run_ok(
        &dir,
        &[
            "setup",
            "--org",
            "org-setup",
            "--principal",
            "alice",
            "--harness",
            "harness-setup",
            "--relay",
            "wss://relay.example.test:9443",
            "--with-local-oracle",
            "--surface-root",
            surface_dir.to_str().unwrap(),
            "--non-interactive",
            "--json",
        ],
    );
    assert_eq!(first["newly_initialized"], true);
    assert_eq!(first["org_id"], "org-setup");
    assert_eq!(first["with_local_oracle"], true);
    assert_eq!(first["surface_roots"].as_array().unwrap().len(), 1);
    assert!(first["discovered_agents"].is_array());
    assert!(dir.join("node-profile.json").is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.join("node-profile.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Re-running setup does not overwrite keys and updates profile safely.
    let second = run_ok(
        &dir,
        &[
            "setup",
            "--relay",
            "wss://relay2.example.test:9443",
            "--non-interactive",
            "--json",
        ],
    );
    assert_eq!(second["newly_initialized"], false);
    assert_eq!(second["org_id"], "org-setup");
    assert_eq!(second["org_key_fingerprint"], first["org_key_fingerprint"]);
    assert_eq!(
        second["default_relay_url"],
        "wss://relay2.example.test:9443"
    );

    // Rejects overlapping state_dir as --surface-root.
    let overlap = run(
        &dir,
        &[
            "setup",
            "--surface-root",
            dir.to_str().unwrap(),
            "--non-interactive",
        ],
    );
    assert!(!overlap.status.success());

    // Rejects non-loopback cleartext ws:// relay.
    let bad_relay = run(
        &dir,
        &[
            "setup",
            "--relay",
            "ws://evil.example.com:9000",
            "--non-interactive",
        ],
    );
    assert!(!bad_relay.status.success());

    let audit = run_ok(&dir, &["audit", "--verify"]);
    assert_eq!(audit["verified"], true);
}

#[test]
fn pair_create_accept_and_peer_revoke_cli_roundtrip_and_red_team() {
    let dir_a = state_dir("pair-cli-a");
    let dir_b = state_dir("pair-cli-b");
    run_ok(
        &dir_a,
        &[
            "init",
            "--org",
            "org-a",
            "--principal",
            "alice",
            "--harness",
            "harness-a",
        ],
    );
    run_ok(
        &dir_b,
        &[
            "init",
            "--org",
            "org-b",
            "--principal",
            "bob",
            "--harness",
            "harness-b",
        ],
    );

    let created = run_ok(
        &dir_a,
        &[
            "pair",
            "create",
            "--ttl",
            "5m",
            "--relay",
            "wss://relay.example.test:9443",
        ],
    );
    let offer_code = created["code"].as_str().unwrap();
    assert!(offer_code.starts_with("a2a-pair-v1."));

    // Tampered code is rejected fail-closed.
    let mut tampered_bytes = offer_code.as_bytes().to_vec();
    let idx = tampered_bytes.len() - 4;
    tampered_bytes[idx] = if tampered_bytes[idx] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let tampered = String::from_utf8(tampered_bytes).unwrap();
    assert!(!run(&dir_b, &["pair", "accept", &tampered]).status.success());

    // Valid offer accepted on B; produces reciprocal ack_code.
    let accepted_b = run_ok(&dir_b, &["pair", "accept", offer_code]);
    assert_eq!(accepted_b["kind"], "offer");
    assert_eq!(accepted_b["peer_org_id"], "org-a");
    let ack_code = accepted_b["ack_code"].as_str().unwrap();
    assert!(ack_code.starts_with("a2a-pair-ack-v1."));

    // Replaying offer on B fails closed.
    assert!(!run(&dir_b, &["pair", "accept", offer_code])
        .status
        .success());

    // Valid ack accepted on A; completes mutual trust.
    let accepted_a = run_ok(&dir_a, &["pair", "accept", ack_code]);
    assert_eq!(accepted_a["kind"], "ack");
    assert_eq!(accepted_a["peer_org_id"], "org-b");

    // Replaying ack on A fails closed.
    assert!(!run(&dir_a, &["pair", "accept", ack_code]).status.success());

    let peers_a = run_ok(&dir_a, &["peer", "list"]);
    assert_eq!(peers_a["peers"].as_array().unwrap().len(), 1);
    assert_eq!(peers_a["peers"][0]["org_id"], "org-b");
    assert_eq!(
        peers_a["peers"][0]["metadata"]["relay_url"],
        "wss://relay.example.test:9443"
    );

    // Revoke peer trust via CLI.
    let revoked = run_ok(&dir_a, &["peer", "revoke", "org-b"]);
    assert_eq!(revoked["revoked_org"], "org-b");
    let peers_after = run_ok(&dir_a, &["peer", "list"]);
    assert!(peers_after["peers"].as_array().unwrap().is_empty());

    assert_eq!(run_ok(&dir_a, &["audit", "--verify"])["verified"], true);
    assert_eq!(run_ok(&dir_b, &["audit", "--verify"])["verified"], true);
}
