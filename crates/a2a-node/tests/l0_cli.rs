use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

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

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.join("keys").join("org.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "private key must be 0600");
    }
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
