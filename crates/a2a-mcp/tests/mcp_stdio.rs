use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Once;

const TEST_PASSPHRASE: &str = "mcp-stdio-test-passphrase";
static ENV_INIT: Once = Once::new();

fn ensure_test_env() {
    ENV_INIT.call_once(|| std::env::set_var("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE));
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_a2a-mcp")
}

fn state_dir_for(label: &str, org: &str, principal: &str, harness: &str) -> PathBuf {
    let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "a2a-mcp-test-{label}-{}-{nanos}-{unique}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    ensure_test_env();
    a2a_runtime::init(&dir, org, principal, harness, "2026-12-14T00:00:00Z").unwrap();
    dir
}

fn state_dir(label: &str) -> PathBuf {
    state_dir_for(label, "org-a", "alice", "harness-a")
}

/// Send newline-framed requests to a fresh server process and collect replies.
fn exchange(dir: &Path, requests: &[Value]) -> Vec<Value> {
    exchange_with_args(dir, &[], requests)
}

fn exchange_with_args(dir: &Path, extra_args: &[&str], requests: &[Value]) -> Vec<Value> {
    ensure_test_env();
    let mut child = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(dir)
        .args(extra_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn a2a-mcp");
    {
        let stdin = child.stdin.as_mut().unwrap();
        for request in requests {
            writeln!(stdin, "{}", serde_json::to_string(request).unwrap()).unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "server failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn tool_call(name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    })
}

fn text_of(response: &Value) -> &str {
    response["result"]["content"][0]["text"].as_str().unwrap()
}

#[test]
fn stdio_initialize_list_and_l0_tool_roundtrip() {
    let dir = state_dir("roundtrip");
    let responses = exchange(
        &dir,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            tool_call("a2a_find", json!({"format": "a2a-agent-card"})),
            tool_call(
                "a2a_call",
                json!({
                    "capability": "cap-org-a-harness-a",
                    "operation": "resource.read",
                    "resource": "a2a://org-a.local",
                    "params": {"entry_id": "e1"}
                }),
            ),
            tool_call("a2a_audit", json!({"verify": true})),
        ],
    );
    assert_eq!(responses.len(), 5);
    assert_eq!(responses[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "a2a-mcp");

    let tools = responses[1]["result"]["tools"].as_array().unwrap();
    let names: Vec<_> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["a2a_find", "a2a_call", "a2a_audit"]);

    let card: Value = serde_json::from_str(text_of(&responses[2])).unwrap();
    assert_eq!(card["x-a2a-link"]["discoveryOnly"], true);

    assert_eq!(responses[3]["result"]["isError"], false);
    let call: Value = serde_json::from_str(text_of(&responses[3])).unwrap();
    assert_eq!(call["receipt"]["task_state"], "succeeded");
    assert_eq!(call["result"]["parameters"]["entry_id"], "e1");

    assert_eq!(responses[4]["result"]["isError"], false);
    let audit: Value = serde_json::from_str(text_of(&responses[4])).unwrap();
    assert_eq!(audit["events"], 2);
    assert_eq!(audit["verified"], true);
}

#[test]
fn stdio_b_and_c_calls_fail_closed_as_tool_errors() {
    let dir = state_dir("dangerous");
    let responses = exchange(
        &dir,
        &[
            tool_call(
                "a2a_call",
                json!({
                    "capability": "cap-org-a-harness-a",
                    "operation": "resource.commit",
                    "resource": "a2a://org-a.local"
                }),
            ),
            tool_call("a2a_audit", json!({"verify": true})),
        ],
    );
    assert_eq!(responses[0]["result"]["isError"], true);
    assert!(text_of(&responses[0]).contains("L1 dual-human approval path"));
    let audit: Value = serde_json::from_str(text_of(&responses[1])).unwrap();
    assert_eq!(audit["events"], 0);
}

#[test]
fn stdio_unknown_method_and_notification_are_handled() {
    let dir = state_dir("protocol");
    let responses = exchange(
        &dir,
        &[
            json!({"jsonrpc":"2.0","id":9,"method":"nope"}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":10,"method":"ping"}),
        ],
    );
    // The notification produced no response line.
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["error"]["code"], -32601);
    assert_eq!(responses[1]["id"], 10);
}

#[test]
fn stdio_rejects_state_dir_override_by_default() {
    let dir_a = state_dir_for("locked-a", "org-a", "alice", "harness-a");
    let dir_b = state_dir_for("locked-b", "org-b", "bob", "harness-b");
    let responses = exchange(
        &dir_a,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            tool_call("a2a_find", json!({ "state_dir": dir_b })),
            tool_call(
                "a2a_call",
                json!({
                    "state_dir": dir_b,
                    "capability": "cap-org-b-harness-b",
                    "operation": "resource.read",
                    "resource": "a2a://org-b.local"
                }),
            ),
            tool_call("a2a_audit", json!({ "state_dir": dir_b, "verify": true })),
        ],
    );

    let tools = responses[0]["result"]["tools"].as_array().unwrap();
    for tool in tools {
        assert!(
            tool["inputSchema"]["properties"].get("state_dir").is_none(),
            "locked server must not advertise state_dir override"
        );
    }

    for response in &responses[1..] {
        assert_eq!(response["result"]["isError"], true);
        assert!(
            text_of(response).contains("state_dir override is disabled"),
            "{}",
            text_of(response)
        );
    }

    let (summary_b, _) = a2a_runtime::audit(&dir_b, true).unwrap();
    assert_eq!(summary_b.events, 0);
}

#[test]
fn stdio_allows_state_dir_override_when_explicitly_enabled() {
    let dir_a = state_dir_for("override-a", "org-a", "alice", "harness-a");
    let dir_b = state_dir_for("override-b", "org-b", "bob", "harness-b");
    let responses = exchange_with_args(
        &dir_a,
        &["--allow-state-dir-override"],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            tool_call(
                "a2a_find",
                json!({ "state_dir": dir_b, "format": "a2a-agent-card" }),
            ),
            tool_call(
                "a2a_call",
                json!({
                    "state_dir": dir_b,
                    "capability": "cap-org-b-harness-b",
                    "operation": "resource.read",
                    "resource": "a2a://org-b.local",
                    "params": { "entry_id": "override-ok" }
                }),
            ),
            tool_call("a2a_audit", json!({ "state_dir": dir_b, "verify": true })),
        ],
    );

    let tools = responses[0]["result"]["tools"].as_array().unwrap();
    for tool in tools {
        assert!(
            tool["inputSchema"]["properties"].get("state_dir").is_some(),
            "override-enabled server should advertise state_dir"
        );
    }

    assert_eq!(responses[1]["result"]["isError"], false);
    let card: Value = serde_json::from_str(text_of(&responses[1])).unwrap();
    assert_eq!(card["url"], "a2a://org-b.local");

    assert_eq!(responses[2]["result"]["isError"], false);
    let call: Value = serde_json::from_str(text_of(&responses[2])).unwrap();
    assert_eq!(call["receipt"]["task_state"], "succeeded");
    assert_eq!(call["result"]["parameters"]["entry_id"], "override-ok");

    assert_eq!(responses[3]["result"]["isError"], false);
    let audit_b: Value = serde_json::from_str(text_of(&responses[3])).unwrap();
    assert_eq!(audit_b["events"], 2);
    assert_eq!(audit_b["verified"], true);

    let (summary_a, _) = a2a_runtime::audit(&dir_a, true).unwrap();
    assert_eq!(summary_a.events, 0);
}
