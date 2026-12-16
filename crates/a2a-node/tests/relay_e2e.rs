use a2a_crypto::sign_jcs;
use a2a_identity_policy::signature_value;
use a2a_protocol::{
    Action, DecimalString, DecisionRequest, EncryptedPayload, EndpointRef, Envelope, Hop,
    HpkeEncryption, IdentityChain, Signature, TraceBudget, SPEC_VERSION,
};
use a2a_runtime::{audit, export_peer, import_peer, init, NodeServer, PeerBundle};
use a2a_transport::{
    bind_blind_relay, decode_envelope, encode_envelope, open_envelope, seal_and_sign_envelope,
    send_envelope_with_config, serve_outbound_relay, BlindRelay, ClientConfig,
};
use ed25519_dalek::SigningKey;
use serde::Serialize;
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_a2a-node")
}

fn temp_dir(label: &str) -> PathBuf {
    let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "a2a-relay-e2e-{label}-{}-{nanos}-{unique}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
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

fn read_ready_line(child: &mut Child, label: &str) -> Value {
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let bytes = reader.read_line(&mut line).expect("read ready line");
    assert!(bytes > 0, "{label} exited before printing ready line");
    // Re-attach stdout so dropping/reading continues cleanly if needed.
    child.stdout = Some(reader.into_inner());
    serde_json::from_str(&line).expect("ready line json")
}

fn setup_two_orgs(label: &str) -> (PathBuf, PathBuf) {
    let dir_a = temp_dir(&format!("{label}-a"));
    let dir_b = temp_dir(&format!("{label}-b"));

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

    let peer_a_path = dir_a.join("peer-a.json");
    let peer_b_path = dir_b.join("peer-b.json");
    run_ok(
        &dir_a,
        &["peer", "export", "--out", peer_a_path.to_str().unwrap()],
    );
    run_ok(
        &dir_b,
        &["peer", "export", "--out", peer_b_path.to_str().unwrap()],
    );

    let peer_a_raw = fs::read_to_string(&peer_a_path).unwrap();
    let peer_b_raw = fs::read_to_string(&peer_b_path).unwrap();
    for secret_file in ["org.key", "human.key", "instance.key", "encryption.key"] {
        let key_a = fs::read_to_string(dir_a.join("keys").join(secret_file)).unwrap();
        let key_b = fs::read_to_string(dir_b.join("keys").join(secret_file)).unwrap();
        assert!(
            !peer_a_raw.contains(key_a.trim()),
            "peer export leaked {secret_file}"
        );
        assert!(
            !peer_b_raw.contains(key_b.trim()),
            "peer export leaked {secret_file}"
        );
    }

    run_ok(
        &dir_a,
        &["peer", "import", "--file", peer_b_path.to_str().unwrap()],
    );
    run_ok(
        &dir_b,
        &["peer", "import", "--file", peer_a_path.to_str().unwrap()],
    );

    (dir_a, dir_b)
}

#[test]
fn two_nodes_complete_hpke_encrypted_a_class_call_via_blind_relay() {
    let (dir_a, dir_b) = setup_two_orgs("e2e");
    let relay_workdir = temp_dir("relay-empty-workdir");

    let mut relay_child = Command::new(bin())
        .current_dir(&relay_workdir)
        .args(["relay", "--listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn relay");
    let ready = read_ready_line(&mut relay_child, "relay");
    let _relay_guard = ChildGuard(relay_child);
    assert_eq!(ready["status"], "listening");
    let ws_url = ready["ws_url"].as_str().unwrap().to_string();

    let mut serve_child = Command::new(bin())
        .arg("--state-dir")
        .arg(&dir_b)
        .args(["serve", "--relay", &ws_url, "--allow-insecure-loopback"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    let serve_ready = read_ready_line(&mut serve_child, "serve");
    let _serve_guard = ChildGuard(serve_child);
    assert_eq!(serve_ready["status"], "connected");
    assert_eq!(serve_ready["org_id"], "org-b");

    let peer_cards = run_ok(&dir_a, &["find", "--peers", "--format", "json"]);
    assert_eq!(peer_cards.as_array().unwrap().len(), 2);

    let first = run_ok(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--allow-insecure-loopback",
            "--capability",
            "cap-org-b-harness-b",
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-b.local",
            "--params",
            r#"{"secret":"e2e-relay-ciphertext-only"}"#,
        ],
    );
    assert_eq!(first["peer_org_id"], "org-b");
    assert_eq!(first["receipt"]["task_state"], "succeeded");
    assert_eq!(first["receipt"]["actor"]["org_id"], "org-a");
    assert_eq!(first["receipt"]["signature"]["key_id"], "org-b-root");
    assert_eq!(first["result"]["status"], "ok");
    assert_eq!(
        first["result"]["parameters"]["secret"],
        "e2e-relay-ciphertext-only"
    );

    let second = run_ok(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--allow-insecure-loopback",
            "--peer",
            "org-b",
            "--capability",
            "cap-org-b-harness-b",
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-b.local",
            "--params",
            r#"{"entry_id":"second-hop"}"#,
        ],
    );
    assert_eq!(second["receipt"]["task_state"], "succeeded");
    assert_eq!(second["result"]["parameters"]["entry_id"], "second-hop");

    // B/C dangerous operations fail closed before touching the network.
    for operation in ["resource.commit", "resource.prepare", "resource.compensate"] {
        let output = run(
            &dir_a,
            &[
                "call",
                "--relay",
                &ws_url,
                "--allow-insecure-loopback",
                "--capability",
                "cap-org-b-harness-b",
                "--operation",
                operation,
                "--resource",
                "a2a://org-b.local",
            ],
        );
        assert!(!output.status.success(), "{operation} must fail closed");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("L1 dual-human approval path"), "{stderr}");
    }

    let audit_a = run_ok(&dir_a, &["audit", "--verify"]);
    assert_eq!(audit_a["verified"], true);
    assert_eq!(audit_a["events"], 2);

    let audit_b = run_ok(&dir_b, &["audit", "--verify"]);
    assert_eq!(audit_b["verified"], true);
    assert_eq!(audit_b["events"], 4);
}

#[test]
fn relay_cli_enforces_wss_by_default_and_loopback_only_with_flag() {
    let (dir_a, dir_b) = setup_two_orgs("wss-gate");

    let call_ws = run(
        &dir_a,
        &[
            "call",
            "--relay",
            "ws://127.0.0.1:9000",
            "--capability",
            "cap-org-b-harness-b",
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-b.local",
        ],
    );
    assert!(!call_ws.status.success());
    assert!(String::from_utf8_lossy(&call_ws.stderr).contains("wss://"));

    let serve_ws = run(&dir_b, &["serve", "--relay", "ws://127.0.0.1:9000"]);
    assert!(!serve_ws.status.success());
    assert!(String::from_utf8_lossy(&serve_ws.stderr).contains("wss://"));

    let call_remote_ws = run(
        &dir_a,
        &[
            "call",
            "--relay",
            "ws://example.com:9000",
            "--allow-insecure-loopback",
            "--capability",
            "cap-org-b-harness-b",
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-b.local",
        ],
    );
    assert!(!call_remote_ws.status.success());
    assert!(String::from_utf8_lossy(&call_remote_ws.stderr).contains("wss://"));
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    let chars: Vec<char> = hex.chars().collect();
    chars
        .chunks(2)
        .map(|pair| u8::from_str_radix(&format!("{}{}", pair[0], pair[1]), 16).unwrap())
        .collect()
}

fn read_signing_key(path: &Path) -> SigningKey {
    let raw = fs::read_to_string(path).unwrap();
    let bytes: [u8; 32] = hex_to_bytes(raw.trim()).try_into().unwrap();
    SigningKey::from_bytes(&bytes)
}

fn sign_excluding<T: Serialize>(
    record: &T,
    excluded: &[&str],
    key: &SigningKey,
    key_id: &str,
) -> Signature {
    let mut value = serde_json::to_value(record).unwrap();
    for field in excluded {
        value.as_object_mut().unwrap().remove(*field);
    }
    signature_value(key_id, sign_jcs(key, &value).unwrap())
}

#[tokio::test]
async fn blind_relay_sees_only_ciphertext_and_provider_rejects_crafted_bc_request() {
    let dir_a = temp_dir("craft-a");
    let dir_b = temp_dir("craft-b");
    let now = "2026-12-16T10:00:00Z";
    init(&dir_a, "org-a", "alice", "harness-a", now).unwrap();
    init(&dir_b, "org-b", "bob", "harness-b", now).unwrap();

    let peer_a: PeerBundle = export_peer(&dir_a, now).unwrap();
    let peer_b: PeerBundle = export_peer(&dir_b, now).unwrap();
    import_peer(&dir_a, &peer_b).unwrap();
    import_peer(&dir_b, &peer_a).unwrap();

    let human_a = read_signing_key(&dir_a.join("keys/human.key"));
    let instance_a = read_signing_key(&dir_a.join("keys/instance.key"));
    let enc_priv_a = hex_to_bytes(
        fs::read_to_string(dir_a.join("keys/encryption.key"))
            .unwrap()
            .trim(),
    );
    let enc_pub_b = hex_to_bytes(&peer_b.encryption_public_key);
    let inst_pub_b = {
        let bytes: [u8; 32] = hex_to_bytes(&peer_b.instance_public_key)
            .try_into()
            .unwrap();
        ed25519_dalek::VerifyingKey::from_bytes(&bytes).unwrap()
    };

    let mut budget = TraceBudget {
        budget_hash: "sha256:craft-budget".into(),
        max_cost: DecimalString::new("10").unwrap(),
        currency: None,
        max_effect_count: 1,
        max_affected_upper_bound: 1,
        impact_scope: "a2a://org-b.local".into(),
        root_signature: Signature {
            key_id: "alice-key".into(),
            algorithm: "Ed25519".into(),
            value: String::new(),
        },
    };
    budget.root_signature = sign_excluding(&budget, &["root_signature"], &human_a, "alice-key");

    let crafted_bc_request = DecisionRequest {
        record_type: "DecisionRequest".into(),
        network_id: peer_b.network_id.clone(),
        task_id: "task-crafted-bc".into(),
        trace_id: "trace-crafted-bc".into(),
        requester: IdentityChain {
            org_id: "org-a".into(),
            principal_id: "alice".into(),
            harness_id: "harness-a".into(),
            instance_id: "instance-harness-a".into(),
            key_epoch: 1,
        },
        resource_org_id: "org-b".into(),
        resource: "a2a://org-b.local".into(),
        operation: Action::Commit,
        parameters: json!({"secret": "relay-secret-b-c"}),
        trace_budget: budget,
        impact_checkpoint: None,
        parent_capability_id: None,
    };

    let envelope = Envelope {
        spec_version: SPEC_VERSION.into(),
        network_id: peer_b.network_id.clone(),
        constitution_hash: peer_b.constitution_hash.clone(),
        message_id: "msg-crafted-bc".into(),
        message_type: "task.offer".into(),
        trace_id: "trace-crafted-bc".into(),
        causation_id: None,
        parent_envelope_hash: None,
        sender: crafted_bc_request.requester.clone(),
        recipient: EndpointRef {
            org_id: "org-b".into(),
            harness_id: "harness-b".into(),
            instance_id: "instance-harness-b".into(),
        },
        issued_at: "2026-12-16T09:59:00Z".into(),
        expires_at: "2026-12-16T10:05:00Z".into(),
        deadline: "2026-12-16T10:04:00Z".into(),
        nonce: "nonce-crafted-bc".into(),
        idempotency_key: "idem-crafted-bc".into(),
        hop: Hop {
            remaining: 4,
            path_hash: vec![],
        },
        capability_id: Some("grant-crafted-bc".into()),
        payload: EncryptedPayload {
            media_type: String::new(),
            encryption: HpkeEncryption {
                algorithm: String::new(),
                suite: String::new(),
                recipient_key_id: "org-b-encryption".into(),
                encapsulated_key: String::new(),
                aad_hash: String::new(),
            },
            ciphertext: String::new(),
            plaintext_hash: String::new(),
        },
        critical_extensions: vec![],
        signature: Signature {
            key_id: "harness-a-instance".into(),
            algorithm: "Ed25519".into(),
            value: String::new(),
        },
    };
    let sealed = seal_and_sign_envelope(
        envelope,
        &serde_json::to_vec(&crafted_bc_request).unwrap(),
        &enc_pub_b,
        &instance_a,
        "harness-a-instance",
    )
    .unwrap();
    let wire = encode_envelope(&sealed).unwrap();

    // Relay sees only routing metadata and ciphertext, never plaintext.
    let routed = BlindRelay.route(&wire).unwrap();
    assert_eq!(routed.destination_org_id, "org-b");
    let wire_text = String::from_utf8_lossy(&routed.wire);
    assert!(!wire_text.contains("relay-secret-b-c"));
    assert!(!wire_text.contains("resource.commit"));

    let bound = bind_blind_relay("127.0.0.1:0").await.unwrap();
    let ws_url = format!("ws://{}", bound.local_addr());
    let relay_task = tokio::spawn(async move {
        let _ = bound.run().await;
    });

    let server = Arc::new(Mutex::new(NodeServer::load(&dir_b).unwrap()));
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let mut ready_tx = Some(ready_tx);
    let serve_url = ws_url.clone();
    let serve_task = tokio::spawn(async move {
        serve_outbound_relay(
            &serve_url,
            "org-b",
            ClientConfig {
                allow_insecure_loopback: true,
            },
            Some(1),
            move || {
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(());
                }
            },
            move |incoming| {
                let server = Arc::clone(&server);
                async move { server.lock().unwrap().handle_wire(&incoming, now) }
            },
        )
        .await
        .unwrap();
    });
    ready_rx.await.unwrap();

    let response_wire = send_envelope_with_config(
        &ws_url,
        wire,
        ClientConfig {
            allow_insecure_loopback: true,
        },
    )
    .await
    .unwrap();
    let verified = decode_envelope(&response_wire, &inst_pub_b, now).unwrap();
    let plaintext = open_envelope(&verified, &enc_priv_a).unwrap();
    assert_eq!(verified.envelope().message_type, "task.error");
    let err: Value = serde_json::from_slice(&plaintext).unwrap();
    assert_eq!(err["code"], "PolicyRiskEscalationDenied");
    assert!(err["message"]
        .as_str()
        .unwrap()
        .contains("L1 dual-human approval path"));

    // Provider wrote zero receipts and zero audit events for the refused B/C request.
    let (audit_b, _) = audit(&dir_b, true).unwrap();
    assert_eq!(audit_b.events, 0);
    assert_eq!(
        fs::read_to_string(dir_b.join("receipts.jsonl")).unwrap(),
        ""
    );

    serve_task.await.unwrap();
    relay_task.abort();
}
