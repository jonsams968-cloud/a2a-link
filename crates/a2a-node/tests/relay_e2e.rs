use a2a_crypto::{sha256_jcs, sign_jcs};
use a2a_identity_policy::{public_key_bytes, signature_value};
use a2a_protocol::{
    Action, DecimalString, DecisionRequest, EncryptedPayload, EndpointRef, Envelope, Hop,
    HpkeEncryption, IdentityChain, KeyRotation, ProofGrade, RevocationProof, RevocationSubjectType,
    RotationReason, Signature, SubjectStatus, TraceBudget, SPEC_VERSION,
};
use a2a_runtime::{
    audit, export_peer, import_peer, init, load_peers, load_stored_keys, prepare_remote_call,
    prepare_remote_call_with_epochs, prepare_remote_call_with_proof, NodeClient, NodeServer,
    OracleClientConfig, PeerBundle, PersistentSessionClient, RemoteCallOutcome,
    RevocationChallengePrompt,
};
use a2a_transport::{
    bind_blind_relay, decode_envelope, encode_envelope, encode_session_record, open_envelope,
    seal_and_sign_envelope, send_envelope_with_config, serve_outbound_relay, BlindRelay,
    ClientConfig, ConnectionPool, EncryptedOutbox, OutboundRelayTransport, ProviderTransport,
    RelayClient, RelayRegistration, SessionPeer, SessionRelayClient,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Once};
use std::thread::JoinHandle;
use std::time::Duration;

static COUNTER: AtomicU64 = AtomicU64::new(0);
const TEST_PASSPHRASE: &str = "relay-e2e-test-passphrase";
static ENV_INIT: Once = Once::new();

fn ensure_test_env() {
    ENV_INIT.call_once(|| std::env::set_var("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE));
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_a2a-node")
}

fn temp_dir(label: &str) -> PathBuf {
    ensure_test_env();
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
    for dir in [&dir_a, &dir_b] {
        for plaintext in ["org.key", "human.key", "instance.key", "encryption.key"] {
            assert!(!dir.join("keys").join(plaintext).exists());
        }
        let encrypted = fs::read_to_string(dir.join("keys/keystore.json")).unwrap();
        assert!(!peer_a_raw.contains(encrypted.trim()));
        assert!(!peer_b_raw.contains(encrypted.trim()));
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
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);
    let relay_workdir = temp_dir("relay-empty-workdir");
    let relay_state = temp_dir("relay-state");

    let mut relay_child = Command::new(bin())
        .current_dir(&relay_workdir)
        .arg("--state-dir")
        .arg(&relay_state)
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
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            &ws_url,
            "--revocation-oracle",
            oracle.url(),
            "--allow-insecure-loopback",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    let serve_ready = read_ready_line(&mut serve_child, "serve");
    let _serve_guard = ChildGuard(serve_child);
    assert_eq!(serve_ready["status"], "connected");
    assert_eq!(serve_ready["org_id"], "org-b");
    // Default pin file lands in the configured state dir, not the CWD.
    assert!(
        relay_state.join("relay-pins.json").exists(),
        "relay pins must default to the state directory"
    );
    assert!(!relay_workdir.join("relay-pins.json").exists());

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

fn load_keys(dir: &Path) -> a2a_runtime::StoredKeys {
    ensure_test_env();
    load_stored_keys(dir).unwrap()
}

fn enc_private(dir: &Path) -> Vec<u8> {
    load_keys(dir).encryption_private().to_vec()
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn handle_wire_sync(server: &NodeServer, wire: &[u8], now: &str) -> Vec<u8> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| block_on(server.handle_wire(wire, now)))
            .join()
            .unwrap()
    })
}

#[derive(Deserialize)]
struct OracleQuery {
    network_id: String,
    issuer_org_id: String,
    subject_id: String,
    subject_type: a2a_protocol::RevocationSubjectType,
    challenge: String,
}

#[derive(Default)]
struct OracleConcurrencyGate {
    in_flight: Mutex<BTreeSet<String>>,
    released: Condvar,
    required: AtomicUsize,
    max_distinct: AtomicUsize,
}

impl OracleConcurrencyGate {
    fn require_concurrent_challenges(&self, count: usize) {
        let mut in_flight = self.in_flight.lock().expect("oracle gate lock");
        in_flight.clear();
        self.max_distinct.store(0, Ordering::SeqCst);
        self.required.store(count, Ordering::SeqCst);
    }

    fn enter(&self, challenge: &str) {
        let mut in_flight = self.in_flight.lock().expect("oracle gate lock");
        in_flight.insert(challenge.to_string());
        self.max_distinct
            .fetch_max(in_flight.len(), Ordering::SeqCst);
        if self.required.load(Ordering::SeqCst) == 0 {
            return;
        }
        let deadline = std::time::Instant::now() + Duration::from_millis(1500);
        loop {
            let required = self.required.load(Ordering::SeqCst);
            if required == 0 || in_flight.len() >= required {
                if required > 0 {
                    self.required.store(0, Ordering::SeqCst);
                    self.released.notify_all();
                }
                break;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                self.required.store(0, Ordering::SeqCst);
                self.released.notify_all();
                break;
            }
            let (guard, _) = self
                .released
                .wait_timeout(in_flight, deadline - now)
                .expect("oracle gate wait");
            in_flight = guard;
        }
    }

    fn leave(&self, challenge: &str) {
        self.in_flight
            .lock()
            .expect("oracle gate lock")
            .remove(challenge);
    }

    fn max_distinct_challenges(&self) -> usize {
        self.max_distinct.load(Ordering::SeqCst)
    }
}

struct TestOracle {
    url: String,
    epoch: Arc<AtomicU64>,
    max_active: Arc<std::sync::atomic::AtomicUsize>,
    concurrency: Arc<OracleConcurrencyGate>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl TestOracle {
    fn new(orgs: &[(&str, &Path)]) -> Self {
        ensure_test_env();
        let mut keys: BTreeMap<String, SigningKey> = BTreeMap::new();
        for (org, dir) in orgs {
            keys.insert((*org).into(), load_keys(dir).org_key());
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/revocation/query", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let epoch = Arc::new(AtomicU64::new(1));
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let max_active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let concurrency = Arc::new(OracleConcurrencyGate::default());
        let thread_stop = Arc::clone(&stop);
        let thread_epoch = Arc::clone(&epoch);
        let thread_active = Arc::clone(&active);
        let thread_max_active = Arc::clone(&max_active);
        let thread_concurrency = Arc::clone(&concurrency);
        let thread = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let keys = keys.clone();
                        let epoch = Arc::clone(&thread_epoch);
                        let active = Arc::clone(&thread_active);
                        let max_active = Arc::clone(&thread_max_active);
                        let concurrency = Arc::clone(&thread_concurrency);
                        std::thread::spawn(move || {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let _ = handle_oracle_stream(
                                &mut stream,
                                &keys,
                                &epoch,
                                &active,
                                &max_active,
                                &concurrency,
                            );
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url,
            epoch,
            max_active,
            concurrency,
            stop,
            thread: Some(thread),
        }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn set_epoch(&self, epoch: u64) {
        self.epoch.store(epoch, Ordering::SeqCst);
    }

    fn require_concurrent_challenges(&self, count: usize) {
        self.concurrency.require_concurrent_challenges(count);
    }

    fn max_distinct_challenges(&self) -> usize {
        self.concurrency.max_distinct_challenges()
    }

    fn max_active(&self) -> usize {
        self.max_active.load(Ordering::SeqCst)
    }
}

impl Drop for TestOracle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn handle_oracle_stream(
    stream: &mut std::net::TcpStream,
    keys: &BTreeMap<String, SigningKey>,
    epoch: &AtomicU64,
    active: &std::sync::atomic::AtomicUsize,
    max_active: &std::sync::atomic::AtomicUsize,
    concurrency: &OracleConcurrencyGate,
) -> std::io::Result<()> {
    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
    max_active.fetch_max(cur, Ordering::SeqCst);
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(index) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break index;
        }
        if buffer.len() > 64 * 1024 {
            return Ok(());
        }
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let headers = String::from_utf8_lossy(&buffer[..header_end]).to_ascii_lowercase();
    let content_length = headers
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > 64 * 1024 {
        return Ok(());
    }
    let mut body = buffer[header_end + 4..].to_vec();
    while body.len() < content_length {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(());
        }
        body.extend_from_slice(&chunk[..read]);
    }
    let query: OracleQuery = match serde_json::from_slice(&body[..content_length]) {
        Ok(query) => query,
        Err(_) => return write_oracle_response(stream, "400 Bad Request", b"bad query"),
    };
    let Some(key) = keys.get(&query.issuer_org_id) else {
        return write_oracle_response(stream, "404 Not Found", b"unknown issuer");
    };
    concurrency.enter(&query.challenge);
    let key_id = format!("{}-root", query.issuer_org_id);
    let mut proof = a2a_protocol::RevocationProof {
        record_type: "RevocationProof".into(),
        proof_id: format!(
            "proof-{}-{:?}-{}",
            query.issuer_org_id, query.subject_type, query.subject_id
        ),
        network_id: query.network_id,
        issuer_org_id: query.issuer_org_id.clone(),
        subject_type: query.subject_type,
        subject_id: query.subject_id,
        status: a2a_protocol::SubjectStatus::Active,
        revocation_epoch: epoch.load(Ordering::SeqCst),
        as_of: "2026-12-16T00:00:00Z".into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
        nonce: query.challenge.clone(),
        signature: Signature {
            key_id: key_id.clone(),
            algorithm: "Ed25519".into(),
            value: String::new(),
        },
    };
    proof.signature = sign_excluding(&proof, &["signature"], key, &key_id);
    let response = serde_json::to_vec(&proof).unwrap();
    let res = write_oracle_response(stream, "200 OK", &response);
    concurrency.leave(&query.challenge);
    active.fetch_sub(1, Ordering::SeqCst);
    res
}

fn write_oracle_response(
    stream: &mut std::net::TcpStream,
    status: &str,
    body: &[u8],
) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()
}

fn load_node(dir: &Path, oracle_url: &str) -> NodeServer {
    NodeServer::load_with_revocation(
        dir,
        oracle_url,
        OracleClientConfig {
            allow_insecure_loopback: true,
            ..OracleClientConfig::default()
        },
    )
    .unwrap()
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

    let keys_a = load_keys(&dir_a);
    let human_a = keys_a.human_key();
    let instance_a = keys_a.instance_key();
    let org_b_key = load_keys(&dir_b).org_key();
    let enc_priv_a = enc_private(&dir_a);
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

    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);
    let server = Arc::new(load_node(&dir_b, oracle.url()));
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let mut ready_tx = Some(ready_tx);
    let serve_url = ws_url.clone();
    let serve_task = tokio::spawn(async move {
        serve_outbound_relay(
            &serve_url,
            RelayRegistration {
                org_id: "org-b",
                key_id: "org-b-root",
                signing_key: &org_b_key,
            },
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
                async move { handle_wire_sync(&server, &incoming, now) }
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

fn verifying_key_from_hex(hex: &str) -> ed25519_dalek::VerifyingKey {
    let bytes: [u8; 32] = hex_to_bytes(hex).try_into().unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&bytes).unwrap()
}

fn decode_call_reply(wire: &[u8], now: &str, peer_b: &PeerBundle, enc_priv_a: &[u8]) -> Value {
    let inst_pub_b = verifying_key_from_hex(&peer_b.instance_public_key);
    match decode_envelope(wire, &inst_pub_b, now) {
        Ok(verified) => {
            let plaintext = open_envelope(&verified, enc_priv_a).unwrap();
            serde_json::from_slice(&plaintext).unwrap()
        }
        Err(_) => serde_json::from_slice(wire).unwrap(),
    }
}

fn init_import_pair(label: &str, now: &str) -> (PathBuf, PathBuf, PeerBundle, PeerBundle) {
    let dir_a = temp_dir(&format!("{label}-a"));
    let dir_b = temp_dir(&format!("{label}-b"));
    init(&dir_a, "org-a", "alice", "harness-a", now).unwrap();
    init(&dir_b, "org-b", "bob", "harness-b", now).unwrap();
    let peer_a = export_peer(&dir_a, now).unwrap();
    let peer_b = export_peer(&dir_b, now).unwrap();
    import_peer(&dir_a, &peer_b).unwrap();
    import_peer(&dir_b, &peer_a).unwrap();
    (dir_a, dir_b, peer_a, peer_b)
}

#[test]
fn missing_and_tampered_caller_grants_are_rejected() {
    let now = "2026-12-16T10:00:00Z";
    let (dir_a, dir_b, peer_a, peer_b) = init_import_pair("caller-grant", now);
    let prepared = prepare_remote_call(
        &dir_a,
        Some("org-b"),
        "cap-org-b-harness-b",
        "resource.read",
        "a2a://org-b.local",
        r#"{"secret":"x"}"#,
        now,
    )
    .unwrap();
    let inst_pub_a = verifying_key_from_hex(&peer_a.instance_public_key);
    let keys_a = load_keys(&dir_a);
    let instance_a = keys_a.instance_key();
    let enc_priv_a = keys_a.encryption_private().to_vec();
    let enc_priv_b = enc_private(&dir_b);
    let enc_pub_b = hex_to_bytes(&peer_b.encryption_public_key);
    let verified = decode_envelope(&prepared.envelope_wire, &inst_pub_a, now).unwrap();
    let plaintext = open_envelope(&verified, &enc_priv_b).unwrap();
    let payload: Value = serde_json::from_slice(&plaintext).unwrap();
    let envelope = verified.envelope().clone();

    let legacy_request = payload["request"].clone();
    let legacy_wire = encode_envelope(
        &seal_and_sign_envelope(
            envelope.clone(),
            &serde_json::to_vec(&legacy_request).unwrap(),
            &enc_pub_b,
            &instance_a,
            "harness-a-instance",
        )
        .unwrap(),
    )
    .unwrap();
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);
    let server = load_node(&dir_b, oracle.url());
    let legacy_reply = handle_wire_sync(&server, &legacy_wire, now);
    let legacy_error = decode_call_reply(&legacy_reply, now, &peer_b, &enc_priv_a);
    assert!(
        legacy_error["message"]
            .as_str()
            .unwrap_or_default()
            .contains("caller-signed")
            || legacy_error["code"] == "EnvPayloadInvalid",
        "unexpected legacy reply: {legacy_error}"
    );

    let mut tampered_grant = payload.clone();
    tampered_grant["capability_grant"]["constraints"]["max_cost"] = json!("999");
    let tampered_wire = encode_envelope(
        &seal_and_sign_envelope(
            envelope,
            &serde_json::to_vec(&tampered_grant).unwrap(),
            &enc_pub_b,
            &instance_a,
            "harness-a-instance",
        )
        .unwrap(),
    )
    .unwrap();
    let tampered_reply = handle_wire_sync(&server, &tampered_wire, now);
    let tampered_error = decode_call_reply(&tampered_reply, now, &peer_b, &enc_priv_a);
    assert_eq!(tampered_error["code"], "CapInvalidSignature");
}

#[test]
fn delivery_cache_survives_node_server_restart() {
    let now = "2026-12-16T10:00:00Z";
    let (dir_a, dir_b, _peer_a, peer_b) = init_import_pair("restart-replay", now);
    let prepared = prepare_remote_call(
        &dir_a,
        Some("org-b"),
        "cap-org-b-harness-b",
        "resource.read",
        "a2a://org-b.local",
        r#"{"secret":"restart"}"#,
        now,
    )
    .unwrap();
    let enc_priv_a = enc_private(&dir_a);

    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);
    let first_reply = {
        let server = load_node(&dir_b, oracle.url());
        handle_wire_sync(&server, &prepared.envelope_wire, now)
    };
    let first = decode_call_reply(&first_reply, now, &peer_b, &enc_priv_a);
    assert_eq!(first["receipt"]["task_state"], "succeeded");
    assert!(dir_b.join("delivery-cache.wal").exists());

    let second_reply = {
        let server = load_node(&dir_b, oracle.url());
        handle_wire_sync(&server, &prepared.envelope_wire, now)
    };
    let second = decode_call_reply(&second_reply, now, &peer_b, &enc_priv_a);
    assert_eq!(second["receipt"]["task_state"], "succeeded");
    assert_eq!(second["result"]["parameters"], json!({"secret": "restart"}));
}

#[test]
fn peer_import_rejects_pinned_key_change_and_accepts_signed_rotation_chain() {
    let now = "2026-12-16T10:00:00Z";
    let consumer = temp_dir("pin-consumer");
    let original_dir = temp_dir("pin-original");
    let rotated_dir = temp_dir("pin-rotated");
    init(&consumer, "org-c", "carol", "harness-c", now).unwrap();
    init(&original_dir, "org-a", "alice", "harness-a", now).unwrap();
    init(&rotated_dir, "org-a", "alice", "harness-a", now).unwrap();

    let original = export_peer(&original_dir, now).unwrap();
    let mut rotated = export_peer(&rotated_dir, now).unwrap();
    import_peer(&consumer, &original).unwrap();
    let blocking_tmp = consumer.join("peers/org-a.tmp");
    fs::create_dir_all(&blocking_tmp).unwrap();
    let original_again = export_peer(&original_dir, now).unwrap();
    import_peer(&consumer, &original_again).unwrap();
    fs::remove_dir(&blocking_tmp).unwrap();

    let error = import_peer(&consumer, &rotated).unwrap_err();
    assert!(
        error.to_string().contains("KeyRotation chain"),
        "unexpected pin error: {error}"
    );

    let old_key = load_keys(&original_dir).org_key();
    let new_key = load_keys(&rotated_dir).org_key();
    let mut rotation = KeyRotation {
        record_type: "KeyRotation".into(),
        harness_id: original.harness_id.clone(),
        old_key_id: original.org_key_id.clone(),
        new_key: public_key_bytes(&rotated.org_key_id, new_key.verifying_key().to_bytes()),
        new_epoch: original.harness.key_epoch + 1,
        valid_from: now.into(),
        reason: RotationReason::Routine,
        old_key_signature: None,
        new_key_signature: empty_signature_for_test(&rotated.org_key_id),
        recovery_attestations: vec![],
    };
    rotation.old_key_signature = Some(sign_excluding(
        &rotation,
        &[
            "old_key_signature",
            "new_key_signature",
            "recovery_attestations",
        ],
        &old_key,
        &original.org_key_id,
    ));
    rotation.new_key_signature = sign_excluding(
        &rotation,
        &[
            "old_key_signature",
            "new_key_signature",
            "recovery_attestations",
        ],
        &new_key,
        &rotated.org_key_id,
    );
    rotated.key_rotations = vec![rotation];
    rotated.harness.key_epoch = original.harness.key_epoch + 1;
    let mut harness_value = serde_json::to_value(&rotated.harness).unwrap();
    harness_value
        .as_object_mut()
        .unwrap()
        .remove("owner_attestation");
    harness_value
        .as_object_mut()
        .unwrap()
        .remove("record_signature");
    rotated.harness.owner_attestation.statement_hash = sha256_jcs(&harness_value).unwrap();
    let human_key = load_keys(&rotated_dir).human_key();
    rotated.harness.owner_attestation.signature = sign_excluding(
        &rotated.harness.owner_attestation,
        &["signature"],
        &human_key,
        &rotated.human_key_id,
    );

    let mut regressed = rotated.clone();
    let mut regressed_rotation = regressed.key_rotations[0].clone();
    regressed_rotation.valid_from = "2026-12-16T09:59:59Z".into();
    regressed_rotation.old_key_signature = Some(sign_excluding(
        &regressed_rotation,
        &[
            "old_key_signature",
            "new_key_signature",
            "recovery_attestations",
        ],
        &old_key,
        &original.org_key_id,
    ));
    regressed_rotation.new_key_signature = sign_excluding(
        &regressed_rotation,
        &[
            "old_key_signature",
            "new_key_signature",
            "recovery_attestations",
        ],
        &new_key,
        &rotated.org_key_id,
    );
    regressed.key_rotations = vec![regressed_rotation];
    let error = import_peer(&consumer, &regressed).unwrap_err();
    assert!(
        error.to_string().contains("IdRotationInvalid"),
        "unexpected non-monotonic rotation error: {error}"
    );

    let mut wrong_old_key = rotated.clone();
    wrong_old_key.key_rotations[0].old_key_id = "org-a-root-wrong".into();
    let error = import_peer(&consumer, &wrong_old_key).unwrap_err();
    assert!(
        error.to_string().contains("key-id mismatch"),
        "unexpected old_key_id error: {error}"
    );

    let mut wrong_terminal_org_key = rotated.clone();
    wrong_terminal_org_key.org_key_id = "org-a-root-wrong".into();
    let error = import_peer(&consumer, &wrong_terminal_org_key).unwrap_err();
    assert!(
        error.to_string().contains("does not terminate"),
        "unexpected termination error: {error}"
    );

    import_peer(&consumer, &rotated).unwrap();
    let pin_path = consumer.join("peers/org-a.pin");
    assert!(pin_path.exists());
    fs::remove_file(&pin_path).unwrap();
    let error = load_peers(&consumer).unwrap_err();
    assert!(
        error.to_string().contains("pin file is missing"),
        "unexpected missing pin error: {error}"
    );
    assert!(!consumer.join("peers/org-a.tmp").exists());
    assert!(!consumer.join("peers/org-a.json.tmp").exists());
    assert!(!consumer.join("peers/org-a.pin.tmp").exists());
}

fn empty_signature_for_test(key_id: &str) -> Signature {
    Signature {
        key_id: key_id.into(),
        algorithm: "Ed25519".into(),
        value: String::new(),
    }
}

#[test]
fn provider_serve_hot_path_p50_p95_benchmark() {
    let now = "2026-12-16T10:00:00Z";
    let (dir_a, dir_b, _peer_a, peer_b) = init_import_pair("serve-bench", now);
    let enc_priv_a = enc_private(&dir_a);
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);
    let server = load_node(&dir_b, oracle.url());
    let mut durations = Vec::new();
    for index in 0..100 {
        let prepared = prepare_remote_call(
            &dir_a,
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            &format!(r#"{{"secret":"serve-bench-{index}"}}"#),
            now,
        )
        .unwrap();
        let started = std::time::Instant::now();
        let reply = handle_wire_sync(&server, &prepared.envelope_wire, now);
        let elapsed = started.elapsed();
        let value = decode_call_reply(&reply, now, &peer_b, &enc_priv_a);
        assert_eq!(
            value["receipt"]["task_state"], "succeeded",
            "unexpected provider reply at {index}: {value}"
        );
        if index >= 5 {
            durations.push(elapsed);
        }
    }
    durations.sort();
    let samples = durations.len();
    let p50 = durations[samples / 2];
    let p95 = durations[(samples * 95 / 100).min(samples - 1)];
    let mean = durations.iter().sum::<std::time::Duration>() / samples as u32;
    assert!(p50 > std::time::Duration::ZERO);
    eprintln!(
        "provider_serve_hot_path samples={samples} cache_entries=100 p50={p50:?} p95={p95:?} mean={mean:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pooled_routed_client_reuses_connection_and_node_server_handles_concurrent_requests() {
    let now = "2026-12-16T10:00:00Z";
    let (dir_a, dir_b, _peer_a, peer_b) = init_import_pair("wave2a-concurrent", now);
    let enc_priv_a = enc_private(&dir_a);
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);
    let shared = Arc::new(load_node(&dir_b, oracle.url()));
    let mut tasks = Vec::new();
    for index in 0..8 {
        let prepared = prepare_remote_call(
            &dir_a,
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            &format!(r#"{{"secret":"concurrent-{index}"}}"#),
            now,
        )
        .unwrap();
        let server = Arc::clone(&shared);
        let peer_b = peer_b.clone();
        let enc_priv_a = enc_priv_a.clone();
        tasks.push(tokio::task::spawn_blocking(move || {
            let reply = handle_wire_sync(&server, &prepared.envelope_wire, now);
            let decoded = decode_call_reply(&reply, now, &peer_b, &enc_priv_a);
            assert_eq!(decoded["receipt"]["task_state"], "succeeded");
            decoded["result"]["parameters"]["secret"].clone()
        }));
    }
    for (index, task) in tasks.into_iter().enumerate() {
        assert_eq!(task.await.unwrap(), json!(format!("concurrent-{index}")));
    }
    let (audit_b, _) = audit(&dir_b, true).unwrap();
    assert!(audit_b.verified);
    assert_eq!(audit_b.events, 16);

    // Pooled long-lived client over a real blind relay with light routing headers.
    let (dir_c, dir_d, _peer_c, peer_d) = init_import_pair("wave2a-pool", now);
    let enc_priv_c = enc_private(&dir_c);
    let bound = bind_blind_relay("127.0.0.1:0").await.unwrap();
    let ws_url = format!("ws://{}", bound.local_addr());
    let relay_task = tokio::spawn(async move {
        let _ = bound.run().await;
    });
    let org_d_key = load_keys(&dir_d).org_key();
    let oracle = TestOracle::new(&[("org-a", &dir_c), ("org-b", &dir_d)]);
    let provider = Arc::new(load_node(&dir_d, oracle.url()));
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let mut ready_tx = Some(ready_tx);
    let serve_url = ws_url.clone();
    let serve_task = tokio::spawn(async move {
        serve_outbound_relay(
            &serve_url,
            RelayRegistration {
                org_id: "org-b",
                key_id: "org-b-root",
                signing_key: &org_d_key,
            },
            ClientConfig {
                allow_insecure_loopback: true,
            },
            None,
            move || {
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(());
                }
            },
            move |incoming| {
                let provider = Arc::clone(&provider);
                async move { handle_wire_sync(&provider, &incoming, now) }
            },
        )
        .await
        .unwrap();
    });
    ready_rx.await.unwrap();

    let pool = ConnectionPool::new(
        &ws_url,
        ClientConfig {
            allow_insecure_loopback: true,
        },
        4,
    )
    .unwrap();
    for index in 0..3 {
        let prepared = prepare_remote_call(
            &dir_c,
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            &format!(r#"{{"secret":"pooled-{index}"}}"#),
            now,
        )
        .unwrap();
        let reply = pool
            .send_routed("org-b", prepared.envelope_wire)
            .await
            .unwrap();
        let decoded = decode_call_reply(&reply, now, &peer_d, &enc_priv_c);
        assert_eq!(decoded["receipt"]["task_state"], "succeeded");
        assert_eq!(
            decoded["result"]["parameters"]["secret"],
            json!(format!("pooled-{index}"))
        );
    }
    assert_eq!(pool.idle_count(), 1);
    serve_task.abort();
    relay_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serve_runs_oracle_without_holding_gateway_lock_and_advances_epoch() {
    let now = "2026-12-16T00:00:00Z";
    let (dir_a, dir_b, _peer_a, peer_b) = init_import_pair("wave2b-oracle-e2e", now);
    let enc_priv_a = enc_private(&dir_a);
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);
    oracle.require_concurrent_challenges(4);

    // 1. Verify NodeServer does not hold gateway/revocation_guard locks across remote Oracle I/O.
    let shared = Arc::new(load_node(&dir_b, oracle.url()));
    let start_barrier = Arc::new(tokio::sync::Barrier::new(4));
    let prepared_requests: Vec<_> = (0..4)
        .map(|index| {
            prepare_remote_call(
                &dir_a,
                Some("org-b"),
                "cap-org-b-harness-b",
                "resource.read",
                "a2a://org-b.local",
                &format!(r#"{{"parallel":{index}}}"#),
                now,
            )
            .unwrap()
        })
        .collect();
    let mut handles = Vec::new();
    for prepared in prepared_requests {
        let server = Arc::clone(&shared);
        let peer_b = peer_b.clone();
        let enc_priv_a = enc_priv_a.clone();
        let start_barrier = Arc::clone(&start_barrier);
        handles.push(tokio::spawn(async move {
            start_barrier.wait().await;
            let reply = server.handle_wire(&prepared.envelope_wire, now).await;
            let decoded = decode_call_reply(&reply, now, &peer_b, &enc_priv_a);
            assert_eq!(decoded["receipt"]["task_state"], "succeeded");
        }));
    }
    for handle in handles {
        handle.await.unwrap();
    }
    assert!(
        oracle.max_distinct_challenges() >= 4,
        "NodeServer must have 4 distinct request challenges concurrently in flight, max={}",
        oracle.max_distinct_challenges()
    );
    assert!(
        oracle.max_active() >= 4,
        "NodeServer concurrent calls must hit oracle concurrently, max_active={}",
        oracle.max_active()
    );

    // 2. Verify live `serve` over blind relay rejects epoch=1 after oracle advances to epoch=2,
    //    and accepts a fresh epoch=2 grant.
    let bound = bind_blind_relay("127.0.0.1:0").await.unwrap();
    let ws_url = format!("ws://{}", bound.local_addr());
    let relay_task = tokio::spawn(async move {
        let _ = bound.run().await;
    });
    let org_b_key = load_keys(&dir_b).org_key();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let mut ready_tx = Some(ready_tx);
    let serve_url = ws_url.clone();
    let provider = Arc::clone(&shared);
    let serve_task = tokio::spawn(async move {
        serve_outbound_relay(
            &serve_url,
            RelayRegistration {
                org_id: "org-b",
                key_id: "org-b-root",
                signing_key: &org_b_key,
            },
            ClientConfig {
                allow_insecure_loopback: true,
            },
            None,
            move || {
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(());
                }
            },
            move |incoming| {
                let provider = Arc::clone(&provider);
                async move { provider.handle_wire(&incoming, now).await }
            },
        )
        .await
        .unwrap();
    });
    ready_rx.await.unwrap();

    // Advance revocation epoch to 2 on the oracle.
    oracle.set_epoch(2);
    shared.revocation_oracle().push_epoch("org-a", 2).unwrap();
    shared.revocation_oracle().push_epoch("org-b", 2).unwrap();

    // Stale epoch=1 call through live relay -> serve must fail closed.
    let stale_req = prepare_remote_call_with_epochs(
        &dir_a,
        Some("org-b"),
        "cap-org-b-harness-b",
        "resource.read",
        "a2a://org-b.local",
        r#"{"epoch":1}"#,
        now,
        1,
        1,
    )
    .unwrap();
    let stale_reply = send_envelope_with_config(
        &ws_url,
        stale_req.envelope_wire,
        ClientConfig {
            allow_insecure_loopback: true,
        },
    )
    .await
    .unwrap();
    let stale_decoded = decode_call_reply(&stale_reply, now, &peer_b, &enc_priv_a);
    assert_eq!(stale_decoded["code"], "CapRevocationEpochStale");

    // Fresh epoch=2 call through live relay -> serve must succeed.
    let fresh_req = prepare_remote_call_with_epochs(
        &dir_a,
        Some("org-b"),
        "cap-org-b-harness-b",
        "resource.read",
        "a2a://org-b.local",
        r#"{"epoch":2}"#,
        now,
        2,
        2,
    )
    .unwrap();
    let fresh_reply = send_envelope_with_config(
        &ws_url,
        fresh_req.envelope_wire,
        ClientConfig {
            allow_insecure_loopback: true,
        },
    )
    .await
    .unwrap();
    let fresh_decoded = decode_call_reply(&fresh_reply, now, &peer_b, &enc_priv_a);
    assert_eq!(fresh_decoded["receipt"]["task_state"], "succeeded");
    assert_eq!(fresh_decoded["result"]["parameters"]["epoch"], json!(2));

    let (audit_b, _) = audit(&dir_b, true).unwrap();
    assert!(audit_b.verified);

    serve_task.abort();
    relay_task.abort();
}

#[test]
fn remote_high_sensitivity_execution_requires_trusted_external_attestation() {
    let now = "2026-12-16T00:00:00Z";
    let (dir_a, dir_b, _peer_a, peer_b) = init_import_pair("wave3-remote-proof", now);
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);
    let auditor = SigningKey::from_bytes(&[41; 32]);
    let rogue = SigningKey::from_bytes(&[42; 32]);
    let mut provider = load_node(&dir_b, oracle.url());
    provider.insert_attestation_key("org-auditor", "auditor-root", auditor.verifying_key());
    provider.insert_attestation_key("org-rogue", "rogue-root", rogue.verifying_key());
    provider.set_remote_data_scope("high_sensitivity:read");
    let provider = Arc::new(provider);

    let call =
        |grade: Option<ProofGrade>, signer: Option<(&SigningKey, &str, &str)>, params: &str| {
            let request = prepare_remote_call_with_proof(
                &dir_a,
                Some("org-b"),
                "cap-org-b-harness-b",
                "resource.read",
                "a2a://org-b.local",
                params,
                now,
                1,
                1,
                Some("high_sensitivity:read"),
                grade,
                signer,
            )
            .unwrap();
            let reply = block_on(provider.handle_wire(&request.envelope_wire, now));
            decode_call_reply(&reply, now, &peer_b, &enc_private(&dir_a))
        };

    // Missing provenance is rejected for a high-sensitivity scope.
    let missing = call(None, None, r#"{"case":"missing-proof"}"#);
    assert_eq!(missing["code"], "PolicyDenied");

    // A self-signed `claimed` declaration is not sufficient evidence.
    let claimed = call(
        Some(ProofGrade::Claimed),
        None,
        r#"{"case":"claimed-only"}"#,
    );
    assert_eq!(claimed["code"], "PolicyDenied");

    // A valid attestation signed by the injected external root is accepted.
    let attested = call(
        Some(ProofGrade::Attested),
        Some((&auditor, "auditor-root", "org-auditor")),
        r#"{"case":"attested"}"#,
    );
    assert_eq!(attested["receipt"]["task_state"], "succeeded");
    assert_eq!(attested["result"]["parameters"]["case"], "attested");

    // A key id registered under another verifier cannot be borrowed.
    let cross_key = call(
        Some(ProofGrade::Attested),
        Some((&rogue, "rogue-root", "org-auditor")),
        r#"{"case":"cross-verifier-key"}"#,
    );
    assert_eq!(cross_key["code"], "IdCrossOrgAuthorityDenied");

    // Impersonating a trusted auditor with the wrong key fails signature checks.
    let wrong_auditor = call(
        Some(ProofGrade::Attested),
        Some((&rogue, "auditor-root", "org-auditor")),
        r#"{"case":"impersonated-auditor"}"#,
    );
    assert_eq!(wrong_auditor["code"], "EnvInvalidSignature");

    let (audit_b, _) = audit(&dir_b, true).unwrap();
    assert!(audit_b.verified);
}

fn crafted_commit_wire(dir_a: &Path, peer_b: &PeerBundle, now: &str, secret: &str) -> Vec<u8> {
    let keys_a = load_keys(dir_a);
    let human_a = keys_a.human_key();
    let instance_a = keys_a.instance_key();
    let enc_pub_b = hex_to_bytes(&peer_b.encryption_public_key);
    let parsed_now =
        time::OffsetDateTime::parse(now, &time::format_description::well_known::Rfc3339).unwrap();
    let format = time::format_description::well_known::Rfc3339;
    let issued = (parsed_now - time::Duration::minutes(1))
        .format(&format)
        .unwrap();
    let expires = (parsed_now + time::Duration::minutes(5))
        .format(&format)
        .unwrap();
    let deadline = (parsed_now + time::Duration::minutes(4))
        .format(&format)
        .unwrap();

    let mut budget = TraceBudget {
        budget_hash: "sha256:surface-craft-budget".into(),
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

    let crafted = DecisionRequest {
        record_type: "DecisionRequest".into(),
        network_id: peer_b.network_id.clone(),
        task_id: "task-surface-crafted-bc".into(),
        trace_id: "trace-surface-crafted-bc".into(),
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
        parameters: json!({"secret": secret}),
        trace_budget: budget,
        impact_checkpoint: None,
        parent_capability_id: None,
    };
    let envelope = Envelope {
        spec_version: SPEC_VERSION.into(),
        network_id: peer_b.network_id.clone(),
        constitution_hash: peer_b.constitution_hash.clone(),
        message_id: "msg-surface-crafted-bc".into(),
        message_type: "task.offer".into(),
        trace_id: "trace-surface-crafted-bc".into(),
        causation_id: None,
        parent_envelope_hash: None,
        sender: crafted.requester.clone(),
        recipient: EndpointRef {
            org_id: "org-b".into(),
            harness_id: "harness-b".into(),
            instance_id: "instance-harness-b".into(),
        },
        issued_at: issued,
        expires_at: expires,
        deadline,
        nonce: "nonce-surface-crafted-bc".into(),
        idempotency_key: "idem-surface-crafted-bc".into(),
        hop: Hop {
            remaining: 4,
            path_hash: vec![],
        },
        capability_id: Some("grant-surface-crafted-bc".into()),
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
        &serde_json::to_vec(&crafted).unwrap(),
        &enc_pub_b,
        &instance_a,
        "harness-a-instance",
    )
    .unwrap();
    encode_envelope(&sealed).unwrap()
}

#[test]
fn surface_gateway_reads_sandboxed_files_and_fails_closed_on_escapes_and_bc() {
    let (dir_a, dir_b) = setup_two_orgs("surface");
    let surface_root = temp_dir("surface-root");
    let outside_root = temp_dir("surface-outside");
    fs::write(surface_root.join("hello.txt"), "hello sandboxed surface\n").unwrap();
    fs::create_dir(surface_root.join("notes")).unwrap();
    fs::write(surface_root.join("notes/todo.txt"), "todo\n").unwrap();
    let outside_secret_path = outside_root.join("outside-secret.txt");
    fs::write(&outside_secret_path, "OUTSIDE_SECRET_DO_NOT_LEAK").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&outside_secret_path, surface_root.join("escape.txt")).unwrap();
        symlink(dir_b.join("keys"), surface_root.join("keys-link")).unwrap();
    }
    fs::write(surface_root.join("large.txt"), "A".repeat(8 * 1024)).unwrap();
    fs::write(surface_root.join("near-limit.txt"), "B".repeat(4000)).unwrap();

    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);
    let relay_workdir = temp_dir("surface-relay-workdir");
    let relay_state = temp_dir("surface-relay-state");
    let mut relay_child = Command::new(bin())
        .current_dir(&relay_workdir)
        .arg("--state-dir")
        .arg(&relay_state)
        .args(["relay", "--listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn relay");
    let ready = read_ready_line(&mut relay_child, "relay");
    let _relay_guard = ChildGuard(relay_child);
    let ws_url = ready["ws_url"].as_str().unwrap().to_string();

    let surface_root_arg = surface_root.to_str().unwrap().to_string();
    let mut serve_child = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .env("SURFACE_HOST_SECRET_MARKER", "HOST_ENV_MUST_NOT_LEAK")
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            &ws_url,
            "--revocation-oracle",
            oracle.url(),
            "--surface-root",
            &surface_root_arg,
            "--surface-max-output-bytes",
            "4096",
            "--surface-timeout-ms",
            "500",
            "--allow-insecure-loopback",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn surface serve");
    let serve_ready = read_ready_line(&mut serve_child, "serve");
    let _serve_guard = ChildGuard(serve_child);
    assert_eq!(serve_ready["status"], "connected");
    assert_eq!(serve_ready["org_id"], "org-b");

    let descriptor_path = dir_b.join("surface-descriptor.json");
    let descriptor: Value =
        serde_json::from_str(&fs::read_to_string(&descriptor_path).unwrap()).unwrap();
    assert_eq!(descriptor.as_object().unwrap().len(), 12);
    assert_eq!(descriptor["spec_version"], "a2a-surface/v0.1");
    assert_eq!(descriptor["record_type"], "SurfaceDescriptor");
    assert_eq!(descriptor["org_id"], "org-b");
    assert_eq!(descriptor["mode"], "read_only_data");
    assert_eq!(descriptor["max_output_bytes"], 4096);
    let descriptor_id = descriptor["descriptor_id"].as_str().unwrap().to_string();

    let card = run_ok(&dir_b, &["find", "--format", "a2a-agent-card"]);
    assert_eq!(
        card["x-a2a-link"]["surface"]["descriptorId"],
        descriptor_id.as_str()
    );
    assert_eq!(card["x-a2a-link"]["surface"]["discoveryOnly"], true);
    assert_eq!(card["x-a2a-link"]["discoveryOnly"], true);

    let call = |params: &str| -> std::process::Output {
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_a)
            .args([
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
                params,
            ])
            .output()
            .expect("run surface call")
    };

    let listed = call(r#"{"op":"list","path":"."}"#);
    assert!(
        listed.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let listed: Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(listed["receipt"]["task_state"], "succeeded");
    let entries = listed["result"]["data"]["entries"].as_array().unwrap();
    let names: Vec<&str> = entries
        .iter()
        .filter_map(|entry| entry["name"].as_str())
        .collect();
    assert!(names.contains(&"hello.txt"));
    assert!(names.contains(&"notes"));
    #[cfg(unix)]
    {
        assert!(!names.contains(&"escape.txt"));
        assert!(!names.contains(&"keys-link"));
    }
    assert_eq!(listed["result"]["data"]["sandbox"]["env_cleared"], true);
    assert_eq!(
        listed["result"]["data"]["sandbox"]["isolated_process"],
        true
    );
    assert_eq!(listed["result"]["data"]["sandbox"]["env_vars_seen"], 0);

    let read = call(r#"{"op":"read","path":"hello.txt"}"#);
    assert!(
        read.status.success(),
        "read failed: {}",
        String::from_utf8_lossy(&read.stderr)
    );
    let read_text = String::from_utf8_lossy(&read.stdout).to_string();
    assert!(!read_text.contains(TEST_PASSPHRASE));
    assert!(!read_text.contains("HOST_ENV_MUST_NOT_LEAK"));
    let read: Value = serde_json::from_str(&read_text).unwrap();
    assert_eq!(read["receipt"]["task_state"], "succeeded");
    assert_eq!(
        read["result"]["data"]["content"],
        "hello sandboxed surface\n"
    );
    assert_eq!(read["result"]["data"]["sandbox"]["env_cleared"], true);
    assert_eq!(read["result"]["data"]["sandbox"]["isolated_process"], true);
    assert_eq!(read["result"]["data"]["sandbox"]["env_vars_seen"], 0);

    let nested = call(r#"{"op":"read","path":"notes/todo.txt"}"#);
    assert!(nested.status.success());
    let nested: Value = serde_json::from_slice(&nested.stdout).unwrap();
    assert_eq!(nested["result"]["data"]["content"], "todo\n");

    let near_limit = call(r#"{"op":"read","path":"near-limit.txt"}"#);
    assert!(
        near_limit.status.success(),
        "near-limit file failed: {}",
        String::from_utf8_lossy(&near_limit.stderr)
    );
    let near_limit: Value = serde_json::from_slice(&near_limit.stdout).unwrap();
    assert_eq!(near_limit["receipt"]["task_state"], "succeeded");
    assert_eq!(
        near_limit["result"]["data"]["content"]
            .as_str()
            .unwrap()
            .len(),
        4000
    );

    let mut rejected_params = vec![
        r#"{"op":"read","path":"../outside-secret.txt"}"#.to_string(),
        format!(
            r#"{{"op":"read","path":{}}}"#,
            serde_json::to_string(outside_secret_path.to_str().unwrap()).unwrap()
        ),
        r#"{"op":"read","path":"large.txt"}"#.to_string(),
    ];
    #[cfg(unix)]
    {
        rejected_params.push(r#"{"op":"read","path":"escape.txt"}"#.to_string());
        rejected_params.push(r#"{"op":"read","path":"keys-link/keystore.json"}"#.to_string());
    }
    for params in rejected_params {
        let rejected = call(&params);
        assert!(
            !rejected.status.success(),
            "surface request should fail closed: {params}"
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&rejected.stdout),
            String::from_utf8_lossy(&rejected.stderr)
        );
        assert!(!combined.contains("OUTSIDE_SECRET_DO_NOT_LEAK"));
        assert!(!combined.contains("AAAA"));
        assert!(!combined.contains(TEST_PASSPHRASE));
        assert!(!combined.contains("ciphertext"));
        assert!(!combined.contains("keystore.json\""));
    }

    let audit_summary = run_ok(&dir_b, &["audit", "--verify"]);
    assert_eq!(audit_summary["verified"], true);
    assert!(audit_summary["events"].as_u64().unwrap() >= 3);
    let receipts = fs::read_to_string(dir_b.join("receipts.jsonl")).unwrap();
    assert_eq!(receipts.lines().count(), 4);

    let peer_b = load_peers(&dir_a)
        .unwrap()
        .into_iter()
        .find(|peer| peer.org_id == "org-b")
        .unwrap();
    let enc_priv_a = enc_private(&dir_a);
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let crafted = crafted_commit_wire(&dir_a, &peer_b, &now, "SURFACE_CRAFTED_BC_SECRET");
    let response_wire = block_on(send_envelope_with_config(
        &ws_url,
        crafted,
        ClientConfig {
            allow_insecure_loopback: true,
        },
    ))
    .unwrap();
    let reply = decode_call_reply(&response_wire, &now, &peer_b, &enc_priv_a);
    assert_eq!(reply["code"], "PolicyRiskEscalationDenied");
    assert!(reply["message"]
        .as_str()
        .unwrap()
        .contains("L1 dual-human approval path"));
    assert!(!serde_json::to_string(&reply)
        .unwrap()
        .contains("SURFACE_CRAFTED_BC_SECRET"));
    let audit_after = run_ok(&dir_b, &["audit", "--verify"]);
    assert_eq!(audit_after["events"], audit_summary["events"]);
    assert_eq!(
        fs::read_to_string(dir_b.join("receipts.jsonl"))
            .unwrap()
            .lines()
            .count(),
        4
    );
}

fn http_json(method: &str, url: &str, body: Option<&str>, token: Option<&str>) -> (u16, Value) {
    let rest = url.strip_prefix("http://").expect("http url");
    let (address, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let mut stream = std::net::TcpStream::connect(address).expect("connect oracle");
    let body = body.unwrap_or("");
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8(response).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").expect("http response");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .expect("status code");
    let value = if body.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(body).expect("json response")
    };
    (status, value)
}

#[test]
fn reference_oracle_cli_gates_surface_reads_and_supports_revoke_epoch_demo() {
    let (dir_a, dir_b) = setup_two_orgs("oracle-cli");
    let surface_root = temp_dir("oracle-surface-root");
    for index in 0..4 {
        fs::write(
            surface_root.join(format!("hello-{index}.txt")),
            format!("hello through reference oracle {index}\n"),
        )
        .unwrap();
    }
    let admin_token = "oracle-admin-token";
    let issuer_spec = format!("org-b={}", dir_b.display());

    let mut oracle_child = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .env("A2A_ORACLE_TEST_ADMIN_TOKEN", admin_token)
        .arg("--state-dir")
        .arg(&dir_a)
        .args([
            "oracle",
            "--listen",
            "127.0.0.1:0",
            "--issuer",
            &issuer_spec,
            "--admin-token-env",
            "A2A_ORACLE_TEST_ADMIN_TOKEN",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn reference oracle");
    let oracle_ready = read_ready_line(&mut oracle_child, "oracle");
    let _oracle_guard = ChildGuard(oracle_child);
    assert_eq!(oracle_ready["status"], "listening");
    let oracle_url = oracle_ready["url"].as_str().unwrap().to_string();
    let admin_base = oracle_url
        .strip_suffix("/revocation/query")
        .unwrap()
        .to_string();
    assert_eq!(oracle_ready["network_id"], "a2a-l0-local");
    let issuers: Vec<&str> = oracle_ready["issuers"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(issuers, vec!["org-a", "org-b"]);

    let (status, health) = http_json("GET", &format!("{admin_base}/healthz"), None, None);
    assert_eq!(status, 200);
    assert_eq!(health["status"], "ok");

    let relay_workdir = temp_dir("oracle-relay-workdir");
    let relay_state = temp_dir("oracle-relay-state");
    let mut relay_child = Command::new(bin())
        .current_dir(&relay_workdir)
        .arg("--state-dir")
        .arg(&relay_state)
        .args(["relay", "--listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn relay");
    let relay_ready = read_ready_line(&mut relay_child, "relay");
    let _relay_guard = ChildGuard(relay_child);
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    let mut serve_child = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            &ws_url,
            "--revocation-oracle",
            &oracle_url,
            "--surface-root",
            surface_root.to_str().unwrap(),
            "--allow-insecure-loopback",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    let serve_ready = read_ready_line(&mut serve_child, "serve");
    let _serve_guard = ChildGuard(serve_child);
    assert_eq!(serve_ready["status"], "connected");

    let call = |path: &str| -> std::process::Output {
        let params = format!(r#"{{"op":"read","path":"{path}"}}"#);
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_a)
            .args([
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
                &params,
            ])
            .output()
            .expect("run call")
    };

    let allowed = call("hello-0.txt");
    assert!(
        allowed.status.success(),
        "initial call failed: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    let allowed: Value = serde_json::from_slice(&allowed.stdout).unwrap();
    assert_eq!(allowed["receipt"]["task_state"], "succeeded");
    assert_eq!(
        allowed["result"]["data"]["content"],
        "hello through reference oracle 0\n"
    );

    let (status, unauthorized) = http_json(
        "POST",
        &format!("{admin_base}/revocation/admin/revoke"),
        Some(
            r#"{"issuer_org_id":"org-b","subject_type":"organization","subject_id":"org-b","revoked":true}"#,
        ),
        None,
    );
    assert_eq!(status, 401);
    assert!(unauthorized["error"].is_string());

    let (status, revoked) = http_json(
        "POST",
        &format!("{admin_base}/revocation/admin/revoke"),
        Some(
            r#"{"issuer_org_id":"org-b","subject_type":"organization","subject_id":"org-b","revoked":true}"#,
        ),
        Some(admin_token),
    );
    assert_eq!(status, 200);
    assert_eq!(revoked["status"], "revoked");
    assert_eq!(revoked["revocation_epoch"], 1);

    let denied = call("hello-1.txt");
    assert!(
        !denied.status.success(),
        "revoked capability must fail closed"
    );
    let denied_stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(
        denied_stderr.contains("IdSubjectRevoked"),
        "expected IdSubjectRevoked, got: {denied_stderr}"
    );

    let (status, restored) = http_json(
        "POST",
        &format!("{admin_base}/revocation/admin/revoke"),
        Some(
            r#"{"issuer_org_id":"org-b","subject_type":"organization","subject_id":"org-b","revoked":false}"#,
        ),
        Some(admin_token),
    );
    assert_eq!(status, 200);
    assert_eq!(restored["status"], "active");
    assert_eq!(restored["revocation_epoch"], 1);
    let allowed_again = call("hello-2.txt");
    assert!(
        allowed_again.status.success(),
        "reactivated capability failed: {}",
        String::from_utf8_lossy(&allowed_again.stderr)
    );

    let (status, advanced) = http_json(
        "POST",
        &format!("{admin_base}/revocation/admin/epoch"),
        Some(r#"{"issuer_org_id":"org-b","advance":2}"#),
        Some(admin_token),
    );
    assert_eq!(status, 200);
    assert_eq!(advanced["revocation_epoch"], 3);

    let (status, rolled_back) = http_json(
        "POST",
        &format!("{admin_base}/revocation/admin/epoch"),
        Some(r#"{"issuer_org_id":"org-b","epoch":1}"#),
        Some(admin_token),
    );
    assert_eq!(status, 409);
    assert!(rolled_back["error"].is_string());

    let (status, state) = http_json(
        "GET",
        &format!("{admin_base}/revocation/admin/state"),
        None,
        Some(admin_token),
    );
    assert_eq!(status, 200);
    assert_eq!(state["network_id"], "a2a-l0-local");
    let org_b = state["issuers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|issuer| issuer["issuer_org_id"] == "org-b")
        .unwrap();
    assert_eq!(org_b["revocation_epoch"], 3);
    assert_eq!(org_b["subjects"][0]["status"], "active");
    assert_eq!(org_b["subjects"][0]["subject_type"], "organization");
    assert_eq!(org_b["subjects"][0]["subject_id"], "org-b");

    let stale_epoch = call("hello-3.txt");
    assert!(
        !stale_epoch.status.success(),
        "epoch advance must invalidate grants pinned to the old epoch"
    );
    let stale_stderr = String::from_utf8_lossy(&stale_epoch.stderr);
    assert!(
        stale_stderr.contains("CapRevocationEpochStale"),
        "expected CapRevocationEpochStale, got: {stale_stderr}"
    );
}

#[test]
fn multi_org_revocation_oracle_cli_isolates_keys_and_gates_calls() {
    let (dir_a, dir_b) = setup_two_orgs("multi-oracle-cli");
    let surface_root = temp_dir("multi-oracle-surface");
    fs::write(surface_root.join("note.txt"), "multi-oracle ok\n").unwrap();

    let admin_token = "multi-oracle-admin";
    let oracle_a_state = temp_dir("oracle-a-isolated");
    let oracle_b_state = temp_dir("oracle-b-isolated");
    let issuer_a = format!("org-a={}", dir_a.display());
    let issuer_b = format!("org-b={}", dir_b.display());

    let mut oracle_a = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .env("A2A_ORACLE_ADMIN_A", admin_token)
        .arg("--state-dir")
        .arg(&oracle_a_state)
        .args([
            "oracle",
            "--listen",
            "127.0.0.1:0",
            "--issuer",
            &issuer_a,
            "--admin-token-env",
            "A2A_ORACLE_ADMIN_A",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn oracle-a");
    let oracle_a_ready = read_ready_line(&mut oracle_a, "oracle-a");
    let _oracle_a_guard = ChildGuard(oracle_a);
    assert_eq!(oracle_a_ready["issuers"], json!(["org-a"]));
    let oracle_a_url = oracle_a_ready["url"].as_str().unwrap().to_string();
    let admin_a_base = oracle_a_url
        .strip_suffix("/revocation/query")
        .unwrap()
        .to_string();

    let mut oracle_b = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .env("A2A_ORACLE_ADMIN_B", admin_token)
        .arg("--state-dir")
        .arg(&oracle_b_state)
        .args([
            "oracle",
            "--listen",
            "127.0.0.1:0",
            "--issuer",
            &issuer_b,
            "--admin-token-env",
            "A2A_ORACLE_ADMIN_B",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn oracle-b");
    let oracle_b_ready = read_ready_line(&mut oracle_b, "oracle-b");
    let _oracle_b_guard = ChildGuard(oracle_b);
    assert_eq!(oracle_b_ready["issuers"], json!(["org-b"]));
    let oracle_b_url = oracle_b_ready["url"].as_str().unwrap().to_string();
    let admin_b_base = oracle_b_url
        .strip_suffix("/revocation/query")
        .unwrap()
        .to_string();

    let relay_state = temp_dir("multi-oracle-relay-state");
    let mut relay_child = Command::new(bin())
        .arg("--state-dir")
        .arg(&relay_state)
        .args(["relay", "--listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn relay");
    let relay_ready = read_ready_line(&mut relay_child, "relay");
    let _relay_guard = ChildGuard(relay_child);
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    let call = || -> std::process::Output {
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_a)
            .args([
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
                r#"{"op":"read","path":"note.txt"}"#,
            ])
            .output()
            .expect("run call")
    };

    // 1. Comma-separated `--revocation-oracle org-a=...,org-b=...` allows call,
    //    and missing org without default fails closed.
    let comma_spec = format!("org-a={oracle_a_url},org-b={oracle_b_url}");
    let serve_comma = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            &ws_url,
            "--revocation-oracle",
            &comma_spec,
            "--surface-root",
            surface_root.to_str().unwrap(),
            "--allow-insecure-loopback",
            "--once",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn comma serve");
    let mut serve_comma = ChildGuard(serve_comma);
    assert_eq!(
        read_ready_line(&mut serve_comma.0, "serve-comma")["status"],
        "connected"
    );
    let comma_out = call();
    assert!(
        comma_out.status.success(),
        "comma-routed call failed: {}",
        String::from_utf8_lossy(&comma_out.stderr)
    );
    assert!(serve_comma.0.wait().unwrap().success());

    let serve_missing = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            &ws_url,
            "--revocation-oracle",
            &format!("org-a={oracle_a_url}"),
            "--surface-root",
            surface_root.to_str().unwrap(),
            "--allow-insecure-loopback",
            "--once",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn unmapped serve");
    let mut serve_missing = ChildGuard(serve_missing);
    assert_eq!(
        read_ready_line(&mut serve_missing.0, "serve-missing")["status"],
        "connected"
    );
    let missing_out = call();
    assert!(!missing_out.status.success());
    assert!(
        String::from_utf8_lossy(&missing_out.stderr).contains("IdRevocationStateStale"),
        "expected IdRevocationStateStale, got: {}",
        String::from_utf8_lossy(&missing_out.stderr)
    );
    assert!(serve_missing.0.wait().unwrap().success());

    // 2. Repeated `--revocation-oracle org-a=... --revocation-oracle org-b=...`
    //    routes each side independently and enforces revocation & epoch advance.
    let mut serve_repeated = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            &ws_url,
            "--revocation-oracle",
            &format!("org-a={oracle_a_url}"),
            "--revocation-oracle",
            &format!("org-b={oracle_b_url}"),
            "--surface-root",
            surface_root.to_str().unwrap(),
            "--allow-insecure-loopback",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn repeated serve");
    assert_eq!(
        read_ready_line(&mut serve_repeated, "serve-repeated")["status"],
        "connected"
    );
    let _serve_guard = ChildGuard(serve_repeated);

    let ok_out = call();
    assert!(
        ok_out.status.success(),
        "repeated multi-oracle call failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_json["result"]["data"]["content"], "multi-oracle ok\n");

    // Revoke caller principal on isolated oracle-a -> fails closed.
    let (status, _) = http_json(
        "POST",
        &format!("{admin_a_base}/revocation/admin/revoke"),
        Some(
            r#"{"issuer_org_id":"org-a","subject_type":"principal","subject_id":"alice","revoked":true}"#,
        ),
        Some(admin_token),
    );
    assert_eq!(status, 200);
    let revoked_out = call();
    assert!(!revoked_out.status.success());
    assert!(String::from_utf8_lossy(&revoked_out.stderr).contains("IdSubjectRevoked"));

    // Restore caller principal on oracle-a -> succeeds again.
    let (status, _) = http_json(
        "POST",
        &format!("{admin_a_base}/revocation/admin/revoke"),
        Some(
            r#"{"issuer_org_id":"org-a","subject_type":"principal","subject_id":"alice","revoked":false}"#,
        ),
        Some(admin_token),
    );
    assert_eq!(status, 200);
    assert!(call().status.success());

    // Advance epoch on isolated oracle-b -> fails closed with CapRevocationEpochStale.
    let (status, _) = http_json(
        "POST",
        &format!("{admin_b_base}/revocation/admin/epoch"),
        Some(r#"{"issuer_org_id":"org-b","advance":1}"#),
        Some(admin_token),
    );
    assert_eq!(status, 200);
    let stale_out = call();
    assert!(!stale_out.status.success());
    assert!(String::from_utf8_lossy(&stale_out.stderr).contains("CapRevocationEpochStale"));
}

#[test]
fn serve_cli_auto_reconnects_after_relay_restart() {
    let (dir_a, dir_b) = setup_two_orgs("serve-reconnect");
    let oracle_state = temp_dir("reconnect-oracle-state");
    let issuers = format!("org-a={},org-b={}", dir_a.display(), dir_b.display());
    let mut oracle = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&oracle_state)
        .args(["oracle", "--listen", "127.0.0.1:0", "--issuer", &issuers])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn oracle");
    let oracle_ready = read_ready_line(&mut oracle, "oracle");
    let _oracle_guard = ChildGuard(oracle);
    let oracle_url = oracle_ready["url"].as_str().unwrap().to_string();

    let relay_state = temp_dir("reconnect-relay-state");
    let mut relay_1 = Command::new(bin())
        .arg("--state-dir")
        .arg(&relay_state)
        .args(["relay", "--listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn relay-1");
    let relay_1_ready = read_ready_line(&mut relay_1, "relay-1");
    let listen_addr = relay_1_ready["listen"].as_str().unwrap().to_string();
    let ws_url = relay_1_ready["ws_url"].as_str().unwrap().to_string();
    let mut relay_1_guard = Some(ChildGuard(relay_1));

    let mut serve = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            &ws_url,
            "--revocation-oracle",
            &oracle_url,
            "--allow-insecure-loopback",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    let first_ready = read_ready_line(&mut serve, "serve");
    assert_eq!(first_ready["status"], "connected");

    let stdout = serve.stdout.take().expect("serve stdout");
    let (line_tx, line_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let _ = line_tx.send(line.trim().to_string());
            line.clear();
        }
    });
    let _serve_guard = ChildGuard(serve);

    let call = || -> std::process::Output {
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_a)
            .args([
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
                r#"{"step":"reconnect"}"#,
            ])
            .output()
            .expect("run call")
    };

    assert!(call().status.success(), "initial call should succeed");

    // Kill relay-1 and restart relay-2 on the exact same address.
    drop(relay_1_guard.take());
    let mut relay_2 = Command::new(bin())
        .arg("--state-dir")
        .arg(&relay_state)
        .args(["relay", "--listen", &listen_addr])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn relay-2");
    assert_eq!(
        read_ready_line(&mut relay_2, "relay-2")["status"],
        "listening"
    );
    let _relay_2_guard = ChildGuard(relay_2);

    let reconnected = line_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("serve should emit reconnected line");
    let reconnected_json: Value = serde_json::from_str(&reconnected).unwrap();
    assert_eq!(reconnected_json["status"], "connected");
    assert_eq!(reconnected_json["reconnected"], true);

    let after_out = call();
    assert!(
        after_out.status.success(),
        "call after reconnect failed: {}",
        String::from_utf8_lossy(&after_out.stderr)
    );
}

#[cfg(unix)]
fn write_mock_script(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(windows)]
fn windows_e2e_mock_exe() -> PathBuf {
    static MOCK_BIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    MOCK_BIN
        .get_or_init(|| {
            let dir = std::env::temp_dir().join(format!("a2a-e2e-win-mock-{}", std::process::id()));
            let _ = fs::create_dir_all(&dir);
            let src = dir.join("e2e_mock_agent.rs");
            let exe = dir.join("e2e_mock_agent.exe");
            fs::write(
                &src,
                r#"
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let exe = std::env::current_exe().unwrap();
    let stem = exe.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if args.first().map(String::as_str) == Some("--version") {
        println!("{stem} 1.0.0");
        return;
    }
    if stem == "opencode" {
        std::thread::sleep(std::time::Duration::from_secs(5));
        return;
    }
    if stem == "agy" {
        println!("{}", "Z".repeat(4096));
        return;
    }
    let cwd = std::env::current_dir().unwrap();
    let file_content = std::fs::read_to_string(cwd.join("episode1.txt")).unwrap_or_default();
    let pass = std::env::var("A2A_KEY_PASSPHRASE").unwrap_or_else(|_| "SCRUBBED".into());
    let adm = std::env::var("A2A_ORACLE_ADMIN_TOKEN").unwrap_or_else(|_| "SCRUBBED".into());
    let custom_pass = std::env::var("CUSTOM_NODE_PASS_VAR").unwrap_or_else(|_| "SCRUBBED".into());
    let byos = std::env::var("OPENAI_API_KEY").unwrap_or_else(|_| "MISSING".into());
    println!(
        "agent={stem}|cwd={}|file={file_content}|a2a_pass={pass}|a2a_adm={adm}|custom_pass={custom_pass}|byos={byos}|args={}",
        cwd.display(),
        args.join(" ")
    );
}
"#,
            )
            .unwrap();
            let status = Command::new("rustc")
                .args(["--edition", "2021", "-O", "-o"])
                .arg(&exe)
                .arg(&src)
                .status()
                .expect("compile windows e2e mock agent");
            assert!(status.success(), "rustc failed compiling windows e2e mock");
            exe
        })
        .clone()
}

#[test]
fn agents_discover_select_and_custom_cli_workflow() {
    let dir = temp_dir("agents-cli");
    let state_dir = dir.join("state");
    let bin_dir = dir.join("bin");
    let workdir = dir.join("docs");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&workdir).unwrap();

    #[cfg(unix)]
    {
        write_mock_script(
            &bin_dir.join("codex"),
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"codex-cli 0.9.0\"; exit 0; fi\n",
        );
        write_mock_script(
            &bin_dir.join("qoder"),
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"qoder 2.1.0\"; exit 0; fi\n",
        );
    }
    #[cfg(windows)]
    {
        let mock = windows_e2e_mock_exe();
        fs::copy(&mock, bin_dir.join("codex.exe")).unwrap();
        fs::copy(&mock, bin_dir.join("qoder.exe")).unwrap();
    }

    let discover_out = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .env("A2A_AGENT_SEARCH_PATH", &bin_dir)
        .arg("--state-dir")
        .arg(&state_dir)
        .args(["agents", "discover", "--json"])
        .output()
        .expect("run agents discover");
    assert!(
        discover_out.status.success(),
        "agents discover failed: {}",
        String::from_utf8_lossy(&discover_out.stderr)
    );
    let discover_text = String::from_utf8_lossy(&discover_out.stdout);
    assert!(!discover_text.contains(TEST_PASSPHRASE));
    let discover_json: Value = serde_json::from_str(&discover_text).unwrap();
    let agents = discover_json["agents"].as_array().unwrap();
    let codex = agents.iter().find(|a| a["id"] == "codex").unwrap();
    assert_eq!(codex["installed"], true);
    assert_eq!(codex["readiness"], "ready");
    #[cfg(unix)]
    assert_eq!(codex["version"], "codex-cli 0.9.0");
    #[cfg(windows)]
    assert_eq!(codex["version"], "codex 1.0.0");

    // Register a custom agent (`qoder`) including `--` option values (`--prompt-flag --prompt`, `--arg --non-interactive`).
    let add_out = Command::new(bin())
        .env("A2A_AGENT_SEARCH_PATH", &bin_dir)
        .arg("--state-dir")
        .arg(&state_dir)
        .args([
            "agents",
            "custom",
            "add",
            "--id",
            "qoder",
            "--command",
            "qoder",
            "--arg",
            "--non-interactive",
            "--prompt-mode",
            "flag",
            "--prompt-flag",
            "--prompt",
            "--version-arg",
            "--version",
            "--description",
            "Qoder CLI",
        ])
        .output()
        .expect("run agents custom add");
    assert!(
        add_out.status.success(),
        "agents custom add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    let add_json: Value = serde_json::from_slice(&add_out.stdout).unwrap();
    assert_eq!(
        add_json["custom_agents"][0]["prompt_mode"]["flag"],
        "--prompt"
    );
    assert_eq!(
        add_json["custom_agents"][0]["args"],
        json!(["--non-interactive"])
    );

    // Reverse nesting (`workdir` containing `state_dir`) must fail closed in `agents select`.
    let nested_reject = Command::new(bin())
        .arg("--state-dir")
        .arg(&state_dir)
        .args([
            "agents",
            "select",
            "codex",
            "--workdir",
            dir.to_str().unwrap(),
        ])
        .output()
        .expect("run reverse nested select");
    assert!(
        !nested_reject.status.success(),
        "agents select --workdir containing state_dir must fail closed"
    );

    let select_out = Command::new(bin())
        .env("A2A_AGENT_SEARCH_PATH", &bin_dir)
        .arg("--state-dir")
        .arg(&state_dir)
        .args([
            "agents",
            "select",
            "codex",
            "qoder",
            "--default",
            "qoder",
            "--workdir",
            workdir.to_str().unwrap(),
        ])
        .output()
        .expect("run agents select");
    assert!(
        select_out.status.success(),
        "agents select failed: {}",
        String::from_utf8_lossy(&select_out.stderr)
    );
    let select_json: Value = serde_json::from_slice(&select_out.stdout).unwrap();
    assert_eq!(select_json["selected_agents"], json!(["codex", "qoder"]));
    assert_eq!(select_json["default_agent"], "qoder");

    let discover_after = Command::new(bin())
        .env("A2A_AGENT_SEARCH_PATH", &bin_dir)
        .arg("--state-dir")
        .arg(&state_dir)
        .args(["agents", "discover", "--json"])
        .output()
        .expect("run agents discover after select");
    assert!(discover_after.status.success());
    let after_json: Value = serde_json::from_slice(&discover_after.stdout).unwrap();
    let qoder = after_json["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "qoder")
        .unwrap();
    assert_eq!(qoder["installed"], true);
    assert_eq!(qoder["selected"], true);
    assert_eq!(qoder["default"], true);

    // Removing custom agent updates selected_agents cleanly.
    let rm_out = Command::new(bin())
        .arg("--state-dir")
        .arg(&state_dir)
        .args(["agents", "custom", "remove", "--id", "qoder"])
        .output()
        .expect("run agents custom remove");
    assert!(rm_out.status.success());
    let rm_json: Value = serde_json::from_slice(&rm_out.stdout).unwrap();
    assert_eq!(rm_json["selected_agents"], json!(["codex"]));
}

#[test]
fn agent_surface_e2e_executes_selected_agent_and_blocks_injection_and_unlisted() {
    let (dir_a, dir_b) = setup_two_orgs("agent-surface");
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);

    let bin_dir = temp_dir("agent-bin");
    let workdir = temp_dir("agent-workdir");
    let surface_root = temp_dir("agent-coexist-surface");
    let marker = workdir.join("injection-marker");
    fs::write(workdir.join("episode1.txt"), "Scene 1: Rooftop rain").unwrap();
    fs::write(surface_root.join("readme.txt"), "surface coexistence ok\n").unwrap();

    #[cfg(unix)]
    {
        write_mock_script(
            &bin_dir.join("codex"),
            "#!/bin/sh\n\
            if [ \"$1\" = \"--version\" ]; then echo \"codex 1.0.0\"; exit 0; fi\n\
            printf 'agent=codex|cwd=%s|file=%s|a2a_pass=%s|a2a_adm=%s|custom_pass=%s|byos=%s|args=%s\\n' \\\n\
              \"$(pwd)\" \"$(cat episode1.txt)\" \"${A2A_KEY_PASSPHRASE:-SCRUBBED}\" \\\n\
              \"${A2A_ORACLE_ADMIN_TOKEN:-SCRUBBED}\" \"${CUSTOM_NODE_PASS_VAR:-SCRUBBED}\" \\\n\
              \"${OPENAI_API_KEY:-MISSING}\" \"$*\"\n",
        );
        write_mock_script(
            &bin_dir.join("gemini"),
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"gemini 1.0\"; exit 0; fi\necho SHOULD_NOT_RUN\n",
        );
        write_mock_script(
            &bin_dir.join("opencode"),
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"opencode 1.0\"; exit 0; fi\nsleep 5\n",
        );
        write_mock_script(
            &bin_dir.join("agy"),
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"agy 1.0\"; exit 0; fi\nhead -c 4096 /dev/zero | tr '\\0' 'Z'\n",
        );
    }
    #[cfg(windows)]
    {
        let mock = windows_e2e_mock_exe();
        fs::copy(&mock, bin_dir.join("codex.exe")).unwrap();
        fs::copy(&mock, bin_dir.join("gemini.exe")).unwrap();
        fs::copy(&mock, bin_dir.join("opencode.exe")).unwrap();
        fs::copy(&mock, bin_dir.join("agy.exe")).unwrap();
    }

    // Manually select `codex`, `opencode`, and `agy` (leaving `gemini` unselected).
    let select_out = Command::new(bin())
        .env("A2A_AGENT_SEARCH_PATH", &bin_dir)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "agents",
            "select",
            "codex",
            "opencode",
            "agy",
            "--default",
            "codex",
            "--workdir",
            workdir.to_str().unwrap(),
        ])
        .output()
        .expect("select agents");
    assert!(
        select_out.status.success(),
        "select failed: {}",
        String::from_utf8_lossy(&select_out.stderr)
    );

    let relay_state = temp_dir("agent-relay-state");
    let mut relay_child = Command::new(bin())
        .arg("--state-dir")
        .arg(&relay_state)
        .args(["relay", "--listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn relay");
    let relay_ready = read_ready_line(&mut relay_child, "relay");
    let _relay_guard = ChildGuard(relay_child);
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    // Pass `--passphrase-env CUSTOM_NODE_PASS_VAR` alongside `A2A_KEY_PASSPHRASE`
    // and `A2A_ORACLE_ADMIN_TOKEN` to verify both `A2A_*` and custom passphrase
    // environment variables are scrubbed before spawning the local agent.
    let mut serve_child = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .env("CUSTOM_NODE_PASS_VAR", TEST_PASSPHRASE)
        .env("A2A_ORACLE_ADMIN_TOKEN", "oracle-secret-admin")
        .env("OPENAI_API_KEY", "byos-subscription-token")
        .env("A2A_AGENT_SEARCH_PATH", &bin_dir)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--passphrase-env",
            "CUSTOM_NODE_PASS_VAR",
            "--relay",
            &ws_url,
            "--revocation-oracle",
            oracle.url(),
            "--surface-root",
            surface_root.to_str().unwrap(),
            "--agent",
            "selected",
            "--agent-timeout-ms",
            "250",
            "--agent-max-output-bytes",
            "1024",
            "--allow-insecure-loopback",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agent serve");
    let serve_ready = read_ready_line(&mut serve_child, "serve");
    let _serve_guard = ChildGuard(serve_child);
    assert_eq!(serve_ready["status"], "connected");

    let call = |params: &str| -> std::process::Output {
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_a)
            .args([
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
                params,
            ])
            .output()
            .expect("run call")
    };

    // 1. Coexisting `--surface-root` still works alongside `--agent`.
    let surface_out = call(r#"{"op":"read","path":"readme.txt"}"#);
    assert!(surface_out.status.success());
    let surface_json: Value = serde_json::from_slice(&surface_out.stdout).unwrap();
    assert_eq!(
        surface_json["result"]["data"]["content"],
        "surface coexistence ok\n"
    );

    // 2. Normal `op: "ask"` executes selected agent inside `--agent-workdir` and returns signed receipt.
    let ask_params = json!({
        "op": "ask",
        "agent": "codex",
        "prompt": format!("summarize episode1 $(touch {}) ; id", marker.display()),
    })
    .to_string();
    let ask_out = call(&ask_params);
    assert!(
        ask_out.status.success(),
        "agent ask failed: {}",
        String::from_utf8_lossy(&ask_out.stderr)
    );
    let ask_text = String::from_utf8_lossy(&ask_out.stdout);
    assert!(!ask_text.contains(TEST_PASSPHRASE));
    assert!(!ask_text.contains("oracle-secret-admin"));
    let ask_json: Value = serde_json::from_str(&ask_text).unwrap();
    assert_eq!(ask_json["receipt"]["task_state"], "succeeded");
    assert_eq!(ask_json["result"]["data"]["operation"], "ask");
    assert_eq!(ask_json["result"]["data"]["agent"], "codex");
    assert_eq!(
        ask_json["result"]["data"]["sandbox"]["a2a_env_scrubbed"],
        true
    );
    let answer = ask_json["result"]["data"]["answer"].as_str().unwrap();
    assert!(answer.contains("file=Scene 1: Rooftop rain"));
    assert!(answer.contains("a2a_pass=SCRUBBED"));
    assert!(answer.contains("a2a_adm=SCRUBBED"));
    assert!(answer.contains("custom_pass=SCRUBBED"));
    assert!(answer.contains("byos=byos-subscription-token"));
    assert!(
        !marker.exists(),
        "shell metacharacters in prompt must not execute"
    );

    // 3. Reject unselected agent, parameter injection, timeout, and output overflow.
    for bad_params in [
        r#"{"op":"ask","agent":"gemini","prompt":"hi"}"#.to_string(),
        r#"{"op":"ask","agent":"codex","prompt":"hi","workdir":"/etc"}"#.to_string(),
        r#"{"op":"ask","agent":"codex","prompt":"hi","executable":"/bin/sh"}"#.to_string(),
        r#"{"op":"ask","agent":"codex","prompt":"hi","args":["-c","id"]}"#.to_string(),
        r#"{"op":"ask","agent":"codex","prompt":"   "}"#.to_string(),
    ] {
        let out = call(&bad_params);
        assert!(
            !out.status.success(),
            "expected PolicyDenied for {bad_params}"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("PolicyDenied"),
            "unexpected error for {bad_params}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let timeout_out = call(r#"{"op":"ask","agent":"opencode","prompt":"hang"}"#);
    assert!(!timeout_out.status.success());
    assert!(String::from_utf8_lossy(&timeout_out.stderr).contains("EnvDeadlineExceeded"));

    let overflow_out = call(r#"{"op":"ask","agent":"agy","prompt":"flood"}"#);
    assert!(!overflow_out.status.success());
    assert!(String::from_utf8_lossy(&overflow_out.stderr).contains("EnvPayloadTooLarge"));

    // 4. Bidirectional audit verification on provider (`dir_b`) and caller (`dir_a`).
    let audit_a = run_ok(&dir_a, &["audit", "--verify"]);
    let audit_b = run_ok(&dir_b, &["audit", "--verify"]);
    assert_eq!(audit_a["verified"], true);
    assert_eq!(audit_b["verified"], true);
    assert!(audit_b["events"].as_u64().unwrap() >= 2);
}

#[test]
fn serve_with_local_oracle_starts_and_authorizes_single_command() {
    let (dir_a, dir_b) = setup_two_orgs("with-local-oracle");
    let surface_root = temp_dir("local-oracle-surface");
    fs::write(surface_root.join("hello.txt"), "single-window ok\n").unwrap();

    // Separate oracle only for caller org `org-a`; provider `org-b` uses `--with-local-oracle`.
    let oracle_a = TestOracle::new(&[("org-a", &dir_a)]);

    let relay_state = temp_dir("local-oracle-relay-state");
    let mut relay_child = Command::new(bin())
        .arg("--state-dir")
        .arg(&relay_state)
        .args(["relay", "--listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn relay");
    let relay_ready = read_ready_line(&mut relay_child, "relay");
    let _relay_guard = ChildGuard(relay_child);
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    let mut serve = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            &ws_url,
            "--with-local-oracle",
            "--revocation-oracle",
            &format!("org-a={}", oracle_a.url()),
            "--surface-root",
            surface_root.to_str().unwrap(),
            "--allow-insecure-loopback",
            "--once",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve --with-local-oracle");
    let serve_ready = read_ready_line(&mut serve, "serve-with-local-oracle");
    assert_eq!(serve_ready["status"], "connected");
    let local_oracle_url = serve_ready["local_oracle_url"]
        .as_str()
        .expect("local_oracle_url should be advertised");
    assert!(local_oracle_url.starts_with("http://127.0.0.1:"));

    let out = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_a)
        .args([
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
            r#"{"op":"read","path":"hello.txt"}"#,
        ])
        .output()
        .expect("run call");
    assert!(
        out.status.success(),
        "call via --with-local-oracle failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(out_json["result"]["data"]["content"], "single-window ok\n");
    assert!(serve.wait().unwrap().success());
}

#[test]
fn serve_surface_worker_discovery_fails_closed_and_supports_overrides() {
    let (dir_a, dir_b) = setup_two_orgs("worker-override");
    let surface_root = temp_dir("worker-override-surface");
    fs::write(surface_root.join("hello.txt"), "override worker ok\n").unwrap();
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);

    // 1. Removed `a2a-node surface-worker` subcommand fails closed.
    let legacy_subcmd = Command::new(bin())
        .args([
            "surface-worker",
            "--surface-root",
            surface_root.to_str().unwrap(),
            "--max-output-bytes",
            "4096",
        ])
        .output()
        .expect("run legacy surface-worker subcommand");
    assert!(!legacy_subcmd.status.success());

    // 2. Missing explicit `--surface-worker` fails closed.
    let missing_worker = surface_root.join("does-not-exist-worker");
    let missing_out = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            "ws://127.0.0.1:9999",
            "--revocation-oracle",
            oracle.url(),
            "--surface-root",
            surface_root.to_str().unwrap(),
            "--surface-worker",
            missing_worker.to_str().unwrap(),
            "--allow-insecure-loopback",
            "--once",
        ])
        .output()
        .expect("run serve with missing worker");
    assert!(!missing_out.status.success());
    let missing_err = String::from_utf8_lossy(&missing_out.stderr);
    assert!(
        missing_err.contains("a2a-surface-worker"),
        "expected missing worker error, got: {missing_err}"
    );

    // 3. Self-fallback to `a2a-node` executable itself is explicitly refused.
    let self_fallback = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            "ws://127.0.0.1:9999",
            "--revocation-oracle",
            oracle.url(),
            "--surface-root",
            surface_root.to_str().unwrap(),
            "--surface-worker",
            bin(),
            "--allow-insecure-loopback",
            "--once",
        ])
        .output()
        .expect("run serve with self worker");
    assert!(!self_fallback.status.success());
    let self_err = String::from_utf8_lossy(&self_fallback.stderr);
    assert!(
        self_err.contains("refusing to use a2a-node"),
        "expected self-fallback rejection, got: {self_err}"
    );

    // 4. `A2A_SURFACE_WORKER_BIN` override executes requests via standalone worker.
    let worker_bin = Path::new(bin()).with_file_name(a2a_runtime::SURFACE_WORKER_BIN_NAME);
    assert!(
        worker_bin.is_file(),
        "expected standalone worker binary at {}",
        worker_bin.display()
    );
    let relay_state = temp_dir("worker-override-relay-state");
    let mut relay_child = Command::new(bin())
        .arg("--state-dir")
        .arg(&relay_state)
        .args(["relay", "--listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn relay");
    let relay_ready = read_ready_line(&mut relay_child, "relay");
    let _relay_guard = ChildGuard(relay_child);
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    let serve = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .env(
            a2a_runtime::DEFAULT_SURFACE_WORKER_BIN_ENV,
            worker_bin.as_os_str(),
        )
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            &ws_url,
            "--revocation-oracle",
            oracle.url(),
            "--surface-root",
            surface_root.to_str().unwrap(),
            "--allow-insecure-loopback",
            "--once",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve with A2A_SURFACE_WORKER_BIN");
    let mut serve_guard = ChildGuard(serve);
    let serve_ready = read_ready_line(&mut serve_guard.0, "serve-worker-override");
    assert_eq!(serve_ready["status"], "connected");

    let call_out = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_a)
        .args([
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
            r#"{"op":"read","path":"hello.txt"}"#,
        ])
        .output()
        .expect("run call");
    assert!(
        call_out.status.success(),
        "call failed: {}",
        String::from_utf8_lossy(&call_out.stderr)
    );
    let call_json: Value = serde_json::from_slice(&call_out.stdout).unwrap();
    assert_eq!(
        call_json["result"]["data"]["content"],
        "override worker ok\n"
    );
    assert_eq!(call_json["result"]["data"]["sandbox"]["env_cleared"], true);
    assert_eq!(call_json["result"]["data"]["sandbox"]["env_vars_seen"], 0);
    #[cfg(target_os = "linux")]
    assert_eq!(
        call_json["result"]["data"]["sandbox"]["rlimits"]["landlock"],
        "reserved"
    );
    assert!(serve_guard.0.wait().unwrap().success());

    // 5. Missing `--surface-worker` without `--surface-root` still fails closed.
    let missing_without_root = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            &ws_url,
            "--revocation-oracle",
            oracle.url(),
            "--surface-worker",
            missing_worker.to_str().unwrap(),
            "--allow-insecure-loopback",
            "--once",
        ])
        .output()
        .expect("run serve with missing worker and no surface-root");
    assert!(!missing_without_root.status.success());

    // 6. Valid `--surface-worker` without `--surface-root` starts cleanly so
    // desktop sidecar mode can mount folders later via the Control API.
    let valid_without_root = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            &ws_url,
            "--revocation-oracle",
            oracle.url(),
            "--surface-worker",
            worker_bin.to_str().unwrap(),
            "--allow-insecure-loopback",
            "--once",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve with valid worker and no surface-root");
    let mut valid_guard = ChildGuard(valid_without_root);
    let ready_no_root = read_ready_line(&mut valid_guard.0, "serve-worker-no-root");
    assert_eq!(ready_no_root["status"], "connected");
    let _ = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_a)
        .args([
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
            r#"{"entry_id":"e1"}"#,
        ])
        .output()
        .expect("complete single --once cycle");
    assert!(valid_guard.0.wait().unwrap().success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_aead_hotpath_reuses_pool_and_audits_across_concurrent_requests() {
    let now = "2026-12-25T09:00:00Z";
    let (dir_a, dir_b, _peer_a, _peer_b) = init_import_pair("session-hotpath-reuse", now);
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);

    let bound = bind_blind_relay("127.0.0.1:0").await.unwrap();
    let ws_url = format!("ws://{}", bound.local_addr());
    let relay_task = tokio::spawn(async move {
        let _ = bound.run().await;
    });

    let provider = Arc::new(load_node(&dir_b, oracle.url()));
    let transport = OutboundRelayTransport::new(
        &ws_url,
        provider.org_id(),
        provider.relay_key_id(),
        provider.relay_signing_key(),
        ClientConfig {
            allow_insecure_loopback: true,
        },
    );
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let server_handle = {
        let provider = Arc::clone(&provider);
        tokio::spawn(async move {
            let handler: a2a_transport::ProviderRequestHandler = Arc::new(move |wire| {
                let provider = Arc::clone(&provider);
                Box::pin(async move { provider.handle_wire(&wire, now).await })
            });
            let _ = transport
                .serve(
                    None,
                    Box::new(move || {
                        let _ = ready_tx.send(());
                    }),
                    handler,
                )
                .await;
        })
    };
    ready_rx.await.unwrap();

    let node_client = Arc::new(NodeClient::load(&dir_a).unwrap());
    let persistent = Arc::new(
        PersistentSessionClient::new(
            node_client,
            &ws_url,
            ClientConfig {
                allow_insecure_loopback: true,
            },
            4,
        )
        .unwrap(),
    );

    // Warm sequential calls reuse the same session & pooled connection.
    for index in 0..4 {
        let summary = persistent
            .call(
                Some("org-b"),
                "cap-org-b-harness-b",
                "resource.read",
                "a2a://org-b.local",
                &format!(r#"{{"seq":{index}}}"#),
                now,
            )
            .await
            .unwrap();
        assert_eq!(summary.peer_org_id, "org-b");
        assert_eq!(
            summary.call.receipt.task_state,
            a2a_protocol::TaskState::Succeeded
        );
        assert_eq!(summary.call.result["parameters"]["seq"], json!(index));
    }
    assert_eq!(provider.session_count(), 1);
    assert_eq!(persistent.session_client().idle_session_count("org-b"), 1);

    // Concurrent calls reuse / scale pooled sessions without audit chain races.
    let mut handles = Vec::new();
    for idx in 0..8 {
        let persistent = Arc::clone(&persistent);
        handles.push(tokio::spawn(async move {
            let summary = persistent
                .call(
                    Some("org-b"),
                    "cap-org-b-harness-b",
                    "resource.read",
                    "a2a://org-b.local",
                    &format!(r#"{{"concurrent":{idx}}}"#),
                    now,
                )
                .await
                .unwrap();
            assert_eq!(summary.peer_org_id, "org-b");
            assert_eq!(summary.call.result["parameters"]["concurrent"], json!(idx));
        }));
    }
    for handle in handles {
        handle.await.unwrap();
    }

    let (caller_audit, _) = audit(&dir_a, true).unwrap();
    assert!(caller_audit.verified);
    assert_eq!(caller_audit.events, 12);
    let (provider_audit, _) = audit(&dir_b, true).unwrap();
    assert!(provider_audit.verified);
    assert_eq!(provider_audit.events, 24);

    server_handle.abort();
    relay_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_aead_reconnects_and_flushes_encrypted_outbox_idempotently() {
    let now = "2026-12-25T09:05:00Z";
    let (dir_a, dir_b, _peer_a, _peer_b) = init_import_pair("session-outbox-resume", now);
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);

    let bound = bind_blind_relay("127.0.0.1:0").await.unwrap();
    let relay_addr = bound.local_addr();
    let ws_url = format!("ws://{relay_addr}");
    let relay_task = tokio::spawn(async move {
        let _ = bound.run().await;
    });

    // 1. Start provider #1, warm up session, then kill provider #1 to simulate
    //    crash/disconnect before a new request arrives.
    let provider1 = Arc::new(load_node(&dir_b, oracle.url()));
    let org_b_key = provider1.relay_signing_key();
    let (ready1_tx, ready1_rx) = tokio::sync::oneshot::channel();
    let mut ready1_tx = Some(ready1_tx);
    let serve1 = tokio::spawn({
        let ws_url = ws_url.clone();
        let org_b_key = org_b_key.clone();
        let provider1 = Arc::clone(&provider1);
        async move {
            let _ = serve_outbound_relay(
                &ws_url,
                RelayRegistration {
                    org_id: "org-b",
                    key_id: "org-b-root",
                    signing_key: &org_b_key,
                },
                ClientConfig {
                    allow_insecure_loopback: true,
                },
                None,
                move || {
                    if let Some(tx) = ready1_tx.take() {
                        let _ = tx.send(());
                    }
                },
                move |wire| {
                    let provider1 = Arc::clone(&provider1);
                    async move { provider1.handle_wire(&wire, now).await }
                },
            )
            .await;
        }
    });
    ready1_rx.await.unwrap();

    let node_client = Arc::new(NodeClient::load(&dir_a).unwrap());
    let persistent = PersistentSessionClient::new(
        Arc::clone(&node_client),
        &ws_url,
        ClientConfig {
            allow_insecure_loopback: true,
        },
        2,
    )
    .unwrap();

    // Establish initial session.
    let first = persistent
        .call(
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            r#"{"step":"warmup"}"#,
            now,
        )
        .await
        .unwrap();
    assert_eq!(first.peer_org_id, "org-b");
    assert_eq!(first.call.result["parameters"]["step"], "warmup");
    assert_eq!(persistent.session_client().idle_session_count("org-b"), 1);

    // Drop provider #1 while caller enqueues an offline/pending request into EncryptedOutbox.
    serve1.abort();
    let _ = serve1.await;
    drop(provider1);

    let prepared = node_client
        .prepare_session_call(
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            r#"{"secret":"outbox-encrypted-resume"}"#,
            now,
        )
        .unwrap();
    let mut outbox = EncryptedOutbox::new();
    outbox
        .enqueue_raw(&prepared.message_id, &prepared.plaintext_wire)
        .unwrap();
    let stored_json = serde_json::to_string(outbox.stored()).unwrap();
    assert!(!stored_json.contains("outbox-encrypted-resume"));

    // Flush while provider is offline: must fail and keep entry encrypted in outbox.
    let err = persistent
        .flush_prepared_outbox(&mut outbox, std::slice::from_ref(&prepared), now)
        .await
        .unwrap_err();
    assert!(
        !outbox.is_empty(),
        "failed flush must preserve outbox: {err}"
    );

    // 2. Restart provider #2 (fresh in-memory SessionTable, shared DeliveryCache WAL on disk).
    let provider2 = Arc::new(load_node(&dir_b, oracle.url()));
    let (ready2_tx, ready2_rx) = tokio::sync::oneshot::channel();
    let mut ready2_tx = Some(ready2_tx);
    let serve2 = tokio::spawn({
        let ws_url = ws_url.clone();
        let provider2 = Arc::clone(&provider2);
        async move {
            let _ = serve_outbound_relay(
                &ws_url,
                RelayRegistration {
                    org_id: "org-b",
                    key_id: "org-b-root",
                    signing_key: &org_b_key,
                },
                ClientConfig {
                    allow_insecure_loopback: true,
                },
                None,
                move || {
                    if let Some(tx) = ready2_tx.take() {
                        let _ = tx.send(());
                    }
                },
                move |wire| {
                    let provider2 = Arc::clone(&provider2);
                    async move { provider2.handle_wire(&wire, now).await }
                },
            )
            .await;
        }
    });
    ready2_rx.await.unwrap();

    // Flush succeeds by re-handshaking a fresh session and acknowledging outbox.
    let summaries = persistent
        .flush_prepared_outbox(&mut outbox, std::slice::from_ref(&prepared), now)
        .await
        .unwrap();
    assert!(outbox.is_empty());
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].peer_org_id, "org-b");
    assert_eq!(
        summaries[0].call.result["parameters"]["secret"],
        "outbox-encrypted-resume"
    );

    // 3. Re-sending the exact same PreparedSessionCall (idempotent retry across
    //    another session) hits provider DeliveryCache without adding duplicate audit events.
    persistent.session_client().clear_sessions();
    let peer_b = node_client.peer_for_org("org-b").unwrap();
    let cached_reply = persistent
        .session_client()
        .send_session(&peer_b, &prepared.plaintext_wire)
        .await
        .unwrap();
    let cached_summary = node_client
        .complete_session_call(&prepared, &cached_reply, now)
        .unwrap();
    assert_eq!(cached_summary.task_id, summaries[0].call.task_id);
    let (provider_audit, _) = audit(&dir_b, true).unwrap();
    assert_eq!(
        provider_audit.events, 4,
        "warmup (2) + outbox (2); idempotent retry must not add extra provider audit events"
    );

    serve2.abort();
    relay_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_aead_red_team_rejects_wrong_pin_mitm_replay_poisoning_and_downgrade() {
    let now = "2026-12-25T09:10:00Z";
    let (dir_a, dir_b, _peer_a, _peer_b) = init_import_pair("session-red-team", now);
    let (dir_c, _dir_d, _peer_c, _peer_d) = init_import_pair("session-red-team-other", now);
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);

    let provider = Arc::new(load_node(&dir_b, oracle.url()));
    let node_a = NodeClient::load(&dir_a).unwrap();
    let attacker_key = load_stored_keys(&dir_c).unwrap().org_key();

    // Direct RelayClient adapter over `NodeServer::handle_wire` for deterministic red-team framing.
    struct DirectNodeTransport(Arc<NodeServer>, &'static str);
    #[async_trait::async_trait]
    impl RelayClient for DirectNodeTransport {
        async fn send_frame(
            &self,
            _recipient_org_id: &str,
            frame: Vec<u8>,
        ) -> std::io::Result<Vec<u8>> {
            Ok(self.0.handle_wire(&frame, self.1).await)
        }
    }
    let direct: Arc<dyn RelayClient> = Arc::new(DirectNodeTransport(Arc::clone(&provider), now));

    // 1. Wrong caller signature (claiming org-a signed with attacker_key) rejected by NodeServer.
    let rogue_client =
        SessionRelayClient::new(Arc::clone(&direct), "org-a", attacker_key.clone(), 2);
    let real_peer_b = node_a.peer_for_org("org-b").unwrap();
    let err = rogue_client
        .send_session(&real_peer_b, b"{}")
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(provider.session_count(), 0);

    // 2. Wrong pinned peer key / MITM handshake rejection (client side).
    let client_a =
        SessionRelayClient::new(Arc::clone(&direct), "org-a", node_a.org_signing_key(), 2);
    let wrong_pin = SessionPeer {
        org_id: "org-b".into(),
        verifying_key: attacker_key.verifying_key(),
    };
    let err = client_a.send_session(&wrong_pin, b"{}").await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(client_a.idle_session_count("org-b"), 0);

    // 3. Server-side anti-downgrade: sending an unsigned SessionCallRequest JSON
    //    directly outside A2SR is rejected fail-closed.
    let prepared = node_a
        .prepare_session_call(
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            r#"{"probe":"downgrade"}"#,
            now,
        )
        .unwrap();
    let downgrade_resp = provider.handle_wire(&prepared.plaintext_wire, now).await;
    let downgrade_json: Value = serde_json::from_slice(&downgrade_resp).unwrap();
    assert!(
        downgrade_json.get("error").is_some(),
        "raw SessionCallRequest outside A2SR must fail closed: {downgrade_json}"
    );

    // 4. Unauthenticated forged A2SR frames (counter=u64::MAX and counter=0) must
    //    NOT poison the session replay window; subsequent genuine frames succeed,
    //    and replaying a genuine A2SR frame is rejected with EnvReplayDetected.
    let initiator = a2a_transport::SessionInitiator::new("org-a");
    let init_hello = initiator.hello(&node_a.org_signing_key()).unwrap();
    let hs_req = a2a_transport::encode_session_handshake_request(&init_hello).unwrap();
    let hs_resp = provider.handle_wire(&hs_req, now).await;
    let decoded = a2a_transport::decode_session_handshake_response(&hs_resp).unwrap();
    let sid = decoded.session_id;
    let mut cipher = initiator
        .establish(&decoded.hello, &real_peer_b.verifying_key, "org-b")
        .unwrap();
    assert_eq!(
        cipher
            .open(a2a_transport::SESSION_CONFIRM_AAD, decoded.confirm_frame)
            .unwrap()
            .as_slice(),
        sid
    );
    let aad = a2a_transport::session_record_aad(&sid, "org-a", "org-b");

    // Inject forged counter = u64::MAX and counter = 0 garbage frames.
    let mut forged_max = u64::MAX.to_be_bytes().to_vec();
    forged_max.extend_from_slice(&[0xaa; 32]);
    let forged_max_resp = provider
        .handle_wire(&encode_session_record(&sid, &forged_max), now)
        .await;
    assert_eq!(
        a2a_transport::decode_session_error(&forged_max_resp)
            .unwrap()
            .0,
        "EnvPayloadInvalid"
    );

    let mut forged_zero = 0u64.to_be_bytes().to_vec();
    forged_zero.extend_from_slice(&[0xbb; 32]);
    let forged_zero_resp = provider
        .handle_wire(&encode_session_record(&sid, &forged_zero), now)
        .await;
    assert_eq!(
        a2a_transport::decode_session_error(&forged_zero_resp)
            .unwrap()
            .0,
        "EnvPayloadInvalid"
    );

    // Genuine counter=0 call still succeeds (replay window was NOT poisoned).
    let sealed_req = cipher.seal(&aad, &prepared.plaintext_wire).unwrap();
    let framed_req = encode_session_record(&sid, &sealed_req);
    let genuine_resp = provider.handle_wire(&framed_req, now).await;
    let (resp_sid, resp_sealed) = a2a_transport::decode_session_record(&genuine_resp).unwrap();
    assert_eq!(resp_sid, sid);
    let opened = cipher.open(&aad, resp_sealed).unwrap();
    let summary = node_a
        .complete_session_call(&prepared, &opened, now)
        .unwrap();
    assert_eq!(summary.result["parameters"]["probe"], "downgrade");

    // Replaying the genuine counter=0 A2SR frame must be rejected with EnvReplayDetected.
    let replay_resp = provider.handle_wire(&framed_req, now).await;
    assert_eq!(
        a2a_transport::decode_session_error(&replay_resp).unwrap().0,
        "EnvReplayDetected"
    );

    // 5. Cross-org sender spoofing inside an authenticated org-a session is rejected.
    let mut spoofed_json: Value = serde_json::from_slice(&prepared.plaintext_wire).unwrap();
    spoofed_json["envelope"]["sender"]["org_id"] = json!("org-spoofed");
    let spoofed_sealed = cipher
        .seal(&aad, &serde_json::to_vec(&spoofed_json).unwrap())
        .unwrap();
    let spoofed_resp = provider
        .handle_wire(&encode_session_record(&sid, &spoofed_sealed), now)
        .await;
    let (_, spoofed_sealed_reply) = a2a_transport::decode_session_record(&spoofed_resp).unwrap();
    let spoofed_plain = cipher.open(&aad, spoofed_sealed_reply).unwrap();
    let spoofed_err = node_a
        .complete_session_call(&prepared, &spoofed_plain, now)
        .unwrap_err();
    assert!(
        spoofed_err.to_string().contains("IdOwnershipChainInvalid"),
        "expected IdOwnershipChainInvalid, got: {spoofed_err}"
    );
}

#[test]
fn persistent_client_proxy_and_cli_session_e2e_with_legacy_hpke_compat() {
    let (dir_a, dir_b) = setup_two_orgs("client-proxy-e2e");
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);
    let relay_state = temp_dir("client-proxy-relay-state");

    let mut relay_guard = ChildGuard(
        Command::new(bin())
            .arg("--state-dir")
            .arg(&relay_state)
            .args(["relay", "--listen", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn relay"),
    );
    let relay_ready = read_ready_line(&mut relay_guard.0, "relay");
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    let mut serve_guard = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_b)
            .args([
                "serve",
                "--relay",
                &ws_url,
                "--revocation-oracle",
                oracle.url(),
                "--allow-insecure-loopback",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve"),
    );
    let serve_ready = read_ready_line(&mut serve_guard.0, "serve");
    assert_eq!(serve_ready["status"], "connected");

    let mut client_guard = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_a)
            .args([
                "client",
                "--relay",
                &ws_url,
                "--listen",
                "127.0.0.1:0",
                "--pool-size",
                "2",
                "--allow-insecure-loopback",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn client proxy"),
    );
    let client_ready = read_ready_line(&mut client_guard.0, "client");
    assert_eq!(client_ready["status"], "listening");
    assert_eq!(client_ready["session_mode"], "a2a-session-aead-v1");
    let proxy_url = client_ready["url"].as_str().unwrap().to_string();
    assert!(dir_a.join("client-proxy.json").exists());

    // Unauthenticated direct HTTP request to the local proxy must be rejected (401).
    let hp = proxy_url
        .strip_prefix("http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    let mut unauth = std::net::TcpStream::connect(hp).unwrap();
    unauth
        .write_all(b"POST /call HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
        .unwrap();
    let mut unauth_resp = String::new();
    unauth.read_to_string(&mut unauth_resp).unwrap();
    assert!(unauth_resp.starts_with("HTTP/1.1 401"), "{unauth_resp}");

    // Cross-origin request carrying an Origin header must be rejected explicitly (403).
    let proxy_info: Value =
        serde_json::from_str(&fs::read_to_string(dir_a.join("client-proxy.json")).unwrap())
            .unwrap();
    let token = proxy_info["token"].as_str().unwrap();
    let mut cors = std::net::TcpStream::connect(hp).unwrap();
    write!(
        cors,
        "POST /call HTTP/1.1\r\nHost: {hp}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    )
    .unwrap();
    let mut cors_resp = String::new();
    cors.read_to_string(&mut cors_resp).unwrap();
    assert!(cors_resp.starts_with("HTTP/1.1 403"), "{cors_resp}");

    // CLI flag mutual exclusion / missing --relay checks (exit code 2).
    let missing_relay = run(
        &dir_a,
        &[
            "call",
            "--session",
            "--capability",
            "cap-org-b-harness-b",
            "--resource",
            "a2a://org-b.local",
        ],
    );
    assert_eq!(missing_relay.status.code(), Some(2));
    let mixed_proxy_session = run(
        &dir_a,
        &[
            "call",
            "--proxy",
            "--session",
            "--capability",
            "cap-org-b-harness-b",
            "--resource",
            "a2a://org-b.local",
        ],
    );
    assert_eq!(mixed_proxy_session.status.code(), Some(2));

    // 1. Multiple calls via `a2a-node call --proxy` (no repeated scrypt).
    for idx in 0..3 {
        let out = run_ok(
            &dir_a,
            &[
                "call",
                "--proxy",
                "--capability",
                "cap-org-b-harness-b",
                "--operation",
                "resource.read",
                "--resource",
                "a2a://org-b.local",
                "--params",
                &format!(r#"{{"proxy_seq":{idx}}}"#),
            ],
        );
        assert_eq!(out["session_mode"], "a2a-session-aead-v1");
        assert_eq!(out["peer_org_id"], "org-b");
        assert_eq!(out["receipt"]["task_state"], "succeeded");
        assert_eq!(out["result"]["parameters"]["proxy_seq"], json!(idx));
    }

    // 2. Persistent `a2a-node client --stdio` mode also emits the remote `peer_org_id`.
    let mut stdio_guard = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_a)
            .args([
                "client",
                "--relay",
                &ws_url,
                "--stdio",
                "--allow-insecure-loopback",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn stdio client"),
    );
    let stdio_ready = read_ready_line(&mut stdio_guard.0, "client-stdio");
    assert_eq!(stdio_ready["status"], "ready");
    assert_eq!(stdio_ready["mode"], "stdio");
    {
        let mut stdin = stdio_guard.0.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"capability":"cap-org-b-harness-b","operation":"resource.read","resource":"a2a://org-b.local","params":{{"stdio_seq":1}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
    }
    let stdio_reply = read_ready_line(&mut stdio_guard.0, "client-stdio-reply");
    assert_eq!(stdio_reply["ok"], true);
    assert_eq!(stdio_reply["peer_org_id"], "org-b");
    assert_eq!(stdio_reply["result"]["parameters"]["stdio_seq"], 1);
    assert!(stdio_guard.0.wait().unwrap().success());

    // 3. One-shot CLI `--session` mode.
    let session_out = run_ok(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--session",
            "--allow-insecure-loopback",
            "--capability",
            "cap-org-b-harness-b",
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-b.local",
            "--params",
            r#"{"cli_session":true}"#,
        ],
    );
    assert_eq!(session_out["session_mode"], "a2a-session-aead-v1");
    assert_eq!(session_out["peer_org_id"], "org-b");
    assert_eq!(session_out["result"]["parameters"]["cli_session"], true);

    // 4. Legacy single-packet HPKE CLI call against the SAME live `serve` instance.
    let hpke_out = run_ok(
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
            r#"{"legacy_hpke":true}"#,
        ],
    );
    assert_eq!(hpke_out["peer_org_id"], "org-b");
    assert_eq!(hpke_out["receipt"]["task_state"], "succeeded");
    assert_eq!(hpke_out["result"]["parameters"]["legacy_hpke"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_session_invalidates_stale_session_after_peer_key_rotation() {
    let now = "2026-12-25T09:15:00Z";
    let (dir_a, dir_b, _peer_a, peer_b) = init_import_pair("session-key-rotation", now);
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);
    let provider = Arc::new(load_node(&dir_b, oracle.url()));
    let node_a = NodeClient::load(&dir_a).unwrap();

    // Establish an authenticated session for org-a.
    let initiator = a2a_transport::SessionInitiator::new("org-a");
    let init_hello = initiator.hello(&node_a.org_signing_key()).unwrap();
    let hs_req = a2a_transport::encode_session_handshake_request(&init_hello).unwrap();
    let hs_resp = provider.handle_wire(&hs_req, now).await;
    let decoded = a2a_transport::decode_session_handshake_response(&hs_resp).unwrap();
    let sid = decoded.session_id;
    let mut cipher = initiator
        .establish(
            &decoded.hello,
            &peer_b
                .org_public_key
                .parse::<String>()
                .map(|_| node_a.peer_for_org("org-b").unwrap().verifying_key)
                .unwrap(),
            "org-b",
        )
        .unwrap();
    assert_eq!(provider.session_count(), 1);

    // Simulate peer org-a rotating its pinned org key on disk on provider side.
    let rotated_signing = SigningKey::from_bytes(&[77u8; 32]);
    let mut peer_a_bundle = export_peer(&dir_a, now).unwrap();
    let old_key_id = peer_a_bundle.org_key_id.clone();
    let new_key_id = "org-a-root-2".to_string();
    let mut rotation = KeyRotation {
        record_type: "KeyRotation".into(),
        harness_id: peer_a_bundle.harness_id.clone(),
        old_key_id: old_key_id.clone(),
        new_key: public_key_bytes(&new_key_id, rotated_signing.verifying_key().to_bytes()),
        new_epoch: peer_a_bundle.harness.key_epoch + 1,
        valid_from: "2026-12-25T09:16:00Z".into(),
        reason: RotationReason::Routine,
        old_key_signature: None,
        new_key_signature: empty_signature_for_test(&new_key_id),
        recovery_attestations: vec![],
    };
    rotation.old_key_signature = Some(sign_excluding(
        &rotation,
        &[
            "old_key_signature",
            "new_key_signature",
            "recovery_attestations",
        ],
        &node_a.org_signing_key(),
        &old_key_id,
    ));
    rotation.new_key_signature = sign_excluding(
        &rotation,
        &[
            "old_key_signature",
            "new_key_signature",
            "recovery_attestations",
        ],
        &rotated_signing,
        &new_key_id,
    );

    peer_a_bundle.org_key_id = new_key_id;
    peer_a_bundle.org_public_key = rotated_signing
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    peer_a_bundle.principal.org_attestation = Signature {
        key_id: peer_a_bundle.org_key_id.clone(),
        algorithm: "Ed25519".into(),
        value: String::new(),
    };
    let mut p_val = serde_json::to_value(&peer_a_bundle.principal).unwrap();
    p_val.as_object_mut().unwrap().remove("org_attestation");
    peer_a_bundle.principal.org_attestation = signature_value(
        &peer_a_bundle.org_key_id,
        sign_jcs(&rotated_signing, &p_val).unwrap(),
    );
    peer_a_bundle.harness.key_epoch += 1;
    peer_a_bundle.harness.valid_from = "2026-12-25T09:16:00Z".into();
    peer_a_bundle.harness.signing_keys = vec![public_key_bytes(
        &peer_a_bundle.org_key_id,
        rotated_signing.verifying_key().to_bytes(),
    )];
    let mut harness_value = serde_json::to_value(&peer_a_bundle.harness).unwrap();
    harness_value
        .as_object_mut()
        .unwrap()
        .remove("owner_attestation");
    harness_value
        .as_object_mut()
        .unwrap()
        .remove("record_signature");
    peer_a_bundle.harness.owner_attestation.statement_hash = sha256_jcs(&harness_value).unwrap();
    let human_key_a = load_keys(&dir_a).human_key();
    peer_a_bundle.harness.owner_attestation.signature = sign_excluding(
        &peer_a_bundle.harness.owner_attestation,
        &["signature"],
        &human_key_a,
        &peer_a_bundle.human_key_id,
    );
    for card in &mut peer_a_bundle.cards {
        card.card_signature = Signature {
            key_id: peer_a_bundle.org_key_id.clone(),
            algorithm: "Ed25519".into(),
            value: String::new(),
        };
        let mut c_val = serde_json::to_value(&*card).unwrap();
        c_val.as_object_mut().unwrap().remove("card_signature");
        card.card_signature = signature_value(
            &peer_a_bundle.org_key_id,
            sign_jcs(&rotated_signing, &c_val).unwrap(),
        );
    }
    peer_a_bundle.key_rotations = vec![rotation];
    std::thread::sleep(Duration::from_millis(25));
    import_peer(&dir_b, &peer_a_bundle).unwrap();

    let aad = a2a_transport::session_record_aad(&sid, "org-a", "org-b");
    let prepared = node_a
        .prepare_session_call(
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            r#"{"after_rotation":true}"#,
            now,
        )
        .unwrap();
    let sealed = cipher.seal(&aad, &prepared.plaintext_wire).unwrap();
    let resp = provider
        .handle_wire(&encode_session_record(&sid, &sealed), now)
        .await;
    let err = a2a_transport::decode_session_error(&resp).unwrap();
    assert_eq!(err.0, "SESSION_UNKNOWN");
    assert_eq!(provider.session_count(), 0);
}

struct OwnedChildGuard(Option<Child>);

impl OwnedChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> &mut Child {
        self.0.as_mut().unwrap()
    }

    fn wait_with_output(mut self) -> std::process::Output {
        self.0.take().unwrap().wait_with_output().unwrap()
    }
}

impl Drop for OwnedChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
fn cli_data_scope_and_attestation_file_e2e() {
    let (dir_a, dir_b) = setup_two_orgs("cli-attestation");
    let oracle_state = temp_dir("cli-att-oracle-state");
    let issuers = format!("org-a={},org-b={}", dir_a.display(), dir_b.display());
    let mut oracle_guard = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&oracle_state)
            .args(["oracle", "--listen", "127.0.0.1:0", "--issuer", &issuers])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn oracle"),
    );
    let oracle_ready = read_ready_line(&mut oracle_guard.0, "oracle");
    let oracle_url = oracle_ready["url"].as_str().unwrap().to_string();

    let relay_state = temp_dir("cli-att-relay-state");
    let mut relay_guard = ChildGuard(
        Command::new(bin())
            .arg("--state-dir")
            .arg(&relay_state)
            .args(["relay", "--listen", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn relay"),
    );
    let relay_ready = read_ready_line(&mut relay_guard.0, "relay");
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    let att_dir = temp_dir("cli-att-files");
    let auditor_key = SigningKey::from_bytes(&[51u8; 32]);
    let rogue_key = SigningKey::from_bytes(&[52u8; 32]);
    let hex_of = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };

    let auditor_pub_path = att_dir.join("auditor-pub.json");
    fs::write(
        &auditor_pub_path,
        serde_json::to_string_pretty(&json!({
            "public_key_hex": hex_of(&auditor_key.verifying_key().to_bytes()),
        }))
        .unwrap(),
    )
    .unwrap();
    let attestation_key_arg = format!("org-auditor:auditor-root={}", auditor_pub_path.display());

    let mut serve_guard = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_b)
            .args([
                "serve",
                "--relay",
                &ws_url,
                "--revocation-oracle",
                &oracle_url,
                "--data-scope",
                "attested:ledger.read",
                "--attestation-key",
                &attestation_key_arg,
                "--allow-insecure-loopback",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve"),
    );
    let serve_ready = read_ready_line(&mut serve_guard.0, "serve");
    assert_eq!(serve_ready["status"], "connected");

    // Start local `a2a-node client` proxy to also verify `--proxy` with attestation.
    let mut client_guard = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_a)
            .args([
                "client",
                "--relay",
                &ws_url,
                "--listen",
                "127.0.0.1:0",
                "--allow-insecure-loopback",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn client proxy"),
    );
    let client_ready = read_ready_line(&mut client_guard.0, "client");
    assert_eq!(client_ready["status"], "listening");

    let claimed_file = att_dir.join("claimed.json");
    fs::write(&claimed_file, r#"{"grade":"claimed"}"#).unwrap();

    let self_signed_file = att_dir.join("self-signed.json");
    fs::write(
        &self_signed_file,
        serde_json::to_string_pretty(&json!({
            "verified_by": "org-a",
            "key_id": "self-root",
            "signing_key_hex": hex_of(&rogue_key.to_bytes()),
        }))
        .unwrap(),
    )
    .unwrap();

    let rogue_auditor_file = att_dir.join("rogue-auditor.json");
    fs::write(
        &rogue_auditor_file,
        serde_json::to_string_pretty(&json!({
            "verified_by": "org-auditor",
            "key_id": "auditor-root",
            "signing_key_hex": hex_of(&rogue_key.to_bytes()),
        }))
        .unwrap(),
    )
    .unwrap();

    let valid_file = att_dir.join("valid-auditor.json");
    fs::write(
        &valid_file,
        serde_json::to_string_pretty(&json!({
            "verified_by": "org-auditor",
            "key_id": "auditor-root",
            "signing_key_hex": hex_of(&auditor_key.to_bytes()),
        }))
        .unwrap(),
    )
    .unwrap();

    let valid_env_file = att_dir.join("valid-auditor-env.json");
    fs::write(
        &valid_env_file,
        serde_json::to_string_pretty(&json!({
            "verified_by": "org-auditor",
            "key_id": "auditor-root",
            "signing_key_env": "TEST_AUDITOR_SIGNING_KEY",
        }))
        .unwrap(),
    )
    .unwrap();

    // 1. CLI guards: `--attestation-file` without `--data-scope` and local `--data-scope` fail with code 2.
    let no_scope = run(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--allow-insecure-loopback",
            "--capability",
            "cap-org-b-harness-b",
            "--resource",
            "a2a://org-b.local",
            "--attestation-file",
            valid_file.to_str().unwrap(),
        ],
    );
    assert_eq!(no_scope.status.code(), Some(2));

    let local_scope = run(
        &dir_a,
        &[
            "call",
            "--capability",
            "cap-org-a-harness-a",
            "--resource",
            "a2a://org-a.local",
            "--data-scope",
            "attested:ledger.read",
        ],
    );
    assert_eq!(local_scope.status.code(), Some(2));

    // 2. Missing proof is rejected by provider (`PolicyDenied`).
    let missing_out = run(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--allow-insecure-loopback",
            "--capability",
            "cap-org-b-harness-b",
            "--resource",
            "a2a://org-b.local",
            "--data-scope",
            "attested:ledger.read",
            "--params",
            r#"{"case":"missing"}"#,
        ],
    );
    assert!(!missing_out.status.success());
    assert!(String::from_utf8_lossy(&missing_out.stderr).contains("PolicyDenied"));

    // 3. Self-signed `claimed` declaration is rejected (`PolicyDenied`).
    let claimed_out = run(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--session",
            "--allow-insecure-loopback",
            "--capability",
            "cap-org-b-harness-b",
            "--resource",
            "a2a://org-b.local",
            "--data-scope",
            "attested:ledger.read",
            "--attestation-file",
            claimed_file.to_str().unwrap(),
        ],
    );
    assert!(!claimed_out.status.success());
    assert!(String::from_utf8_lossy(&claimed_out.stderr).contains("PolicyDenied"));

    // 4. Same-org self-attestation is rejected (`IdCrossOrgAuthorityDenied`).
    let self_out = run(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--allow-insecure-loopback",
            "--capability",
            "cap-org-b-harness-b",
            "--resource",
            "a2a://org-b.local",
            "--data-scope",
            "attested:ledger.read",
            "--attestation-file",
            self_signed_file.to_str().unwrap(),
        ],
    );
    assert!(!self_out.status.success());
    assert!(String::from_utf8_lossy(&self_out.stderr).contains("IdCrossOrgAuthorityDenied"));

    // 5. Impersonated auditor with wrong signing key fails signature verification (`EnvInvalidSignature`).
    let rogue_out = run(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--session",
            "--allow-insecure-loopback",
            "--capability",
            "cap-org-b-harness-b",
            "--resource",
            "a2a://org-b.local",
            "--data-scope",
            "attested:ledger.read",
            "--attestation-file",
            rogue_auditor_file.to_str().unwrap(),
        ],
    );
    assert!(!rogue_out.status.success());
    assert!(String::from_utf8_lossy(&rogue_out.stderr).contains("EnvInvalidSignature"));

    // 6. Valid third-party attestation succeeds across HPKE `--relay`, `--relay --session`, and `--proxy`.
    let hpke_ok = run_ok(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--allow-insecure-loopback",
            "--capability",
            "cap-org-b-harness-b",
            "--resource",
            "a2a://org-b.local",
            "--data-scope",
            "attested:ledger.read",
            "--attestation-file",
            valid_file.to_str().unwrap(),
            "--params",
            r#"{"mode":"hpke"}"#,
        ],
    );
    assert_eq!(hpke_ok["receipt"]["task_state"], "succeeded");
    assert_eq!(hpke_ok["result"]["parameters"]["mode"], "hpke");

    let session_ok = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .env("TEST_AUDITOR_SIGNING_KEY", hex_of(&auditor_key.to_bytes()))
        .arg("--state-dir")
        .arg(&dir_a)
        .args([
            "call",
            "--relay",
            &ws_url,
            "--session",
            "--allow-insecure-loopback",
            "--capability",
            "cap-org-b-harness-b",
            "--resource",
            "a2a://org-b.local",
            "--data-scope",
            "attested:ledger.read",
            "--attestation-file",
            valid_env_file.to_str().unwrap(),
            "--params",
            r#"{"mode":"session"}"#,
        ])
        .output()
        .expect("run session attested call");
    assert!(
        session_ok.status.success(),
        "session attested call failed: {}",
        String::from_utf8_lossy(&session_ok.stderr)
    );
    let session_json: Value = serde_json::from_slice(&session_ok.stdout).unwrap();
    assert_eq!(session_json["session_mode"], "a2a-session-aead-v1");
    assert_eq!(session_json["receipt"]["task_state"], "succeeded");
    assert_eq!(session_json["result"]["parameters"]["mode"], "session");

    let proxy_ok = run_ok(
        &dir_a,
        &[
            "call",
            "--proxy",
            "--capability",
            "cap-org-b-harness-b",
            "--resource",
            "a2a://org-b.local",
            "--data-scope",
            "attested:ledger.read",
            "--attestation-file",
            valid_file.to_str().unwrap(),
            "--params",
            r#"{"mode":"proxy"}"#,
        ],
    );
    assert_eq!(proxy_ok["receipt"]["task_state"], "succeeded");
    assert_eq!(proxy_ok["result"]["parameters"]["mode"], "proxy");

    // 7. `a2a-node client --stdio` also enforces `data_scope` / `attestation` consistency and `high_sensitivity:` scope checks.
    let mut stdio_guard = OwnedChildGuard::new(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_a)
            .args([
                "client",
                "--relay",
                &ws_url,
                "--stdio",
                "--allow-insecure-loopback",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn client --stdio"),
    );
    let stdio_ready = read_ready_line(stdio_guard.as_mut(), "client --stdio");
    assert_eq!(stdio_ready["status"], "ready");
    {
        let stdin = stdio_guard.as_mut().stdin.as_mut().unwrap();
        // Empty data_scope rejected locally
        writeln!(
            stdin,
            "{}",
            json!({
                "capability": "cap-org-b-harness-b",
                "resource": "a2a://org-b.local",
                "data_scope": "   "
            })
        )
        .unwrap();
        // Attestation without data_scope rejected locally
        writeln!(
            stdin,
            "{}",
            json!({
                "capability": "cap-org-b-harness-b",
                "resource": "a2a://org-b.local",
                "attestation": { "grade": "claimed" }
            })
        )
        .unwrap();
        // `attested:` without proof rejected by provider (`PolicyDenied`)
        writeln!(
            stdin,
            "{}",
            json!({
                "capability": "cap-org-b-harness-b",
                "resource": "a2a://org-b.local",
                "data_scope": "attested:ledger.read"
            })
        )
        .unwrap();
        // Mismatched `high_sensitivity:` scope rejected by provider (`CapInvalidSignature`)
        writeln!(
            stdin,
            "{}",
            json!({
                "capability": "cap-org-b-harness-b",
                "resource": "a2a://org-b.local",
                "data_scope": "high_sensitivity:ledger.read"
            })
        )
        .unwrap();
        // Valid attested request succeeds
        writeln!(
            stdin,
            "{}",
            json!({
                "capability": "cap-org-b-harness-b",
                "resource": "a2a://org-b.local",
                "data_scope": "attested:ledger.read",
                "attestation": {
                    "grade": "attested",
                    "verified_by": "org-auditor",
                    "key_id": "auditor-root",
                    "signing_key_hex": hex_of(&auditor_key.to_bytes())
                },
                "params": {"mode": "client-stdio"}
            })
        )
        .unwrap();
    }
    let stdio_out = stdio_guard.wait_with_output();
    assert!(
        stdio_out.status.success(),
        "client --stdio failed: {}",
        String::from_utf8_lossy(&stdio_out.stderr)
    );
    let stdio_lines: Vec<Value> = String::from_utf8(stdio_out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(stdio_lines.len(), 5);
    assert_eq!(stdio_lines[0]["ok"], false);
    assert!(stdio_lines[0]["error"]
        .as_str()
        .unwrap()
        .contains("--data-scope"));
    assert_eq!(stdio_lines[1]["ok"], false);
    assert!(stdio_lines[1]["error"]
        .as_str()
        .unwrap()
        .contains("data_scope"));
    assert_eq!(stdio_lines[2]["ok"], false);
    assert!(stdio_lines[2]["error"]
        .as_str()
        .unwrap()
        .contains("PolicyDenied"));
    assert_eq!(stdio_lines[3]["ok"], false);
    assert!(stdio_lines[3]["error"]
        .as_str()
        .unwrap()
        .contains("CapInvalidSignature"));
    assert_eq!(stdio_lines[4]["ok"], true);
    assert_eq!(stdio_lines[4]["receipt"]["task_state"], "succeeded");
    assert_eq!(
        stdio_lines[4]["result"]["parameters"]["mode"],
        "client-stdio"
    );

    let audit_a = run_ok(&dir_a, &["audit", "--verify"]);
    let audit_b = run_ok(&dir_b, &["audit", "--verify"]);
    assert_eq!(audit_a["verified"], true);
    assert_eq!(audit_b["verified"], true);
    assert!(audit_a["events"].as_u64().unwrap() >= 4);
    assert!(audit_b["events"].as_u64().unwrap() >= 4);
}

#[test]
fn mcp_stdio_with_node_oracle_relay_and_surface_worker_e2e() {
    let mcp_bin_name = if cfg!(windows) {
        "a2a-mcp.exe"
    } else {
        "a2a-mcp"
    };
    let mcp_bin = Path::new(bin()).parent().unwrap().join(mcp_bin_name);
    if !mcp_bin.is_file() {
        // Standalone `cargo test -p a2a-node` may not build sibling `a2a-mcp`;
        // full workspace tests (`cargo test --workspace`) build both binaries.
        return;
    }

    let (dir_a, dir_b) = setup_two_orgs("node-mcp-e2e");
    let oracle_state = temp_dir("node-mcp-oracle-state");
    let issuers = format!("org-a={},org-b={}", dir_a.display(), dir_b.display());
    let mut oracle_guard = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&oracle_state)
            .args(["oracle", "--listen", "127.0.0.1:0", "--issuer", &issuers])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn oracle"),
    );
    let oracle_ready = read_ready_line(&mut oracle_guard.0, "oracle");
    let oracle_url = oracle_ready["url"].as_str().unwrap().to_string();

    let relay_state = temp_dir("node-mcp-relay-state");
    let mut relay_guard = ChildGuard(
        Command::new(bin())
            .arg("--state-dir")
            .arg(&relay_state)
            .args(["relay", "--listen", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn relay"),
    );
    let relay_ready = read_ready_line(&mut relay_guard.0, "relay");
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    let surface_root = temp_dir("node-mcp-surface");
    fs::write(surface_root.join("script.txt"), "Episode 1 opening\n").unwrap();

    let mut serve_guard = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_b)
            .args([
                "serve",
                "--relay",
                &ws_url,
                "--revocation-oracle",
                &oracle_url,
                "--surface-root",
                surface_root.to_str().unwrap(),
                "--allow-insecure-loopback",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve"),
    );
    let serve_ready = read_ready_line(&mut serve_guard.0, "serve");
    assert_eq!(serve_ready["status"], "connected");

    // Re-export peer-b after `serve` persisted `surface-descriptor.json` and re-import into dir_a.
    let peer_b_path = temp_dir("node-mcp-peer").join("peer-b.json");
    run_ok(
        &dir_b,
        &["peer", "export", "--out", peer_b_path.to_str().unwrap()],
    );
    run_ok(
        &dir_a,
        &["peer", "import", "--file", peer_b_path.to_str().unwrap()],
    );

    let requests = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "a2a_find",
                "arguments": { "format": "a2a-agent-card", "include_peers": true }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "a2a_call",
                "arguments": {
                    "peer": "org-b",
                    "capability": "cap-org-b-harness-b",
                    "resource": "a2a://org-b.local",
                    "params": { "op": "list", "path": "." }
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "a2a_call",
                "arguments": {
                    "peer": "org-b",
                    "capability": "cap-org-b-harness-b",
                    "resource": "a2a://org-b.local",
                    "params": { "op": "read", "path": "script.txt" }
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "a2a_call",
                "arguments": {
                    "peer": "org-b",
                    "capability": "cap-org-b-harness-b",
                    "resource": "a2a://org-b.local",
                    "params": { "op": "read", "path": "../outside.txt" }
                }
            }
        }),
    ];

    let mut mcp_guard = OwnedChildGuard::new(
        Command::new(&mcp_bin)
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_a)
            .args(["--relay", &ws_url, "--allow-insecure-loopback"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn a2a-mcp"),
    );
    {
        let stdin = mcp_guard.as_mut().stdin.as_mut().unwrap();
        for req in &requests {
            writeln!(stdin, "{}", serde_json::to_string(req).unwrap()).unwrap();
        }
    }
    let out = mcp_guard.wait_with_output();
    assert!(
        out.status.success(),
        "a2a-mcp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let replies: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 4);
    assert_eq!(replies[0]["result"]["isError"], false);
    assert_eq!(replies[1]["result"]["isError"], false);
    assert_eq!(replies[2]["result"]["isError"], false);
    assert_eq!(replies[3]["result"]["isError"], true);
    let traversal_err = replies[3]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        traversal_err.contains("PolicyDenied"),
        "expected PolicyDenied for path traversal, got: {traversal_err}"
    );

    let read_body: Value =
        serde_json::from_str(replies[2]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        read_body["result"]["data"]["content"],
        "Episode 1 opening\n"
    );
    assert_eq!(
        read_body["result"]["data"]["sandbox"]["isolated_process"],
        true
    );

    let audit_a = run_ok(&dir_a, &["audit", "--verify"]);
    let audit_b = run_ok(&dir_b, &["audit", "--verify"]);
    assert_eq!(audit_a["verified"], true);
    assert_eq!(audit_b["verified"], true);
}

#[allow(clippy::too_many_arguments)]
fn http_control_raw(
    address: &str,
    method: &str,
    path: &str,
    host_header: &str,
    origin_header: Option<&str>,
    sec_fetch_site: Option<&str>,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, Value) {
    let mut stream = std::net::TcpStream::connect(address).expect("connect control API");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let body_str = body.unwrap_or("");
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n");
    if let Some(origin) = origin_header {
        request.push_str(&format!("Origin: {origin}\r\n"));
    }
    if let Some(fetch_site) = sec_fetch_site {
        request.push_str(&format!("Sec-Fetch-Site: {fetch_site}\r\n"));
    }
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if !body_str.is_empty() || matches!(method, "POST" | "PUT") {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", body_str.len()));
    }
    request.push_str("\r\n");
    request.push_str(body_str);
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8(response).unwrap();
    let (head, resp_body) = text.split_once("\r\n\r\n").expect("http response");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .expect("status code");
    let value = if resp_body.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(resp_body).expect("json response")
    };
    (status, value)
}

#[test]
fn pairing_cli_replaces_manual_peer_exchange_and_enables_session_call_until_peer_revoke() {
    let dir_a = temp_dir("pair-e2e-a");
    let dir_b = temp_dir("pair-e2e-b");
    run_ok(
        &dir_a,
        &[
            "setup",
            "--org",
            "org-a",
            "--principal",
            "alice",
            "--harness",
            "harness-a",
            "--non-interactive",
            "--json",
        ],
    );
    run_ok(
        &dir_b,
        &[
            "setup",
            "--org",
            "org-b",
            "--principal",
            "bob",
            "--harness",
            "harness-b",
            "--with-local-oracle",
            "--non-interactive",
            "--json",
        ],
    );

    let oracle_a = TestOracle::new(&[("org-a", &dir_a)]);

    let relay_state = temp_dir("pair-e2e-relay");
    let mut relay_guard = ChildGuard(
        Command::new(bin())
            .arg("--state-dir")
            .arg(&relay_state)
            .args(["relay", "--listen", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn relay"),
    );
    let relay_ready = read_ready_line(&mut relay_guard.0, "relay");
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    // One-time pairing flow (B -> A offer, A -> B ack).
    let created = run_ok(
        &dir_b,
        &[
            "pair",
            "create",
            "--ttl",
            "5m",
            "--relay",
            &ws_url,
            "--allow-insecure-loopback",
        ],
    );
    let offer = created["code"].as_str().unwrap();
    let acc_a = run_ok(
        &dir_a,
        &["pair", "accept", offer, "--allow-insecure-loopback"],
    );
    let ack = acc_a["ack_code"].as_str().unwrap();
    let acc_b = run_ok(
        &dir_b,
        &["pair", "accept", ack, "--allow-insecure-loopback"],
    );
    assert_eq!(acc_b["peer_org_id"], "org-a");

    let mut serve_guard = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_b)
            .args([
                "serve",
                "--relay",
                &ws_url,
                "--with-local-oracle",
                "--revocation-oracle",
                &format!("org-a={}", oracle_a.url()),
                "--allow-insecure-loopback",
                "--control-listen",
                "127.0.0.1:0",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve"),
    );
    let ctrl_ready = read_ready_line(&mut serve_guard.0, "serve control");
    assert_eq!(ctrl_ready["status"], "control_listening");
    let ctrl_url = ctrl_ready["url"].as_str().unwrap().to_string();
    let ctrl_addr = ctrl_url.strip_prefix("http://").unwrap().to_string();
    let serve_ready = read_ready_line(&mut serve_guard.0, "serve connected");
    assert_eq!(serve_ready["status"], "connected");

    let ctrl_info: Value =
        serde_json::from_str(&fs::read_to_string(dir_b.join("control-api.json")).unwrap()).unwrap();
    let ctrl_token = ctrl_info["token"].as_str().unwrap().to_string();

    // Cross-device session call works immediately after pairing.
    let call_ok = run_ok(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--session",
            "--peer",
            "org-b",
            "--capability",
            "cap-org-b-harness-b",
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-b.local",
            "--params",
            r#"{"paired":true}"#,
            "--allow-insecure-loopback",
        ],
    );
    assert_eq!(call_ok["receipt"]["task_state"], "succeeded");

    // Revoke org-a on B via Control API -> immediately blocks subsequent calls.
    let (status, revoke_body) = http_control_raw(
        &ctrl_addr,
        "POST",
        "/api/v1/peers/revoke",
        &ctrl_addr,
        None,
        None,
        Some(&ctrl_token),
        Some(r#"{"org_id":"org-a"}"#),
    );
    assert_eq!(status, 200);
    assert_eq!(revoke_body["ok"], true);
    assert_eq!(revoke_body["revoked_org_id"], "org-a");

    let blocked = run(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--session",
            "--peer",
            "org-b",
            "--capability",
            "cap-org-b-harness-b",
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-b.local",
            "--allow-insecure-loopback",
        ],
    );
    assert!(
        !blocked.status.success(),
        "revoked peer call unexpectedly succeeded"
    );
}

#[test]
fn control_api_e2e_enforces_security_kill_switch_live_surfaces_and_sse_audit_stream() {
    let (dir_a, dir_b) = setup_two_orgs("ctrl-e2e");
    let oracle_a = TestOracle::new(&[("org-a", &dir_a)]);

    let relay_state = temp_dir("ctrl-e2e-relay");
    let mut relay_guard = ChildGuard(
        Command::new(bin())
            .arg("--state-dir")
            .arg(&relay_state)
            .args(["relay", "--listen", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn relay"),
    );
    let relay_ready = read_ready_line(&mut relay_guard.0, "relay");
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    let surface_dir = temp_dir("ctrl-e2e-surface");
    fs::write(surface_dir.join("scene.txt"), "Hello from live surface\n").unwrap();

    // Prepare a cross-platform mock agent for live agent selection test.
    let agent_workdir = temp_dir("ctrl-e2e-workdir");
    #[cfg(unix)]
    let mock_exe = {
        let dir = temp_dir("ctrl-e2e-mock");
        let path = dir.join("mockagent");
        write_mock_script(
            &path,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"mockagent 1.0\"; exit 0; fi\ncat\n",
        );
        path
    };
    #[cfg(windows)]
    let mock_exe = windows_e2e_mock_exe();
    run_ok(
        &dir_b,
        &[
            "agents",
            "custom",
            "add",
            "--id",
            "mockagent",
            "--command",
            mock_exe.to_str().unwrap(),
            "--prompt-mode",
            "stdin",
        ],
    );

    let mut serve_guard = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_b)
            .args([
                "serve",
                "--relay",
                &ws_url,
                "--with-local-oracle",
                "--revocation-oracle",
                &format!("org-a={}", oracle_a.url()),
                "--allow-insecure-loopback",
                "--control-listen",
                "127.0.0.1:0",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve"),
    );
    let ctrl_ready = read_ready_line(&mut serve_guard.0, "serve control");
    assert_eq!(ctrl_ready["status"], "control_listening");
    let ctrl_url = ctrl_ready["url"].as_str().unwrap().to_string();
    let ctrl_addr = ctrl_url.strip_prefix("http://").unwrap().to_string();
    let serve_ready = read_ready_line(&mut serve_guard.0, "serve connected");
    assert_eq!(serve_ready["status"], "connected");

    let info_path = dir_b.join("control-api.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&info_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let ctrl_info: Value = serde_json::from_str(&fs::read_to_string(&info_path).unwrap()).unwrap();
    let token = ctrl_info["token"].as_str().unwrap().to_string();

    // 1. Security baseline checks: 401 on missing/bad token, 403 on bad Host / Origin / Sec-Fetch-Site.
    assert_eq!(
        http_control_raw(
            &ctrl_addr,
            "GET",
            "/api/v1/status",
            &ctrl_addr,
            None,
            None,
            None,
            None
        )
        .0,
        401
    );
    assert_eq!(
        http_control_raw(
            &ctrl_addr,
            "GET",
            "/api/v1/status",
            &ctrl_addr,
            None,
            None,
            Some("wrong-token"),
            None,
        )
        .0,
        401
    );
    assert_eq!(
        http_control_raw(
            &ctrl_addr,
            "GET",
            "/api/v1/status",
            "evil.example.com:8080",
            None,
            None,
            Some(&token),
            None,
        )
        .0,
        403
    );
    assert_eq!(
        http_control_raw(
            &ctrl_addr,
            "GET",
            "/api/v1/status",
            "localhost:8080",
            None,
            None,
            Some(&token),
            None,
        )
        .0,
        403
    );
    assert_eq!(
        http_control_raw(
            &ctrl_addr,
            "POST",
            "/api/v1/control/kill",
            &ctrl_addr,
            Some("https://evil.example.com"),
            None,
            Some(&token),
            Some("{}"),
        )
        .0,
        403
    );
    assert_eq!(
        http_control_raw(
            &ctrl_addr,
            "POST",
            "/api/v1/control/kill",
            &ctrl_addr,
            None,
            Some("cross-site"),
            Some(&token),
            Some("{}"),
        )
        .0,
        403
    );

    // 2. Valid status check + never leaks secrets.
    let (status, status_body) = http_control_raw(
        &ctrl_addr,
        "GET",
        "/api/v1/status",
        &ctrl_addr,
        Some(&ctrl_url),
        None,
        Some(&token),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(status_body["node"]["org_id"], "org-b");
    assert_eq!(status_body["relay"]["state"], "connected");
    let status_text = serde_json::to_string(&status_body).unwrap();
    assert!(!status_text.contains(&token));
    assert!(!status_text.contains(TEST_PASSPHRASE));

    // 3. Live-reload --surface-root whitelist via PUT /api/v1/surfaces (and reject overlap).
    let (bad_surf_status, _) = http_control_raw(
        &ctrl_addr,
        "PUT",
        "/api/v1/surfaces",
        &ctrl_addr,
        None,
        None,
        Some(&token),
        Some(&serde_json::to_string(&json!({ "surface_roots": [dir_b] })).unwrap()),
    );
    assert_eq!(bad_surf_status, 400);

    let (surf_status, surf_body) = http_control_raw(
        &ctrl_addr,
        "PUT",
        "/api/v1/surfaces",
        &ctrl_addr,
        None,
        None,
        Some(&token),
        Some(&serde_json::to_string(&json!({ "surface_roots": [surface_dir] })).unwrap()),
    );
    assert_eq!(surf_status, 200);
    assert_eq!(surf_body["live_reloaded"], true);

    let read_surface = run_ok(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--session",
            "--peer",
            "org-b",
            "--capability",
            "cap-org-b-harness-b",
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-b.local",
            "--params",
            r#"{"op":"read","path":"scene.txt"}"#,
            "--allow-insecure-loopback",
        ],
    );
    assert_eq!(
        read_surface["result"]["data"]["content"],
        "Hello from live surface\n"
    );

    // 3b. Live-reload multiple surface_roots (e.g. adding Desktop alongside surface_dir) and verify routing + isolation.
    let desktop_dir = dir_b.parent().unwrap().join(format!(
        "desktop-multi-{}",
        dir_b.file_name().unwrap().to_string_lossy()
    ));
    fs::create_dir_all(&desktop_dir).unwrap();
    fs::write(desktop_dir.join("desktop-note.txt"), "Hello from Desktop\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        surface_dir.join("scene.txt"),
        desktop_dir.join("cross-escape.txt"),
    )
    .unwrap();

    let (multi_surf_status, multi_surf_body) = http_control_raw(
        &ctrl_addr,
        "PUT",
        "/api/v1/surfaces",
        &ctrl_addr,
        None,
        None,
        Some(&token),
        Some(
            &serde_json::to_string(&json!({ "surface_roots": [surface_dir, desktop_dir] }))
                .unwrap(),
        ),
    );
    assert_eq!(multi_surf_status, 200);
    assert_eq!(multi_surf_body["live_reloaded"], true);
    assert_eq!(
        multi_surf_body["surface_roots"].as_array().unwrap().len(),
        2
    );

    let list_multi = run_ok(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--session",
            "--peer",
            "org-b",
            "--capability",
            "cap-org-b-harness-b",
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-b.local",
            "--params",
            r#"{"op":"list","path":"."}"#,
            "--allow-insecure-loopback",
        ],
    );
    let root_entries: Vec<String> = list_multi["result"]["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["name"].as_str().unwrap().to_string())
        .collect();
    let alias_one = surface_dir
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    let alias_two = desktop_dir
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    assert!(
        root_entries.contains(&alias_one),
        "entries={root_entries:?}"
    );
    assert!(
        root_entries.contains(&alias_two),
        "entries={root_entries:?}"
    );

    let read_second_root = run_ok(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--session",
            "--peer",
            "org-b",
            "--capability",
            "cap-org-b-harness-b",
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-b.local",
            "--params",
            &serde_json::to_string(&json!({
                "op": "read",
                "path": format!("{alias_two}/desktop-note.txt"),
            }))
            .unwrap(),
            "--allow-insecure-loopback",
        ],
    );
    assert_eq!(
        read_second_root["result"]["data"]["content"],
        "Hello from Desktop\n"
    );

    // Negative: cross-root traversal and symlink escape between mounted roots fail closed.
    let traversal_err = run(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--session",
            "--peer",
            "org-b",
            "--capability",
            "cap-org-b-harness-b",
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-b.local",
            "--params",
            &serde_json::to_string(&json!({
                "op": "read",
                "path": format!("{alias_two}/../{alias_one}/scene.txt"),
            }))
            .unwrap(),
            "--allow-insecure-loopback",
        ],
    );
    assert!(!traversal_err.status.success());

    #[cfg(unix)]
    {
        let symlink_escape_err = run(
            &dir_a,
            &[
                "call",
                "--relay",
                &ws_url,
                "--session",
                "--peer",
                "org-b",
                "--capability",
                "cap-org-b-harness-b",
                "--operation",
                "resource.read",
                "--resource",
                "a2a://org-b.local",
                "--params",
                &serde_json::to_string(&json!({
                    "op": "read",
                    "path": format!("{alias_two}/cross-escape.txt"),
                }))
                .unwrap(),
                "--allow-insecure-loopback",
            ],
        );
        assert!(!symlink_escape_err.status.success());
    }
    let _ = fs::remove_dir_all(&desktop_dir);

    // 4. Live-reload local agent selection via POST /api/v1/agents/select.
    let (agent_status, agent_body) = http_control_raw(
        &ctrl_addr,
        "POST",
        "/api/v1/agents/select",
        &ctrl_addr,
        None,
        None,
        Some(&token),
        Some(
            &serde_json::to_string(&json!({
                "selected_agents": ["mockagent"],
                "default_agent": "mockagent",
                "allowed_workdir": agent_workdir,
            }))
            .unwrap(),
        ),
    );
    assert_eq!(agent_status, 200);
    assert_eq!(agent_body["live_reloaded"], true);

    let ask_agent = run_ok(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--session",
            "--peer",
            "org-b",
            "--capability",
            "cap-org-b-harness-b",
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-b.local",
            "--params",
            r#"{"op":"ask","agent":"mockagent","prompt":"PING"}"#,
            "--allow-insecure-loopback",
        ],
    );
    assert_eq!(ask_agent["receipt"]["task_state"], "succeeded");

    // 5. Open SSE /api/v1/audit/stream and verify real-time event streaming during Kill Switch!
    let mut sse_stream = std::net::TcpStream::connect(&ctrl_addr).expect("connect SSE");
    sse_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let sse_req = format!(
        "GET /api/v1/audit/stream?after_seq=0 HTTP/1.1\r\nHost: {ctrl_addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
    );
    sse_stream.write_all(sse_req.as_bytes()).unwrap();

    // 6. Trip Kill Switch -> immediately disconnects Relay & blocks remote calls.
    let (kill_status, kill_body) = http_control_raw(
        &ctrl_addr,
        "POST",
        "/api/v1/control/kill",
        &ctrl_addr,
        None,
        None,
        Some(&token),
        Some(r#"{"reason":"emergency test"}"#),
    );
    assert_eq!(kill_status, 200);
    assert_eq!(kill_body["kill_switch"]["active"], true);

    // Wait briefly for relay disconnect to settle, then verify call fails while killed.
    std::thread::sleep(Duration::from_millis(250));
    let (_, paused_status) = http_control_raw(
        &ctrl_addr,
        "GET",
        "/api/v1/status",
        &ctrl_addr,
        None,
        None,
        Some(&token),
        None,
    );
    assert_eq!(paused_status["kill_switch"]["active"], true);
    assert_eq!(paused_status["relay"]["state"], "paused");

    let killed_call = run(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--peer",
            "org-b",
            "--capability",
            "cap-org-b-harness-b",
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-b.local",
            "--allow-insecure-loopback",
        ],
    );
    assert!(
        !killed_call.status.success(),
        "call succeeded while kill switch was active"
    );

    // Read SSE stream chunks and confirm `control.kill_switch_engaged` was streamed!
    let mut sse_buf = [0u8; 8192];
    let mut sse_collected = String::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        match sse_stream.read(&mut sse_buf) {
            Ok(0) => break,
            Ok(n) => {
                sse_collected.push_str(&String::from_utf8_lossy(&sse_buf[..n]));
                if sse_collected.contains("control.kill_switch_engaged") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    assert!(
        sse_collected.contains("event: audit")
            && sse_collected.contains("control.kill_switch_engaged"),
        "SSE audit stream missed kill switch event: {sse_collected}"
    );
    drop(sse_stream);

    // 7. Resume Relay -> remote calls succeed again!
    let (resume_status, resume_body) = http_control_raw(
        &ctrl_addr,
        "POST",
        "/api/v1/control/resume",
        &ctrl_addr,
        None,
        None,
        Some(&token),
        Some("{}"),
    );
    assert_eq!(resume_status, 200);
    assert_eq!(resume_body["kill_switch"]["active"], false);

    let reconnected_line = read_ready_line(&mut serve_guard.0, "serve reconnected");
    assert_eq!(reconnected_line["status"], "connected");

    let resumed_call = run_ok(
        &dir_a,
        &[
            "call",
            "--relay",
            &ws_url,
            "--session",
            "--peer",
            "org-b",
            "--capability",
            "cap-org-b-harness-b",
            "--operation",
            "resource.read",
            "--resource",
            "a2a://org-b.local",
            "--params",
            r#"{"resumed":true}"#,
            "--allow-insecure-loopback",
        ],
    );
    assert_eq!(resumed_call["receipt"]["task_state"], "succeeded");

    // 8. Verified audit query endpoint returns full verified chain.
    let (audit_status, audit_body) = http_control_raw(
        &ctrl_addr,
        "GET",
        "/api/v1/audit?verify=true",
        &ctrl_addr,
        None,
        None,
        Some(&token),
        None,
    );
    assert_eq!(audit_status, 200);
    assert_eq!(audit_body["verified"], true);
    assert!(audit_body["total_events"].as_u64().unwrap() >= 4);

    // 9. Atomic hot-reload rollback: setting `allowed_workdir` missing/invalid
    //    rejects `POST /api/v1/agents/select` without corrupting disk state.
    let (bad_agent_status, _) = http_control_raw(
        &ctrl_addr,
        "POST",
        "/api/v1/agents/select",
        &ctrl_addr,
        None,
        None,
        Some(&token),
        Some(
            &serde_json::to_string(&json!({
                "selected_agents": ["mockagent"],
                "allowed_workdir": dir_b,
            }))
            .unwrap(),
        ),
    );
    assert_eq!(bad_agent_status, 400);

    assert_eq!(run_ok(&dir_a, &["audit", "--verify"])["verified"], true);
    assert_eq!(run_ok(&dir_b, &["audit", "--verify"])["verified"], true);
}

#[test]
fn serve_rejects_state_dir_surface_root_and_tampered_node_profile_fail_closed() {
    let (_dir_a, dir_b) = setup_two_orgs("serve-surface-guard");

    // 1. Passing `state_dir` directly to `serve --surface-root` must fail closed.
    let bad_cli = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            "ws://127.0.0.1:9999",
            "--with-local-oracle",
            "--allow-insecure-loopback",
            "--surface-root",
            dir_b.to_str().unwrap(),
        ])
        .output()
        .expect("run serve with overlapping surface-root");
    assert!(!bad_cli.status.success());
    let stderr = String::from_utf8_lossy(&bad_cli.stderr);
    assert!(
        stderr.contains("overlap") || stderr.contains("state_dir"),
        "unexpected stderr: {stderr}"
    );

    // 2. Tampering `node-profile.json` on disk to expose `state_dir` must also fail closed.
    fs::write(
        dir_b.join("node-profile.json"),
        serde_json::to_vec_pretty(&json!({
            "version": 1,
            "surface_roots": [dir_b],
        }))
        .unwrap(),
    )
    .unwrap();
    let bad_profile = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            "ws://127.0.0.1:9999",
            "--with-local-oracle",
            "--allow-insecure-loopback",
        ])
        .output()
        .expect("run serve with tampered node-profile");
    assert!(!bad_profile.status.success());
}

#[cfg(windows)]
fn windows_compute_e2e_mock_exe() -> PathBuf {
    static MOCK_BIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    MOCK_BIN
        .get_or_init(|| {
            let dir =
                std::env::temp_dir().join(format!("a2a-compute-win-mock-{}", std::process::id()));
            let _ = fs::create_dir_all(&dir);
            let src = dir.join("e2e_compute_mock.rs");
            let exe = dir.join("e2e_compute_mock.exe");
            fs::write(
                &src,
                r#"
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let exe = std::env::current_exe().unwrap();
    let stem = exe.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if stem == "compute-slow" {
        std::thread::sleep(std::time::Duration::from_secs(5));
        return;
    }
    if stem == "compute-noisy" {
        println!("{}", "Z".repeat(4096));
        return;
    }
    let cwd = std::env::current_dir().unwrap();
    let file_content = std::fs::read_to_string(cwd.join("prompt.txt"))
        .unwrap_or_default()
        .trim()
        .to_string();
    let cuda = std::env::var("CUDA_VISIBLE_DEVICES").unwrap_or_else(|_| "NONE".into());
    let pass = std::env::var("A2A_KEY_PASSPHRASE").unwrap_or_else(|_| "SCRUBBED".into());
    let adm = std::env::var("A2A_ORACLE_ADMIN_TOKEN").unwrap_or_else(|_| "SCRUBBED".into());
    let custom_pass = std::env::var("CUSTOM_NODE_PASS_VAR").unwrap_or_else(|_| "SCRUBBED".into());
    println!(
        "job=infer-ro|args={}|cwd={}|file={file_content}|cuda={cuda}|a2a_pass={pass}|a2a_adm={adm}|custom_pass={custom_pass}",
        args.join(" "),
        cwd.display(),
    );
}
"#,
            )
            .unwrap();
            let status = Command::new("rustc")
                .args(["--edition", "2021", "-O", "-o"])
                .arg(&exe)
                .arg(&src)
                .status()
                .expect("compile windows compute e2e mock");
            assert!(
                status.success(),
                "rustc failed compiling windows compute e2e mock"
            );
            exe
        })
        .clone()
}

#[test]
fn compute_surface_e2e_executes_whitelisted_job_and_blocks_injection_approval_timeout_overflow() {
    let (dir_a, dir_b) = setup_two_orgs("compute-surface");
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);

    let bin_dir = temp_dir("compute-bin");
    let workdir = temp_dir("compute-workdir");
    let surface_root = temp_dir("compute-coexist-surface");
    let outside_dir = temp_dir("compute-outside");
    let marker = workdir.join("injection-marker");
    fs::write(workdir.join("prompt.txt"), "Compute tensor input").unwrap();
    fs::write(outside_dir.join("secret.txt"), "OUTSIDE_SECRET").unwrap();
    fs::write(surface_root.join("readme.txt"), "compute coexistence ok\n").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(outside_dir.join("secret.txt"), workdir.join("escape.txt")).unwrap();

    #[cfg(unix)]
    let (infer_exe, slow_exe, noisy_exe) = {
        let infer = bin_dir.join("compute-infer");
        let slow = bin_dir.join("compute-slow");
        let noisy = bin_dir.join("compute-noisy");
        write_mock_script(
            &infer,
            "#!/bin/sh\n\
            printf 'job=infer-ro|args=%s|cwd=%s|file=%s|cuda=%s|a2a_pass=%s|a2a_adm=%s|custom_pass=%s\\n' \\\n\
              \"$*\" \"$(pwd)\" \"$(cat prompt.txt)\" \"${CUDA_VISIBLE_DEVICES:-NONE}\" \\\n\
              \"${A2A_KEY_PASSPHRASE:-SCRUBBED}\" \"${A2A_ORACLE_ADMIN_TOKEN:-SCRUBBED}\" \\\n\
              \"${CUSTOM_NODE_PASS_VAR:-SCRUBBED}\"\n",
        );
        write_mock_script(&slow, "#!/bin/sh\nsleep 5\n");
        write_mock_script(&noisy, "#!/bin/sh\nhead -c 4096 /dev/zero | tr '\\0' 'Z'\n");
        (infer, slow, noisy)
    };
    #[cfg(windows)]
    let (infer_exe, slow_exe, noisy_exe) = {
        let mock = windows_compute_e2e_mock_exe();
        let infer = bin_dir.join("compute-infer.exe");
        let slow = bin_dir.join("compute-slow.exe");
        let noisy = bin_dir.join("compute-noisy.exe");
        fs::copy(&mock, &infer).unwrap();
        fs::copy(&mock, &slow).unwrap();
        fs::copy(&mock, &noisy).unwrap();
        (infer, slow, noisy)
    };

    // Register 4 compute jobs via `a2a-node compute register --from-json`.
    let job_specs = [
        json!({
            "id": "infer-ro",
            "executable": infer_exe,
            "args_template": ["--model", "{model}", "--steps", "{steps}", "--input", "{input}"],
            "params": [
                {
                    "name": "model",
                    "schema": { "type": "enum", "values": ["llama3-8b", "qwen-7b"] },
                    "required": true
                },
                {
                    "name": "steps",
                    "schema": { "type": "integer", "min": 1, "max": 64 },
                    "required": false,
                    "default": 8
                },
                {
                    "name": "input",
                    "schema": { "type": "relative_path", "must_exist": true },
                    "required": true
                }
            ],
            "workdir": workdir,
            "device": "gpu",
            "device_label": "cuda:0",
            "approval_policy": "read_only_controlled",
            "timeout_ms": 2000,
            "max_output_bytes": 4096,
            "description": "Read-only controlled GPU inference template",
            "env": { "CUDA_VISIBLE_DEVICES": "0" }
        }),
        json!({
            "id": "train-gated",
            "executable": infer_exe,
            "args_template": [],
            "params": [],
            "workdir": workdir,
            "device": "gpu",
            "approval_policy": "require_approval",
            "timeout_ms": 2000,
            "max_output_bytes": 4096,
            "description": "Gated training job requiring Stage 3 approval"
        }),
        json!({
            "id": "slow-job",
            "executable": slow_exe,
            "args_template": [],
            "params": [],
            "workdir": workdir,
            "device": "cpu",
            "approval_policy": "read_only_controlled",
            "timeout_ms": 150,
            "max_output_bytes": 4096
        }),
        json!({
            "id": "noisy-job",
            "executable": noisy_exe,
            "args_template": [],
            "params": [],
            "workdir": workdir,
            "device": "cpu",
            "approval_policy": "read_only_controlled",
            "timeout_ms": 2000,
            "max_output_bytes": 256
        }),
    ];
    for (idx, spec) in job_specs.iter().enumerate() {
        let spec_file = bin_dir.join(format!("job-{idx}.json"));
        fs::write(&spec_file, serde_json::to_vec_pretty(spec).unwrap()).unwrap();
        let reg_out = Command::new(bin())
            .arg("--state-dir")
            .arg(&dir_b)
            .args([
                "compute",
                "register",
                "--from-json",
                spec_file.to_str().unwrap(),
            ])
            .output()
            .expect("register compute job");
        assert!(
            reg_out.status.success(),
            "compute register failed: {}",
            String::from_utf8_lossy(&reg_out.stderr)
        );
    }

    let list_cli = run_ok(&dir_b, &["compute", "list", "--json"]);
    assert_eq!(list_cli["jobs"].as_array().unwrap().len(), 4);
    assert_eq!(list_cli["jobs"][0]["ready"], true);

    // Re-export peer_b and re-import on org-a, then verify `x-a2a-link.compute` projection.
    let peer_b_bundle = run_ok(&dir_b, &["peer", "export"]);
    let peer_b_file = bin_dir.join("peer-b-compute.json");
    fs::write(
        &peer_b_file,
        serde_json::to_vec_pretty(&peer_b_bundle).unwrap(),
    )
    .unwrap();
    let _ = run_ok(
        &dir_a,
        &["peer", "import", "--file", peer_b_file.to_str().unwrap()],
    );
    let discovered_cards = run_ok(&dir_a, &["find", "--format", "a2a-agent-card", "--peers"]);
    let peer_card = discovered_cards
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["x-a2a-link"]["provider"]["org_id"] == "org-b")
        .unwrap();
    assert_eq!(peer_card["x-a2a-link"]["compute"]["discoveryOnly"], true);
    assert_eq!(
        peer_card["x-a2a-link"]["compute"]["jobs"]
            .as_array()
            .unwrap()
            .len(),
        4
    );

    // Start blind relay and provider node with `--compute` and `--surface-root`.
    let relay_state = temp_dir("compute-relay-state");
    let mut relay_child = Command::new(bin())
        .arg("--state-dir")
        .arg(&relay_state)
        .args(["relay", "--listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn relay");
    let relay_ready = read_ready_line(&mut relay_child, "relay");
    let _relay_guard = ChildGuard(relay_child);
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    let mut serve_child = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .env("CUSTOM_NODE_PASS_VAR", TEST_PASSPHRASE)
        .env("A2A_ORACLE_ADMIN_TOKEN", "oracle-secret-admin")
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--passphrase-env",
            "CUSTOM_NODE_PASS_VAR",
            "--relay",
            &ws_url,
            "--revocation-oracle",
            oracle.url(),
            "--surface-root",
            surface_root.to_str().unwrap(),
            "--compute",
            "--allow-insecure-loopback",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn compute serve");
    let serve_ready = read_ready_line(&mut serve_child, "serve");
    let _serve_guard = ChildGuard(serve_child);
    assert_eq!(serve_ready["status"], "connected");

    let call = |params: &str| -> std::process::Output {
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_a)
            .args([
                "call",
                "--session",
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
                params,
            ])
            .output()
            .expect("run compute call")
    };

    // 1. Coexisting `--surface-root` still works.
    let surface_out = call(r#"{"op":"read","path":"readme.txt"}"#);
    assert!(surface_out.status.success());
    let surface_json: Value = serde_json::from_slice(&surface_out.stdout).unwrap();
    assert_eq!(
        surface_json["result"]["data"]["content"],
        "compute coexistence ok\n"
    );

    // 2. `list_jobs` returns sanitized metadata with signed receipt.
    let list_out = call(r#"{"op":"list_jobs"}"#);
    assert!(
        list_out.status.success(),
        "list_jobs failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json["receipt"]["task_state"], "succeeded");
    assert_eq!(list_json["result"]["data"]["operation"], "list_jobs");
    assert_eq!(
        list_json["result"]["data"]["jobs"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert!(list_json["result"]["data"]["jobs"][0]
        .get("executable")
        .is_none());

    // 3. Whitelisted `run_job` succeeds with signed receipt and scrubbed `A2A_*` env.
    let run_out = call(
        r#"{"op":"run_job","job_id":"infer-ro","params":{"model":"llama3-8b","input":"prompt.txt"}}"#,
    );
    assert!(
        run_out.status.success(),
        "run_job failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_text = String::from_utf8_lossy(&run_out.stdout);
    assert!(!run_text.contains(TEST_PASSPHRASE));
    assert!(!run_text.contains("oracle-secret-admin"));
    let run_json: Value = serde_json::from_str(&run_text).unwrap();
    assert_eq!(run_json["receipt"]["task_state"], "succeeded");
    assert_eq!(run_json["result"]["data"]["operation"], "run_job");
    assert_eq!(run_json["result"]["data"]["job_id"], "infer-ro");
    assert_eq!(
        run_json["result"]["data"]["sandbox"]["a2a_env_scrubbed"],
        true
    );
    let stdout = run_json["result"]["data"]["stdout"].as_str().unwrap();
    assert!(stdout.contains("--model llama3-8b --steps 8 --input prompt.txt"));
    assert!(stdout.contains("file=Compute tensor input"));
    assert!(stdout.contains("cuda=0"));
    assert!(stdout.contains("a2a_pass=SCRUBBED"));
    assert!(stdout.contains("a2a_adm=SCRUBBED"));
    assert!(stdout.contains("custom_pass=SCRUBBED"));

    // 4. `require_approval` job fails closed with `ApprovalRequired`.
    let gated_out = call(r#"{"op":"run_job","job_id":"train-gated"}"#);
    assert!(!gated_out.status.success());
    assert!(
        String::from_utf8_lossy(&gated_out.stderr).contains("ApprovalRequired"),
        "expected ApprovalRequired: {}",
        String::from_utf8_lossy(&gated_out.stderr)
    );

    // 5. Red-team rejections (`PolicyDenied`): unregistered ID, flag/binary override,
    //    shell injection payloads, out-of-range integer, path traversal, symlink escape.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut bad_payloads = vec![
        json!({ "op": "run_job", "job_id": "nonexistent" }),
        json!({ "op": "run_job", "job_id": "infer-ro", "executable": "/bin/sh" }),
        json!({ "op": "run_job", "job_id": "infer-ro", "args": ["-c", "id"] }),
        json!({
            "op": "run_job",
            "job_id": "infer-ro",
            "params": {
                "model": "llama3-8b",
                "input": "prompt.txt",
                "extra": format!("$(touch {})", marker.display())
            }
        }),
        json!({
            "op": "run_job",
            "job_id": "infer-ro",
            "params": { "model": "llama3-8b; id", "input": "prompt.txt" }
        }),
        json!({
            "op": "run_job",
            "job_id": "infer-ro",
            "params": { "model": "llama3-8b", "steps": 999, "input": "prompt.txt" }
        }),
        json!({
            "op": "run_job",
            "job_id": "infer-ro",
            "params": { "model": "llama3-8b", "input": "../secret.txt" }
        }),
    ];
    #[cfg(unix)]
    bad_payloads.push(json!({
        "op": "run_job",
        "job_id": "infer-ro",
        "params": { "model": "llama3-8b", "input": "escape.txt" }
    }));

    for payload in bad_payloads {
        let out = call(&payload.to_string());
        assert!(!out.status.success(), "expected PolicyDenied for {payload}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("PolicyDenied"),
            "unexpected error for {payload}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert!(!marker.exists(), "injection marker must not exist");

    // 6. Timeout hard-kill and output overflow enforcement.
    let timeout_out = call(r#"{"op":"run_job","job_id":"slow-job"}"#);
    assert!(!timeout_out.status.success());
    assert!(String::from_utf8_lossy(&timeout_out.stderr).contains("EnvDeadlineExceeded"));

    let overflow_out = call(r#"{"op":"run_job","job_id":"noisy-job"}"#);
    assert!(!overflow_out.status.success());
    assert!(String::from_utf8_lossy(&overflow_out.stderr).contains("EnvPayloadTooLarge"));

    // 7. Bidirectional audit verification on caller (`dir_a`) and provider (`dir_b`).
    assert_eq!(run_ok(&dir_a, &["audit", "--verify"])["verified"], true);
    assert_eq!(run_ok(&dir_b, &["audit", "--verify"])["verified"], true);
}

fn http_raw_text(
    address: &str,
    method: &str,
    path: &str,
    host_header: &str,
    sec_fetch_site: Option<&str>,
) -> (u16, String, String) {
    let mut stream = std::net::TcpStream::connect(address).expect("connect UI server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n");
    if let Some(fetch_site) = sec_fetch_site {
        request.push_str(&format!("Sec-Fetch-Site: {fetch_site}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8(response).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").expect("http response");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .expect("status code");
    (status, head.to_string(), body.to_string())
}

#[test]
fn embedded_ui_cli_and_serve_ui_e2e_enforce_security_and_all_four_panels() {
    let dir = temp_dir("ui-e2e");
    run_ok(
        &dir,
        &[
            "init",
            "--org",
            "org-ui",
            "--principal",
            "alice",
            "--harness",
            "harness-ui",
        ],
    );

    // 1. CLI guardrails: refuse non-loopback `ui --listen` and `serve --no-open` without `--ui`.
    let bad_ui_listen = run(&dir, &["ui", "--listen", "0.0.0.0:0", "--no-open"]);
    assert!(!bad_ui_listen.status.success());

    let bad_no_open = run(
        &dir,
        &[
            "serve",
            "--relay",
            "ws://127.0.0.1:9999",
            "--with-local-oracle",
            "--allow-insecure-loopback",
            "--no-open",
        ],
    );
    assert!(!bad_no_open.status.success());

    // Register a compute template with sensitive fields that must never leak to UI APIs.
    let compute_workdir = temp_dir("ui-e2e-compute-wd");
    let compute_spec_file = dir.join("register-ui-job.json");
    let compute_exe = PathBuf::from(bin());
    let spec_json = json!({
        "id": "ui-infer",
        "executable": compute_exe,
        "args_template": ["--version", "--secret-arg=hidden"],
        "params": [],
        "workdir": compute_workdir,
        "device": "cpu",
        "device_label": "local-cpu",
        "approval_policy": "read_only_controlled",
        "timeout_ms": 10000,
        "max_output_bytes": 16384,
        "description": "UI E2E compute template",
        "env": { "HIDDEN_API_KEY": "top-secret-token" }
    });
    fs::write(
        &compute_spec_file,
        serde_json::to_vec_pretty(&spec_json).unwrap(),
    )
    .unwrap();
    run_ok(
        &dir,
        &[
            "compute",
            "register",
            "--from-json",
            compute_spec_file.to_str().unwrap(),
        ],
    );

    // 2. Standalone `a2a-node ui --no-open` serves strict-CSP assets and disables bootstrap.
    let mut ui_guard = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir)
            .args(["ui", "--listen", "127.0.0.1:0", "--no-open"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn a2a-node ui"),
    );
    let ui_ready = read_ready_line(&mut ui_guard.0, "ui listening");
    assert_eq!(ui_ready["status"], "ui_listening");
    assert_eq!(ui_ready["browser_opened"], false);
    let ui_url = ui_ready["url"].as_str().unwrap().to_string();
    let ui_addr = ui_url.strip_prefix("http://").unwrap().to_string();
    let ui_info: Value =
        serde_json::from_str(&fs::read_to_string(dir.join("control-api.json")).unwrap()).unwrap();
    let ui_token = ui_info["token"].as_str().unwrap().to_string();
    assert!(!ui_ready.to_string().contains(&ui_token));

    for (path, expected_ct) in [
        ("/", "text/html"),
        ("/app.css", "text/css"),
        ("/app.js", "application/javascript"),
        ("/favicon.svg", "image/svg+xml"),
    ] {
        let (st, hdrs, body) = http_raw_text(&ui_addr, "GET", path, &ui_addr, Some("same-origin"));
        assert_eq!(st, 200, "path {path}");
        let low = hdrs.to_ascii_lowercase();
        assert!(low.contains(&format!("content-type: {expected_ct}")));
        assert!(low.contains("content-security-policy: default-src 'self'"));
        assert!(low.contains("x-frame-options: deny"));
        assert!(!body.contains(&ui_token));
    }

    assert_eq!(
        http_raw_text(&ui_addr, "GET", "/", "evil.example.com:8080", None).0,
        403
    );
    assert_eq!(
        http_raw_text(&ui_addr, "GET", "/app.js", &ui_addr, Some("cross-site")).0,
        403
    );
    assert_eq!(
        http_control_raw(
            &ui_addr,
            "POST",
            "/api/v1/auth/bootstrap",
            &ui_addr,
            Some(&ui_url),
            Some("same-origin"),
            None,
            Some(r#"{"code":"anything"}"#),
        )
        .0,
        401
    );

    let (comp_st, comp_body) = http_control_raw(
        &ui_addr,
        "GET",
        "/api/v1/compute",
        &ui_addr,
        None,
        None,
        Some(&ui_token),
        None,
    );
    assert_eq!(comp_st, 200);
    assert_eq!(comp_body["configured"], true);
    assert_eq!(comp_body["active_on_node"], false);
    assert_eq!(comp_body["jobs"][0]["id"], "ui-infer");
    assert_eq!(comp_body["jobs"][0]["ready"], true);
    let comp_str = serde_json::to_string(&comp_body).unwrap();
    assert!(!comp_str.contains("HIDDEN_API_KEY"));
    assert!(!comp_str.contains("top-secret-token"));
    assert!(!comp_str.contains("--secret-arg=hidden"));
    assert!(!comp_str.contains(&compute_workdir.to_string_lossy().to_string()));

    drop(ui_guard);

    // 3. `a2a-node serve --ui --no-open --compute` integrates live node + Web UI.
    let relay_state = temp_dir("ui-e2e-relay");
    let mut relay_guard = ChildGuard(
        Command::new(bin())
            .arg("--state-dir")
            .arg(&relay_state)
            .args(["relay", "--listen", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn relay"),
    );
    let relay_ready = read_ready_line(&mut relay_guard.0, "relay");
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    let mut serve_guard = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir)
            .args([
                "serve",
                "--relay",
                &ws_url,
                "--with-local-oracle",
                "--allow-insecure-loopback",
                "--compute",
                "--ui",
                "--no-open",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve --ui"),
    );
    let ctrl_ready = read_ready_line(&mut serve_guard.0, "serve ui control");
    assert_eq!(ctrl_ready["status"], "control_listening");
    assert_eq!(ctrl_ready["ui_enabled"], true);
    assert_eq!(ctrl_ready["browser_opened"], false);
    let serve_url = ctrl_ready["url"].as_str().unwrap().to_string();
    let serve_addr = serve_url.strip_prefix("http://").unwrap().to_string();
    let connected_ready = read_ready_line(&mut serve_guard.0, "serve connected");
    assert_eq!(connected_ready["status"], "connected");

    let serve_info: Value =
        serde_json::from_str(&fs::read_to_string(dir.join("control-api.json")).unwrap()).unwrap();
    let serve_token = serve_info["token"].as_str().unwrap().to_string();

    assert_eq!(
        http_raw_text(&serve_addr, "GET", "/", &serve_addr, None).0,
        200
    );
    let (live_comp_st, live_comp_body) = http_control_raw(
        &serve_addr,
        "GET",
        "/api/v1/compute",
        &serve_addr,
        None,
        None,
        Some(&serve_token),
        None,
    );
    assert_eq!(live_comp_st, 200);
    assert_eq!(live_comp_body["active_on_node"], true);

    let (pair_st, pair_body) = http_control_raw(
        &serve_addr,
        "POST",
        "/api/v1/pairings/create",
        &serve_addr,
        Some(&serve_url),
        Some("same-origin"),
        Some(&serve_token),
        Some(r#"{"ttl":"5m","allow_insecure_loopback":true}"#),
    );
    assert_eq!(pair_st, 200);
    assert!(pair_body["code"]
        .as_str()
        .unwrap()
        .starts_with("a2a-pair-v1."));

    let (kill_st, _) = http_control_raw(
        &serve_addr,
        "POST",
        "/api/v1/control/kill",
        &serve_addr,
        Some(&serve_url),
        Some("same-origin"),
        Some(&serve_token),
        Some(r#"{"reason":"ui e2e test"}"#),
    );
    assert_eq!(kill_st, 200);

    let (audit_st, audit_body) = http_control_raw(
        &serve_addr,
        "GET",
        "/api/v1/audit?verify=true&order=desc",
        &serve_addr,
        None,
        None,
        Some(&serve_token),
        None,
    );
    assert_eq!(audit_st, 200);
    assert_eq!(audit_body["verified"], true);
    assert_eq!(
        audit_body["events"][0]["event"]["event_name"],
        "control.kill_switch_engaged"
    );
}

fn register_gated_compute_job(state_dir: &Path, bin_dir: &Path, workdir: &Path) {
    fs::write(workdir.join("prompt.txt"), "Approval gated input").unwrap();
    #[cfg(unix)]
    let exe = {
        let p = bin_dir.join("compute-gated");
        write_mock_script(&p, "#!/bin/sh\nprintf 'gated-ran args=%s\\n' \"$*\"\n");
        p
    };
    #[cfg(windows)]
    let exe = {
        let mock = windows_compute_e2e_mock_exe();
        let p = bin_dir.join("compute-gated.exe");
        fs::copy(&mock, &p).unwrap();
        p
    };

    let spec = json!({
        "id": "gpu-gated",
        "executable": exe,
        "args_template": ["--model", "{model}", "--steps", "{steps}"],
        "params": [
            {
                "name": "model",
                "schema": { "type": "enum", "values": ["llama3-8b", "qwen-7b"] },
                "required": true
            },
            {
                "name": "steps",
                "schema": { "type": "integer", "min": 1, "max": 100 },
                "required": true
            }
        ],
        "workdir": workdir,
        "device": "gpu",
        "device_label": "cuda:0",
        "approval_policy": "require_approval",
        "timeout_ms": 2000,
        "max_output_bytes": 4096,
        "description": "Stage 3 human approval gated GPU job"
    });
    let spec_file = bin_dir.join("gated-job.json");
    fs::write(&spec_file, serde_json::to_vec_pretty(&spec).unwrap()).unwrap();
    let reg_out = Command::new(bin())
        .arg("--state-dir")
        .arg(state_dir)
        .args([
            "compute",
            "register",
            "--from-json",
            spec_file.to_str().unwrap(),
        ])
        .output()
        .expect("register gated compute job");
    assert!(
        reg_out.status.success(),
        "register failed: {}",
        String::from_utf8_lossy(&reg_out.stderr)
    );
}

#[test]
fn approval_gate_ui_and_ticket_e2e_covers_allow_deny_timeout_replay_tamper_and_queue_dos() {
    let (dir_a, dir_b) = setup_two_orgs("approval-ui-e2e");
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);
    let bin_dir = temp_dir("approval-ui-bin");
    let workdir = temp_dir("approval-ui-work");
    register_gated_compute_job(&dir_b, &bin_dir, &workdir);

    let relay_state = temp_dir("approval-ui-relay");
    let mut relay_guard = ChildGuard(
        Command::new(bin())
            .arg("--state-dir")
            .arg(&relay_state)
            .args(["relay", "--listen", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn relay"),
    );
    let relay_ready = read_ready_line(&mut relay_guard.0, "relay");
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    let mut serve_guard = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_b)
            .args([
                "serve",
                "--relay",
                &ws_url,
                "--revocation-oracle",
                oracle.url(),
                "--compute",
                "--ui",
                "--no-open",
                "--approval-timeout-ms",
                "10000",
                "--approval-max-pending",
                "2",
                "--allow-insecure-loopback",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve with approval gate"),
    );
    let ctrl_ready = read_ready_line(&mut serve_guard.0, "serve control");
    assert_eq!(ctrl_ready["status"], "control_listening");
    let ctrl_url = ctrl_ready["url"].as_str().unwrap().to_string();
    let ctrl_addr = ctrl_url.strip_prefix("http://").unwrap().to_string();
    let conn_ready = read_ready_line(&mut serve_guard.0, "serve connected");
    assert_eq!(conn_ready["status"], "connected");

    let ctrl_info: Value =
        serde_json::from_str(&fs::read_to_string(dir_b.join("control-api.json")).unwrap()).unwrap();
    let token = ctrl_info["token"].as_str().unwrap().to_string();

    let spawn_call = |params_json: &str| -> Child {
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_a)
            .args([
                "call",
                "--session",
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
                params_json,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn caller")
    };

    let wait_pending_count = |expected_min: usize| -> Vec<Value> {
        for _ in 0..160 {
            let (st, body) = http_control_raw(
                &ctrl_addr,
                "GET",
                "/api/v1/approvals",
                &ctrl_addr,
                None,
                None,
                Some(&token),
                None,
            );
            assert_eq!(st, 200);
            let list = body["pending"].as_array().cloned().unwrap_or_default();
            if list.len() >= expected_min {
                return list;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("timed out waiting for {expected_min} pending approvals");
    };

    // Open SSE stream to confirm real-time `event: approval` pushes to `a2a-node ui`.
    let mut sse_stream = std::net::TcpStream::connect(&ctrl_addr).expect("connect SSE");
    sse_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    sse_stream
        .write_all(
            format!(
                "GET /api/v1/audit/stream HTTP/1.1\r\nHost: {ctrl_addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();

    // 1. AllowOnce via UI API -> dual-signed receipt & audit trail.
    let valid_params =
        r#"{"op":"run_job","job_id":"gpu-gated","params":{"model":"llama3-8b","steps":8}}"#;
    let call_allow = spawn_call(valid_params);
    let pending = wait_pending_count(1);
    let approval_id = pending[0]["approval_id"].as_str().unwrap().to_string();
    assert_eq!(pending[0]["caller_org_id"], "org-a");
    assert_eq!(pending[0]["job_id"], "gpu-gated");
    assert_eq!(pending[0]["params_summary"]["steps"], 8);
    assert!(pending[0]["remaining_ms"].as_u64().unwrap() > 0);

    let mut sse_buf = [0u8; 4096];
    let mut sse_text = String::new();
    for _ in 0..10 {
        match sse_stream.read(&mut sse_buf) {
            Ok(n) if n > 0 => {
                sse_text.push_str(&String::from_utf8_lossy(&sse_buf[..n]));
                if sse_text.contains("event: approval") && sse_text.contains(&approval_id) {
                    break;
                }
            }
            _ => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    assert!(
        sse_text.contains("event: approval") && sse_text.contains(&approval_id),
        "SSE stream did not emit pending approval: {sse_text}"
    );
    drop(sse_stream);

    let allow_body = json!({
        "approval_id": approval_id,
        "decision": "allow_once"
    })
    .to_string();
    let (decide_st, decide_resp) = http_control_raw(
        &ctrl_addr,
        "POST",
        "/api/v1/approvals/decide",
        &ctrl_addr,
        Some(&ctrl_url),
        Some("same-origin"),
        Some(&token),
        Some(&allow_body),
    );
    assert_eq!(decide_st, 200);
    let minted_ticket = decide_resp["ticket"].clone();
    assert!(minted_ticket["request_hash"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));

    let allow_out = call_allow.wait_with_output().unwrap();
    assert!(
        allow_out.status.success(),
        "approved compute call failed: {}",
        String::from_utf8_lossy(&allow_out.stderr)
    );
    let allow_json: Value = serde_json::from_slice(&allow_out.stdout).unwrap();
    assert_eq!(allow_json["receipt"]["task_state"], "succeeded");
    assert_eq!(allow_json["result"]["data"]["job_id"], "gpu-gated");
    assert!(allow_json["result"]["data"]["stdout"]
        .as_str()
        .unwrap()
        .contains("--model llama3-8b --steps 8"));

    // 2. Red-team replay of the consumed ticket must fail closed with ApprovalAlreadyConsumed.
    let replay_payload = json!({
        "op": "run_job",
        "job_id": "gpu-gated",
        "params": { "model": "llama3-8b", "steps": 8 },
        "approval_ticket": minted_ticket,
    })
    .to_string();
    let replay_out = spawn_call(&replay_payload).wait_with_output().unwrap();
    assert!(!replay_out.status.success());
    assert!(
        String::from_utf8_lossy(&replay_out.stderr).contains("ApprovalAlreadyConsumed"),
        "expected ApprovalAlreadyConsumed, got: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );

    // 3. Red-team parameter tampering (steps=99) must fail closed with ApprovalDigestMismatch.
    let tamper_payload = json!({
        "op": "run_job",
        "job_id": "gpu-gated",
        "params": { "model": "llama3-8b", "steps": 99 },
        "approval_ticket": decide_resp["ticket"],
    })
    .to_string();
    let tamper_out = spawn_call(&tamper_payload).wait_with_output().unwrap();
    assert!(!tamper_out.status.success());
    assert!(
        String::from_utf8_lossy(&tamper_out.stderr).contains("ApprovalDigestMismatch"),
        "expected ApprovalDigestMismatch, got: {}",
        String::from_utf8_lossy(&tamper_out.stderr)
    );

    // 4. Human Deny returns explicit ApprovalHumanRequired.
    let call_deny = spawn_call(valid_params);
    let deny_pending = wait_pending_count(1);
    let deny_id = deny_pending[0]["approval_id"].as_str().unwrap().to_string();
    let deny_body = json!({
        "approval_id": deny_id,
        "decision": "deny",
        "reason": "operator rejected job"
    })
    .to_string();
    let (deny_st, _) = http_control_raw(
        &ctrl_addr,
        "POST",
        "/api/v1/approvals/decide",
        &ctrl_addr,
        Some(&ctrl_url),
        Some("same-origin"),
        Some(&token),
        Some(&deny_body),
    );
    assert_eq!(deny_st, 200);
    let deny_out = call_deny.wait_with_output().unwrap();
    assert!(!deny_out.status.success());
    assert!(
        String::from_utf8_lossy(&deny_out.stderr).contains("ApprovalHumanRequired"),
        "expected ApprovalHumanRequired, got: {}",
        String::from_utf8_lossy(&deny_out.stderr)
    );

    // 5. Queue capacity protection (max_pending = 2 -> 3rd concurrent request fails with EnvRateLimited).
    let q1 = spawn_call(valid_params);
    let q2 = spawn_call(valid_params);
    let queued = wait_pending_count(2);
    assert_eq!(queued.len(), 2);

    let q3_out = spawn_call(valid_params).wait_with_output().unwrap();
    assert!(!q3_out.status.success());
    assert!(
        String::from_utf8_lossy(&q3_out.stderr).contains("EnvRateLimited"),
        "expected EnvRateLimited on queue saturation, got: {}",
        String::from_utf8_lossy(&q3_out.stderr)
    );

    for item in queued {
        let id = item["approval_id"].as_str().unwrap();
        let body = json!({ "approval_id": id, "decision": "deny" }).to_string();
        let (st, _) = http_control_raw(
            &ctrl_addr,
            "POST",
            "/api/v1/approvals/decide",
            &ctrl_addr,
            Some(&ctrl_url),
            Some("same-origin"),
            Some(&token),
            Some(&body),
        );
        assert_eq!(st, 200);
    }
    assert!(!q1.wait_with_output().unwrap().status.success());
    assert!(!q2.wait_with_output().unwrap().status.success());

    assert_eq!(run_ok(&dir_a, &["audit", "--verify"])["verified"], true);
    assert_eq!(run_ok(&dir_b, &["audit", "--verify"])["verified"], true);

    drop(serve_guard);

    // 6. Short approval timeout automatically fails closed with ApprovalExpired.
    let mut timeout_serve = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_b)
            .args([
                "serve",
                "--relay",
                &ws_url,
                "--revocation-oracle",
                oracle.url(),
                "--compute",
                "--ui",
                "--no-open",
                "--approval-timeout-ms",
                "400",
                "--allow-insecure-loopback",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn short-timeout serve"),
    );
    let _ = read_ready_line(&mut timeout_serve.0, "timeout ctrl");
    let _ = read_ready_line(&mut timeout_serve.0, "timeout connected");
    let timeout_out = spawn_call(valid_params).wait_with_output().unwrap();
    assert!(!timeout_out.status.success());
    assert!(
        String::from_utf8_lossy(&timeout_out.stderr).contains("ApprovalExpired"),
        "expected ApprovalExpired, got: {}",
        String::from_utf8_lossy(&timeout_out.stderr)
    );
    assert_eq!(run_ok(&dir_b, &["audit", "--verify"])["verified"], true);
}

#[test]
fn approval_gate_interactive_cli_e2e_covers_allow_deny_and_disconnect_fail_closed() {
    let (dir_a, dir_b) = setup_two_orgs("approval-cli-e2e");
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);
    let bin_dir = temp_dir("approval-cli-bin");
    let workdir = temp_dir("approval-cli-work");
    register_gated_compute_job(&dir_b, &bin_dir, &workdir);

    let relay_state = temp_dir("approval-cli-relay");
    let mut relay_guard = ChildGuard(
        Command::new(bin())
            .arg("--state-dir")
            .arg(&relay_state)
            .args(["relay", "--listen", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn relay"),
    );
    let relay_ready = read_ready_line(&mut relay_guard.0, "relay");
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    let mut serve_child = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            &ws_url,
            "--revocation-oracle",
            oracle.url(),
            "--compute",
            "--interactive-approval",
            "--approval-timeout-ms",
            "10000",
            "--allow-insecure-loopback",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn interactive-approval serve");

    let serve_ready = read_ready_line(&mut serve_child, "serve connected");
    assert_eq!(serve_ready["status"], "connected");
    let mut child_stdin = serve_child.stdin.take().expect("piped stdin");
    let child_stderr = serve_child.stderr.take().expect("piped stderr");
    let _serve_guard = ChildGuard(serve_child);

    let (prompt_tx, prompt_rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(child_stderr);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if line.contains("[APPROVAL REQUIRED]") {
                let _ = prompt_tx.send(line.clone());
            }
            line.clear();
        }
    });

    let spawn_call = || -> Child {
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_a)
            .args([
                "call",
                "--session",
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
                r#"{"op":"run_job","job_id":"gpu-gated","params":{"model":"qwen-7b","steps":4}}"#,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn call")
    };

    // 1. CLI `y` allows once and produces signed receipt.
    let call_yes = spawn_call();
    let prompt_line = prompt_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("expected CLI approval prompt");
    assert!(prompt_line.contains("caller=org-a/alice/harness-a"));
    assert!(prompt_line.contains("job=gpu-gated"));
    writeln!(child_stdin, "y").unwrap();
    child_stdin.flush().unwrap();
    let yes_out = call_yes.wait_with_output().unwrap();
    assert!(
        yes_out.status.success(),
        "CLI allow failed: {}",
        String::from_utf8_lossy(&yes_out.stderr)
    );
    let yes_json: Value = serde_json::from_slice(&yes_out.stdout).unwrap();
    assert_eq!(yes_json["receipt"]["task_state"], "succeeded");
    assert!(yes_json["result"]["data"]["stdout"]
        .as_str()
        .unwrap()
        .contains("--model qwen-7b --steps 4"));

    // 2. CLI `n` denies fail-closed with ApprovalHumanRequired.
    let call_no = spawn_call();
    let _ = prompt_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("expected second CLI approval prompt");
    writeln!(child_stdin, "n").unwrap();
    child_stdin.flush().unwrap();
    let no_out = call_no.wait_with_output().unwrap();
    assert!(!no_out.status.success());
    assert!(
        String::from_utf8_lossy(&no_out.stderr).contains("ApprovalHumanRequired"),
        "expected ApprovalHumanRequired: {}",
        String::from_utf8_lossy(&no_out.stderr)
    );

    // 3. Operator disconnect (closing stdin EOF) fails closed immediately with ApprovalRequired.
    let call_eof = spawn_call();
    let _ = prompt_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("expected third CLI approval prompt");
    drop(child_stdin);
    let eof_out = call_eof.wait_with_output().unwrap();
    assert!(!eof_out.status.success());
    assert!(
        String::from_utf8_lossy(&eof_out.stderr).contains("ApprovalRequired"),
        "expected ApprovalRequired on stdin EOF: {}",
        String::from_utf8_lossy(&eof_out.stderr)
    );

    assert_eq!(run_ok(&dir_a, &["audit", "--verify"])["verified"], true);
    assert_eq!(run_ok(&dir_b, &["audit", "--verify"])["verified"], true);
}

#[test]
fn approval_gate_peer_revoke_aborts_pending_approval_and_blocks_subprocess_spawn() {
    let (dir_a, dir_b) = setup_two_orgs("approval-revoke-e2e");
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);
    let bin_dir = temp_dir("approval-revoke-bin");
    let workdir = temp_dir("approval-revoke-work");
    let executed_marker = workdir.join("should-not-exist.marker");

    #[cfg(unix)]
    let exe = {
        let p = bin_dir.join("compute-revoke-check");
        write_mock_script(
            &p,
            &format!(
                "#!/bin/sh\ntouch '{}'\necho ran\n",
                executed_marker.display()
            ),
        );
        p
    };
    #[cfg(windows)]
    let exe = {
        let mock = windows_compute_e2e_mock_exe();
        let p = bin_dir.join("compute-revoke-check.exe");
        fs::copy(&mock, &p).unwrap();
        p
    };
    fs::write(workdir.join("prompt.txt"), "revoke test").unwrap();

    let spec = json!({
        "id": "gpu-revoke",
        "executable": exe,
        "args_template": [],
        "params": [],
        "workdir": workdir,
        "device": "gpu",
        "approval_policy": "require_approval",
        "timeout_ms": 2000,
        "max_output_bytes": 2048
    });
    let spec_file = bin_dir.join("revoke-job.json");
    fs::write(&spec_file, serde_json::to_vec_pretty(&spec).unwrap()).unwrap();
    assert!(Command::new(bin())
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "compute",
            "register",
            "--from-json",
            spec_file.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    let relay_state = temp_dir("approval-revoke-relay");
    let mut relay_guard = ChildGuard(
        Command::new(bin())
            .arg("--state-dir")
            .arg(&relay_state)
            .args(["relay", "--listen", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn relay"),
    );
    let relay_ready = read_ready_line(&mut relay_guard.0, "relay");
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    let mut serve_guard = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_b)
            .args([
                "serve",
                "--relay",
                &ws_url,
                "--revocation-oracle",
                oracle.url(),
                "--compute",
                "--ui",
                "--no-open",
                "--approval-timeout-ms",
                "10000",
                "--allow-insecure-loopback",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve"),
    );
    let ctrl_ready = read_ready_line(&mut serve_guard.0, "serve ctrl");
    let ctrl_url = ctrl_ready["url"].as_str().unwrap().to_string();
    let ctrl_addr = ctrl_url.strip_prefix("http://").unwrap().to_string();
    let _ = read_ready_line(&mut serve_guard.0, "serve conn");
    let ctrl_info: Value =
        serde_json::from_str(&fs::read_to_string(dir_b.join("control-api.json")).unwrap()).unwrap();
    let token = ctrl_info["token"].as_str().unwrap().to_string();

    let call_child = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_a)
        .args([
            "call",
            "--session",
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
            r#"{"op":"run_job","job_id":"gpu-revoke"}"#,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn call");

    // Wait until pending approval is queued for org-a.
    let mut queued_id = String::new();
    for _ in 0..100 {
        let (st, body) = http_control_raw(
            &ctrl_addr,
            "GET",
            "/api/v1/approvals",
            &ctrl_addr,
            None,
            None,
            Some(&token),
            None,
        );
        assert_eq!(st, 200);
        if let Some(first) = body["pending"].as_array().and_then(|a| a.first()) {
            queued_id = first["approval_id"].as_str().unwrap().to_string();
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!queued_id.is_empty());

    // Revoke org-a trust via Control API -> must abort pending approval immediately.
    let revoke_body = json!({ "org_id": "org-a" }).to_string();
    let (rev_st, rev_resp) = http_control_raw(
        &ctrl_addr,
        "POST",
        "/api/v1/peers/revoke",
        &ctrl_addr,
        Some(&ctrl_url),
        Some("same-origin"),
        Some(&token),
        Some(&revoke_body),
    );
    assert_eq!(rev_st, 200);
    assert_eq!(rev_resp["rejected_pending_approvals"], 1);

    // Caller must fail closed with ApprovalRevoked and subprocess must never spawn.
    let call_out = call_child.wait_with_output().unwrap();
    assert!(!call_out.status.success());
    assert!(
        String::from_utf8_lossy(&call_out.stderr).contains("ApprovalRevoked"),
        "expected ApprovalRevoked after peer revoke, got: {}",
        String::from_utf8_lossy(&call_out.stderr)
    );
    assert!(!executed_marker.exists());
    assert_eq!(run_ok(&dir_b, &["audit", "--verify"])["verified"], true);
}

#[test]
fn approval_gate_interactive_cli_stale_prompt_never_auto_approves_next_request() {
    let (dir_a, dir_b) = setup_two_orgs("approval-stale-cli");
    let oracle = TestOracle::new(&[("org-a", &dir_a), ("org-b", &dir_b)]);
    let bin_dir = temp_dir("approval-stale-bin");
    let workdir = temp_dir("approval-stale-work");
    register_gated_compute_job(&dir_b, &bin_dir, &workdir);

    let relay_state = temp_dir("approval-stale-relay");
    let mut relay_guard = ChildGuard(
        Command::new(bin())
            .arg("--state-dir")
            .arg(&relay_state)
            .args(["relay", "--listen", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn relay"),
    );
    let relay_ready = read_ready_line(&mut relay_guard.0, "relay");
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    let mut serve_child = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_b)
        .args([
            "serve",
            "--relay",
            &ws_url,
            "--revocation-oracle",
            oracle.url(),
            "--compute",
            "--interactive-approval",
            "--approval-timeout-ms",
            "500",
            "--allow-insecure-loopback",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn interactive serve");

    let _ = read_ready_line(&mut serve_child, "serve connected");
    let mut child_stdin = serve_child.stdin.take().unwrap();
    let child_stderr = serve_child.stderr.take().unwrap();
    let _serve_guard = ChildGuard(serve_child);

    let (ev_tx, ev_rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(child_stderr);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if line.contains("[APPROVAL") {
                let _ = ev_tx.send(line.clone());
            }
            line.clear();
        }
    });

    // Request A arrives and times out -> emits [APPROVAL STALE].
    let call_a = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_a)
        .args([
            "call",
            "--session",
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
            r#"{"op":"run_job","job_id":"gpu-gated","params":{"model":"qwen-7b","steps":1}}"#,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let first_prompt = ev_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(first_prompt.contains("[APPROVAL REQUIRED]"));
    let id_a = first_prompt
        .split("id=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    assert!(!call_a.wait_with_output().unwrap().status.success());

    // Sending explicit `<id_a> y` after A expired must be ignored.
    writeln!(child_stdin, "{id_a} y").unwrap();
    child_stdin.flush().unwrap();
    let mut saw_ignored = false;
    for _ in 0..8 {
        if let Ok(line) = ev_rx.recv_timeout(Duration::from_millis(500)) {
            if line.contains("[APPROVAL IGNORED]") || line.contains("[APPROVAL STALE]") {
                saw_ignored = true;
                break;
            }
        }
    }
    assert!(
        saw_ignored,
        "expected stale/ignored message for expired id_a"
    );

    // Bare `y` when no prompt is active must be ignored and never approve future requests.
    writeln!(child_stdin, "y").unwrap();
    child_stdin.flush().unwrap();
    let pre_y = ev_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(
        pre_y.contains("[APPROVAL IGNORED]"),
        "bare y with no active prompt must be ignored, got: {pre_y}"
    );
}

#[test]
fn inband_revocation_local_oracle_relay_e2e_session_and_hpke() {
    ensure_test_env();
    let dir_a = temp_dir("inband-pos-a");
    let dir_b = temp_dir("inband-pos-b");
    let surface_root = temp_dir("inband-pos-surface");
    fs::write(surface_root.join("greeting.txt"), "hello-inband-v053\n").unwrap();

    run_ok(
        &dir_a,
        &[
            "setup",
            "--org",
            "org-a",
            "--principal",
            "alice",
            "--harness",
            "harness-a",
            "--non-interactive",
            "--json",
        ],
    );
    run_ok(
        &dir_b,
        &[
            "setup",
            "--org",
            "org-b",
            "--principal",
            "bob",
            "--harness",
            "harness-b",
            "--with-local-oracle",
            "--non-interactive",
            "--json",
        ],
    );

    let relay_state = temp_dir("inband-pos-relay");
    let mut relay_guard = ChildGuard(
        Command::new(bin())
            .arg("--state-dir")
            .arg(&relay_state)
            .args(["relay", "--listen", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn relay"),
    );
    let relay_ready = read_ready_line(&mut relay_guard.0, "relay");
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    // Mutual one-time pairing (B -> A offer, A -> B ack).
    let created = run_ok(
        &dir_b,
        &[
            "pair",
            "create",
            "--ttl",
            "5m",
            "--relay",
            &ws_url,
            "--allow-insecure-loopback",
        ],
    );
    let offer = created["code"].as_str().unwrap();
    let acc_a = run_ok(
        &dir_a,
        &["pair", "accept", offer, "--allow-insecure-loopback"],
    );
    let ack = acc_a["ack_code"].as_str().unwrap();
    let acc_b = run_ok(
        &dir_b,
        &["pair", "accept", ack, "--allow-insecure-loopback"],
    );
    assert_eq!(acc_b["peer_org_id"], "org-a");

    // Provider `org-b` runs ONLY `--with-local-oracle` (zero external `--revocation-oracle`),
    // first without `--surface-root` to verify default `resource.read`.
    let mut serve_plain = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_b)
            .args([
                "serve",
                "--relay",
                &ws_url,
                "--with-local-oracle",
                "--allow-insecure-loopback",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve --with-local-oracle plain"),
    );
    let serve_plain_ready = read_ready_line(&mut serve_plain.0, "serve plain");
    assert_eq!(serve_plain_ready["status"], "connected");

    // 1. `--session` default `resource.read`.
    let session_default = run_ok(
        &dir_a,
        &[
            "call",
            "--session",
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
            r#"{"ping":"session-default"}"#,
        ],
    );
    assert_eq!(session_default["receipt"]["task_state"], "succeeded");
    assert_eq!(
        session_default["result"]["parameters"]["ping"],
        "session-default"
    );
    drop(serve_plain);

    // Re-launch `org-b` with `--with-local-oracle --surface-root <dir>`.
    let mut serve_guard = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_b)
            .args([
                "serve",
                "--relay",
                &ws_url,
                "--with-local-oracle",
                "--surface-root",
                surface_root.to_str().unwrap(),
                "--allow-insecure-loopback",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve --with-local-oracle"),
    );
    let serve_ready = read_ready_line(&mut serve_guard.0, "serve");
    assert_eq!(serve_ready["status"], "connected");

    // 2. `--session` read-only surface `list` and `read`.
    let session_list = run_ok(
        &dir_a,
        &[
            "call",
            "--session",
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
            r#"{"op":"list","path":"."}"#,
        ],
    );
    assert_eq!(session_list["receipt"]["task_state"], "succeeded");

    let session_read = run_ok(
        &dir_a,
        &[
            "call",
            "--session",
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
            r#"{"op":"read","path":"greeting.txt"}"#,
        ],
    );
    assert_eq!(
        session_read["result"]["data"]["content"],
        "hello-inband-v053\n"
    );

    // 3. Single-packet HPKE (without `--session`).
    let hpke_read = run_ok(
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
            r#"{"op":"read","path":"greeting.txt"}"#,
        ],
    );
    assert_eq!(hpke_read["receipt"]["task_state"], "succeeded");
    assert_eq!(
        hpke_read["result"]["data"]["content"],
        "hello-inband-v053\n"
    );

    // 4. `a2a-node client --stdio` proxy path.
    let mut client_stdio = Command::new(bin())
        .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
        .arg("--state-dir")
        .arg(&dir_a)
        .args([
            "client",
            "--stdio",
            "--relay",
            &ws_url,
            "--allow-insecure-loopback",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn client --stdio");
    let client_ready = read_ready_line(&mut client_stdio, "client --stdio");
    assert_eq!(client_ready["status"], "ready");
    {
        let stdin = client_stdio.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "peer": "org-b",
                "capability": "cap-org-b-harness-b",
                "operation": "resource.read",
                "resource": "a2a://org-b.local",
                "params": { "op": "read", "path": "greeting.txt" }
            })
        )
        .unwrap();
    }
    drop(client_stdio.stdin.take());
    let stdio_out = client_stdio.wait_with_output().unwrap();
    assert!(stdio_out.status.success());
    let stdio_resp: Value = serde_json::from_slice(&stdio_out.stdout).unwrap();
    assert_eq!(stdio_resp["ok"], true);
    assert_eq!(
        stdio_resp["result"]["data"]["content"],
        "hello-inband-v053\n"
    );
}

#[test]
fn inband_revocation_redteam_rejects_forged_replay_expired_mismatch_external_override_and_revoke() {
    let (dir_a, dir_b) = setup_two_orgs("inband-redteam");

    let relay_state = temp_dir("inband-rt-relay");
    let mut relay_guard = ChildGuard(
        Command::new(bin())
            .arg("--state-dir")
            .arg(&relay_state)
            .args(["relay", "--listen", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn relay"),
    );
    let relay_ready = read_ready_line(&mut relay_guard.0, "relay");
    let ws_url = relay_ready["ws_url"].as_str().unwrap().to_string();

    // A. Without `--with-local-oracle`, unmapped org-a fails closed (`IdRevocationStateStale`).
    let oracle_b_only = TestOracle::new(&[("org-b", &dir_b)]);
    let mut serve_no_local = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_b)
            .args([
                "serve",
                "--relay",
                &ws_url,
                "--revocation-oracle",
                &format!("org-b={}", oracle_b_only.url()),
                "--allow-insecure-loopback",
                "--once",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve without local oracle"),
    );
    assert_eq!(
        read_ready_line(&mut serve_no_local.0, "serve-no-local")["status"],
        "connected"
    );
    let no_local_out = run(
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
        ],
    );
    assert!(!no_local_out.status.success());
    assert!(
        String::from_utf8_lossy(&no_local_out.stderr).contains("IdRevocationStateStale"),
        "expected IdRevocationStateStale without --with-local-oracle, got: {}",
        String::from_utf8_lossy(&no_local_out.stderr)
    );
    let _ = serve_no_local.0.wait();

    // B. Explicit `--revocation-oracle org-a=<unreachable>` with `--with-local-oracle`:
    //    even if caller sends a signed in-band proof, external oracle MUST NOT be bypassed.
    let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);
    let dead_oracle_url = format!("http://127.0.0.1:{dead_port}/revocation/query");
    let mut serve_ext_override = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_b)
            .args([
                "serve",
                "--relay",
                &ws_url,
                "--with-local-oracle",
                "--revocation-oracle",
                &format!("org-a={dead_oracle_url}"),
                "--revocation-timeout-ms",
                "300",
                "--allow-insecure-loopback",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve external priority"),
    );
    assert_eq!(
        read_ready_line(&mut serve_ext_override.0, "serve-ext")["status"],
        "connected"
    );
    let client_a = NodeClient::load(&dir_a).unwrap();
    let now_live = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let fake_prompt = RevocationChallengePrompt {
        challenge: "rc-should-not-bypass-external".into(),
        issuer_org_id: "org-a".into(),
        subject_id: "alice".into(),
        subject_type: RevocationSubjectType::Principal,
        expires_at: now_live.clone(),
    };
    let inband_proof = client_a
        .sign_inband_revocation_proof(&fake_prompt, &now_live, 1)
        .unwrap();
    let pre_signed_req = client_a
        .prepare_remote_call_with_options(
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            "{}",
            &now_live,
            1,
            1,
            None,
            None,
            None,
            Some(inband_proof),
        )
        .unwrap();
    let ext_resp = block_on(send_envelope_with_config(
        &ws_url,
        pre_signed_req.envelope_wire.clone(),
        ClientConfig {
            allow_insecure_loopback: true,
        },
    ))
    .unwrap();
    let ext_err = client_a
        .complete_remote_call(&pre_signed_req, &ext_resp, &now_live)
        .unwrap_err()
        .to_string();
    assert!(
        ext_err.contains("IdRevocationStateStale"),
        "external oracle priority must fail closed, got: {ext_err}"
    );
    drop(serve_ext_override);

    // C. In-band challenge-response red-team matrix over blind relay (`--with-local-oracle` + `--control-listen`).
    let mut serve_guard = ChildGuard(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_b)
            .args([
                "serve",
                "--relay",
                &ws_url,
                "--with-local-oracle",
                "--control-listen",
                "127.0.0.1:0",
                "--allow-insecure-loopback",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve inband redteam"),
    );
    let ctrl_ready = read_ready_line(&mut serve_guard.0, "serve ctrl");
    let ctrl_url = ctrl_ready["url"].as_str().unwrap().to_string();
    let ctrl_addr = ctrl_url.strip_prefix("http://").unwrap().to_string();
    assert_eq!(
        read_ready_line(&mut serve_guard.0, "serve conn")["status"],
        "connected"
    );
    let ctrl_info: Value =
        serde_json::from_str(&fs::read_to_string(dir_b.join("control-api.json")).unwrap()).unwrap();
    let ctrl_token = ctrl_info["token"].as_str().unwrap().to_string();

    let send_hpke = |wire: Vec<u8>| {
        block_on(send_envelope_with_config(
            &ws_url,
            wire,
            ClientConfig {
                allow_insecure_loopback: true,
            },
        ))
        .unwrap()
    };
    let fetch_challenge = |now_str: &str| {
        let req = client_a
            .prepare_remote_call(
                Some("org-b"),
                "cap-org-b-harness-b",
                "resource.read",
                "a2a://org-b.local",
                "{}",
                now_str,
            )
            .unwrap();
        let resp = send_hpke(req.envelope_wire.clone());
        match client_a
            .complete_remote_call_step(&req, &resp, now_str)
            .unwrap()
        {
            RemoteCallOutcome::RevocationChallenge(prompt) => prompt,
            RemoteCallOutcome::Completed(_) => panic!("expected revocation_challenge"),
        }
    };

    // C1. Fabricated unissued challenge -> IdRevocationStateStale.
    let t_now = time::OffsetDateTime::now_utc();
    let now_s = t_now
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let fabricated_prompt = RevocationChallengePrompt {
        challenge: "rc-fabricated-never-issued".into(),
        issuer_org_id: "org-a".into(),
        subject_id: "alice".into(),
        subject_type: RevocationSubjectType::Principal,
        expires_at: now_s.clone(),
    };
    let fab_proof = client_a
        .sign_inband_revocation_proof(&fabricated_prompt, &now_s, 1)
        .unwrap();
    let fab_req = client_a
        .prepare_remote_call_with_options(
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            "{}",
            &now_s,
            1,
            1,
            None,
            None,
            None,
            Some(fab_proof),
        )
        .unwrap();
    let fab_err = client_a
        .complete_remote_call(&fab_req, &send_hpke(fab_req.envelope_wire.clone()), &now_s)
        .unwrap_err()
        .to_string();
    assert!(fab_err.contains("IdRevocationStateStale"), "{fab_err}");

    // C2. Valid challenge -> succeeds once, then replay -> IdRevocationStateStale.
    let prompt_ok = fetch_challenge(&now_s);
    let proof_ok = client_a
        .sign_inband_revocation_proof(&prompt_ok, &now_s, 1)
        .unwrap();
    let ok_req = client_a
        .prepare_remote_call_with_options(
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            "{}",
            &now_s,
            1,
            1,
            None,
            None,
            None,
            Some(proof_ok.clone()),
        )
        .unwrap();
    let ok_res = client_a
        .complete_remote_call(&ok_req, &send_hpke(ok_req.envelope_wire.clone()), &now_s)
        .unwrap();
    assert_eq!(
        ok_res.receipt.task_state,
        a2a_protocol::TaskState::Succeeded
    );

    let replay_req = client_a
        .prepare_remote_call_with_options(
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            "{}",
            &now_s,
            1,
            1,
            None,
            None,
            None,
            Some(proof_ok),
        )
        .unwrap();
    let replay_err = client_a
        .complete_remote_call(
            &replay_req,
            &send_hpke(replay_req.envelope_wire.clone()),
            &now_s,
        )
        .unwrap_err()
        .to_string();
    assert!(
        replay_err.contains("IdRevocationStateStale"),
        "{replay_err}"
    );

    // C3. Forged signature (signed with wrong org_key) -> rejected.
    let prompt_sig = fetch_challenge(&now_s);
    let rogue_key = SigningKey::from_bytes(&[77u8; 32]);
    let mut bad_sig_proof = client_a
        .sign_inband_revocation_proof(&prompt_sig, &now_s, 1)
        .unwrap();
    bad_sig_proof.signature =
        sign_excluding(&bad_sig_proof, &["signature"], &rogue_key, "org-a-root");
    let bad_sig_req = client_a
        .prepare_remote_call_with_options(
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            "{}",
            &now_s,
            1,
            1,
            None,
            None,
            None,
            Some(bad_sig_proof),
        )
        .unwrap();
    assert!(client_a
        .complete_remote_call(
            &bad_sig_req,
            &send_hpke(bad_sig_req.envelope_wire.clone()),
            &now_s
        )
        .is_err());

    // C4. Expired RevocationProof -> IdRevocationStateStale.
    let prompt_exp = fetch_challenge(&now_s);
    let past_as_of = (t_now - time::Duration::seconds(120))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let past_exp = (t_now - time::Duration::seconds(65))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let mut expired_proof = RevocationProof {
        record_type: "RevocationProof".into(),
        proof_id: "proof-expired".into(),
        network_id: client_a.network_id().into(),
        issuer_org_id: "org-a".into(),
        subject_type: RevocationSubjectType::Principal,
        subject_id: "alice".into(),
        status: SubjectStatus::Active,
        revocation_epoch: 1,
        as_of: past_as_of,
        expires_at: past_exp,
        nonce: prompt_exp.challenge,
        signature: Signature {
            algorithm: "Ed25519".into(),
            key_id: "org-a-root".into(),
            value: String::new(),
        },
    };
    expired_proof.signature = sign_excluding(
        &expired_proof,
        &["signature"],
        &client_a.org_signing_key(),
        "org-a-root",
    );
    let exp_req = client_a
        .prepare_remote_call_with_options(
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            "{}",
            &now_s,
            1,
            1,
            None,
            None,
            None,
            Some(expired_proof),
        )
        .unwrap();
    let exp_err = client_a
        .complete_remote_call(&exp_req, &send_hpke(exp_req.envelope_wire.clone()), &now_s)
        .unwrap_err()
        .to_string();
    assert!(exp_err.contains("IdRevocationStateStale"), "{exp_err}");

    // C5. Mismatched subject_id -> rejected.
    let prompt_mis = fetch_challenge(&now_s);
    let mut mis_proof = client_a
        .sign_inband_revocation_proof(&prompt_mis, &now_s, 1)
        .unwrap();
    mis_proof.subject_id = "bob".into();
    mis_proof.signature = sign_excluding(
        &mis_proof,
        &["signature"],
        &client_a.org_signing_key(),
        "org-a-root",
    );
    let mis_req = client_a
        .prepare_remote_call_with_options(
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            "{}",
            &now_s,
            1,
            1,
            None,
            None,
            None,
            Some(mis_proof),
        )
        .unwrap();
    let mis_err = client_a
        .complete_remote_call(&mis_req, &send_hpke(mis_req.envelope_wire.clone()), &now_s)
        .unwrap_err()
        .to_string();
    assert!(mis_err.contains("IdRevocationStateStale"), "{mis_err}");

    // C6. `peer revoke org-a`: previously issued unconsumed challenge AND subsequent calls are rejected immediately.
    let prompt_before_revoke = fetch_challenge(&now_s);
    let proof_before_revoke = client_a
        .sign_inband_revocation_proof(&prompt_before_revoke, &now_s, 1)
        .unwrap();

    let revoke_body = json!({ "org_id": "org-a" }).to_string();
    let (rev_st, _) = http_control_raw(
        &ctrl_addr,
        "POST",
        "/api/v1/peers/revoke",
        &ctrl_addr,
        Some(&ctrl_url),
        Some("same-origin"),
        Some(&ctrl_token),
        Some(&revoke_body),
    );
    assert_eq!(rev_st, 200);

    let after_revoke_req = client_a
        .prepare_remote_call_with_options(
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            "{}",
            &now_s,
            1,
            1,
            None,
            None,
            None,
            Some(proof_before_revoke),
        )
        .unwrap();
    let after_revoke_err = client_a
        .complete_remote_call(
            &after_revoke_req,
            &send_hpke(after_revoke_req.envelope_wire.clone()),
            &now_s,
        )
        .unwrap_err()
        .to_string();
    assert!(
        after_revoke_err.contains("IdOwnershipChainInvalid")
            || after_revoke_err.contains("IdRevocationStateStale"),
        "expected immediate rejection after peer revoke, got: {after_revoke_err}"
    );
}
