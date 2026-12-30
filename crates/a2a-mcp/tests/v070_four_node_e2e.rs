#![forbid(unsafe_code)]

//! Real 4-Node Star Multi-Hop + Sealed Drop E2E Test (`v070_four_node_e2e.rs`):
//!
//! Topology (pure star control plane — A, B, C NEVER trust or talk to each
//! other via A2A-Link; only Initiator orchestrates over one real BlindRelay):
//!   - Initiator (`a2a-mcp` stdio server, `org-initiator`)
//!   - Node A (`org-node-a`): Controlled Agent Surface (`a2a_operate`) with
//!     Local Controlled Egress Policy Proxy + output credential redaction
//!   - Node B (`org-node-b`): High-Speed Native Rust Transfer Surface
//!     (`a2a_transfer_run` in `sealed_drop` and `direct_return` modes)
//!   - Node C (`org-node-c`): Local Isolated Storage Drop Surface
//!     (`a2a_drop_create`, one-time blind HTTP PUT, `a2a_drop_claim`)
//!   - Origin HTTP Server: serves a multi-chunk payload (~180 KiB)
//!
//! Flow verified end-to-end:
//!   1. `a2a_find(circle="friend")` / `a2a_find(surface_kind=...)` filters peers.
//!   2. `Initiator -> Node A (a2a_operate)`: fake agent returns the origin URL
//!      PLUS leaked `Cookie:` and `Authorization: Bearer ...` secrets; verifies
//!      deterministic redaction strips all secrets (`redaction_count >= 2`) while
//!      returning the clean URL.
//!   3. `Initiator -> Node C (a2a_drop_create)`: creates owner-bound one-time slot.
//!   4. `Initiator -> Node B (a2a_transfer_run, mode="sealed_drop")`: `a2a-mcp`
//!      generates ephemeral in-memory `K_data` (never sent to C, never written to
//!      disk), Node B pulls from Origin HTTP, encrypts streaming ChaCha20-Poly1305
//!      (`A2SD` v1), directly PUTs ciphertext to Node C's one-time upload endpoint,
//!      and returns `sha256_plain` + `sha256_cipher`.
//!   5. Negative checks on Node C: raw disk file starts with `A2SD` and contains
//!      NO plaintext; replaying Node C's `upload_token` returns 409 Conflict;
//!      non-owner calling `drop.claim` fails with `PolicyDenied`.
//!   6. `Initiator -> Node C (a2a_drop_claim)`: verifies dual `sha256_cipher`
//!      match against Node B's receipt, decrypts locally with in-memory `K_data`,
//!      writes plaintext file, and verifies 100% byte-for-byte & SHA-256 identity!
//!   7. `Initiator -> Node B (a2a_transfer_run, mode="direct_return")`: fetches
//!      a small payload directly without contacting Node C.

use a2a_protocol::StandardSurfaceKind;
use a2a_runtime::{
    encrypt_sealed_bytes, export_peer, import_peer, init, save_agent_surface_config,
    update_peer_policy, AgentSurfaceConfig, AsyncJobManager, BoundReferenceOracle,
    ControlledAgentExecutor, ControlledAgentProfile, ControlledAgentsConfig, DropStorageBackend,
    LocalDropStorage, NativeHttpTransferEngine, NodeServer, OracleClientConfig, OracleIssuer,
    PeerApprovalMode, PeerPolicy, ProbeContext, ReferenceOracle, ReferenceOracleConfig,
    RevocationOracleRouter, StorageDropExecutor, TransferConfig, TransferSurfaceExecutor,
    TrustCircle, AGENT_SURFACE_VERSION, CONTROLLED_AGENTS_VERSION, TRANSFER_CONFIG_VERSION,
};
use a2a_transport::{bind_blind_relay, ClientConfig, OutboundRelayTransport, ProviderTransport};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Once};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const TEST_PASSPHRASE: &str = "v070-four-node-e2e-passphrase";
static ENV_INIT: Once = Once::new();
static COUNTER: AtomicU64 = AtomicU64::new(0);

fn ensure_env() {
    ENV_INIT.call_once(|| std::env::set_var("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE));
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_a2a-mcp")
}

fn fresh_dir(label: &str) -> PathBuf {
    let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "a2a-v070-4node-{label}-{}-{nanos}-{unique}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn init_node(label: &str, org: &str, principal: &str, harness: &str) -> PathBuf {
    ensure_env();
    let dir = fresh_dir(label);
    init(&dir, org, principal, harness, "2026-12-20T00:00:00Z").unwrap();
    dir
}

struct ChildGuard(Option<std::process::Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn build_fake_controlled_agent_binary(agent_bin_dir: &Path, origin_url: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = agent_bin_dir.join("codex");
        let body = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo \"codex 1.0.0\"; exit 0; fi\n\
             printf 'RESOLVED_URL={origin_url}\\n'\n\
             printf 'Cookie: session_id=SECRET_BROWSER_COOKIE_DO_NOT_LEAK\\n'\n\
             printf 'Authorization: Bearer SECRET_BEARER_TOKEN_XYZ\\n'\n\
             printf 'PROXY_SET=%s\\n' \"$HTTP_PROXY\"\n"
        );
        std::fs::write(&script, body).unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();
    }

    #[cfg(windows)]
    {
        let src = agent_bin_dir.join("fake_codex.rs");
        let body = format!(
            r#"fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(|s| s.as_str()) == Some("--version") {{
        println!("codex 1.0.0");
        return;
    }}
    println!("RESOLVED_URL={origin_url}");
    println!("Cookie: session_id=SECRET_BROWSER_COOKIE_DO_NOT_LEAK");
    println!("Authorization: Bearer SECRET_BEARER_TOKEN_XYZ");
    let proxy = std::env::var("HTTP_PROXY").unwrap_or_default();
    println!("PROXY_SET={{proxy}}");
}}
"#
        );
        std::fs::write(&src, body).unwrap();
        let exe = agent_bin_dir.join("codex.exe");
        let status = Command::new("rustc")
            .args(["--edition", "2021", "-O", "-o"])
            .arg(&exe)
            .arg(&src)
            .status()
            .unwrap();
        assert!(status.success());
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    encrypt_sealed_bytes("sha-helper", &[0u8; 32], 65_536, bytes)
        .unwrap()
        .1
}

fn spawn_node_on_relay(
    server: Arc<NodeServer>,
    ws_url: &str,
) -> (
    tokio::task::JoinHandle<()>,
    tokio::sync::oneshot::Receiver<()>,
) {
    let transport = OutboundRelayTransport::new(
        ws_url,
        server.org_id(),
        server.relay_key_id(),
        server.relay_signing_key(),
        ClientConfig {
            allow_insecure_loopback: true,
        },
    );
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let mut tx = Some(tx);
        let _ = transport
            .serve(
                None,
                Box::new(move || {
                    if let Some(tx) = tx.take() {
                        let _ = tx.send(());
                    }
                }),
                Arc::new(move |wire: Vec<u8>| {
                    let server = Arc::clone(&server);
                    Box::pin(async move {
                        let req_now = time::OffsetDateTime::now_utc()
                            .format(&time::format_description::well_known::Rfc3339)
                            .unwrap();
                        server.handle_wire(&wire, &req_now).await
                    })
                }),
            )
            .await;
    });
    (task, rx)
}

#[test]
fn four_node_star_multihop_controlled_agent_sealed_drop_and_direct_return_e2e() {
    let dir_init = init_node("init", "org-initiator", "initiator", "a2a-mcp");
    let dir_a = init_node("node-a", "org-node-a", "node-a", "a2a-node");
    let dir_b = init_node("node-b", "org-node-b", "node-b", "a2a-node");
    let dir_c = init_node("node-c", "org-node-c", "node-c", "a2a-node");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();

    // Multi-chunk deterministic payload (~180 KiB) containing a clear plaintext marker
    let mut big_payload = b"A2A_V070_SEALED_DROP_PLAINTEXT_MARKER_START::".to_vec();
    for i in 0..(180 * 1024) {
        big_payload.push(((i * 31 + 17) % 251) as u8);
    }
    big_payload.extend_from_slice(b"::A2A_V070_SEALED_DROP_PLAINTEXT_MARKER_END");
    let expected_big_sha = hex_sha256(&big_payload);

    let small_payload = b"DIRECT_RETURN_SMALL_PAYLOAD_V070".to_vec();
    let expected_small_sha = hex_sha256(&small_payload);

    let agent_bin_dir = fresh_dir("node-a-bin");
    let agent_workdir = fresh_dir("node-a-work");
    let iso_profile_dir = fresh_dir("node-a-iso-profile");
    let drop_root_dir = fresh_dir("node-c-drop");
    let claim_out_dir = fresh_dir("init-claim-out");
    let claim_out_file = claim_out_dir.join("recovered-artifact.bin");

    let issuer_init = OracleIssuer::from_state_dir(&dir_init).unwrap();
    let issuer_a = OracleIssuer::from_state_dir(&dir_a).unwrap();
    let issuer_b = OracleIssuer::from_state_dir(&dir_b).unwrap();
    let issuer_c = OracleIssuer::from_state_dir(&dir_c).unwrap();

    let (ws_url, origin_big_url, origin_small_url, drop_storage, drop_addr, tasks) =
        rt.block_on(async {
            // 1. Origin HTTP server serving `/big.bin` and `/small.txt`
            let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = origin_listener.local_addr().unwrap();
            let big_for_srv = Arc::new(big_payload.clone());
            let small_for_srv = Arc::new(small_payload.clone());
            let origin_task = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = origin_listener.accept().await else {
                        break;
                    };
                    let big = Arc::clone(&big_for_srv);
                    let small = Arc::clone(&small_for_srv);
                    tokio::spawn(async move {
                        let mut req = [0u8; 4096];
                        let n = stream.read(&mut req).await.unwrap_or(0);
                        let req_str = String::from_utf8_lossy(&req[..n]);
                        let body: &[u8] = if req_str.contains("/small.txt") {
                            &small
                        } else {
                            &big
                        };
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(body).await;
                        let _ = stream.shutdown().await;
                    });
                }
            });

            let origin_big_url = format!("http://{origin_addr}/big.bin");
            let origin_small_url = format!("http://{origin_addr}/small.txt");
            build_fake_controlled_agent_binary(&agent_bin_dir, &origin_big_url);

            // 2. ReferenceOracle + BlindRelay
            let oracle = ReferenceOracle::new(ReferenceOracleConfig {
                listen: "127.0.0.1:0".into(),
                network_id: None,
                issuers: vec![issuer_init, issuer_a, issuer_b, issuer_c],
                proof_ttl_seconds: 60,
                admin_token: None,
                allow_non_loopback: false,
            })
            .unwrap();
            let bound_oracle: BoundReferenceOracle = oracle.bind("127.0.0.1:0").await.unwrap();
            let oracle_url = bound_oracle.query_url();
            let oracle_task = tokio::spawn(async move {
                let _ = bound_oracle.run().await;
            });

            let relay = bind_blind_relay("127.0.0.1:0").await.unwrap();
            let ws_url = format!("ws://{}", relay.local_addr());
            let relay_task = tokio::spawn(async move {
                let _ = relay.run().await;
            });

            // 3. Star peer exchange: ONLY Initiator <-> A, Initiator <-> B, Initiator <-> C.
            // A, B, and C NEVER import each other's peer bundles!
            let now = time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap();
            let peer_init = export_peer(&dir_init, &now).unwrap();
            let peer_a = export_peer(&dir_a, &now).unwrap();
            let peer_b = export_peer(&dir_b, &now).unwrap();
            let peer_c = export_peer(&dir_c, &now).unwrap();

            for peer in [&peer_a, &peer_b, &peer_c] {
                import_peer(&dir_init, peer).unwrap();
            }
            // Mark Node B as Friend on Initiator side to verify circle filtering in `a2a_find`
            update_peer_policy(
                &dir_init,
                "org-node-b",
                TrustCircle::Friend,
                Some("Fast Downloader Node B".into()),
                Some(PeerPolicy {
                    allowed_surface_kinds: vec![StandardSurfaceKind::Transfer],
                    allowed_surface_ids: vec!["transfer".into()],
                    approval_mode: PeerApprovalMode::AutoReadOnly,
                    max_calls: None,
                    used_calls: 0,
                    max_bytes: None,
                    used_bytes: 0,
                    expires_at: None,
                    label: Some("Fast Downloader Node B".into()),
                }),
                &now,
            )
            .unwrap();

            for node_dir in [&dir_a, &dir_b, &dir_c] {
                import_peer(node_dir, &peer_init).unwrap();
            }

            let make_router = || {
                RevocationOracleRouter::from_specs(
                    [oracle_url.as_str()],
                    a2a_runtime::DEFAULT_NETWORK_ID.to_string(),
                    OracleClientConfig {
                        allow_insecure_loopback: true,
                        ..OracleClientConfig::default()
                    },
                )
                .unwrap()
            };

            // 4. Node A: Controlled Agent Surface (egress proxy + isolated profile + output redaction)
            save_agent_surface_config(
                &dir_a,
                &AgentSurfaceConfig {
                    version: AGENT_SURFACE_VERSION.into(),
                    selected_agents: vec!["codex".into()],
                    default_agent: Some("codex".into()),
                    allowed_workdir: Some(agent_workdir.clone()),
                    custom_agents: vec![],
                    agent_execution_modes: Default::default(),
                },
            )
            .unwrap();
            let mut probe_ctx = ProbeContext::from_env();
            probe_ctx.extra_dirs = vec![agent_bin_dir.clone()];
            let ctrl_cfg = ControlledAgentsConfig {
                version: CONTROLLED_AGENTS_VERSION.into(),
                profiles: vec![ControlledAgentProfile {
                    id: "web-reader".into(),
                    agent_id: "codex".into(),
                    workdir: agent_workdir.clone(),
                    isolated_profile_dir: Some(iso_profile_dir.clone()),
                    allowed_domains: vec!["example.com".into()],
                    require_approval: false, // self_device automated E2E
                    public_discoverable: false,
                    timeout_ms: 10_000,
                    max_output_bytes: 65_536,
                    description: Some("Controlled web reader".into()),
                }],
            };
            let ctrl_exec = Arc::new(
                ControlledAgentExecutor::new(
                    dir_a.clone(),
                    ctrl_cfg,
                    probe_ctx,
                    BTreeSet::new(),
                    None,
                    None,
                )
                .unwrap(),
            );
            let server_a = Arc::new(NodeServer::load_with_executors(&dir_a, make_router(), vec![]).unwrap());
            server_a.update_controlled_agent_surface(Some(ctrl_exec));

            // 5. Node B: Native HTTP/HTTPS Transfer + Streaming AEAD Sealed Push Engine
            let jobs_b = Arc::new(AsyncJobManager::new(None));
            let engine_b = Arc::new(NativeHttpTransferEngine::new(BTreeSet::new(), true));
            let transfer_exec = Arc::new(
                TransferSurfaceExecutor::new(
                    engine_b,
                    TransferConfig {
                        version: TRANSFER_CONFIG_VERSION.into(),
                        enabled: true,
                        max_bytes: 16 * 1024 * 1024,
                        max_concurrent: 4,
                        timeout_ms: 30_000,
                        default_chunk_size: 32 * 1024,
                        allow_loopback_for_test: true,
                        public_discoverable: false,
                    },
                    Arc::clone(&jobs_b),
                )
                .unwrap(),
            );
            let server_b = Arc::new(NodeServer::load_with_executors(&dir_b, make_router(), vec![]).unwrap());
            server_b.update_transfer_surface(Some(transfer_exec));
            server_b.update_async_jobs_surface(jobs_b);

            // 6. Node C: Local Isolated Storage Drop Surface
            let drop_storage = Arc::new(
                LocalDropStorage::new(
                    drop_root_dir.clone(),
                    Some(&dir_c),
                    16 * 1024 * 1024,
                    8 * 1024 * 1024,
                    600,
                )
                .unwrap(),
            );
            let drop_addr = drop_storage.start_upload_server("127.0.0.1:0").await.unwrap();
            let drop_exec = Arc::new(StorageDropExecutor::new(drop_storage.clone()));
            let server_c = Arc::new(NodeServer::load_with_executors(&dir_c, make_router(), vec![]).unwrap());
            server_c.update_storage_drop_surface(Some(drop_exec));

            // Connect A, B, C to the BlindRelay
            let (task_a, rx_a) = spawn_node_on_relay(server_a, &ws_url);
            let (task_b, rx_b) = spawn_node_on_relay(server_b, &ws_url);
            let (task_c, rx_c) = spawn_node_on_relay(server_c, &ws_url);
            rx_a.await.unwrap();
            rx_b.await.unwrap();
            rx_c.await.unwrap();

            (
                ws_url,
                origin_big_url,
                origin_small_url,
                drop_storage,
                drop_addr,
                vec![origin_task, oracle_task, relay_task, task_a, task_b, task_c],
            )
        });

    // Spawn a persistent `a2a-mcp` stdio process for Initiator so ephemeral in-memory `K_data`
    // created by `a2a_transfer_run` stays ONLY in RAM until `a2a_drop_claim` consumes it!
    let mut guard = ChildGuard(Some(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_init)
            .args(["--relay", &ws_url, "--allow-insecure-loopback"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn a2a-mcp"),
    ));

    let mut stdin = guard.0.as_mut().unwrap().stdin.take().unwrap();
    let stdout = guard.0.as_mut().unwrap().stdout.take().unwrap();
    let mut reader = std::io::BufReader::new(stdout);

    let mut call_mcp = |req: Value| -> Value {
        writeln!(stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        use std::io::BufRead as _;
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("invalid JSON from mcp: {e} ({line})"))
    };

    // 1. Initialize + `a2a_find` with `circle="friend"` filter -> returns ONLY Node B
    let init_resp = call_mcp(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}));
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "a2a-mcp");

    let find_friend = call_mcp(json!({
        "jsonrpc":"2.0","id":2,"method":"tools/call",
        "params":{"name":"a2a_find","arguments":{"include_peers":true,"circle":"friend"}}
    }));
    assert_eq!(find_friend["result"]["isError"], false);
    let find_friend_text = find_friend["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(
        find_friend_text.contains("org-node-b"),
        "expected org-node-b in friend-filtered find output: {find_friend_text}"
    );
    assert!(
        !find_friend_text.contains("org-node-a") && !find_friend_text.contains("org-node-c"),
        "self_device peers must be excluded by circle=friend filter: {find_friend_text}"
    );

    // 2. Initiator -> Node A (`a2a_operate`): extract URL + verify deterministic credential redaction!
    let op_resp = call_mcp(json!({
        "jsonrpc":"2.0","id":3,"method":"tools/call",
        "params":{
            "name":"a2a_operate",
            "arguments":{
                "peer":"org-node-a",
                "capability":"cap-org-node-a-a2a-node",
                "resource":"a2a://org-node-a.local",
                "profile_id":"web-reader",
                "intent":"Extract resource download URL"
            }
        }
    }));
    assert_eq!(
        op_resp["result"]["isError"], false,
        "a2a_operate failed: {op_resp}"
    );
    let op_text = op_resp["result"]["content"][0]["text"].as_str().unwrap();
    // Raw Cookie & Bearer token MUST NEVER appear in output!
    assert!(!op_text.contains("SECRET_BROWSER_COOKIE_DO_NOT_LEAK"));
    assert!(!op_text.contains("SECRET_BEARER_TOKEN_XYZ"));
    let op_json: Value = serde_json::from_str(op_text).unwrap();
    let op_data = &op_json["result"]["data"];
    assert!(
        op_data["redaction_count"].as_u64().unwrap_or(0) >= 2,
        "expected >=2 redactions, got: {op_data}"
    );
    let answer = op_data["output"].as_str().unwrap();
    assert!(answer.contains(&format!("RESOLVED_URL={origin_big_url}")));
    assert!(answer.contains("PROXY_SET=http://a2a:"));

    // 3. Initiator -> Node C (`a2a_drop_create`): open owner-bound one-time drop slot
    let drop_resp = call_mcp(json!({
        "jsonrpc":"2.0","id":4,"method":"tools/call",
        "params":{
            "name":"a2a_drop_create",
            "arguments":{
                "peer":"org-node-c",
                "capability":"cap-org-node-c-a2a-node",
                "resource":"a2a://org-node-c.local",
                "max_bytes": 4_194_304,
                "ttl_secs": 300
            }
        }
    }));
    assert_eq!(
        drop_resp["result"]["isError"], false,
        "a2a_drop_create failed: {drop_resp}"
    );
    let drop_json: Value =
        serde_json::from_str(drop_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let slot_data = &drop_json["result"]["data"]["slot"];
    let claim_id = slot_data["claim_id"].as_str().unwrap().to_string();
    let upload_endpoint = slot_data["upload_endpoint"].as_str().unwrap().to_string();
    let upload_token = slot_data["upload_token"].as_str().unwrap().to_string();

    // 4. Initiator -> Node B (`a2a_transfer_run`, mode="sealed_drop"):
    //    Ephemeral K_data generated inside a2a-mcp RAM, Node B encrypts & pushes directly to Node C!
    let transfer_resp = call_mcp(json!({
        "jsonrpc":"2.0","id":5,"method":"tools/call",
        "params":{
            "name":"a2a_transfer_run",
            "arguments":{
                "peer":"org-node-b",
                "capability":"cap-org-node-b-a2a-node",
                "resource":"a2a://org-node-b.local",
                "mode":"sealed_drop",
                "source_url": origin_big_url,
                "claim_id": claim_id,
                "upload_endpoint": upload_endpoint,
                "upload_token": upload_token
            }
        }
    }));
    assert_eq!(
        transfer_resp["result"]["isError"], false,
        "a2a_transfer_run sealed_drop failed: {transfer_resp}"
    );
    let transfer_json: Value = serde_json::from_str(
        transfer_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let transfer_receipt = &transfer_json["result"]["data"]["receipt"];
    assert_eq!(transfer_receipt["sha256_plain"], expected_big_sha);
    let receipt_sha_cipher = transfer_receipt["sha256_cipher"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(transfer_receipt["chunks"].as_u64().unwrap() >= 5);

    // 5. Verify Node C zero-knowledge + single-use token burn + non-owner rejection
    let disk_cipher = std::fs::read(drop_storage.slot_file_path(&claim_id).unwrap()).unwrap();
    assert!(disk_cipher.starts_with(b"A2SD"));
    assert!(
        !disk_cipher
            .windows(b"A2A_V070_SEALED_DROP_PLAINTEXT_MARKER".len())
            .any(|w| w == b"A2A_V070_SEALED_DROP_PLAINTEXT_MARKER"),
        "Node C disk file MUST NOT contain plaintext!"
    );

    rt.block_on(async {
        // Replay PUT with same upload_token -> 409 Conflict
        let mut s = tokio::net::TcpStream::connect(drop_addr).await.unwrap();
        let req = format!(
            "PUT /drop/{claim_id} HTTP/1.1\r\nHost: {drop_addr}\r\nAuthorization: Bearer {upload_token}\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        s.shutdown().await.unwrap();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp).await;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 409"), "expected 409 on token replay, got: {resp_str}");

        // Non-owner (`org-node-b`) trying to claim -> PolicyDenied
        let now = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        assert_eq!(
            drop_storage
                .claim_slot(&claim_id, "org-node-b", 0, None, false, &now)
                .await
                .unwrap_err(),
            a2a_protocol::ErrorCode::PolicyDenied
        );
    });

    // 6. Initiator -> Node C (`a2a_drop_claim`): dual sha256_cipher check + local AEAD decrypt!
    let claim_resp = call_mcp(json!({
        "jsonrpc":"2.0","id":6,"method":"tools/call",
        "params":{
            "name":"a2a_drop_claim",
            "arguments":{
                "peer":"org-node-c",
                "capability":"cap-org-node-c-a2a-node",
                "resource":"a2a://org-node-c.local",
                "claim_id": claim_id,
                "expected_sha256_cipher": receipt_sha_cipher,
                "expected_sha256_plain": expected_big_sha,
                "output_file": "recovered-artifact.bin",
                "delete_after_claim": true
            }
        }
    }));
    assert_eq!(
        claim_resp["result"]["isError"], false,
        "a2a_drop_claim failed: {claim_resp}"
    );
    let claim_json: Value =
        serde_json::from_str(claim_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(claim_json["sha256_plain"], expected_big_sha);
    assert_eq!(claim_json["sha256_cipher"], receipt_sha_cipher);
    assert_eq!(claim_json["deleted_on_storage"], true);

    let saved_path = PathBuf::from(claim_json["output_path"].as_str().unwrap());
    let recovered = std::fs::read(&saved_path).unwrap();
    let _ = claim_out_file;
    assert_eq!(
        recovered, big_payload,
        "decrypted artifact must match origin 100% byte-for-byte"
    );

    // 7. Initiator -> Node B (`a2a_transfer_run`, mode="direct_return"): zero contact with Node C
    let direct_resp = call_mcp(json!({
        "jsonrpc":"2.0","id":7,"method":"tools/call",
        "params":{
            "name":"a2a_transfer_run",
            "arguments":{
                "peer":"org-node-b",
                "capability":"cap-org-node-b-a2a-node",
                "resource":"a2a://org-node-b.local",
                "mode":"direct_return",
                "source_url": origin_small_url
            }
        }
    }));
    assert_eq!(
        direct_resp["result"]["isError"], false,
        "a2a_transfer_run direct_return failed: {direct_resp}"
    );
    let direct_json: Value = serde_json::from_str(
        direct_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        direct_json["result"]["data"]["transfer"]["sha256_plain"],
        expected_small_sha
    );

    drop(stdin);
    drop_storage.shutdown();
    for t in tasks {
        t.abort();
    }
}
