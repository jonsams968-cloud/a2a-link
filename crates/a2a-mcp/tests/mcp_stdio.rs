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

struct ChildGuard(Option<std::process::Child>);

impl ChildGuard {
    fn new(child: std::process::Child) -> Self {
        Self(Some(child))
    }

    fn stdin_mut(&mut self) -> &mut std::process::ChildStdin {
        self.0.as_mut().unwrap().stdin.as_mut().unwrap()
    }

    fn wait_with_output(mut self) -> std::process::Output {
        self.0.take().unwrap().wait_with_output().unwrap()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Send newline-framed requests to a fresh server process and collect replies.
fn exchange(dir: &Path, requests: &[Value]) -> Vec<Value> {
    exchange_with_args(dir, &[], requests)
}

fn exchange_with_args(dir: &Path, extra_args: &[&str], requests: &[Value]) -> Vec<Value> {
    ensure_test_env();
    let mut guard = ChildGuard::new(
        Command::new(bin())
            .env("A2A_KEY_PASSPHRASE", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(dir)
            .args(extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn a2a-mcp"),
    );
    {
        let stdin = guard.stdin_mut();
        for request in requests {
            writeln!(stdin, "{}", serde_json::to_string(request).unwrap()).unwrap();
        }
    }
    let output = guard.wait_with_output();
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
    assert_eq!(
        names,
        vec![
            "a2a_find",
            "a2a_ask_peer",
            "a2a_list_files",
            "a2a_read_file",
            "a2a_call",
            "a2a_audit",
            "a2a_operate",
            "a2a_drop_create",
            "a2a_drop_claim",
            "a2a_transfer_run",
            "a2a_job_status",
            "a2a_job_cancel",
        ]
    );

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

#[test]
fn stdio_rejects_cli_passphrase_and_invalid_relay_flags() {
    use a2a_mcp::{McpConfig, MAX_MCP_POOL_SIZE};

    let dir = state_dir("cli-guards");
    let bad_pass = Command::new(bin())
        .arg("--state-dir")
        .arg(&dir)
        .args(["--passphrase", "inline-secret"])
        .output()
        .unwrap();
    assert_eq!(bad_pass.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_pass.stderr).contains("--passphrase is not accepted"));

    let bad_pass_eq = Command::new(bin())
        .arg("--state-dir")
        .arg(&dir)
        .arg("--passphrase=inline-secret")
        .output()
        .unwrap();
    assert_eq!(bad_pass_eq.status.code(), Some(2));
    let bad_pass_eq_err = String::from_utf8_lossy(&bad_pass_eq.stderr);
    assert!(bad_pass_eq_err.contains("--passphrase is not accepted"));
    assert!(
        !bad_pass_eq_err.contains("inline-secret"),
        "CLI stderr leaked inline secret: {bad_pass_eq_err}"
    );

    let bad_unknown_eq = Command::new(bin())
        .arg("--state-dir")
        .arg(&dir)
        .arg("--unknown-flag=inline-secret")
        .output()
        .unwrap();
    assert_eq!(bad_unknown_eq.status.code(), Some(2));
    let bad_unknown_err = String::from_utf8_lossy(&bad_unknown_eq.stderr);
    assert!(bad_unknown_err.contains("--unknown-flag"));
    assert!(
        !bad_unknown_err.contains("inline-secret"),
        "CLI unknown-flag stderr leaked value after `=`: {bad_unknown_err}"
    );

    let bad_relay = Command::new(bin())
        .arg("--state-dir")
        .arg(&dir)
        .args(["--relay", "ws://127.0.0.1:9000"])
        .output()
        .unwrap();
    assert_eq!(bad_relay.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_relay.stderr).contains("wss://"));

    let non_loopback_ws = Command::new(bin())
        .arg("--state-dir")
        .arg(&dir)
        .args([
            "--relay",
            "ws://evil.example:9000",
            "--allow-insecure-loopback",
        ])
        .output()
        .unwrap();
    assert_eq!(non_loopback_ws.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&non_loopback_ws.stderr).contains("wss://"));

    for bad_pool in ["0", "65"] {
        let out = Command::new(bin())
            .arg("--state-dir")
            .arg(&dir)
            .args(["--pool-size", bad_pool])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("between 1 and"));
    }

    let mut cfg = McpConfig::new(&dir);
    cfg.pool_size = 0;
    assert!(cfg.validate().is_err());
    cfg.pool_size = MAX_MCP_POOL_SIZE + 1;
    assert!(cfg.validate().is_err());
    cfg.pool_size = MAX_MCP_POOL_SIZE;
    assert!(cfg.validate().is_ok());
}

#[test]
fn stdio_cross_device_relay_surface_and_agent_e2e_with_redteam_guards() {
    use a2a_protocol::{ErrorCode, SurfaceDescriptor, SurfaceMode};
    use a2a_runtime::{
        export_peer, import_peer, load_agent_surface_config, persist_surface_descriptor,
        save_agent_surface_config, AgentSurfaceConfig, AgentSurfaceRuntime, BoundReferenceOracle,
        LocalAgentRegistry, NodeServer, OracleClientConfig, OracleIssuer, ProbeContext,
        ReferenceOracle, ReferenceOracleConfig, RevocationOracleRouter, SurfaceConfig,
        SurfaceDescriptorSpec, SurfaceExecutionRequest, SurfaceExecutor, SurfaceKind,
        AGENT_SURFACE_VERSION,
    };
    use a2a_transport::{
        bind_blind_relay, ClientConfig, OutboundRelayTransport, ProviderTransport,
    };
    use std::sync::Arc;

    struct FallbackReadOnlySurface {
        root: PathBuf,
    }

    #[async_trait::async_trait]
    impl SurfaceExecutor for FallbackReadOnlySurface {
        fn kind(&self) -> SurfaceKind {
            SurfaceKind::ReadOnlyData
        }

        fn descriptor_spec(&self) -> Option<SurfaceDescriptorSpec> {
            Some(SurfaceDescriptorSpec {
                mode: SurfaceMode::ReadOnlyData,
                max_output_bytes: 4096,
                timeout_ms: 500,
            })
        }

        fn supports_request(&self, parameters: &Value) -> bool {
            matches!(
                parameters.get("op").and_then(Value::as_str),
                Some("list" | "read")
            )
        }

        async fn execute_surface(
            &self,
            request: &SurfaceExecutionRequest<'_>,
        ) -> Result<Value, ErrorCode> {
            let op = request
                .parameters
                .get("op")
                .and_then(Value::as_str)
                .ok_or(ErrorCode::PolicyDenied)?;
            let rel = request
                .parameters
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or(".");
            if rel.contains("..") || Path::new(rel).is_absolute() {
                return Err(ErrorCode::PolicyDenied);
            }
            let target = if rel == "." {
                self.root.clone()
            } else {
                self.root.join(rel)
            };
            match op {
                "list" => {
                    let mut names = Vec::new();
                    for entry in std::fs::read_dir(&target).map_err(|_| ErrorCode::PolicyDenied)? {
                        let entry = entry.map_err(|_| ErrorCode::PolicyDenied)?;
                        names.push(json!({
                            "name": entry.file_name().to_string_lossy(),
                        }));
                    }
                    Ok(json!({ "operation": "list", "entries": names }))
                }
                "read" => {
                    let content =
                        std::fs::read_to_string(&target).map_err(|_| ErrorCode::PolicyDenied)?;
                    Ok(json!({ "operation": "read", "content": content }))
                }
                _ => Err(ErrorCode::PolicyDenied),
            }
        }
    }

    ensure_test_env();
    let dir_a = state_dir_for("mcp-e2e-a", "org-a", "alice", "harness-a");
    let dir_b = state_dir_for("mcp-e2e-b", "org-b", "bob", "harness-b");

    let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
    let surface_root =
        std::env::temp_dir().join(format!("a2a-mcp-surface-{}-{unique}", std::process::id()));
    let agent_workdir =
        std::env::temp_dir().join(format!("a2a-mcp-workdir-{}-{unique}", std::process::id()));
    let agent_bin_dir =
        std::env::temp_dir().join(format!("a2a-mcp-agentbin-{}-{unique}", std::process::id()));
    let _ = std::fs::remove_dir_all(&surface_root);
    let _ = std::fs::remove_dir_all(&agent_workdir);
    let _ = std::fs::remove_dir_all(&agent_bin_dir);
    std::fs::create_dir_all(&surface_root).unwrap();
    std::fs::create_dir_all(&agent_workdir).unwrap();
    std::fs::create_dir_all(&agent_bin_dir).unwrap();
    std::fs::write(
        surface_root.join("hello.txt"),
        "hello from remote surface\n",
    )
    .unwrap();
    std::fs::write(agent_workdir.join("brief.txt"), "Scene 2: Neon alley").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let codex = agent_bin_dir.join("codex");
        std::fs::write(
            &codex,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"codex 1.0\"; exit 0; fi\n\
             printf 'agent=codex|file=%s|pass=%s|custom=%s|prompt=%s' \"$(cat brief.txt)\" \"${A2A_KEY_PASSPHRASE:-SCRUBBED}\" \"${CUSTOM_MCP_PASS:-SCRUBBED}\" \"$*\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&codex, std::fs::Permissions::from_mode(0o755)).unwrap();

        let gemini = agent_bin_dir.join("gemini");
        std::fs::write(
            &gemini,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"gemini 1.0\"; exit 0; fi\necho NOPE\n",
        )
        .unwrap();
        std::fs::set_permissions(&gemini, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(windows)]
    {
        let src = agent_bin_dir.join("mock_agent.rs");
        std::fs::write(
            &src,
            r#"
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let exe = std::env::current_exe().unwrap();
    let stem = exe.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if args.first().map(String::as_str) == Some("--version") {
        println!("{stem} 1.0");
        return;
    }
    let cwd = std::env::current_dir().unwrap();
    let brief = std::fs::read_to_string(cwd.join("brief.txt")).unwrap_or_default();
    let pass = std::env::var("A2A_KEY_PASSPHRASE").unwrap_or_else(|_| "SCRUBBED".into());
    let custom = std::env::var("CUSTOM_MCP_PASS").unwrap_or_else(|_| "SCRUBBED".into());
    println!("agent={stem}|file={brief}|pass={pass}|custom={custom}|prompt={}", args.join(" "));
}
"#,
        )
        .unwrap();
        let codex = agent_bin_dir.join("codex.exe");
        let status = Command::new("rustc")
            .args(["--edition", "2021", "-O", "-o"])
            .arg(&codex)
            .arg(&src)
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::copy(&codex, agent_bin_dir.join("gemini.exe")).unwrap();
    }

    let agent_cfg = AgentSurfaceConfig {
        version: AGENT_SURFACE_VERSION.into(),
        selected_agents: vec!["codex".into()],
        default_agent: Some("codex".into()),
        allowed_workdir: Some(agent_workdir.clone()),
        custom_agents: vec![],
        agent_execution_modes: Default::default(),
    };
    save_agent_surface_config(&dir_b, &agent_cfg).unwrap();
    let loaded_agent_cfg = load_agent_surface_config(&dir_b).unwrap().unwrap();
    let mut probe_ctx = ProbeContext::from_env();
    probe_ctx.extra_dirs = vec![agent_bin_dir.clone()];
    let registry = LocalAgentRegistry::from_config(&loaded_agent_cfg, probe_ctx.clone()).unwrap();
    let agent_runtime = AgentSurfaceRuntime::new(
        &registry,
        &["codex".to_string()],
        Some("codex"),
        &agent_workdir,
        Some(&dir_b),
        std::time::Duration::from_millis(2000),
        4096,
        vec!["CUSTOM_MCP_PASS".into()],
        &probe_ctx,
    )
    .unwrap();

    // Start in-process ReferenceOracle, BlindRelay, and NodeServer for org-b.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let issuer_b = OracleIssuer::from_state_dir(&dir_b).unwrap();
    let issuer_a = OracleIssuer::from_state_dir(&dir_a).unwrap();

    let (ws_url, oracle_task, relay_task, serve_task) = rt.block_on(async {
        let oracle = ReferenceOracle::new(ReferenceOracleConfig {
            listen: "127.0.0.1:0".into(),
            network_id: None,
            issuers: vec![issuer_a, issuer_b],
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

        let worker_name = if cfg!(windows) {
            "a2a-surface-worker.exe"
        } else {
            "a2a-surface-worker"
        };
        let sibling_worker = Path::new(bin()).parent().unwrap().join(worker_name);

        let router = RevocationOracleRouter::from_specs(
            [oracle_url.as_str()],
            a2a_runtime::DEFAULT_NETWORK_ID.to_string(),
            OracleClientConfig {
                allow_insecure_loopback: true,
                ..OracleClientConfig::default()
            },
        )
        .unwrap();

        let server = if sibling_worker.is_file() {
            NodeServer::load_with_router(
                &dir_b,
                router,
                Some(SurfaceConfig::new(
                    surface_root.clone(),
                    4096,
                    std::time::Duration::from_millis(500),
                    sibling_worker,
                )),
                Some(agent_runtime),
            )
            .unwrap()
        } else {
            let s = NodeServer::load_with_executors(
                &dir_b,
                router,
                vec![
                    Arc::new(FallbackReadOnlySurface {
                        root: surface_root.clone(),
                    }),
                    Arc::new(agent_runtime),
                ],
            )
            .unwrap();
            let _ = s.surface_descriptor();
            s
        };

        let shared = Arc::new(server);
        let transport = OutboundRelayTransport::new(
            &ws_url,
            shared.org_id(),
            shared.relay_key_id(),
            shared.relay_signing_key(),
            ClientConfig {
                allow_insecure_loopback: true,
            },
        );
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let serve_task = tokio::spawn(async move {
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
                        let shared = Arc::clone(&shared);
                        Box::pin(async move {
                            let req_now = time::OffsetDateTime::now_utc()
                                .format(&time::format_description::well_known::Rfc3339)
                                .unwrap();
                            shared.handle_wire(&wire, &req_now).await
                        })
                    }),
                )
                .await;
        });
        rx.await.unwrap();
        (ws_url, oracle_task, relay_task, serve_task)
    });

    // Export peer bundles AFTER server wrote surface-descriptor.json and agent-surface.json.
    let export_now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let peer_a = export_peer(&dir_a, &export_now).unwrap();
    let peer_b = export_peer(&dir_b, &export_now).unwrap();
    import_peer(&dir_a, &peer_b).unwrap();
    import_peer(&dir_b, &peer_a).unwrap();

    // Ensure peer_b's descriptor and agent_surface exist (asserting projection).
    assert!(peer_b.surface_descriptor.is_some());
    assert!(peer_b.agent_surface.is_some());
    let _: Option<SurfaceDescriptor> = peer_b.surface_descriptor.clone();
    let _ = persist_surface_descriptor;

    // Run `a2a-mcp` with locked `--relay`, `--passphrase-env CUSTOM_MCP_PASS`, and `--allow-insecure-loopback`.
    let requests = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        tool_call(
            "a2a_find",
            json!({"format": "a2a-agent-card", "include_peers": true}),
        ),
        tool_call(
            "a2a_call",
            json!({
                "peer": "org-b",
                "capability": "cap-org-b-harness-b",
                "operation": "resource.read",
                "resource": "a2a://org-b.local",
                "params": {"op": "list", "path": "."}
            }),
        ),
        tool_call(
            "a2a_call",
            json!({
                "peer": "org-b",
                "capability": "cap-org-b-harness-b",
                "resource": "a2a://org-b.local",
                "params": {"op": "read", "path": "hello.txt"}
            }),
        ),
        tool_call(
            "a2a_call",
            json!({
                "capability": "cap-org-b-harness-b",
                "operation": "resource.read",
                "resource": "a2a://org-b.local",
                "params": {"op": "ask", "agent": "codex", "prompt": "summarize"}
            }),
        ),
        // Negative 1: locked --relay rejects override (SSRF prevention).
        tool_call(
            "a2a_call",
            json!({
                "relay": "wss://attacker.example/relay",
                "capability": "cap-org-b-harness-b",
                "resource": "a2a://org-b.local",
                "params": {"op": "list", "path": "."}
            }),
        ),
        // Negative 2: locked --state-dir rejects override.
        tool_call("a2a_find", json!({"state_dir": dir_b})),
        // Negative 3: B/C operation fails closed.
        tool_call(
            "a2a_call",
            json!({
                "peer": "org-b",
                "capability": "cap-org-b-harness-b",
                "operation": "resource.commit",
                "resource": "a2a://org-b.local"
            }),
        ),
        // Negative 4: path traversal rejected.
        tool_call(
            "a2a_call",
            json!({
                "peer": "org-b",
                "capability": "cap-org-b-harness-b",
                "resource": "a2a://org-b.local",
                "params": {"op": "read", "path": "../secret.txt"}
            }),
        ),
        // Negative 5: unlisted agent rejected.
        tool_call(
            "a2a_call",
            json!({
                "peer": "org-b",
                "capability": "cap-org-b-harness-b",
                "resource": "a2a://org-b.local",
                "params": {"op": "ask", "agent": "gemini", "prompt": "hi"}
            }),
        ),
        // Negative 6: unknown / passphrase injection argument rejected.
        tool_call(
            "a2a_call",
            json!({
                "capability": "cap-org-b-harness-b",
                "resource": "a2a://org-b.local",
                "passphrase": "leak"
            }),
        ),
        tool_call("a2a_audit", json!({"verify": true})),
    ];

    let mut guard = ChildGuard::new(
        Command::new(bin())
            .env_remove("A2A_KEY_PASSPHRASE")
            .env("CUSTOM_MCP_PASS", TEST_PASSPHRASE)
            .arg("--state-dir")
            .arg(&dir_a)
            .args([
                "--passphrase-env",
                "CUSTOM_MCP_PASS",
                "--relay",
                &ws_url,
                "--allow-insecure-loopback",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn a2a-mcp"),
    );
    {
        let stdin = guard.stdin_mut();
        for req in &requests {
            writeln!(stdin, "{}", serde_json::to_string(req).unwrap()).unwrap();
        }
    }
    let out = guard.wait_with_output();
    assert!(
        out.status.success(),
        "a2a-mcp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let responses: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(responses.len(), requests.len());

    // tools/list hides `relay` when locked at startup, and advertises `include_peers` and `peer`.
    let tools = responses[0]["result"]["tools"].as_array().unwrap();
    let find_props = &tools[0]["inputSchema"]["properties"];
    assert!(find_props.get("include_peers").is_some());
    let call_props = &tools[1]["inputSchema"]["properties"];
    assert!(call_props.get("peer").is_some());
    assert!(call_props.get("relay").is_none());

    // a2a_find(include_peers: true) includes peer-b card with surface & agent projection (discoveryOnly: true).
    assert_eq!(responses[1]["result"]["isError"], false);
    let cards: Vec<Value> = serde_json::from_str(text_of(&responses[1])).unwrap();
    assert_eq!(cards.len(), 2);
    let peer_card = cards
        .iter()
        .find(|c| c["x-a2a-link"]["provider"]["org_id"] == "org-b")
        .unwrap();
    assert_eq!(peer_card["x-a2a-link"]["discoveryOnly"], true);
    assert_eq!(peer_card["x-a2a-link"]["surface"]["discoveryOnly"], true);
    assert_eq!(
        peer_card["x-a2a-link"]["agents"]["selectedAgents"],
        json!(["codex"])
    );
    assert_eq!(peer_card["x-a2a-link"]["agents"]["discoveryOnly"], true);

    // list ok
    assert_eq!(
        responses[2]["result"]["isError"],
        false,
        "{}",
        text_of(&responses[2])
    );
    let list_json: Value = serde_json::from_str(text_of(&responses[2])).unwrap();
    assert_eq!(list_json["peer_org_id"], "org-b");
    assert_eq!(list_json["receipt"]["task_state"], "succeeded");
    assert!(list_json["result"]["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["name"] == "hello.txt"));

    // read ok
    assert_eq!(
        responses[3]["result"]["isError"],
        false,
        "{}",
        text_of(&responses[3])
    );
    let read_json: Value = serde_json::from_str(text_of(&responses[3])).unwrap();
    assert_eq!(
        read_json["result"]["data"]["content"],
        "hello from remote surface\n"
    );

    // ask ok (and passphrase scrubbed!)
    assert_eq!(
        responses[4]["result"]["isError"],
        false,
        "{}",
        text_of(&responses[4])
    );
    let ask_text = text_of(&responses[4]);
    assert!(!ask_text.contains(TEST_PASSPHRASE));
    let ask_json: Value = serde_json::from_str(ask_text).unwrap();
    assert_eq!(ask_json["result"]["data"]["operation"], "ask");
    assert_eq!(ask_json["result"]["data"]["agent"], "codex");
    assert!(ask_json["result"]["data"]["answer"]
        .as_str()
        .unwrap()
        .contains("Scene 2: Neon alley"));

    // Negatives 1..6 all return isError: true
    for (idx, resp) in responses[5..=10].iter().enumerate() {
        assert_eq!(
            resp["result"]["isError"], true,
            "negative case {idx} unexpectedly succeeded: {resp}"
        );
    }
    assert!(text_of(&responses[5]).contains("relay override is disabled"));
    assert!(text_of(&responses[6]).contains("state_dir override is disabled"));
    assert!(text_of(&responses[7]).contains("L1 dual-human approval path"));
    assert!(
        text_of(&responses[8]).contains("PolicyDenied"),
        "expected PolicyDenied on path traversal: {}",
        text_of(&responses[8])
    );
    assert!(
        text_of(&responses[9]).contains("PolicyDenied"),
        "expected PolicyDenied on unlisted agent: {}",
        text_of(&responses[9])
    );
    assert!(text_of(&responses[10]).contains("unsupported argument"));

    // Audit chain verified across all remote calls.
    assert_eq!(responses[11]["result"]["isError"], false);
    let audit_json: Value = serde_json::from_str(text_of(&responses[11])).unwrap();
    assert_eq!(audit_json["verified"], true);
    assert_eq!(audit_json["events"], 3);

    // Default mode (no `--relay`, no `--allow-relay-override`) hides `relay` and rejects per-call `relay` and `peer`.
    let default_locked = exchange_with_args(
        &dir_a,
        &["--allow-insecure-loopback"],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            tool_call(
                "a2a_call",
                json!({
                    "relay": "wss://evil.example:9000",
                    "capability": "cap-org-b-harness-b",
                    "resource": "a2a://org-b.local"
                }),
            ),
            tool_call(
                "a2a_call",
                json!({
                    "peer": "org-b",
                    "capability": "cap-org-b-harness-b",
                    "resource": "a2a://org-b.local"
                }),
            ),
        ],
    );
    let default_call_props = &default_locked[0]["result"]["tools"][1]["inputSchema"]["properties"];
    assert!(default_call_props.get("relay").is_none());
    assert_eq!(default_locked[1]["result"]["isError"], true);
    assert!(text_of(&default_locked[1]).contains("relay override is disabled"));
    assert_eq!(default_locked[2]["result"]["isError"], true);
    assert!(text_of(&default_locked[2]).contains("requires startup --relay"));

    // Explicit `--allow-relay-override` exposes `relay` and enforces strict URL / SSRF guards.
    let ssrf_responses = exchange_with_args(
        &dir_a,
        &["--allow-relay-override", "--allow-insecure-loopback"],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            tool_call(
                "a2a_call",
                json!({
                    "relay": "ws://evil.example:9000",
                    "capability": "cap-org-b-harness-b",
                    "resource": "a2a://org-b.local"
                }),
            ),
            tool_call(
                "a2a_call",
                json!({
                    "relay": "ws://localhost:9000",
                    "capability": "cap-org-b-harness-b",
                    "resource": "a2a://org-b.local"
                }),
            ),
            tool_call(
                "a2a_call",
                json!({
                    "relay": "wss://relay.example\r\n/ws",
                    "capability": "cap-org-b-harness-b",
                    "resource": "a2a://org-b.local"
                }),
            ),
            tool_call(
                "a2a_call",
                json!({
                    "relay": "wss://user:pass@relay.example/ws",
                    "capability": "cap-org-b-harness-b",
                    "resource": "a2a://org-b.local"
                }),
            ),
            tool_call(
                "a2a_call",
                json!({
                    "relay": "wss://169.254.169.254/latest",
                    "capability": "cap-org-b-harness-b",
                    "resource": "a2a://org-b.local"
                }),
            ),
            tool_call(
                "a2a_call",
                json!({
                    "relay": "wss://0.0.0.0:9000",
                    "capability": "cap-org-b-harness-b",
                    "resource": "a2a://org-b.local"
                }),
            ),
            tool_call(
                "a2a_call",
                json!({
                    "relay": "wss://[fe80::1]:9000",
                    "capability": "cap-org-b-harness-b",
                    "resource": "a2a://org-b.local"
                }),
            ),
            tool_call(
                "a2a_call",
                json!({
                    "relay": "wss://relay.example/ws#frag",
                    "capability": "cap-org-b-harness-b",
                    "resource": "a2a://org-b.local"
                }),
            ),
        ],
    );
    let override_call_props = &ssrf_responses[0]["result"]["tools"][1]["inputSchema"]["properties"];
    assert!(override_call_props.get("relay").is_some());
    for (idx, resp) in ssrf_responses[1..].iter().enumerate() {
        assert_eq!(resp["result"]["isError"], true, "ssrf case {idx} succeeded");
    }
    assert!(text_of(&ssrf_responses[1]).contains("wss://"));
    assert!(text_of(&ssrf_responses[2]).contains("wss://"));
    assert!(text_of(&ssrf_responses[3]).contains("control characters"));
    assert!(text_of(&ssrf_responses[4]).contains("userinfo"));
    assert!(text_of(&ssrf_responses[5]).contains("non-routable or link-local"));
    assert!(text_of(&ssrf_responses[6]).contains("non-routable or link-local"));
    assert!(text_of(&ssrf_responses[7]).contains("non-routable or link-local"));
    assert!(text_of(&ssrf_responses[8]).contains("fragment"));

    serve_task.abort();
    relay_task.abort();
    oracle_task.abort();
}

#[test]
fn stdio_mcp_keeps_bc_and_ungated_require_approval_compute_fail_closed() {
    use a2a_runtime::{
        save_compute_surface_config, ComputeApprovalPolicy, ComputeDevice, ComputeJobSpec,
        ComputeSurfaceConfig, ComputeSurfaceExecutor, NodeServer, OracleClientConfig, OracleIssuer,
        ProbeContext, ReferenceOracle, ReferenceOracleConfig, RevocationOracleRouter,
        COMPUTE_SURFACE_VERSION,
    };
    use a2a_transport::{
        bind_blind_relay, ClientConfig, OutboundRelayTransport, ProviderTransport,
    };
    use std::collections::BTreeMap;
    use std::sync::Arc;

    ensure_test_env();
    let dir_a = state_dir_for("mcp-gate-a", "org-a", "alice", "harness-a");
    let dir_b = state_dir_for("mcp-gate-b", "org-b", "bob", "harness-b");
    let workdir = std::env::temp_dir().join(format!(
        "a2a-mcp-gate-work-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&workdir).unwrap();

    let exe = std::env::current_exe().unwrap();
    let cfg = ComputeSurfaceConfig {
        version: COMPUTE_SURFACE_VERSION.into(),
        jobs: vec![ComputeJobSpec {
            id: "gated-compute".into(),
            executable: exe,
            args_template: vec![],
            params: vec![],
            workdir: workdir.clone(),
            device: ComputeDevice::Gpu,
            device_label: None,
            approval_policy: ComputeApprovalPolicy::RequireApproval,
            timeout_ms: 1000,
            max_output_bytes: 2048,
            description: Some("Requires human approval".into()),
            env: BTreeMap::new(),
        }],
    };
    save_compute_surface_config(&dir_b, &cfg).unwrap();

    let export_now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let exported_a = a2a_runtime::export_peer(&dir_a, &export_now).unwrap();
    let exported_b = a2a_runtime::export_peer(&dir_b, &export_now).unwrap();
    let _ = a2a_runtime::import_peer(&dir_a, &exported_b).unwrap();
    let _ = a2a_runtime::import_peer(&dir_b, &exported_a).unwrap();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let oracle_issuer = OracleIssuer::from_state_dir(&dir_b).unwrap();
    let oracle_issuer_a = OracleIssuer::from_state_dir(&dir_a).unwrap();
    let (ws_url, oracle_task, relay_task, serve_task) = rt.block_on(async {
        let oracle = ReferenceOracle::new(ReferenceOracleConfig {
            listen: "127.0.0.1:0".into(),
            network_id: Some(oracle_issuer.network_id().unwrap().to_string()),
            issuers: vec![oracle_issuer, oracle_issuer_a],
            proof_ttl_seconds: 60,
            admin_token: None,
            allow_non_loopback: false,
        })
        .unwrap();
        let bound_oracle = oracle.bind("127.0.0.1:0").await.unwrap();
        let oracle_url = bound_oracle.query_url();
        let oracle_task = tokio::spawn(async move {
            let _ = bound_oracle.run().await;
        });

        let bound_relay = bind_blind_relay("127.0.0.1:0").await.unwrap();
        let ws_url = format!("ws://{}", bound_relay.local_addr());
        let relay_task = tokio::spawn(async move {
            let _ = bound_relay.run().await;
        });

        let oracle_cfg = OracleClientConfig {
            allow_insecure_loopback: true,
            ..OracleClientConfig::default()
        };
        let router = RevocationOracleRouter::from_specs(
            [oracle_url.as_str()],
            a2a_runtime::DEFAULT_NETWORK_ID.to_string(),
            oracle_cfg,
        )
        .unwrap();
        let exec =
            ComputeSurfaceExecutor::new(&cfg, Some(&dir_b), vec![], ProbeContext::from_env())
                .unwrap();
        let server = Arc::new(
            NodeServer::load_with_executors(&dir_b, router, vec![Arc::new(exec)]).unwrap(),
        );
        let org_b = server.org_id().to_string();
        let key_id_b = server.relay_key_id().to_string();
        let sk_b = server.relay_signing_key();
        let transport = OutboundRelayTransport::new(
            &ws_url,
            &org_b,
            &key_id_b,
            sk_b,
            ClientConfig {
                allow_insecure_loopback: true,
            },
        );
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
        let serve_task = tokio::spawn(async move {
            let mut tx = Some(ready_tx);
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
        ready_rx.await.unwrap();
        (ws_url, oracle_task, relay_task, serve_task)
    });

    let responses = exchange_with_args(
        &dir_a,
        &["--relay", &ws_url, "--allow-insecure-loopback"],
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2024-11-05", "capabilities": {} }
            }),
            tool_call(
                "a2a_call",
                json!({
                    "capability": "cap-org-b-harness-b",
                    "operation": "fund.transfer",
                    "resource": "a2a://org-b.local",
                    "params": { "amount": 100 }
                }),
            ),
            tool_call(
                "a2a_call",
                json!({
                    "capability": "cap-org-b-harness-b",
                    "operation": "resource.read",
                    "resource": "a2a://org-b.local",
                    "params": { "op": "run_job", "job_id": "gated-compute" }
                }),
            ),
        ],
    );
    assert_eq!(responses[1]["result"]["isError"], true);
    assert!(text_of(&responses[1]).contains("only executes A-class"));
    assert_eq!(responses[2]["result"]["isError"], true);
    assert!(text_of(&responses[2]).contains("ApprovalRequired"));

    serve_task.abort();
    relay_task.abort();
    oracle_task.abort();
    let _ = std::fs::remove_dir_all(&workdir);
}

#[test]
fn mcp_a2a_call_succeeds_with_local_oracle_inband_revocation() {
    use a2a_protocol::{ErrorCode, SurfaceMode};
    use a2a_runtime::{
        BoundReferenceOracle, NodeServer, OracleClientConfig, OracleIssuer, ReferenceOracle,
        ReferenceOracleConfig, RevocationOracleRouter, SurfaceConfig, SurfaceDescriptorSpec,
        SurfaceExecutionRequest, SurfaceExecutor, SurfaceKind,
    };
    use a2a_transport::{
        bind_blind_relay, ClientConfig, OutboundRelayTransport, ProviderTransport,
    };
    use std::collections::BTreeMap;
    use std::sync::Arc;

    struct InbandReadOnlySurface {
        root: PathBuf,
    }

    #[async_trait::async_trait]
    impl SurfaceExecutor for InbandReadOnlySurface {
        fn kind(&self) -> SurfaceKind {
            SurfaceKind::ReadOnlyData
        }

        fn descriptor_spec(&self) -> Option<SurfaceDescriptorSpec> {
            Some(SurfaceDescriptorSpec {
                mode: SurfaceMode::ReadOnlyData,
                max_output_bytes: 4096,
                timeout_ms: 500,
            })
        }

        fn supports_request(&self, parameters: &Value) -> bool {
            matches!(
                parameters.get("op").and_then(Value::as_str),
                Some("list" | "read")
            )
        }

        async fn execute_surface(
            &self,
            request: &SurfaceExecutionRequest<'_>,
        ) -> Result<Value, ErrorCode> {
            let op = request
                .parameters
                .get("op")
                .and_then(Value::as_str)
                .ok_or(ErrorCode::PolicyDenied)?;
            let rel = request
                .parameters
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or(".");
            if rel.contains("..") || Path::new(rel).is_absolute() {
                return Err(ErrorCode::PolicyDenied);
            }
            let target = if rel == "." {
                self.root.clone()
            } else {
                self.root.join(rel)
            };
            match op {
                "list" => {
                    let mut names = Vec::new();
                    for entry in std::fs::read_dir(&target).map_err(|_| ErrorCode::PolicyDenied)? {
                        let entry = entry.map_err(|_| ErrorCode::PolicyDenied)?;
                        names.push(json!({
                            "name": entry.file_name().to_string_lossy(),
                        }));
                    }
                    Ok(json!({ "operation": "list", "entries": names }))
                }
                "read" => {
                    let content =
                        std::fs::read_to_string(&target).map_err(|_| ErrorCode::PolicyDenied)?;
                    Ok(json!({ "operation": "read", "content": content }))
                }
                _ => Err(ErrorCode::PolicyDenied),
            }
        }
    }

    let dir_a = state_dir_for("inband-a", "org-a", "alice", "harness-a");
    let dir_b = state_dir_for("inband-b", "org-b", "bob", "harness-b");
    let surface_root = std::env::temp_dir().join(format!(
        "a2a-mcp-inband-surface-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&surface_root);
    std::fs::create_dir_all(&surface_root).unwrap();
    std::fs::write(surface_root.join("note.txt"), "inband-mcp-ok\n").unwrap();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let issuer_b = OracleIssuer::from_state_dir(&dir_b).unwrap();
    let (ws_url, oracle_task, relay_task, serve_task) = rt.block_on(async {
        // Local ReferenceOracle hosts ONLY org-b (simulating `serve --with-local-oracle`),
        // with NO external oracle route for org-a.
        let oracle = ReferenceOracle::new(ReferenceOracleConfig {
            listen: "127.0.0.1:0".into(),
            network_id: None,
            issuers: vec![issuer_b],
            proof_ttl_seconds: 60,
            admin_token: None,
            allow_non_loopback: false,
        })
        .unwrap();
        let bound_oracle: BoundReferenceOracle = oracle.bind("127.0.0.1:0").await.unwrap();
        let local_url = bound_oracle.query_url();
        let oracle_task = tokio::spawn(async move {
            let _ = bound_oracle.run().await;
        });

        let relay = bind_blind_relay("127.0.0.1:0").await.unwrap();
        let ws_url = format!("ws://{}", relay.local_addr());
        let relay_task = tokio::spawn(async move {
            let _ = relay.run().await;
        });

        let local_client = a2a_runtime::HttpRevocationOracle::with_config(
            &local_url,
            a2a_runtime::DEFAULT_NETWORK_ID,
            OracleClientConfig {
                allow_insecure_loopback: true,
                ..OracleClientConfig::default()
            },
        )
        .unwrap();
        let mut routes = BTreeMap::new();
        routes.insert("org-b".to_string(), local_client);
        let mut router = RevocationOracleRouter::from_parts(None, routes).unwrap();
        router.set_inband_caller_proof_enabled(true);

        let worker_name = if cfg!(windows) {
            "a2a-surface-worker.exe"
        } else {
            "a2a-surface-worker"
        };
        let sibling_worker = Path::new(bin()).parent().unwrap().join(worker_name);
        let server = if sibling_worker.is_file() {
            NodeServer::load_with_router(
                &dir_b,
                router,
                Some(SurfaceConfig::new(
                    surface_root.clone(),
                    4096,
                    std::time::Duration::from_millis(500),
                    sibling_worker,
                )),
                None,
            )
            .unwrap()
        } else {
            NodeServer::load_with_executors(
                &dir_b,
                router,
                vec![Arc::new(InbandReadOnlySurface {
                    root: surface_root.clone(),
                })],
            )
            .unwrap()
        };

        let shared = Arc::new(server);
        let transport = OutboundRelayTransport::new(
            &ws_url,
            shared.org_id(),
            shared.relay_key_id(),
            shared.relay_signing_key(),
            ClientConfig {
                allow_insecure_loopback: true,
            },
        );
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let serve_task = tokio::spawn(async move {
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
                        let shared = Arc::clone(&shared);
                        Box::pin(async move {
                            let req_now = time::OffsetDateTime::now_utc()
                                .format(&time::format_description::well_known::Rfc3339)
                                .unwrap();
                            shared.handle_wire(&wire, &req_now).await
                        })
                    }),
                )
                .await;
        });
        rx.await.unwrap();
        (ws_url, oracle_task, relay_task, serve_task)
    });

    let export_now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let peer_a = a2a_runtime::export_peer(&dir_a, &export_now).unwrap();
    let peer_b = a2a_runtime::export_peer(&dir_b, &export_now).unwrap();
    a2a_runtime::import_peer(&dir_a, &peer_b).unwrap();
    a2a_runtime::import_peer(&dir_b, &peer_a).unwrap();

    let responses = exchange_with_args(
        &dir_a,
        &["--relay", &ws_url, "--allow-insecure-loopback"],
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2024-11-05", "capabilities": {} }
            }),
            tool_call(
                "a2a_call",
                json!({
                    "peer": "org-b",
                    "capability": "cap-org-b-harness-b",
                    "operation": "resource.read",
                    "resource": "a2a://org-b.local",
                    "params": {"op": "list", "path": "."}
                }),
            ),
            tool_call(
                "a2a_call",
                json!({
                    "peer": "org-b",
                    "capability": "cap-org-b-harness-b",
                    "operation": "resource.read",
                    "resource": "a2a://org-b.local",
                    "params": {"op": "read", "path": "note.txt"}
                }),
            ),
        ],
    );

    assert_eq!(
        responses[1]["result"]["isError"], false,
        "{:?}",
        responses[1]
    );
    let list_json: Value = serde_json::from_str(text_of(&responses[1])).unwrap();
    assert_eq!(list_json["receipt"]["task_state"], "succeeded");
    assert_eq!(
        responses[2]["result"]["isError"], false,
        "{:?}",
        responses[2]
    );
    let read_json: Value = serde_json::from_str(text_of(&responses[2])).unwrap();
    assert_eq!(read_json["result"]["data"]["content"], "inband-mcp-ok\n");

    serve_task.abort();
    relay_task.abort();
    oracle_task.abort();
    let _ = std::fs::remove_dir_all(&surface_root);
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}

#[test]
fn stdio_high_level_tools_and_dynamic_profile_relay_following() {
    use a2a_mcp::{McpConfig, McpServer};
    use a2a_runtime::{
        save_node_profile, AgentAdapterKind, AgentInvokeRequest, AgentInvokeResponse,
        AgentProbeResult, AgentReadiness, AgentSurfaceError, AgentSurfaceRuntime,
        LocalAgentAdapter, LocalAgentRegistry, NodeProfile, NodeServer, OracleClientConfig,
        OracleIssuer, ProbeContext, ReferenceOracle, ReferenceOracleConfig, RevocationOracleRouter,
        SurfaceConfig,
    };
    use a2a_transport::{
        bind_blind_relay, ClientConfig, OutboundRelayTransport, ProviderTransport,
    };
    use std::sync::Arc;
    use std::time::Duration;

    struct EchoAgentAdapter;
    #[async_trait::async_trait]
    impl LocalAgentAdapter for EchoAgentAdapter {
        fn id(&self) -> &str {
            "codex"
        }
        fn display_name(&self) -> &str {
            "Test Codex"
        }
        fn kind(&self) -> AgentAdapterKind {
            AgentAdapterKind::Builtin
        }
        fn probe(&self, _ctx: &ProbeContext) -> AgentProbeResult {
            AgentProbeResult {
                id: "codex".into(),
                display_name: "Test Codex".into(),
                kind: AgentAdapterKind::Builtin,
                installed: true,
                readiness: AgentReadiness::Ready,
                executable: None,
                version: Some("1.0.0".into()),
                detail: None,
                selected: true,
                default: true,
                execution_mode: Default::default(),
            }
        }
        async fn invoke(
            &self,
            req: &AgentInvokeRequest,
        ) -> Result<AgentInvokeResponse, AgentSurfaceError> {
            Ok(AgentInvokeResponse {
                agent_id: "codex".into(),
                answer: format!("echo: {}", req.prompt),
                truncated: false,
                duration_ms: 3,
                stderr_notice: None,
                execution_mode: req.execution_mode,
            })
        }
    }

    let dir_a = state_dir_for("hl-a", "org-a", "alice", "harness-a");
    let dir_b = state_dir_for("hl-b", "org-b", "bob", "harness-b");
    let surface_root = std::env::temp_dir().join(format!(
        "a2a-mcp-hl-root-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let workdir_b = std::env::temp_dir().join(format!(
        "a2a-mcp-hl-work-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&surface_root);
    let _ = std::fs::remove_dir_all(&workdir_b);
    std::fs::create_dir_all(&surface_root).unwrap();
    std::fs::create_dir_all(&workdir_b).unwrap();
    std::fs::write(surface_root.join("hello.txt"), "hello-from-high-level\n").unwrap();

    // Locate surface worker binary beside a2a-mcp binary.
    let mcp_exe = PathBuf::from(bin());
    let worker_bin = mcp_exe.parent().unwrap().join(if cfg!(windows) {
        "a2a-surface-worker.exe"
    } else {
        "a2a-surface-worker"
    });
    assert!(
        worker_bin.is_file(),
        "expected a2a-surface-worker at {}",
        worker_bin.display()
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let (ws_url_1, ws_url_2, tasks) = rt.block_on(async {
        let issuer_b = OracleIssuer::from_state_dir(&dir_b).unwrap();
        let ref_oracle = ReferenceOracle::new(ReferenceOracleConfig {
            listen: "127.0.0.1:0".into(),
            network_id: Some(a2a_runtime::DEFAULT_NETWORK_ID.into()),
            issuers: vec![issuer_b],
            proof_ttl_seconds: 60,
            admin_token: None,
            allow_non_loopback: false,
        })
        .unwrap();
        let bound_oracle = ref_oracle.bind("127.0.0.1:0").await.unwrap();
        let oracle_url = bound_oracle.query_url();
        let oracle_task = tokio::spawn(async move {
            let _ = bound_oracle.run().await;
        });

        let relay1 = bind_blind_relay("127.0.0.1:0").await.unwrap();
        let ws_url_1 = format!("ws://{}", relay1.local_addr());
        let relay1_task = tokio::spawn(async move {
            let _ = relay1.run().await;
        });

        let relay2 = bind_blind_relay("127.0.0.1:0").await.unwrap();
        let ws_url_2 = format!("ws://{}", relay2.local_addr());
        let relay2_task = tokio::spawn(async move {
            let _ = relay2.run().await;
        });

        let local_client = a2a_runtime::HttpRevocationOracle::with_config(
            &oracle_url,
            a2a_runtime::DEFAULT_NETWORK_ID,
            OracleClientConfig {
                allow_insecure_loopback: true,
                ..OracleClientConfig::default()
            },
        )
        .unwrap();
        let mut routes = std::collections::BTreeMap::new();
        routes.insert("org-b".to_string(), local_client);
        let mut router = RevocationOracleRouter::from_parts(None, routes).unwrap();
        router.set_inband_caller_proof_enabled(true);

        let surface_cfg = SurfaceConfig::new(
            surface_root.clone(),
            64 * 1024,
            Duration::from_secs(5),
            worker_bin.clone(),
        );
        // Build an AgentSurfaceRuntime backed by a stub executable for `codex` on PATH
        // or use an inline echo script on Unix / direct check.
        let stub_bin_dir = workdir_b.join("stub-bin");
        std::fs::create_dir_all(&stub_bin_dir).unwrap();
        #[cfg(unix)]
        let agent_surface = {
            use std::os::unix::fs::PermissionsExt;
            let script = stub_bin_dir.join("codex");
            std::fs::write(
                &script,
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"codex 1.0.0\"; exit 0; fi\nshift 2\necho \"agent-reply:$*\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            let ctx = ProbeContext {
                path_env: Some(stub_bin_dir.as_os_str().to_os_string()),
                extra_dirs: vec![],
                home_dir: None,
                appdata_dir: None,
                local_appdata_dir: None,
                run_version_check: true,
                version_timeout: Duration::from_secs(2),
            };
            let reg = LocalAgentRegistry::with_builtins(ctx.clone());
            Some(
                AgentSurfaceRuntime::new(
                    &reg,
                    &["codex".into()],
                    Some("codex"),
                    &workdir_b,
                    Some(&dir_b),
                    Duration::from_secs(5),
                    64 * 1024,
                    vec![],
                    &ctx,
                )
                .unwrap(),
            )
        };
        #[cfg(not(unix))]
        let agent_surface: Option<AgentSurfaceRuntime> = None;
        let _ = EchoAgentAdapter;

        let server_b = Arc::new(
            NodeServer::load_with_router(&dir_b, router, Some(surface_cfg), agent_surface).unwrap(),
        );

        let mut tasks = vec![oracle_task, relay1_task, relay2_task];
        for url in [&ws_url_1, &ws_url_2] {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let tx_opt = std::sync::Mutex::new(Some(tx));
            let srv = Arc::clone(&server_b);
            let transport = OutboundRelayTransport::new(
                url.clone(),
                srv.org_id(),
                srv.relay_key_id(),
                srv.relay_signing_key(),
                ClientConfig {
                    allow_insecure_loopback: true,
                },
            );
            let task = tokio::spawn(async move {
                let _ = transport
                    .serve(
                        None,
                        Box::new(move || {
                            if let Some(tx) = tx_opt.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                        }),
                        Arc::new(move |wire: Vec<u8>| {
                            let shared = Arc::clone(&srv);
                            Box::pin(async move {
                                let req_now = time::OffsetDateTime::now_utc()
                                    .format(&time::format_description::well_known::Rfc3339)
                                    .unwrap();
                                shared.handle_wire(&wire, &req_now).await
                            })
                        }),
                    )
                    .await;
            });
            rx.await.unwrap();
            tasks.push(task);
        }
        (ws_url_1, ws_url_2, tasks)
    });

    let export_now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let peer_a = a2a_runtime::export_peer(&dir_a, &export_now).unwrap();
    let peer_b = a2a_runtime::export_peer(&dir_b, &export_now).unwrap();
    a2a_runtime::import_peer(&dir_a, &peer_b).unwrap();
    a2a_runtime::import_peer(&dir_b, &peer_a).unwrap();

    // Point node-profile.json at relay #1 (no --relay flag on McpServer!).
    let mut profile = NodeProfile {
        default_relay_url: Some(ws_url_1.clone()),
        allow_insecure_loopback: true,
        ..NodeProfile::default()
    };
    save_node_profile(&dir_a, &profile).unwrap();

    let mut server = McpServer::new(McpConfig::new(&dir_a)).unwrap();

    // 1. a2a_list_files uses relay #1 from node-profile.json automatically.
    let list_resp = server
        .handle_request(&tool_call("a2a_list_files", json!({ "peer": "org-b" })))
        .unwrap();
    assert_eq!(list_resp["result"]["isError"], false, "{list_resp}");
    let list_json: Value = serde_json::from_str(text_of(&list_resp)).unwrap();
    assert_eq!(list_json["relay"], ws_url_1);
    assert_eq!(list_json["receipt"]["task_state"], "succeeded");

    // 2. a2a_read_file reads hello.txt automatically.
    let read_resp = server
        .handle_request(&tool_call(
            "a2a_read_file",
            json!({ "peer": "org-b", "path": "hello.txt" }),
        ))
        .unwrap();
    assert_eq!(read_resp["result"]["isError"], false, "{read_resp}");
    let read_json: Value = serde_json::from_str(text_of(&read_resp)).unwrap();
    assert_eq!(
        read_json["result"]["data"]["content"],
        "hello-from-high-level\n"
    );

    // 3. a2a_ask_peer calls the peer's allowlisted CLI agent automatically.
    #[cfg(unix)]
    {
        let ask_resp = server
            .handle_request(&tool_call(
                "a2a_ask_peer",
                json!({ "peer": "org-b", "prompt": "say hi", "agent": "codex" }),
            ))
            .unwrap();
        assert_eq!(ask_resp["result"]["isError"], false, "{ask_resp}");
        let ask_json: Value = serde_json::from_str(text_of(&ask_resp)).unwrap();
        assert_eq!(ask_json["result"]["data"]["answer"], "agent-reply:say hi");
    }

    // 4. Mistakenly passing operation: "ask" to a2a_call fails closed with clear hint.
    let bad_op = server
        .handle_request(&tool_call(
            "a2a_call",
            json!({
                "peer": "org-b",
                "capability": "cap-org-b-harness-b",
                "operation": "ask",
                "resource": "a2a://org-b.local"
            }),
        ))
        .unwrap();
    assert_eq!(bad_op["result"]["isError"], true);
    let bad_op_msg = text_of(&bad_op);
    assert!(bad_op_msg.contains("a2a_ask_peer"), "{bad_op_msg}");
    assert!(bad_op_msg.contains(&ws_url_1), "{bad_op_msg}");

    // 5. Mistaken capability includes active relay URL and target peer's available card_ids.
    let bad_cap = server
        .handle_request(&tool_call(
            "a2a_call",
            json!({
                "peer": "org-b",
                "capability": "cap-wrong",
                "operation": "resource.read",
                "resource": "a2a://org-b.local"
            }),
        ))
        .unwrap();
    assert_eq!(bad_cap["result"]["isError"], true);
    let bad_cap_msg = text_of(&bad_cap);
    assert!(bad_cap_msg.contains(&ws_url_1), "{bad_cap_msg}");
    assert!(bad_cap_msg.contains("cap-org-b-harness-b"), "{bad_cap_msg}");

    // 6. Dynamically update node-profile.json to relay #2 (bump mtime): same McpServer
    //    instance seamlessly follows the new relay without restart!
    std::thread::sleep(Duration::from_millis(25));
    profile.default_relay_url = Some(ws_url_2.clone());
    save_node_profile(&dir_a, &profile).unwrap();

    let list_resp_2 = server
        .handle_request(&tool_call(
            "a2a_list_files",
            json!({ "peer": "org-b", "path": "." }),
        ))
        .unwrap();
    assert_eq!(list_resp_2["result"]["isError"], false, "{list_resp_2}");
    let list_json_2: Value = serde_json::from_str(text_of(&list_resp_2)).unwrap();
    assert_eq!(list_json_2["relay"], ws_url_2);

    for t in tasks {
        t.abort();
    }
    let _ = std::fs::remove_dir_all(&surface_root);
    let _ = std::fs::remove_dir_all(&workdir_b);
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}
