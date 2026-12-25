//! Re-runnable release benchmark for the real `a2a-node` hot path
//! (real `NodeServer` + scrypt-encrypted `keys/keystore.json` + online
//! `ReferenceOracle` + `BlindRelay` + `OutboundRelayTransport`):
//!   1. `baseline_cold`: cold scrypt keystore decrypt + short-lived WS + HPKE
//!   2. `baseline_warm`: warm `NodeClient` + short-lived WS + single-packet HPKE
//!   3. `optimized`: warm `NodeClient` + `ConnectionPool` + `A2RH` + `a2a-session-aead-v1` + concurrency
//!
//! Usage:
//!   cargo run --release --locked -p a2a-node --example hotpath_bench -- [cold_n] [warm_n] [optimized_n] [concurrency]

use a2a_protocol::TaskState;
use a2a_runtime::{
    audit, complete_remote_call, export_peer, import_peer, init, load_stored_keys,
    prepare_remote_call, NodeClient, NodeServer, OracleClientConfig, OracleIssuer,
    PersistentSessionClient, ReferenceOracle, ReferenceOracleConfig, PASSPHRASE_ENV_SELECTOR,
};
use a2a_transport::{
    bind_blind_relay, send_envelope_with_config, ClientConfig, OutboundRelayTransport,
    ProviderRequestHandler, ProviderTransport,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const BENCH_PASSPHRASE: &str = "a2a-hotpath-bench-passphrase";
const MAX_CALLS_PER_NODE: usize = 80;

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let index = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[index]
}

fn summarize(label: &str, mut samples: Vec<f64>, elapsed: Duration) -> f64 {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = percentile(&samples, 0.50);
    let p95 = percentile(&samples, 0.95);
    let mean = samples.iter().sum::<f64>() / samples.len().max(1) as f64;
    let throughput = samples.len() as f64 / elapsed.as_secs_f64();
    println!(
        "{label}: n={} elapsed={:.3}s p50={p50:.0}us p95={p95:.0}us mean={mean:.0}us throughput={throughput:.1} req/s",
        samples.len(),
        elapsed.as_secs_f64()
    );
    throughput
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "a2a-hotpath-bench-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct ProviderFixture {
    org_id: String,
    capability: String,
    resource: String,
    dir: PathBuf,
    oracle_task: tokio::task::JoinHandle<()>,
    serve_task: tokio::task::JoinHandle<()>,
}

async fn setup_provider(
    root: &Path,
    caller_dir: &Path,
    org_id: &str,
    ws_url: &str,
    now: &str,
) -> ProviderFixture {
    let dir = root.join(org_id);
    std::fs::create_dir_all(&dir).unwrap();
    init(
        &dir,
        org_id,
        &format!("owner-{org_id}"),
        &format!("harness-{org_id}"),
        now,
    )
    .unwrap();
    let peer_b = export_peer(&dir, now).unwrap();
    import_peer(caller_dir, &peer_b).unwrap();
    let peer_a = export_peer(caller_dir, now).unwrap();
    import_peer(&dir, &peer_a).unwrap();

    let issuer_a = OracleIssuer::from_state_dir(caller_dir).unwrap();
    let issuer_b = OracleIssuer::from_state_dir(&dir).unwrap();
    let oracle = ReferenceOracle::new(ReferenceOracleConfig {
        listen: "127.0.0.1:0".into(),
        network_id: None,
        issuers: vec![issuer_a, issuer_b],
        proof_ttl_seconds: 120,
        admin_token: None,
        allow_non_loopback: false,
    })
    .unwrap();
    let bound_oracle = oracle.bind("127.0.0.1:0").await.unwrap();
    let oracle_url = bound_oracle.query_url();
    let oracle_task = tokio::spawn(async move {
        let _ = bound_oracle.run().await;
    });

    let server = Arc::new(
        NodeServer::load_with_revocation(
            &dir,
            &oracle_url,
            OracleClientConfig {
                allow_insecure_loopback: true,
                cache_ttl: Duration::from_secs(60),
                ..OracleClientConfig::default()
            },
        )
        .unwrap(),
    );
    let keys = load_stored_keys(&dir).unwrap();
    let transport = OutboundRelayTransport::new(
        ws_url,
        org_id,
        format!("{org_id}-root"),
        keys.org_key(),
        ClientConfig {
            allow_insecure_loopback: true,
        },
    );
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let serve_task = tokio::spawn({
        let server = Arc::clone(&server);
        async move {
            let handler: ProviderRequestHandler = Arc::new(move |wire| {
                let server = Arc::clone(&server);
                Box::pin(async move {
                    let req_now = OffsetDateTime::now_utc()
                        .format(&Rfc3339)
                        .unwrap_or_else(|_| "2026-12-25T00:00:00Z".into());
                    server.handle_wire(&wire, &req_now).await
                })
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
        }
    });
    ready_rx.await.unwrap();

    ProviderFixture {
        org_id: org_id.to_string(),
        capability: peer_b.cards[0].card_id.clone(),
        resource: peer_b.cards[0].resource.clone(),
        dir,
        oracle_task,
        serve_task,
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    std::env::set_var("A2A_BENCH_PASSPHRASE", BENCH_PASSPHRASE);
    std::env::set_var(PASSPHRASE_ENV_SELECTOR, "A2A_BENCH_PASSPHRASE");

    let args: Vec<String> = std::env::args().skip(1).collect();
    let cold_n: usize = args.first().and_then(|v| v.parse().ok()).unwrap_or(10);
    let warm_n: usize = args.get(1).and_then(|v| v.parse().ok()).unwrap_or(80);
    let optimized_n: usize = args.get(2).and_then(|v| v.parse().ok()).unwrap_or(320);
    let concurrency: usize = args.get(3).and_then(|v| v.parse().ok()).unwrap_or(16);

    let root = temp_dir("main");
    let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
    let caller_dir = root.join("org-a");
    std::fs::create_dir_all(&caller_dir).unwrap();
    init(&caller_dir, "org-a", "alice", "harness-a", &now).unwrap();

    let bound_relay = bind_blind_relay("127.0.0.1:0").await.unwrap();
    let ws_url = format!("ws://{}", bound_relay.local_addr());
    let relay_task = tokio::spawn(async move {
        let _ = bound_relay.run().await;
    });

    let config = ClientConfig {
        allow_insecure_loopback: true,
    };

    // Phase 1: Cold CLI-equivalent baseline (scrypt keystore decrypt + short-lived WS + HPKE per call).
    let cold_provider = setup_provider(&root, &caller_dir, "org-cold", &ws_url, &now).await;
    let mut cold_samples = Vec::with_capacity(cold_n);
    let cold_started = Instant::now();
    for i in 0..cold_n {
        let req_started = Instant::now();
        let req_now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
        let prepared = prepare_remote_call(
            &caller_dir,
            Some(&cold_provider.org_id),
            &cold_provider.capability,
            "resource.read",
            &cold_provider.resource,
            &format!(r#"{{"n":{i}}}"#),
            &req_now,
        )
        .unwrap();
        let resp = send_envelope_with_config(&ws_url, prepared.envelope_wire.clone(), config)
            .await
            .unwrap();
        let reply_now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
        let summary = complete_remote_call(&caller_dir, &prepared, &resp, &reply_now).unwrap();
        assert_eq!(summary.receipt.task_state, TaskState::Succeeded);
        cold_samples.push(req_started.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let cold_tps = summarize(
        "baseline_cold(scrypt+short-conn-HPKE)",
        cold_samples,
        cold_started.elapsed(),
    );

    // Phase 2: Warm keystore baseline (short-lived WS + HPKE per call, no scrypt).
    let warm_providers_needed = warm_n.div_ceil(MAX_CALLS_PER_NODE).max(1);
    let mut warm_providers = Vec::with_capacity(warm_providers_needed);
    for idx in 0..warm_providers_needed {
        warm_providers.push(
            setup_provider(
                &root,
                &caller_dir,
                &format!("org-warm-{idx}"),
                &ws_url,
                &now,
            )
            .await,
        );
    }
    let warm_client = Arc::new(NodeClient::load(&caller_dir).unwrap());
    let mut warm_samples = Vec::with_capacity(warm_n);
    let warm_started = Instant::now();
    for i in 0..warm_n {
        let provider = &warm_providers[i / MAX_CALLS_PER_NODE];
        let req_started = Instant::now();
        let req_now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
        let prepared = warm_client
            .prepare_remote_call(
                Some(&provider.org_id),
                &provider.capability,
                "resource.read",
                &provider.resource,
                &format!(r#"{{"n":{i}}}"#),
                &req_now,
            )
            .unwrap();
        let resp = send_envelope_with_config(&ws_url, prepared.envelope_wire.clone(), config)
            .await
            .unwrap();
        let reply_now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
        let summary = warm_client
            .complete_remote_call(&prepared, &resp, &reply_now)
            .unwrap();
        assert_eq!(summary.receipt.task_state, TaskState::Succeeded);
        warm_samples.push(req_started.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let warm_tps = summarize(
        "baseline_warm(warm-keys+short-conn-HPKE)",
        warm_samples,
        warm_started.elapsed(),
    );

    // Phase 3: Optimized hot path (warm NodeClient + ConnectionPool + A2RH + a2a-session-aead-v1 + concurrency).
    let opt_providers_needed = optimized_n.div_ceil(MAX_CALLS_PER_NODE).max(1);
    let mut opt_providers = Vec::with_capacity(opt_providers_needed);
    let mut opt_targets = Vec::with_capacity(opt_providers_needed);
    for idx in 0..opt_providers_needed {
        let p = setup_provider(&root, &caller_dir, &format!("org-opt-{idx}"), &ws_url, &now).await;
        opt_targets.push((p.org_id.clone(), p.capability.clone(), p.resource.clone()));
        opt_providers.push(p);
    }
    let persistent = Arc::new(
        PersistentSessionClient::new(Arc::clone(&warm_client), &ws_url, config, concurrency)
            .unwrap(),
    );
    // Warm one handshake per provider/slot before timing steady-state hot path.
    let opt_targets = Arc::new(opt_targets);
    let mut warmup_tasks = Vec::with_capacity(concurrency);
    for slot in 0..concurrency {
        let persistent = Arc::clone(&persistent);
        let target = opt_targets[slot % opt_targets.len()].clone();
        warmup_tasks.push(tokio::spawn(async move {
            let req_now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
            let s = persistent
                .call(
                    Some(&target.0),
                    &target.1,
                    "resource.read",
                    &target.2,
                    r#"{"warmup":true}"#,
                    &req_now,
                )
                .await
                .unwrap();
            assert_eq!(s.peer_org_id, target.0);
            assert_eq!(s.call.receipt.task_state, TaskState::Succeeded);
        }));
    }
    for task in warmup_tasks {
        task.await.unwrap();
    }

    let per_worker = optimized_n.div_ceil(concurrency);
    let opt_started = Instant::now();
    let mut tasks = Vec::with_capacity(concurrency);
    for worker_id in 0..concurrency {
        let persistent = Arc::clone(&persistent);
        let opt_targets = Arc::clone(&opt_targets);
        tasks.push(tokio::spawn(async move {
            let mut local = Vec::with_capacity(per_worker);
            for step in 0..per_worker {
                let global_idx = worker_id * per_worker + step;
                if global_idx >= optimized_n {
                    break;
                }
                let target =
                    &opt_targets[(global_idx / (MAX_CALLS_PER_NODE - 2)) % opt_targets.len()];
                let req_started = Instant::now();
                let req_now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
                let summary = persistent
                    .call(
                        Some(&target.0),
                        &target.1,
                        "resource.read",
                        &target.2,
                        &format!(r#"{{"n":{global_idx}}}"#),
                        &req_now,
                    )
                    .await
                    .unwrap();
                assert_eq!(summary.peer_org_id, target.0);
                assert_eq!(summary.call.receipt.task_state, TaskState::Succeeded);
                local.push(req_started.elapsed().as_secs_f64() * 1_000_000.0);
            }
            local
        }));
    }
    let mut opt_samples = Vec::with_capacity(optimized_n);
    for task in tasks {
        opt_samples.extend(task.await.unwrap());
    }
    let opt_tps = summarize(
        &format!("optimized(ConnectionPool+A2RH+session-AEAD+{concurrency}concurrency)"),
        opt_samples,
        opt_started.elapsed(),
    );

    println!(
        "speedup: vs_cold={:.1}x vs_warm_short_conn={:.1}x",
        opt_tps / cold_tps.max(0.001),
        opt_tps / warm_tps.max(0.001),
    );

    let (caller_audit, _) = audit(&caller_dir, true).unwrap();
    assert!(caller_audit.verified, "caller audit chain must verify");
    for p in std::iter::once(&cold_provider)
        .chain(warm_providers.iter())
        .chain(opt_providers.iter())
    {
        let (provider_audit, _) = audit(&p.dir, true).unwrap();
        assert!(provider_audit.verified, "provider audit chain must verify");
        p.serve_task.abort();
        p.oracle_task.abort();
    }
    relay_task.abort();
    let _ = std::fs::remove_dir_all(&root);
}
