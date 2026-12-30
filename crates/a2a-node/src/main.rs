#![forbid(unsafe_code)]

mod control;
mod selfcheck;

use a2a_protocol::{
    ErrorCode, ProofGrade, StandardSurfaceKind, DEFAULT_SURFACE_MAX_OUTPUT_BYTES,
    DEFAULT_SURFACE_TIMEOUT_MS, SPEC_PACKAGE_VERSION,
};
use a2a_runtime::{
    accept_pairing_code, audit, call, create_scoped_pairing_offer, decide_knock, default_state_dir,
    export_peer, export_public_agent_card, find_with_peers_filtered, import_peer, init,
    inspect_compute_jobs, list_blocked_peers, list_pairings, list_peers, list_pending_knocks,
    load_agent_surface_config, load_compute_surface_config, load_controlled_agents_config,
    load_doorbell_config, load_local_node_summary, load_node_profile, load_peer_metadata,
    load_storage_drop_config, load_stored_keys, load_transfer_config, migrate_legacy_keys,
    parse_ttl_seconds, record_local_audit_event, resolve_surface_worker_program, revoke_pairing,
    revoke_peer, rotate_keystore_passphrase, save_agent_surface_config,
    save_compute_surface_config, save_doorbell_config, save_node_profile, save_storage_drop_config,
    save_transfer_config, unblock_peer, update_peer_policy, validate_controlled_workdir,
    validate_surface_root, write_restricted_state_file, AgentExecutionMode, AgentProbeResult,
    AgentSurfaceConfig, AgentSurfaceRuntime, ApprovalAuditSink, ApprovalDecisionKind,
    ApprovalExecutionPrecheck, ApprovalTicketStore, AsyncJobManager, ComputeApprovalGate,
    ComputeApprovalPolicy, ComputeDevice, ComputeJobAdminView, ComputeJobSpec, ComputeParamSpec,
    ComputeParamType, ComputeSurfaceExecutor, ControlledAgentExecutor, CustomAgentSpec,
    CustomPromptMode, DropStorageBackend, EgressAuditSink, EgressBlockedEvent,
    HttpRevocationOracle, HumanApprovalGate, HumanApprovalGateConfig, KnockDecision, L0CardFormat,
    L0Error, LocalAgentRegistry, LocalDropStorage, NativeHttpTransferEngine, NodeClient,
    NodeServer, OracleClientConfig, OracleIssuer, PairingEndpoints, PeerApprovalMode, PeerBundle,
    PeerPolicy, PersistentSessionClient, ProbeContext, PublicSurfaceEntry, ReferenceOracle,
    ReferenceOracleConfig, RevocationOracleRouter, StorageDropExecutor, SurfaceConfig,
    TransferSurfaceExecutor, TrustCircle, AGENT_SURFACE_VERSION, BUILTIN_AGENT_IDS,
    COMPUTE_SURFACE_VERSION, DEFAULT_AGENT_MAX_OUTPUT_BYTES, DEFAULT_AGENT_TIMEOUT_MS,
    DEFAULT_APPROVAL_TTL_SECONDS, DEFAULT_COMPUTE_MAX_OUTPUT_BYTES, DEFAULT_COMPUTE_TIMEOUT_MS,
    DEFAULT_MAX_PENDING_APPROVALS, DEFAULT_PAIRING_TTL_SECONDS, DEFAULT_SURFACE_WORKER_BIN_ENV,
    MAX_APPROVAL_TTL_SECONDS, MAX_PENDING_APPROVALS_LIMIT, PASSPHRASE_ENV_SELECTOR,
};
use a2a_transport::{
    bind_blind_relay_with_pins, validate_gateway_url, ClientConfig, OutboundRelayTransport,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use zeroize::{Zeroize, Zeroizing};

type Options = BTreeMap<String, String>;
type MultiOptions = BTreeMap<String, Vec<String>>;
struct ParsedOptions {
    single: Options,
    multi: MultiOptions,
    positionals: Vec<String>,
}

const SERVE_RECONNECT_INITIAL: Duration = Duration::from_secs(1);
const SERVE_RECONNECT_MAX: Duration = Duration::from_secs(30);

const HELP: &str = "\
a2a-node - A2A-Link node and L0 local CLI

USAGE:
  a2a-node --self-check
  a2a-node --version
  a2a-node [--state-dir <path>] setup [--org <org>] [--principal <principal>] [--harness <harness>] [--relay <url>] [--revocation-oracle <url>] [--with-local-oracle] [--surface-root <dir> ...] [--agent <id[,id...]|auto>] [--agent-workdir <dir>] [--allow-insecure-loopback] [--non-interactive] [--json]
  a2a-node [--state-dir <path>] init --org <org> --principal <principal> --harness <harness>
  a2a-node [--state-dir <path>] find [--format json|a2a-agent-card] [--peers]
  a2a-node [--state-dir <path>] call --capability <id> --operation <op> --resource <uri> [--params <json>] [--relay <url>] [--session] [--proxy [<url>]] [--proxy-token-env <VAR>] [--peer <org>] [--data-scope <scope>] [--attestation-file <path>] [--allow-insecure-loopback]
  a2a-node [--state-dir <path>] client --relay <url> [--listen <addr>] [--pool-size <n>] [--allow-insecure-loopback] [--stdio]
  a2a-node [--state-dir <path>] control [--listen <addr>]
  a2a-node [--state-dir <path>] ui [--listen <addr>] [--no-open]
  a2a-node [--state-dir <path>] audit [--verify]
  a2a-node [--state-dir <path>] keys migrate
  a2a-node [--state-dir <path>] keys rotate --new-passphrase-env <VAR>
  a2a-node [--state-dir <path>] keys verify
  a2a-node [--state-dir <path>] pair create [--ttl <5m>] [--circle self_device|friend|guest] [--label <name>] [--allow-surface <kind> ...] [--allow-id <id> ...] [--approval-mode always_ask|auto_read_only|bounded_budget] [--max-calls <n>] [--max-bytes <n>] [--expires-at <rfc3339>] [--relay <url>] [--oracle <url>] [--allow-insecure-loopback]
  a2a-node [--state-dir <path>] pair accept <code> [--allow-insecure-loopback]
  a2a-node [--state-dir <path>] pair list
  a2a-node [--state-dir <path>] pair revoke <pairing-id>
  a2a-node [--state-dir <path>] peer export [--out <path>]
  a2a-node [--state-dir <path>] peer import --file <path>
  a2a-node [--state-dir <path>] peer list
  a2a-node [--state-dir <path>] peer policy <get|set> <org-id> [--circle ...] [--label ...] [--allow-surface <kind> ...] [--allow-id <id> ...] [--approval-mode ...] [--max-calls <n>] [--max-bytes <n>] [--expires-at <rfc3339>]
  a2a-node [--state-dir <path>] peer revoke <org-id>
  a2a-node [--state-dir <path>] knock <list|decide> [<knock-id>] [--action reject|block|allow_guest_once|promote_friend] [--ttl-secs <n>] [--label <name>] [--allow-surface <kind> ...] [--allow-id <id> ...]
  a2a-node [--state-dir <path>] doorbell <status|enable|disable|card|blocked|unblock> [<fingerprint-or-org>]
  a2a-node [--state-dir <path>] drop <status|enable|disable> [--root <dir>] [--max-total-bytes <n>] [--max-slot-bytes <n>] [--ttl-secs <n>]
  a2a-node [--state-dir <path>] transfer <status|enable|disable> [--max-bytes <n>] [--max-concurrent <n>] [--timeout-ms <n>]
  a2a-node [--state-dir <path>] jobs <list|cancel> [<job-id>]
  a2a-node [--state-dir <path>] agents discover [--json]
  a2a-node [--state-dir <path>] agents select [<id> ...] [--default <id>] [--workdir <dir>] [--clear]
  a2a-node [--state-dir <path>] agents custom add --id <id> --command <exe> [--arg <arg> ...] [--prompt-mode arg|flag|stdin] [--prompt-flag <flag>] [--version-arg <arg> ...] [--description <text>]
  a2a-node [--state-dir <path>] agents custom remove --id <id>
  a2a-node [--state-dir <path>] compute list [--json]
  a2a-node [--state-dir <path>] compute register (--from-json <path> | --id <id> --executable <abs-path> --workdir <dir> [--device cpu|gpu|npu|auto] [--device-label <label>] [--approval-policy require_approval|read_only_controlled] [--arg <token> ...] [--param <name:type> ...] [--timeout-ms <ms>] [--max-output-bytes <n>] [--description <text>])
  a2a-node [--state-dir <path>] compute remove --id <id>
  a2a-node relay [--listen <addr>] [--org-keys org=hex,...] [--pin-file <path>]
  a2a-node [--state-dir <path>] oracle [--listen <addr>] [--issuer org=state-dir,...] [--issuer-key org=file-or-env:VAR,...] [--network-id <id>] [--proof-ttl-seconds <n>] [--admin-token-env <VAR>] [--allow-non-loopback]
  a2a-node [--state-dir <path>] serve --relay <url> [--revocation-oracle <url-or-org=url,...> ...] [--with-local-oracle] [--surface-root <dir> ...] [--surface-worker <path>] [--surface-max-output-bytes <n>] [--surface-timeout-ms <ms>] [--agent <id[,id...]|selected>] [--agent-workdir <dir>] [--agent-timeout-ms <ms>] [--agent-max-output-bytes <n>] [--compute] [--compute-job <id[,id...]>] [--data-scope <scope>] [--attestation-key <org>:<key-id>=<hex-or-file> ...] [--control-listen <loopback-addr>] [--ui [--ui-listen <loopback-addr>] [--no-open]] [--interactive-approval] [--approval-timeout-ms <ms>] [--approval-max-pending <n>] [--allow-insecure-loopback] [--once]

All state-loading commands read the private-key passphrase from $A2A_KEY_PASSPHRASE by default.
Use --passphrase-env <VAR> to select another environment variable; never pass a passphrase on the command line.
Private keys are encrypted at rest in keys/keystore.json (0600, scrypt + ChaCha20-Poly1305).
Legacy plaintext keys fail closed with migration guidance; migrate with `keys migrate`.
Default state directory: $A2A_STATE_DIR or ~/.a2a-link.
Relay transport requires wss:// unless --allow-insecure-loopback is passed for ws://127.0.0.1 / [::1] IP literals.
Serve requires an https:// revocation oracle (plaintext http:// only for loopback IP literals with --allow-insecure-loopback).
Serve accepts repeated `--revocation-oracle` flags and/or comma-separated `org=url` mappings (plus an optional default `<url>`), and auto-reconnects with bounded exponential backoff unless `--once` is set.
Serve `--surface-root` executes read-only data requests in the isolated `a2a-surface-worker` binary (auto-located beside `a2a-node`, or overridden via `--surface-worker` / `$A2A_SURFACE_WORKER_BIN`, fail-closed).
The reference oracle serves HTTP on loopback by default and keeps revocation state in memory; use it only for local demos and trials.
Oracle admin endpoints stay disabled unless --admin-token-env <VAR> is set; non-loopback listeners require --allow-non-loopback.
Oracle --issuer-key accepts a key file path or env:VAR, never bare hex on the command line.
L0 only executes A-class resource.read; B/C must use the L1 dual-human approval path.
";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, message)) => {
            eprintln!("{message}");
            ExitCode::from(code)
        }
    }
}

fn run() -> Result<(), (u8, String)> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print!("{HELP}");
        return Ok(());
    }
    match args[0].as_str() {
        "--help" | "-h" => {
            print!("{HELP}");
            return Ok(());
        }
        "--self-check" => {
            return match futures_block(selfcheck::run()) {
                Ok(summary) => {
                    println!("SELF-CHECK PASS {summary}");
                    Ok(())
                }
                Err(error) => Err((1, format!("SELF-CHECK FAIL {error:?}"))),
            };
        }
        "--version" | "-V" => {
            println!(
                "a2a-node {} (protocol {SPEC_PACKAGE_VERSION})",
                env!("CARGO_PKG_VERSION")
            );
            return Ok(());
        }
        _ => {}
    }

    let mut state_dir = default_state_dir();
    let mut state_dir_explicit = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--state-dir" => {
                let value = args
                    .get(index + 1)
                    .ok_or((2, "--state-dir requires a path".to_string()))?;
                state_dir = PathBuf::from(value);
                state_dir_explicit = true;
                index += 2;
            }
            "--version" | "-V" => {
                println!(
                    "a2a-node {} (protocol {SPEC_PACKAGE_VERSION})",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(());
            }
            "--help" | "-h" => {
                print!("{HELP}");
                return Ok(());
            }
            "setup" | "init" | "find" | "call" | "client" | "control" | "ui" | "audit" | "keys"
            | "pair" | "peer" | "agents" | "compute" | "knock" | "doorbell" | "drop"
            | "transfer" | "jobs" | "relay" | "oracle" | "serve" => break,
            "surface-worker" => {
                return Err((
                    2,
                    "the `surface-worker` subcommand was removed from `a2a-node`; invoke the standalone `a2a-surface-worker` binary directly"
                        .into(),
                ));
            }
            other => {
                return Err((
                    2,
                    format!("unknown option or subcommand `{other}`; use --help"),
                ));
            }
        }
    }
    if index >= args.len() {
        return Err((2, "missing subcommand; use --help".into()));
    }
    let subcommand = args[index].as_str();
    let parsed = parse_options(&args[index + 1..])?;
    let options = parsed.single;
    let multi_options = parsed.multi;
    let positionals = parsed.positionals;
    if !matches!(
        subcommand,
        "peer"
            | "keys"
            | "agents"
            | "pair"
            | "compute"
            | "knock"
            | "doorbell"
            | "drop"
            | "transfer"
            | "jobs"
    ) && !positionals.is_empty()
    {
        return Err((2, format!("unexpected argument `{}`", positionals[0])));
    }
    if options.contains_key("passphrase") {
        return Err((
            2,
            "--passphrase is not accepted; export the passphrase and use --passphrase-env <VAR>"
                .into(),
        ));
    }
    if let Some(var) = options.get("passphrase-env") {
        if var.is_empty()
            || !var
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        {
            return Err((2, format!("invalid --passphrase-env `{var}`")));
        }
        std::env::set_var(PASSPHRASE_ENV_SELECTOR, var);
    }
    let now = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|_| (1, "failed to read clock".to_string()))?;

    match subcommand {
        "setup" => {
            handle_setup_subcommand(&state_dir, &options, &multi_options, &now)?;
        }
        "init" => {
            let org = required(&options, "org")?;
            let principal = required(&options, "principal")?;
            let harness = required(&options, "harness")?;
            let summary = init(&state_dir, org, principal, harness, &now).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "state_dir": summary.state_dir,
                    "org_id": summary.org_id,
                    "principal_id": summary.principal_id,
                    "harness_id": summary.harness_id,
                    "capability_id": summary.capability_id,
                    "next": "run `find --format a2a-agent-card` and then `call --capability <id> --operation resource.read --resource <uri>`",
                }))
                .map_err(|error| (1, error.to_string()))?
            );
        }
        "find" => {
            let format = match options.get("format").map(String::as_str).unwrap_or("json") {
                "json" => L0CardFormat::Json,
                "a2a-agent-card" => L0CardFormat::A2aAgentCard,
                other => {
                    return Err((
                        2,
                        format!("unknown --format `{other}`; expected json or a2a-agent-card"),
                    ))
                }
            };
            let include_peers = options.contains_key("peers");
            let circle_filter = match options.get("circle") {
                Some(raw) => Some(TrustCircle::parse(raw).ok_or_else(|| {
                    (
                        2,
                        format!("unknown --circle `{raw}`; expected self_device, friend, or guest"),
                    )
                })?),
                None => None,
            };
            let surface_filter = match options.get("surface-kind") {
                Some(raw) => Some(StandardSurfaceKind::parse(raw).ok_or_else(|| {
                    (2, format!("unknown --surface-kind `{raw}`; expected data, controlled_agent, transfer, storage_drop, or compute"))
                })?),
                None => None,
            };
            println!(
                "{}",
                find_with_peers_filtered(
                    &state_dir,
                    format,
                    include_peers,
                    circle_filter,
                    surface_filter,
                )
                .map_err(to_exit)?
            );
        }
        "call" => {
            let capability = required(&options, "capability")?;
            let operation = options
                .get("operation")
                .map(String::as_str)
                .unwrap_or("resource.read");
            let resource = required(&options, "resource")?;
            let params = options.get("params").map(String::as_str).unwrap_or("{}");
            let peer_org = options.get("peer").map(String::as_str);
            let data_scope = match options.get("data-scope") {
                Some(scope) if scope.trim().is_empty() => {
                    return Err((2, "--data-scope must not be empty".into()));
                }
                Some(scope) => Some(scope.as_str()),
                None => None,
            };
            let loaded_attestation = match options.get("attestation-file") {
                Some(path) => {
                    if data_scope.is_none() {
                        return Err((2, "--attestation-file requires --data-scope <scope>".into()));
                    }
                    Some(load_attestation_file(path)?)
                }
                None => None,
            };
            if options.contains_key("proxy") && options.contains_key("session") {
                return Err((
                    2,
                    "--proxy cannot be combined with --session (the local proxy already uses a2a-session-aead-v1)"
                        .into(),
                ));
            }
            if options.contains_key("session") && !options.contains_key("relay") {
                return Err((2, "--session requires --relay <url>".into()));
            }
            if let Some(proxy_spec) = options.get("proxy") {
                if options.contains_key("relay") {
                    return Err((2, "--proxy cannot be combined with --relay".into()));
                }
                let token_override = options
                    .get("proxy-token-env")
                    .map(|var| {
                        std::env::var(var).map_err(|_| {
                            (
                                2,
                                format!("--proxy-token-env `{var}` is not set in the environment"),
                            )
                        })
                    })
                    .transpose()?;
                let proxy_attestation =
                    loaded_attestation.as_ref().map(LoadedAttestation::to_proxy);
                let response = futures_block(call_via_local_proxy(
                    &state_dir,
                    proxy_spec,
                    token_override.as_deref(),
                    peer_org,
                    capability,
                    operation,
                    resource,
                    params,
                    data_scope,
                    proxy_attestation.as_ref(),
                ))?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&response)
                        .map_err(|error| (1, error.to_string()))?
                );
            } else if let Some(relay_url) = options.get("relay").map(String::as_str) {
                let config = ClientConfig {
                    allow_insecure_loopback: options.contains_key("allow-insecure-loopback"),
                };
                validate_gateway_url(relay_url, config).map_err(|error| (2, error.to_string()))?;
                let (proof_grade, attestation_signer) = match loaded_attestation.as_ref() {
                    Some(LoadedAttestation::Claimed) => (Some(ProofGrade::Claimed), None),
                    Some(LoadedAttestation::Attested {
                        signing_key,
                        key_id,
                        verified_by,
                    }) => (
                        Some(ProofGrade::Attested),
                        Some((signing_key.as_ref(), key_id.as_str(), verified_by.as_str())),
                    ),
                    None => (None, None),
                };
                if options.contains_key("session") {
                    let node_client = Arc::new(NodeClient::load(&state_dir).map_err(to_exit)?);
                    let persistent =
                        PersistentSessionClient::new(node_client, relay_url, config, 1)
                            .map_err(|error| (1, format!("relay transport error: {error}")))?;
                    let remote = futures_block(persistent.call_with_proof(
                        peer_org,
                        capability,
                        operation,
                        resource,
                        params,
                        &now,
                        1,
                        1,
                        data_scope,
                        proof_grade,
                        attestation_signer,
                    ))
                    .map_err(to_exit)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&encode_call_summary(
                            &remote.call,
                            &remote.peer_org_id,
                            relay_url,
                        ))
                        .map_err(|error| (1, error.to_string()))?
                    );
                } else {
                    let node_client = NodeClient::load(&state_dir).map_err(to_exit)?;
                    let remote = futures_block(node_client.call_remote_with_proof(
                        relay_url,
                        config,
                        peer_org,
                        capability,
                        operation,
                        resource,
                        params,
                        &now,
                        1,
                        1,
                        data_scope,
                        proof_grade,
                        attestation_signer,
                    ))
                    .map_err(to_exit)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "relay": relay_url,
                            "peer_org_id": remote.peer_org_id,
                            "capability": remote.call.capability_id,
                            "operation": remote.call.operation,
                            "resource": remote.call.resource,
                            "task_id": remote.call.task_id,
                            "receipt": remote.call.receipt,
                            "result": remote.call.result,
                        }))
                        .map_err(|error| (1, error.to_string()))?
                    );
                }
            } else {
                if data_scope.is_some() || loaded_attestation.is_some() {
                    return Err((
                        2,
                        "--data-scope and --attestation-file require --relay <url> or --proxy [<url>]"
                            .into(),
                    ));
                }
                let summary = call(&state_dir, capability, operation, resource, params, &now)
                    .map_err(to_exit)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "capability": summary.capability_id,
                        "operation": summary.operation,
                        "resource": summary.resource,
                        "task_id": summary.task_id,
                        "receipt": summary.receipt,
                        "result": summary.result,
                    }))
                    .map_err(|error| (1, error.to_string()))?
                );
            }
        }
        "client" => {
            let relay_url = required(&options, "relay")?.to_string();
            let config = ClientConfig {
                allow_insecure_loopback: options.contains_key("allow-insecure-loopback"),
            };
            validate_gateway_url(&relay_url, config).map_err(|error| (2, error.to_string()))?;
            let pool_size = positive_u64_option(&options, "pool-size", 4)? as usize;
            let stdio = options.contains_key("stdio");
            let listen = options
                .get("listen")
                .map(String::as_str)
                .unwrap_or("127.0.0.1:0")
                .to_string();
            let node_client = Arc::new(NodeClient::load(&state_dir).map_err(to_exit)?);
            let persistent = Arc::new(
                PersistentSessionClient::new(node_client, &relay_url, config, pool_size)
                    .map_err(|error| (1, format!("failed to initialize client pool: {error}")))?,
            );
            futures_block_multi(async move {
                if stdio {
                    run_client_stdio(persistent, &relay_url).await
                } else {
                    run_client_proxy(&state_dir, &listen, &relay_url, persistent).await
                }
            })?;
        }
        "control" => {
            let listen = options
                .get("listen")
                .map(String::as_str)
                .unwrap_or("127.0.0.1:0");
            let handle = Arc::new(control::ControlRuntimeHandle::standalone(
                state_dir.clone(),
            )?);
            futures_block_multi(async move {
                let bound = control::BoundControlServer::bind(listen, handle).await?;
                println!(
                    "{}",
                    json!({
                        "status": "listening",
                        "listen": bound.local_addr().to_string(),
                        "url": bound.url(),
                        "info_file": bound.info_path(),
                    })
                );
                let _ = std::io::stdout().flush();
                bound.run_until_shutdown(None).await
            })?;
        }
        "ui" => {
            let listen = options
                .get("listen")
                .map(String::as_str)
                .unwrap_or("127.0.0.1:0");
            let no_open = options.contains_key("no-open");
            let handle = Arc::new(control::ControlRuntimeHandle::standalone(
                state_dir.clone(),
            )?);
            futures_block_multi(async move {
                let mut bound = control::BoundControlServer::bind_with_options(
                    listen,
                    handle,
                    control::ControlServerOptions {
                        ui_enabled: true,
                        bootstrap_enabled: !no_open,
                    },
                )
                .await?;
                let browser_opened = if no_open {
                    false
                } else {
                    let launch_url = bound.take_browser_launch_url();
                    let opened = open_browser_url(&launch_url);
                    if !opened {
                        bound.clear_bootstrap_ticket();
                    }
                    opened
                };
                println!(
                    "{}",
                    json!({
                        "status": "ui_listening",
                        "listen": bound.local_addr().to_string(),
                        "url": bound.url(),
                        "info_file": bound.info_path(),
                        "browser_opened": browser_opened,
                    })
                );
                let _ = std::io::stdout().flush();
                bound.run_until_shutdown(None).await
            })?;
        }
        "pair" => {
            handle_pair_subcommand(&state_dir, &positionals, &options, &multi_options, &now)?;
        }
        "audit" => {
            let verify = options.contains_key("verify");
            let (summary, events) = audit(&state_dir, verify).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "events": summary.events,
                    "verified": summary.verified,
                    "last_event_hash": summary.last_event_hash,
                    "log": events,
                }))
                .map_err(|error| (1, error.to_string()))?
            );
        }
        "keys" => {
            if positionals.len() != 1 {
                return Err((
                    2,
                    "usage: a2a-node --state-dir <path> keys <migrate|verify|rotate --new-passphrase-env <VAR>> --passphrase-env <VAR>".into(),
                ));
            }
            match positionals[0].as_str() {
                "migrate" => {
                    let summary = migrate_legacy_keys(&state_dir).map_err(to_exit)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&summary)
                            .map_err(|error| (1, error.to_string()))?
                    );
                }
                "verify" => {
                    let _keys = load_stored_keys(&state_dir).map_err(to_exit)?;
                    println!("{}", json!({ "verified": true }));
                }
                "rotate" => {
                    let new_env = required(&options, "new-passphrase-env")?;
                    let summary =
                        rotate_keystore_passphrase(&state_dir, new_env).map_err(to_exit)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&summary)
                            .map_err(|error| (1, error.to_string()))?
                    );
                }
                _ => {
                    return Err((
                        2,
                        "usage: a2a-node --state-dir <path> keys <migrate|verify|rotate --new-passphrase-env <VAR>> --passphrase-env <VAR>".into(),
                    ));
                }
            }
        }
        "peer" => {
            if positionals.is_empty() {
                return Err((2, "usage: peer <export|import|list|revoke> ...".into()));
            }
            match positionals[0].as_str() {
                "export" => {
                    if positionals.len() != 1 {
                        return Err((2, "usage: peer export [--out <path>]".into()));
                    }
                    let bundle = export_peer(&state_dir, &now).map_err(to_exit)?;
                    let rendered = serde_json::to_string_pretty(&bundle)
                        .map_err(|error| (1, error.to_string()))?;
                    if let Some(out_path) = options.get("out") {
                        let path = PathBuf::from(out_path);
                        if let Some(parent) = path.parent() {
                            if !parent.as_os_str().is_empty() {
                                fs::create_dir_all(parent)
                                    .map_err(|error| (1, error.to_string()))?;
                            }
                        }
                        fs::write(&path, format!("{rendered}\n"))
                            .map_err(|error| (1, error.to_string()))?;
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "org_id": bundle.org_id,
                                "out": path,
                                "cards": bundle.cards.len(),
                            }))
                            .map_err(|error| (1, error.to_string()))?
                        );
                    } else {
                        println!("{rendered}");
                    }
                }
                "import" => {
                    if positionals.len() != 1 {
                        return Err((2, "usage: peer import --file <path>".into()));
                    }
                    let file_path = required(&options, "file")?;
                    let raw = fs::read_to_string(file_path)
                        .map_err(|error| (1, format!("failed to read {file_path}: {error}")))?;
                    let bundle: PeerBundle = serde_json::from_str(&raw)
                        .map_err(|error| (1, format!("invalid peer bundle JSON: {error}")))?;
                    let saved = import_peer(&state_dir, &bundle).map_err(to_exit)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "imported_org": bundle.org_id,
                            "path": saved,
                            "cards": bundle.cards.len(),
                        }))
                        .map_err(|error| (1, error.to_string()))?
                    );
                }
                "list" => {
                    if positionals.len() != 1 {
                        return Err((2, "usage: peer list".into()));
                    }
                    let peers = list_peers(&state_dir).map_err(to_exit)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "peers": peers }))
                            .map_err(|error| (1, error.to_string()))?
                    );
                }
                "policy" => {
                    handle_peer_policy_subcommand(
                        &state_dir,
                        &positionals[1..],
                        &options,
                        &multi_options,
                        &now,
                    )?;
                }
                "revoke" => {
                    let org_id = if let Some(arg) = positionals.get(1) {
                        if positionals.len() > 2 {
                            return Err((2, "usage: peer revoke <org-id>".into()));
                        }
                        arg.as_str()
                    } else {
                        required(&options, "org")?
                    };
                    let summary = revoke_peer(&state_dir, org_id, &now).map_err(to_exit)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "revoked_org": summary.org_id,
                            "removed_files": summary.removed_files,
                        }))
                        .map_err(|error| (1, error.to_string()))?
                    );
                }
                other => {
                    return Err((
                        2,
                        format!(
                            "unknown peer subcommand `{other}`; expected export, import, list, or revoke"
                        ),
                    ))
                }
            }
        }
        "agents" => {
            handle_agents_subcommand(&state_dir, &positionals, &options, &multi_options)?;
        }
        "compute" => {
            handle_compute_subcommand(&state_dir, &positionals, &options, &multi_options)?;
        }
        "knock" => {
            handle_knock_subcommand(&state_dir, &positionals, &options, &multi_options, &now)?;
        }
        "doorbell" => {
            handle_doorbell_subcommand(&state_dir, &positionals, &options, &now)?;
        }
        "drop" => {
            handle_drop_subcommand(&state_dir, &positionals, &options)?;
        }
        "transfer" => {
            handle_transfer_subcommand(&state_dir, &positionals, &options)?;
        }
        "jobs" => {
            handle_jobs_subcommand(&state_dir, &positionals, &options)?;
        }
        "relay" => {
            let listen = options
                .get("listen")
                .map(String::as_str)
                .unwrap_or("127.0.0.1:9000");
            let mut trusted_org_keys = HashMap::new();
            if let Some(raw) = options.get("org-keys") {
                for item in raw.split(',').filter(|item| !item.trim().is_empty()) {
                    let (org, key) = item
                        .split_once('=')
                        .ok_or((2, "--org-keys expects org=hex,...".to_string()))?;
                    let (org, key) = (org.trim(), key.trim());
                    if org.is_empty() || key.is_empty() {
                        return Err((2, "--org-keys expects non-empty org=hex pairs".into()));
                    }
                    if trusted_org_keys
                        .insert(org.to_string(), key.to_string())
                        .is_some()
                    {
                        return Err((2, format!("duplicate --org-keys entry for `{org}`")));
                    }
                }
            }
            // Persist TOFU pins inside the node state directory by default so
            // launching the relay from another working directory cannot
            // silently reset trust.
            let pin_file: PathBuf = options
                .get("pin-file")
                .map(PathBuf::from)
                .unwrap_or_else(|| state_dir.join("relay-pins.json"));
            futures_block_multi(async move {
                let bound = bind_blind_relay_with_pins(listen, trusted_org_keys, Some(pin_file))
                    .await
                    .map_err(|error| (1, format!("failed to bind relay on {listen}: {error}")))?;
                let addr = bound.local_addr();
                println!(
                    "{}",
                    json!({
                        "status": "listening",
                        "listen": addr.to_string(),
                        "ws_url": format!("ws://{addr}"),
                    })
                );
                let _ = std::io::stdout().flush();
                bound
                    .run()
                    .await
                    .map_err(|error| (1, format!("relay failed: {error}")))
            })?;
        }
        "oracle" => {
            let listen = options
                .get("listen")
                .map(String::as_str)
                .unwrap_or("127.0.0.1:8787");
            let mut issuers = Vec::new();
            let mut issuer_specs: Vec<(String, PathBuf)> = Vec::new();
            if let Some(raw) = options.get("issuer") {
                for item in raw.split(',').filter(|item| !item.trim().is_empty()) {
                    let (org, dir) = item
                        .split_once('=')
                        .ok_or((2, "--issuer expects org=state-dir,...".to_string()))?;
                    let (org, dir) = (org.trim(), dir.trim());
                    if org.is_empty() || dir.is_empty() {
                        return Err((2, "--issuer expects non-empty org=state-dir pairs".into()));
                    }
                    if issuer_specs.iter().any(|(existing, _)| existing == org) {
                        return Err((2, format!("duplicate --issuer entry for `{org}`")));
                    }
                    issuer_specs.push((org.to_string(), PathBuf::from(dir)));
                }
            }
            let has_explicit_issuer =
                !issuer_specs.is_empty() || options.contains_key("issuer-key");
            if (state_dir_explicit || !has_explicit_issuer)
                && state_dir.join("config.json").exists()
            {
                let issuer = OracleIssuer::from_state_dir(&state_dir).map_err(to_exit)?;
                issuers.push(issuer);
            }
            for (org, dir) in &issuer_specs {
                let issuer = OracleIssuer::from_state_dir(dir).map_err(|error| {
                    (
                        1,
                        format!(
                            "failed to load issuer `{org}` from {}: {error}",
                            dir.display()
                        ),
                    )
                })?;
                if issuer.org_id() != org {
                    return Err((
                        2,
                        format!(
                            "--issuer `{org}` state directory belongs to `{}`",
                            issuer.org_id()
                        ),
                    ));
                }
                if issuers
                    .iter()
                    .any(|existing: &OracleIssuer| existing.org_id() == org)
                {
                    return Err((2, format!("duplicate oracle issuer `{org}`")));
                }
                issuers.push(issuer);
            }
            if let Some(raw) = options.get("issuer-key") {
                for item in raw.split(',').filter(|item| !item.trim().is_empty()) {
                    let (org, material) = item.split_once('=').ok_or((
                        2,
                        "--issuer-key expects org=file-or-env:VAR,...".to_string(),
                    ))?;
                    let (org, material) = (org.trim(), material.trim());
                    if org.is_empty() || material.is_empty() {
                        return Err((
                            2,
                            "--issuer-key expects non-empty org=file-or-env:VAR pairs".into(),
                        ));
                    }
                    if issuers.iter().any(|existing| existing.org_id() == org) {
                        return Err((2, format!("duplicate oracle issuer `{org}`")));
                    }
                    let issuer =
                        OracleIssuer::from_key_material(org, format!("{org}-root"), material)
                            .map_err(|error| {
                                (1, format!("invalid --issuer-key for `{org}`: {error}"))
                            })?;
                    issuers.push(issuer);
                }
            }
            let admin_token = match options.get("admin-token-env") {
                Some(var) => {
                    if var.is_empty()
                        || !var
                            .chars()
                            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
                    {
                        return Err((2, format!("invalid --admin-token-env `{var}`")));
                    }
                    let token = std::env::var(var).map_err(|_| {
                        (
                            2,
                            format!("--admin-token-env `{var}` is not set in the environment"),
                        )
                    })?;
                    if token.trim().is_empty() {
                        return Err((2, format!("--admin-token-env `{var}` is empty")));
                    }
                    Some(token)
                }
                None => None,
            };
            let config = ReferenceOracleConfig {
                listen: listen.to_string(),
                network_id: options.get("network-id").cloned(),
                issuers,
                proof_ttl_seconds: positive_u64_option(&options, "proof-ttl-seconds", 60)?,
                admin_token,
                allow_non_loopback: options.contains_key("allow-non-loopback"),
            };
            let oracle = ReferenceOracle::new(config).map_err(to_exit)?;
            let issuer_list: Vec<String> = oracle.issuer_orgs().map(str::to_string).collect();
            let network_id = oracle.network_id().to_string();
            futures_block_multi(async move {
                let bound = oracle.bind(listen).await.map_err(to_exit)?;
                let addr = bound.local_addr();
                println!(
                    "{}",
                    json!({
                        "status": "listening",
                        "listen": addr.to_string(),
                        "url": bound.query_url(),
                        "network_id": network_id,
                        "issuers": issuer_list,
                    })
                );
                let _ = std::io::stdout().flush();
                bound.run().await.map_err(to_exit)
            })?;
        }
        "serve" => {
            let profile = load_node_profile(&state_dir).map_err(to_exit)?;
            let relay_url = options
                .get("relay")
                .cloned()
                .or_else(|| profile.as_ref().and_then(|p| p.default_relay_url.clone()))
                .ok_or((2, "missing --relay".to_string()))?;
            let allow_insecure_loopback = options.contains_key("allow-insecure-loopback")
                || profile.as_ref().is_some_and(|p| p.allow_insecure_loopback);
            let config = ClientConfig {
                allow_insecure_loopback,
            };
            validate_gateway_url(&relay_url, config).map_err(|error| (2, error.to_string()))?;
            let once = options.contains_key("once");
            let explicit_oracles = multi_options
                .get("revocation-oracle")
                .filter(|v| !v.is_empty())
                .cloned();
            let env_oracle = std::env::var("A2A_REVOCATION_ORACLE_URL")
                .ok()
                .filter(|value| !value.trim().is_empty());
            let with_local_oracle = options.contains_key("with-local-oracle")
                || (explicit_oracles.is_none()
                    && env_oracle.is_none()
                    && profile.as_ref().is_some_and(|p| p.with_local_oracle));
            let oracle_endpoints: Vec<String> = match explicit_oracles {
                Some(values) => values,
                None => match env_oracle {
                    Some(value) => vec![value],
                    None if with_local_oracle => Vec::new(),
                    None => match profile
                        .as_ref()
                        .filter(|p| !p.revocation_oracle_urls.is_empty())
                    {
                        Some(p) => p.revocation_oracle_urls.clone(),
                        None => {
                            return Err((
                                2,
                                "serve requires --revocation-oracle <https-url> (or <org>=<https-url>), A2A_REVOCATION_ORACLE_URL, or --with-local-oracle (fail closed)"
                                    .to_string(),
                            ))
                        }
                    },
                },
            };
            let oracle_timeout = millis_option(&options, "revocation-timeout-ms", 2000)?;
            let oracle_cache_ttl = millis_option(&options, "revocation-cache-ttl-ms", 5000)?;
            let oracle_config = OracleClientConfig {
                allow_insecure_loopback,
                timeout: oracle_timeout,
                cache_ttl: oracle_cache_ttl,
                ..OracleClientConfig::default()
            };
            let effective_surface_roots: Vec<PathBuf> = match multi_options.get("surface-root") {
                Some(roots) if !roots.is_empty() => roots.iter().map(PathBuf::from).collect(),
                _ => profile
                    .as_ref()
                    .map(|p| p.surface_roots.clone())
                    .unwrap_or_default(),
            };
            let surface_max_output_bytes = positive_u64_option(
                &options,
                "surface-max-output-bytes",
                profile
                    .as_ref()
                    .and_then(|p| p.surface_max_output_bytes)
                    .unwrap_or(DEFAULT_SURFACE_MAX_OUTPUT_BYTES as u64),
            )?;
            let surface_timeout = millis_option(
                &options,
                "surface-timeout-ms",
                profile
                    .as_ref()
                    .and_then(|p| p.surface_timeout_ms)
                    .unwrap_or(DEFAULT_SURFACE_TIMEOUT_MS),
            )?;
            let surface_worker_override = options.get("surface-worker").map(PathBuf::from);
            let surface_config = if !effective_surface_roots.is_empty() {
                let mut validated_roots = Vec::new();
                let mut seen_roots = BTreeSet::new();
                for root in &effective_surface_roots {
                    let validated_root = validate_surface_root(root, &state_dir)
                        .map_err(|error| (2, error.to_string()))?;
                    if seen_roots.insert(validated_root.clone()) {
                        validated_roots.push(validated_root);
                    }
                }
                let current_exe = std::env::current_exe()
                    .map_err(|error| (1, format!("cannot resolve a2a-node executable: {error}")))?;
                let env_worker = std::env::var_os(DEFAULT_SURFACE_WORKER_BIN_ENV)
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from);
                let worker_program = resolve_surface_worker_program(
                    surface_worker_override.as_deref(),
                    env_worker.as_deref(),
                    &current_exe,
                )
                .map_err(|error| (2, error.to_string()))?;
                Some(SurfaceConfig::with_roots(
                    validated_roots,
                    surface_max_output_bytes,
                    surface_timeout,
                    worker_program,
                ))
            } else {
                if let Some(worker_path) = surface_worker_override.as_deref() {
                    let current_exe = std::env::current_exe().map_err(|error| {
                        (1, format!("cannot resolve a2a-node executable: {error}"))
                    })?;
                    let _ = resolve_surface_worker_program(Some(worker_path), None, &current_exe)
                        .map_err(|error| (2, error.to_string()))?;
                }
                None
            };
            let mut scrubbed_env_vars = Vec::new();
            if let Some(var) = options.get("passphrase-env") {
                scrubbed_env_vars.push(var.clone());
            }
            let agent_scrubbed_env_vars = scrubbed_env_vars.clone();
            let agent_timeout_ms =
                millis_option(&options, "agent-timeout-ms", DEFAULT_AGENT_TIMEOUT_MS)?.as_millis()
                    as u64;
            let agent_max_output_bytes = positive_u64_option(
                &options,
                "agent-max-output-bytes",
                DEFAULT_AGENT_MAX_OUTPUT_BYTES,
            )?;
            let agent_surface = build_agent_surface_for_serve(
                &state_dir,
                &options,
                &multi_options,
                scrubbed_env_vars,
            )?;
            let compute_surface = build_compute_surface_for_serve(
                &state_dir,
                &options,
                &multi_options,
                agent_scrubbed_env_vars.clone(),
            )?;
            let interactive_approval = options.contains_key("interactive-approval");
            let approval_timeout = millis_option(
                &options,
                "approval-timeout-ms",
                DEFAULT_APPROVAL_TTL_SECONDS * 1000,
            )?;
            if approval_timeout > Duration::from_secs(MAX_APPROVAL_TTL_SECONDS) {
                return Err((
                    2,
                    format!(
                        "--approval-timeout-ms must not exceed {}ms ({}s)",
                        MAX_APPROVAL_TTL_SECONDS * 1000,
                        MAX_APPROVAL_TTL_SECONDS
                    ),
                ));
            }
            let approval_max_pending = positive_u64_option(
                &options,
                "approval-max-pending",
                DEFAULT_MAX_PENDING_APPROVALS as u64,
            )?;
            if approval_max_pending > MAX_PENDING_APPROVALS_LIMIT as u64 {
                return Err((
                    2,
                    format!("--approval-max-pending must not exceed {MAX_PENDING_APPROVALS_LIMIT}"),
                ));
            }
            let ui_enabled = options.contains_key("ui");
            let ui_no_open = options.contains_key("no-open");
            let ui_listen = options.get("ui-listen").cloned();
            if ui_no_open && !ui_enabled {
                return Err((2, "--no-open requires --ui".into()));
            }
            if ui_listen.is_some() && !ui_enabled {
                return Err((2, "--ui-listen requires --ui".into()));
            }
            let control_listen = match (options.get("control-listen").cloned(), ui_listen) {
                (Some(a), Some(b)) if a != b => {
                    return Err((
                        2,
                        "--control-listen and --ui-listen specify different addresses".into(),
                    ));
                }
                (Some(a), _) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) if ui_enabled => Some("127.0.0.1:0".into()),
                (None, None) => None,
            };

            let data_scope = match options.get("data-scope") {
                Some(scope) if scope.trim().is_empty() => {
                    return Err((2, "--data-scope must not be empty".to_string()));
                }
                Some(scope) => Some(scope.clone()),
                None => None,
            };
            let mut attestation_keys = Vec::new();
            if let Some(specs) = multi_options.get("attestation-key") {
                for spec in specs {
                    attestation_keys.push(parse_attestation_key_spec(spec)?);
                }
            }

            let local_issuer = if with_local_oracle {
                Some(OracleIssuer::from_state_dir(&state_dir).map_err(to_exit)?)
            } else {
                None
            };

            futures_block_multi(async move {
                let mut local_oracle_url: Option<String> = None;
                let mut oracle_task: Option<tokio::task::JoinHandle<()>> = None;

                let mut server = if let Some(issuer) = local_issuer {
                    let local_org = issuer.org_id().to_string();
                    let network_id = issuer
                        .network_id()
                        .unwrap_or(a2a_runtime::DEFAULT_NETWORK_ID)
                        .to_string();
                    let local_oracle = ReferenceOracle::new(ReferenceOracleConfig {
                        listen: "127.0.0.1:0".into(),
                        network_id: Some(network_id.clone()),
                        issuers: vec![issuer],
                        proof_ttl_seconds: 60,
                        admin_token: None,
                        allow_non_loopback: false,
                    })
                    .map_err(to_exit)?;
                    let bound = local_oracle.bind("127.0.0.1:0").await.map_err(to_exit)?;
                    let query_url = bound.query_url();
                    local_oracle_url = Some(query_url.clone());

                    let local_client = HttpRevocationOracle::with_config(
                        &query_url,
                        network_id.clone(),
                        OracleClientConfig {
                            // Loopback permission applies strictly to the in-process
                            // self-hosted oracle, never to external endpoints.
                            allow_insecure_loopback: true,
                            timeout: oracle_timeout,
                            cache_ttl: oracle_cache_ttl,
                            ..OracleClientConfig::default()
                        },
                    )
                    .map_err(to_exit)?;

                    let mut router = if oracle_endpoints.is_empty() {
                        let mut routes = BTreeMap::new();
                        routes.insert(local_org, local_client);
                        RevocationOracleRouter::from_parts(None, routes).map_err(to_exit)?
                    } else {
                        let mut router = RevocationOracleRouter::from_specs(
                            oracle_endpoints.iter().map(String::as_str),
                            network_id,
                            oracle_config,
                        )
                        .map_err(to_exit)?;
                        router
                            .insert_route(&local_org, local_client)
                            .map_err(to_exit)?;
                        router
                    };
                    router.set_inband_caller_proof_enabled(true);

                    oracle_task = Some(tokio::spawn(async move {
                        let _ = bound.run().await;
                    }));
                    NodeServer::load_with_router(&state_dir, router, surface_config, agent_surface)
                        .map_err(to_exit)?
                } else {
                    let mut server = NodeServer::load_with_revocation_routes_and_surface(
                        &state_dir,
                        &oracle_endpoints,
                        oracle_config,
                        surface_config,
                    )
                    .map_err(to_exit)?;
                    if let Some(agent_surface) = agent_surface {
                        server.set_agent_surface(agent_surface);
                    }
                    server
                };

                if let Some(scope) = data_scope {
                    server.set_remote_data_scope(scope);
                }
                for (verified_by, key_id, verifying_key) in attestation_keys {
                    server.insert_attestation_key(&verified_by, &key_id, verifying_key);
                }
                let org_id = server.org_id().to_string();
                let relay_key_id = server.relay_key_id().to_string();
                let relay_signing_key = server.relay_signing_key();
                let shared = Arc::new(server);

                let audit_notify = Arc::new(tokio::sync::Notify::new());
                let ticket_store = Arc::new(
                    ApprovalTicketStore::new(
                        &org_id,
                        &relay_key_id,
                        relay_signing_key.clone(),
                        Some(&state_dir),
                    )
                    .map_err(to_exit)?,
                );
                let audit_sink: Arc<dyn ApprovalAuditSink> =
                    Arc::new(NodeServerApprovalAuditSink {
                        server: Arc::downgrade(&shared),
                        audit_notify: Arc::clone(&audit_notify),
                    });
                let exec_precheck: Arc<dyn ApprovalExecutionPrecheck> =
                    Arc::new(NodeServerApprovalPrecheck {
                        server: Arc::downgrade(&shared),
                    });
                let approval_gate = Arc::new(
                    HumanApprovalGate::new(
                        ticket_store,
                        HumanApprovalGateConfig {
                            ttl: approval_timeout,
                            max_pending: approval_max_pending as usize,
                            ui_or_control_enabled: control_listen.is_some(),
                            interactive_cli_enabled: interactive_approval,
                        },
                        Some(audit_sink),
                    )
                    .map_err(to_exit)?
                    .with_execution_precheck(exec_precheck),
                );
                shared.set_approval_gate(Some(Arc::clone(&approval_gate)));
                if let Some(compute_surface) = compute_surface {
                    let gated_compute = compute_surface
                        .with_approval_gate(
                            Arc::clone(&approval_gate) as Arc<dyn ComputeApprovalGate>
                        );
                    shared.update_compute_surface(Some(gated_compute));
                }

                let async_jobs = Arc::new(AsyncJobManager::new(Some((
                    relay_signing_key.clone(),
                    relay_key_id.clone(),
                ))));
                shared.update_async_jobs_surface(Arc::clone(&async_jobs));

                let (kill_tx, kill_rx) = tokio::sync::watch::channel(false);
                let mut control_handle: Option<Arc<control::ControlRuntimeHandle>> = None;
                let mut control_shutdown_tx: Option<tokio::sync::watch::Sender<bool>> = None;
                let mut control_task: Option<tokio::task::JoinHandle<()>> = None;
                let mut control_port_for_egress: u16 = 0;
                let drop_storage_slot: std::sync::Mutex<Option<Arc<LocalDropStorage>>> =
                    std::sync::Mutex::new(None);

                if let Some(listen_addr) = control_listen {
                    let handle = Arc::new(control::ControlRuntimeHandle {
                        state_dir: state_dir.clone(),
                        node_server: Some(Arc::clone(&shared)),
                        session_client: None,
                        audit_signer: None,
                        plane_state: std::sync::Mutex::new(control::ControlPlaneState {
                            relay_status: control::RelayStatusSnapshot {
                                configured: true,
                                state: "connecting".into(),
                                relay_url: Some(relay_url.clone()),
                                reconnect_attempts: 0,
                                last_error: None,
                                updated_at: Some(
                                    OffsetDateTime::now_utc()
                                        .format(&Rfc3339)
                                        .unwrap_or_default(),
                                ),
                            },
                            kill_switch: control::KillSwitchState::default(),
                        }),
                        oracle_status: std::sync::Mutex::new(control::OracleStatusSnapshot {
                            configured: true,
                            with_local_oracle,
                            local_oracle_url: local_oracle_url.clone(),
                            endpoints: oracle_endpoints.clone(),
                        }),
                        kill_switch_tx: Some(kill_tx.clone()),
                        mutation_lock: std::sync::Mutex::new(()),
                        surface_worker_override,
                        surface_max_output_bytes,
                        surface_timeout_ms: surface_timeout.as_millis() as u64,
                        agent_scrubbed_env_vars,
                        agent_timeout_ms,
                        agent_max_output_bytes,
                        audit_notify: Arc::clone(&audit_notify),
                        approval_gate: Some(Arc::clone(&approval_gate)),
                        async_jobs: Arc::clone(&async_jobs),
                        knock_notify: Arc::clone(shared.knock_notify()),
                        drop_storage: std::sync::Mutex::new(None),
                        control_api_port: std::sync::atomic::AtomicU16::new(0),
                        allow_insecure_loopback: config.allow_insecure_loopback,
                        pairing_sessions: std::sync::Mutex::new(std::collections::HashMap::new()),
                        responder_previews: std::sync::Mutex::new(std::collections::HashMap::new()),
                        peer_presence_cache: std::sync::Mutex::new(
                            control::PeerPresenceCache::default(),
                        ),
                    });
                    let mut bound_ctrl = control::BoundControlServer::bind_with_options(
                        &listen_addr,
                        Arc::clone(&handle),
                        control::ControlServerOptions {
                            ui_enabled,
                            bootstrap_enabled: ui_enabled && !ui_no_open,
                        },
                    )
                    .await?;
                    control_port_for_egress = bound_ctrl.local_addr().port();
                    let mut ready_payload = json!({
                        "status": "control_listening",
                        "listen": bound_ctrl.local_addr().to_string(),
                        "url": bound_ctrl.url(),
                        "info_file": bound_ctrl.info_path(),
                        "org_id": org_id,
                    });
                    if ui_enabled {
                        let browser_opened = if ui_no_open {
                            false
                        } else {
                            let launch_url = bound_ctrl.take_browser_launch_url();
                            let opened = open_browser_url(&launch_url);
                            if !opened {
                                bound_ctrl.clear_bootstrap_ticket();
                            }
                            opened
                        };
                        ready_payload["ui_enabled"] = json!(true);
                        ready_payload["browser_opened"] = json!(browser_opened);
                    }
                    println!("{ready_payload}");
                    let _ = std::io::stdout().flush();
                    let (ctrl_tx, ctrl_rx) = tokio::sync::watch::channel(false);
                    control_shutdown_tx = Some(ctrl_tx);
                    control_handle = Some(handle);
                    control_task = Some(tokio::spawn(async move {
                        let _ = bound_ctrl.run_until_shutdown(Some(ctrl_rx)).await;
                    }));
                }

                // Auto-mount persisted v0.7.0 surfaces (ControlledAgent, Transfer, StorageDrop).
                let mut forbidden_control_ports = BTreeSet::new();
                if control_port_for_egress > 0 {
                    forbidden_control_ports.insert(control_port_for_egress);
                }
                if let Ok(ctrl_cfg) = load_controlled_agents_config(&state_dir) {
                    if !ctrl_cfg.profiles.is_empty() {
                        let egress_sink: Arc<dyn EgressAuditSink> =
                            Arc::new(NodeServerEgressAuditSink {
                                server: Arc::downgrade(&shared),
                                audit_notify: Arc::clone(&audit_notify),
                            });
                        if let Ok(exec) = ControlledAgentExecutor::new(
                            state_dir.clone(),
                            ctrl_cfg,
                            ProbeContext::from_env(),
                            forbidden_control_ports.clone(),
                            Some(egress_sink),
                            Some(Arc::clone(&approval_gate)),
                        ) {
                            shared.update_controlled_agent_surface(Some(Arc::new(exec)));
                        }
                    }
                }
                if let Ok(transfer_cfg) = load_transfer_config(&state_dir) {
                    if transfer_cfg.enabled {
                        let engine = Arc::new(NativeHttpTransferEngine::new(
                            forbidden_control_ports.clone(),
                            transfer_cfg.allow_loopback_for_test,
                        ));
                        if let Ok(exec) = TransferSurfaceExecutor::new(
                            engine,
                            transfer_cfg,
                            Arc::clone(&async_jobs),
                        ) {
                            shared.update_transfer_surface(Some(Arc::new(exec)));
                        }
                    }
                }
                if let Ok(drop_cfg) = load_storage_drop_config(&state_dir) {
                    if drop_cfg.enabled {
                        if let Some(root_dir) = drop_cfg.root_dir.clone() {
                            if let Ok(storage) = LocalDropStorage::new(
                                root_dir,
                                Some(&state_dir),
                                drop_cfg.max_total_bytes,
                                drop_cfg.max_slot_bytes,
                                drop_cfg.default_ttl_secs,
                            ) {
                                let storage = Arc::new(storage);
                                let _ = storage.start_upload_server(&drop_cfg.listen_addr).await;
                                shared.update_storage_drop_surface(Some(Arc::new(
                                    StorageDropExecutor::new(
                                        Arc::clone(&storage) as Arc<dyn DropStorageBackend>
                                    ),
                                )));
                                if let Some(ref ch) = control_handle {
                                    *ch.drop_storage.lock().expect("drop storage lock") =
                                        Some(Arc::clone(&storage));
                                }
                                *drop_storage_slot.lock().expect("drop storage slot") =
                                    Some(storage);
                            }
                        }
                    }
                }

                let mut interactive_shutdown_tx: Option<tokio::sync::watch::Sender<bool>> = None;
                let mut interactive_task: Option<tokio::task::JoinHandle<()>> = None;
                if interactive_approval {
                    let (tx, rx) = tokio::sync::watch::channel(false);
                    interactive_shutdown_tx = Some(tx);
                    interactive_task = Some(spawn_interactive_approval_loop(
                        Arc::clone(&approval_gate),
                        rx,
                    ));
                }

                let result = run_serve_with_reconnect(
                    &relay_url,
                    &org_id,
                    &relay_key_id,
                    &relay_signing_key,
                    config,
                    once,
                    SERVE_RECONNECT_INITIAL,
                    SERVE_RECONNECT_MAX,
                    local_oracle_url,
                    shared,
                    kill_rx,
                    control_handle,
                )
                .await;
                approval_gate
                    .reject_all_pending(ErrorCode::ApprovalRequired, "serve shutting down");
                if let Some(tx) = interactive_shutdown_tx {
                    let _ = tx.send(true);
                }
                if let Some(task) = interactive_task {
                    let _ = task.await;
                }
                if let Some(tx) = control_shutdown_tx {
                    let _ = tx.send(true);
                }
                if let Some(task) = control_task {
                    let _ = task.await;
                }
                if let Some(task) = oracle_task {
                    task.abort();
                }
                result
            })?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn millis_option(
    options: &BTreeMap<String, String>,
    key: &str,
    default_ms: u64,
) -> Result<std::time::Duration, (u8, String)> {
    match options.get(key) {
        None => Ok(std::time::Duration::from_millis(default_ms)),
        Some(raw) => raw
            .parse::<u64>()
            .ok()
            .filter(|value| *value > 0)
            .map(std::time::Duration::from_millis)
            .ok_or_else(|| {
                (
                    2,
                    format!("--{key} must be a positive integer milliseconds"),
                )
            }),
    }
}

fn positive_u64_option(
    options: &BTreeMap<String, String>,
    key: &str,
    default_value: u64,
) -> Result<u64, (u8, String)> {
    match options.get(key) {
        None => Ok(default_value),
        Some(raw) => raw
            .parse::<u64>()
            .ok()
            .filter(|value| *value > 0)
            .ok_or_else(|| (2, format!("--{key} must be a positive integer"))),
    }
}

fn required<'a>(options: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, (u8, String)> {
    options
        .get(key)
        .map(String::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| (2, format!("missing --{key}")))
}

fn parse_options(args: &[String]) -> Result<ParsedOptions, (u8, String)> {
    let mut single = BTreeMap::new();
    let mut multi: MultiOptions = BTreeMap::new();
    let mut positionals = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let token = &args[index];
        if let Some(flag) = token.strip_prefix("--") {
            if let Some((key, value)) = flag.split_once('=') {
                single.insert(key.to_string(), value.to_string());
                multi
                    .entry(key.to_string())
                    .or_default()
                    .push(value.to_string());
                index += 1;
                continue;
            }
            if matches!(
                flag,
                "verify"
                    | "allow-insecure-loopback"
                    | "once"
                    | "peers"
                    | "allow-non-loopback"
                    | "json"
                    | "clear"
                    | "with-local-oracle"
                    | "session"
                    | "stdio"
                    | "non-interactive"
                    | "yes"
                    | "compute"
                    | "ui"
                    | "no-open"
                    | "interactive-approval"
            ) {
                single.insert(flag.into(), "true".into());
                multi.entry(flag.into()).or_default().push("true".into());
                index += 1;
                continue;
            }
            if is_value_option(flag) {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| (2, format!("--{flag} requires a value")))?;
                single.insert(flag.to_string(), value.clone());
                multi
                    .entry(flag.to_string())
                    .or_default()
                    .push(value.clone());
                index += 2;
                continue;
            }
            match args.get(index + 1) {
                Some(value) if !value.starts_with("--") => {
                    single.insert(flag.to_string(), value.clone());
                    multi
                        .entry(flag.to_string())
                        .or_default()
                        .push(value.clone());
                    index += 2;
                }
                _ => {
                    single.insert(flag.to_string(), "true".into());
                    multi
                        .entry(flag.to_string())
                        .or_default()
                        .push("true".into());
                    index += 1;
                }
            }
        } else {
            positionals.push(token.clone());
            index += 1;
        }
    }
    Ok(ParsedOptions {
        single,
        multi,
        positionals,
    })
}

fn is_value_option(flag: &str) -> bool {
    matches!(
        flag,
        "state-dir"
            | "passphrase-env"
            | "new-passphrase-env"
            | "org"
            | "principal"
            | "harness"
            | "format"
            | "capability"
            | "operation"
            | "resource"
            | "params"
            | "relay"
            | "peer"
            | "out"
            | "file"
            | "listen"
            | "org-keys"
            | "pin-file"
            | "issuer"
            | "issuer-key"
            | "network-id"
            | "proof-ttl-seconds"
            | "admin-token-env"
            | "revocation-oracle"
            | "revocation-timeout-ms"
            | "revocation-cache-ttl-ms"
            | "surface-root"
            | "surface-worker"
            | "surface-max-output-bytes"
            | "surface-timeout-ms"
            | "data-scope"
            | "attestation-file"
            | "attestation-key"
            | "agent"
            | "agent-workdir"
            | "agent-timeout-ms"
            | "agent-max-output-bytes"
            | "default"
            | "workdir"
            | "id"
            | "command"
            | "arg"
            | "prompt-mode"
            | "prompt-flag"
            | "version-arg"
            | "description"
            | "passphrase"
            | "proxy-token-env"
            | "pool-size"
            | "ttl"
            | "oracle"
            | "control-listen"
            | "ui-listen"
            | "code"
            | "executable"
            | "device"
            | "device-label"
            | "approval-policy"
            | "param"
            | "timeout-ms"
            | "max-output-bytes"
            | "from-json"
            | "compute-job"
            | "approval-timeout-ms"
            | "approval-max-pending"
    )
}

fn is_fatal_relay_error(error: &std::io::Error) -> bool {
    match error.kind() {
        std::io::ErrorKind::InvalidInput => true,
        std::io::ErrorKind::PermissionDenied => {
            // `ORG_ALREADY_REGISTERED` can occur transiently if an ungraceful
            // TCP drop has not yet cleared on the relay; key/proof mismatches
            // are fatal configuration errors.
            !error
                .to_string()
                .starts_with("relay rejected registration: ORG_ALREADY_REGISTERED:")
        }
        _ => false,
    }
}

struct NodeServerEgressAuditSink {
    server: std::sync::Weak<NodeServer>,
    audit_notify: Arc<tokio::sync::Notify>,
}

impl EgressAuditSink for NodeServerEgressAuditSink {
    fn record_egress_blocked(&self, event: EgressBlockedEvent) {
        if let Some(server) = self.server.upgrade() {
            let now = OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into());
            let _ = server.record_control_audit_event(
                "egress.blocked",
                &json!({
                    "profile_id": event.profile_id,
                    "target_host": event.target_host,
                    "target_port": event.target_port,
                    "reason": event.reason,
                    "resolved_ips": event.resolved_ips,
                }),
                &now,
            );
            self.audit_notify.notify_waiters();
        }
    }
}

struct NodeServerApprovalAuditSink {
    server: std::sync::Weak<NodeServer>,
    audit_notify: Arc<tokio::sync::Notify>,
}

impl ApprovalAuditSink for NodeServerApprovalAuditSink {
    fn record_event(&self, event_name: &str, payload: &serde_json::Value, now: &str) {
        if let Some(server) = self.server.upgrade() {
            let _ = server.record_control_audit_event(event_name, payload, now);
            self.audit_notify.notify_waiters();
        }
    }
}

struct NodeServerApprovalPrecheck {
    server: std::sync::Weak<NodeServer>,
}

impl ApprovalExecutionPrecheck for NodeServerApprovalPrecheck {
    fn check_execution_allowed(&self, caller_org_id: Option<&str>) -> Result<(), ErrorCode> {
        let Some(server) = self.server.upgrade() else {
            return Err(ErrorCode::PolicyDenied);
        };
        if server.is_kill_switch_active() {
            return Err(ErrorCode::PolicyDenied);
        }
        if let Some(org_id) = caller_org_id {
            if org_id != "local" && !server.has_cached_peer_or_load(org_id) {
                return Err(ErrorCode::ApprovalRevoked);
            }
        }
        Ok(())
    }
}

fn sanitize_terminal_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let code = ch as u32;
        let is_bidi = matches!(
            code,
            0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
        );
        if ch.is_control() || is_bidi {
            out.push_str(&format!("\\u{{{code:04x}}}"));
        } else {
            out.push(ch);
        }
    }
    out
}

fn spawn_interactive_approval_loop(
    gate: Arc<HumanApprovalGate>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<Option<String>>();
    std::thread::spawn(move || {
        use std::io::BufRead;
        let stdin = std::io::stdin();
        let mut reader = std::io::BufReader::new(stdin.lock());
        loop {
            let mut buf = String::new();
            match reader.read_line(&mut buf) {
                Ok(0) => {
                    let _ = line_tx.send(None);
                    break;
                }
                Ok(_) => {
                    if line_tx.send(Some(buf)).is_err() {
                        break;
                    }
                }
                Err(_) => {
                    let _ = line_tx.send(None);
                    break;
                }
            }
        }
    });

    tokio::spawn(async move {
        let mut active_prompt_id: Option<String> = None;
        let notify = Arc::clone(gate.notify());
        loop {
            let pending = gate.pending_approvals();
            if let Some(ref active_id) = active_prompt_id {
                if !pending.iter().any(|p| &p.approval_id == active_id) {
                    eprintln!(
                        "[APPROVAL STALE] id={} is no longer pending (expired, cancelled, or resolved)",
                        sanitize_terminal_text(active_id)
                    );
                    let _ = std::io::stderr().flush();
                    active_prompt_id = None;
                }
            }
            if active_prompt_id.is_none() {
                if let Some(item) = pending.first() {
                    active_prompt_id = Some(item.approval_id.clone());
                    let secs = (item.remaining_ms / 1000).max(1);
                    let params_json =
                        serde_json::to_string(&item.params_summary).unwrap_or_else(|_| "{}".into());
                    let queued_note = if pending.len() > 1 {
                        format!(" (+{} queued)", pending.len() - 1)
                    } else {
                        String::new()
                    };
                    let safe_id = sanitize_terminal_text(&item.approval_id);
                    eprintln!(
                        "[APPROVAL REQUIRED] id={} caller={}/{}/{} op={} job={} params={} expires_in={}s{}\nAllow once for {}? [y/N] (or \"{} y\" / \"{} n\"):",
                        safe_id,
                        sanitize_terminal_text(&item.caller_org_id),
                        sanitize_terminal_text(&item.caller_principal_id),
                        sanitize_terminal_text(&item.caller_harness_id),
                        sanitize_terminal_text(&item.operation),
                        sanitize_terminal_text(&item.job_id),
                        sanitize_terminal_text(&params_json),
                        secs,
                        queued_note,
                        safe_id,
                        safe_id,
                        safe_id
                    );
                    let _ = std::io::stderr().flush();
                }
            }

            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = notify.notified() => {}
                msg = line_rx.recv() => {
                    match msg {
                        Some(Some(raw)) => {
                            let trimmed = raw.trim();
                            let tokens: Vec<&str> = trimmed.split_whitespace().collect();
                            let (explicit_id, decision_token) = match tokens.as_slice() {
                                [] => (None, "n"),
                                [cmd] => (None, *cmd),
                                [id, cmd, ..] => (Some(*id), *cmd),
                            };
                            let decision = if matches!(
                                decision_token.to_ascii_lowercase().as_str(),
                                "y" | "yes" | "allow" | "allow_once"
                            ) {
                                ApprovalDecisionKind::AllowOnce
                            } else {
                                ApprovalDecisionKind::Deny
                            };
                            let target_id = match explicit_id {
                                Some(id) => Some(id.to_string()),
                                None => active_prompt_id.clone(),
                            };
                            let Some(target_id) = target_id else {
                                eprintln!("[APPROVAL IGNORED] no active prompted approval");
                                continue;
                            };
                            // Refresh pending before deciding so any just-expired item is pruned.
                            let still_pending = gate
                                .pending_approvals()
                                .iter()
                                .any(|p| p.approval_id == target_id);
                            if !still_pending {
                                eprintln!(
                                    "[APPROVAL IGNORED] target {} is no longer pending",
                                    sanitize_terminal_text(&target_id)
                                );
                                if active_prompt_id.as_deref() == Some(target_id.as_str()) {
                                    active_prompt_id = None;
                                }
                                continue;
                            }
                            match gate.decide_pending(
                                &target_id,
                                decision,
                                Some("rejected via interactive CLI"),
                            ) {
                                Ok(Some(ticket)) => {
                                    eprintln!(
                                        "[APPROVAL GRANTED] id={} ticket={}",
                                        sanitize_terminal_text(&target_id),
                                        sanitize_terminal_text(&ticket.ticket_id)
                                    );
                                    if active_prompt_id.as_deref() == Some(target_id.as_str()) {
                                        active_prompt_id = None;
                                    }
                                }
                                Ok(None) => {
                                    eprintln!(
                                        "[APPROVAL DENIED] id={}",
                                        sanitize_terminal_text(&target_id)
                                    );
                                    if active_prompt_id.as_deref() == Some(target_id.as_str()) {
                                        active_prompt_id = None;
                                    }
                                }
                                Err(err) => {
                                    eprintln!("[APPROVAL IGNORED] {err}");
                                    if active_prompt_id.as_deref() == Some(target_id.as_str()) {
                                        active_prompt_id = None;
                                    }
                                }
                            }
                        }
                        Some(None) | None => {
                            gate.set_interactive_cli_enabled(false);
                            if !gate.has_interactive_responder() {
                                gate.reject_all_pending(
                                    ErrorCode::ApprovalRequired,
                                    "interactive CLI stdin disconnected",
                                );
                            }
                            break;
                        }
                    }
                }
            }
        }
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_serve_with_reconnect(
    relay_url: &str,
    org_id: &str,
    relay_key_id: &str,
    relay_signing_key: &ed25519_dalek::SigningKey,
    config: ClientConfig,
    once: bool,
    initial_backoff: Duration,
    max_backoff: Duration,
    local_oracle_url: Option<String>,
    shared: Arc<NodeServer>,
    kill_rx: tokio::sync::watch::Receiver<bool>,
    control_handle: Option<Arc<control::ControlRuntimeHandle>>,
) -> Result<(), (u8, String)> {
    let ready_org = org_id.to_string();
    let ready_relay = relay_url.to_string();
    let retry_org = org_id.to_string();
    let retry_relay = relay_url.to_string();
    let transport = OutboundRelayTransport::new(
        relay_url,
        org_id,
        relay_key_id,
        relay_signing_key.clone(),
        config,
    );
    let ctrl_on_ready = control_handle.clone();
    let ctrl_on_retry = control_handle.clone();
    let ctrl_on_pause = control_handle;
    run_serve_loop_with_kill(
        once,
        initial_backoff,
        max_backoff,
        Some(kill_rx.clone()),
        |on_ready| {
            let shared = Arc::clone(&shared);
            let transport = transport.clone();
            let kill_rx = kill_rx.clone();
            async move {
                let handler = Arc::new(move |wire: Vec<u8>| {
                    let shared = Arc::clone(&shared);
                    Box::pin(async move {
                        let req_now = OffsetDateTime::now_utc()
                            .format(&Rfc3339)
                            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into());
                        shared.handle_wire(&wire, &req_now).await
                    })
                        as std::pin::Pin<Box<dyn std::future::Future<Output = Vec<u8>> + Send>>
                });
                transport
                    .serve_with_shutdown(once.then_some(1), kill_rx, on_ready, handler)
                    .await
            }
        },
        move |attempt| {
            if let Some(ref ctrl) = ctrl_on_ready {
                ctrl.set_relay_state("connected", attempt, None);
            }
            let mut payload = if attempt == 0 {
                json!({
                    "status": "connected",
                    "org_id": ready_org,
                    "relay": ready_relay,
                })
            } else {
                json!({
                    "status": "connected",
                    "reconnected": true,
                    "attempt": attempt,
                    "org_id": ready_org,
                    "relay": ready_relay,
                })
            };
            if let Some(url) = &local_oracle_url {
                payload["local_oracle_url"] = json!(url);
            }
            println!("{payload}");
            let _ = std::io::stdout().flush();
        },
        move |attempt, backoff, reason| {
            if let Some(ref ctrl) = ctrl_on_retry {
                ctrl.set_relay_state("reconnecting", attempt, Some(reason.to_string()));
            }
            eprintln!(
                "{}",
                json!({
                    "status": "reconnecting",
                    "org_id": retry_org,
                    "relay": retry_relay,
                    "attempt": attempt,
                    "backoff_ms": backoff.as_millis(),
                    "reason": reason,
                })
            );
        },
        move |paused| {
            if let Some(ref ctrl) = ctrl_on_pause {
                if paused {
                    ctrl.set_relay_state("paused", 0, Some("paused by kill switch".into()));
                } else {
                    ctrl.set_relay_state("connecting", 0, None);
                }
            }
        },
    )
    .await
}

#[allow(dead_code)]
async fn run_serve_loop_with<F, Fut, OnConnected, OnRetry>(
    once: bool,
    initial_backoff: Duration,
    max_backoff: Duration,
    run_once: F,
    on_connected: OnConnected,
    on_retry: OnRetry,
) -> Result<(), (u8, String)>
where
    F: FnMut(Box<dyn FnOnce() + Send>) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<()>>,
    OnConnected: Fn(u32) + Send + Sync + 'static,
    OnRetry: FnMut(u32, Duration, &str),
{
    run_serve_loop_with_kill(
        once,
        initial_backoff,
        max_backoff,
        None,
        run_once,
        on_connected,
        on_retry,
        |_| {},
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_serve_loop_with_kill<F, Fut, OnConnected, OnRetry, OnPaused>(
    once: bool,
    initial_backoff: Duration,
    max_backoff: Duration,
    mut kill_rx: Option<tokio::sync::watch::Receiver<bool>>,
    mut run_once: F,
    on_connected: OnConnected,
    mut on_retry: OnRetry,
    mut on_paused: OnPaused,
) -> Result<(), (u8, String)>
where
    F: FnMut(Box<dyn FnOnce() + Send>) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<()>>,
    OnConnected: Fn(u32) + Send + Sync + 'static,
    OnRetry: FnMut(u32, Duration, &str),
    OnPaused: FnMut(bool),
{
    let on_connected = Arc::new(on_connected);
    if once {
        let on_connected_cb = Arc::clone(&on_connected);
        return run_once(Box::new(move || on_connected_cb(0)))
            .await
            .map_err(|error| (1, format!("serve relay error: {error}")));
    }

    let mut attempt: u32 = 0;
    let mut backoff = initial_backoff;
    loop {
        if let Some(ref mut rx) = kill_rx {
            if *rx.borrow() {
                on_paused(true);
                while *rx.borrow() {
                    if rx.changed().await.is_err() {
                        return Ok(());
                    }
                }
                on_paused(false);
                backoff = initial_backoff;
                attempt = 0;
            }
        }

        let ready = Arc::new(AtomicBool::new(false));
        let ready_flag = Arc::clone(&ready);
        let on_connected_cb = Arc::clone(&on_connected);
        let current_attempt = attempt;
        let result = run_once(Box::new(move || {
            ready_flag.store(true, Ordering::SeqCst);
            on_connected_cb(current_attempt);
        }))
        .await;

        if let Some(ref rx) = kill_rx {
            if *rx.borrow() {
                backoff = initial_backoff;
                attempt = 0;
                continue;
            }
        }

        if ready.load(Ordering::SeqCst) {
            backoff = initial_backoff;
            attempt = 0;
        }
        if let Err(ref error) = result {
            if is_fatal_relay_error(error) {
                return Err((1, format!("serve relay error: {error}")));
            }
        }
        attempt = attempt.saturating_add(1);
        let reason = match &result {
            Ok(()) => "relay closed connection".to_string(),
            Err(error) => error.to_string(),
        };
        on_retry(attempt, backoff, &reason);
        if let Some(ref mut rx) = kill_rx {
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                changed = rx.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    continue;
                }
            }
        } else {
            tokio::time::sleep(backoff).await;
        }
        backoff = backoff.saturating_mul(2).min(max_backoff);
    }
}

fn sanitize_setup_identifier(raw: &str, fallback: &str) -> String {
    let mut cleaned: String = raw
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '-'
            }
        })
        .collect();
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "-");
    }
    let trimmed = cleaned.trim_matches(|c| c == '.' || c == '-');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.chars().take(32).collect()
    }
}

fn prompt_line_with_default(prompt: &str, default: &str) -> Result<String, (u8, String)> {
    print!("{prompt} [{default}]: ");
    let _ = std::io::stdout().flush();
    let mut buf = String::new();
    std::io::stdin()
        .read_line(&mut buf)
        .map_err(|error| (1, error.to_string()))?;
    let trimmed = buf.trim();
    if trimmed.is_empty() {
        Ok(default.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn handle_setup_subcommand(
    state_dir: &Path,
    options: &Options,
    multi_options: &MultiOptions,
    now: &str,
) -> Result<(), (u8, String)> {
    let non_interactive = options.contains_key("non-interactive")
        || options.contains_key("yes")
        || options.contains_key("json")
        || !std::io::stdin().is_terminal()
        || !std::io::stdout().is_terminal();

    let host_default = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|h| format!("org-{}", sanitize_setup_identifier(&h, "local")))
        .unwrap_or_else(|| "org-local".to_string());
    let user_default = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .map(|u| sanitize_setup_identifier(&u, "local-user"))
        .unwrap_or_else(|_| "local-user".to_string());

    let already_initialized = state_dir.join("config.json").exists();
    let mut newly_initialized = false;
    let node_summary = if already_initialized {
        let _ = load_stored_keys(state_dir).map_err(to_exit)?;
        load_local_node_summary(state_dir).map_err(to_exit)?
    } else {
        let (org, principal, harness) = if non_interactive {
            (
                options
                    .get("org")
                    .cloned()
                    .unwrap_or_else(|| host_default.clone()),
                options
                    .get("principal")
                    .cloned()
                    .unwrap_or_else(|| user_default.clone()),
                options
                    .get("harness")
                    .cloned()
                    .unwrap_or_else(|| "local-harness".to_string()),
            )
        } else {
            println!("A2A-Link Node Setup (state dir: {})", state_dir.display());
            let org = match options.get("org") {
                Some(v) => v.clone(),
                None => prompt_line_with_default("Organization ID", &host_default)?,
            };
            let principal = match options.get("principal") {
                Some(v) => v.clone(),
                None => prompt_line_with_default("Principal ID", &user_default)?,
            };
            let harness = match options.get("harness") {
                Some(v) => v.clone(),
                None => prompt_line_with_default("Harness ID", "local-harness")?,
            };
            (org, principal, harness)
        };
        init(state_dir, &org, &principal, &harness, now).map_err(to_exit)?;
        newly_initialized = true;
        load_local_node_summary(state_dir).map_err(to_exit)?
    };

    // Probe local agents using `agents discover` logic.
    let ctx = ProbeContext::from_env();
    let mut agent_config = load_agent_surface_config(state_dir)
        .map_err(to_exit)?
        .unwrap_or_default();
    let registry = LocalAgentRegistry::from_config(&agent_config, ctx.clone()).map_err(to_exit)?;
    let discovered = registry.discover(&ctx, Some(&agent_config));

    if let Some(agent_specs) = multi_options.get("agent") {
        let mut tokens = Vec::new();
        for spec in agent_specs {
            for part in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                tokens.push(part.to_string());
            }
        }
        if tokens.len() == 1 && matches!(tokens[0].as_str(), "auto" | "ready") {
            let ready_ids: Vec<String> = discovered
                .iter()
                .filter(|a| a.readiness == a2a_runtime::AgentReadiness::Ready)
                .map(|a| a.id.clone())
                .collect();
            agent_config.selected_agents = ready_ids;
            agent_config.default_agent = agent_config.selected_agents.first().cloned();
        } else if !tokens.is_empty() {
            agent_config.selected_agents = dedup_agent_ids(&tokens, &registry)?;
            agent_config.default_agent = agent_config.selected_agents.first().cloned();
        }
    } else if !non_interactive {
        print_agents_table(&discovered, Some(&agent_config));
        let default_ready: Vec<String> = discovered
            .iter()
            .filter(|a| a.readiness == a2a_runtime::AgentReadiness::Ready)
            .map(|a| a.id.clone())
            .collect();
        let suggestion = if default_ready.is_empty() {
            String::new()
        } else {
            default_ready.join(",")
        };
        let entered = prompt_line_with_default(
            "Allowlisted local agent IDs (comma-separated, or empty for none)",
            &suggestion,
        )?;
        if !entered.trim().is_empty() {
            let list: Vec<String> = entered
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            if !list.is_empty() {
                agent_config.selected_agents = dedup_agent_ids(&list, &registry)?;
                agent_config.default_agent = agent_config.selected_agents.first().cloned();
            }
        }
    }

    if let Some(workdir) = options.get("agent-workdir") {
        let normalized = validate_controlled_workdir(Path::new(workdir), Some(state_dir))
            .map_err(|error| (2, error.to_string()))?;
        agent_config.allowed_workdir = Some(normalized);
    }
    if !agent_config.selected_agents.is_empty() || agent_config.allowed_workdir.is_some() {
        agent_config.version = AGENT_SURFACE_VERSION.into();
        save_agent_surface_config(state_dir, &agent_config).map_err(to_exit)?;
    }

    let mut profile = load_node_profile(state_dir)
        .map_err(to_exit)?
        .unwrap_or_default();
    if options.contains_key("allow-insecure-loopback") {
        profile.allow_insecure_loopback = true;
    }
    if let Some(relay_url) = options.get("relay") {
        profile.default_relay_url = Some(relay_url.clone());
    } else if !non_interactive && profile.default_relay_url.is_none() {
        let entered = prompt_line_with_default("Default Relay URL (wss://..., optional)", "")?;
        if !entered.trim().is_empty() {
            profile.default_relay_url = Some(entered.trim().to_string());
        }
    }
    if let Some(oracles) = multi_options.get("revocation-oracle") {
        profile.revocation_oracle_urls = oracles.clone();
    }
    if options.contains_key("with-local-oracle") {
        profile.with_local_oracle = true;
    }
    if let Some(roots) = multi_options.get("surface-root") {
        let mut validated = Vec::new();
        let mut seen = BTreeSet::new();
        for raw in roots {
            let canonical = validate_surface_root(Path::new(raw), state_dir).map_err(to_exit)?;
            if seen.insert(canonical.clone()) {
                validated.push(canonical);
            }
        }
        profile.surface_roots = validated;
    }

    let profile_path = save_node_profile(state_dir, &profile).map_err(to_exit)?;
    let _ = record_local_audit_event(
        state_dir,
        "node.setup",
        &json!({
            "newly_initialized": newly_initialized,
            "selected_agents": agent_config.selected_agents,
            "surface_roots": profile.surface_roots,
            "has_relay": profile.default_relay_url.is_some(),
        }),
        now,
    )
    .map_err(to_exit)?;

    let summary = json!({
        "state_dir": state_dir,
        "newly_initialized": newly_initialized,
        "org_id": node_summary.org_id,
        "principal_id": node_summary.principal_id,
        "harness_id": node_summary.harness_id,
        "org_key_fingerprint": node_summary.org_key_fingerprint,
        "profile_path": profile_path,
        "default_relay_url": profile.default_relay_url,
        "revocation_oracle_urls": profile.revocation_oracle_urls,
        "with_local_oracle": profile.with_local_oracle,
        "surface_roots": profile.surface_roots,
        "selected_agents": agent_config.selected_agents,
        "default_agent": agent_config.default_agent,
        "allowed_workdir": agent_config.allowed_workdir,
        "discovered_agents": discovered,
        "next": [
            "a2a-node pair create --ttl 5m",
            "a2a-node serve --control-listen 127.0.0.1:0",
        ],
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&summary).map_err(|error| (1, error.to_string()))?
    );
    Ok(())
}

fn handle_pair_subcommand(
    state_dir: &Path,
    positionals: &[String],
    options: &Options,
    multi_options: &MultiOptions,
    now: &str,
) -> Result<(), (u8, String)> {
    let Some(sub) = positionals.first().map(String::as_str) else {
        return Err((
            2,
            "usage: a2a-node [--state-dir <path>] pair <create|accept|list|revoke> ...".into(),
        ));
    };
    let allow_insecure_loopback = options.contains_key("allow-insecure-loopback");
    match sub {
        "create" => {
            if positionals.len() != 1 {
                return Err((
                    2,
                    "usage: a2a-node pair create [--ttl <5m>] [--circle self_device|friend|guest] [--label <name>] [--allow-surface <kind> ...] [--allow-id <id> ...] [--approval-mode always_ask|auto_read_only|bounded_budget] [--max-calls <n>] [--max-bytes <n>] [--expires-at <rfc3339>] [--relay <url>] [--oracle <url>] [--allow-insecure-loopback]"
                        .into(),
                ));
            }
            let ttl_seconds = match options.get("ttl") {
                Some(spec) => parse_ttl_seconds(spec).map_err(to_exit)?,
                None => DEFAULT_PAIRING_TTL_SECONDS,
            };
            let endpoints = PairingEndpoints {
                relay_url: options.get("relay").cloned(),
                oracle_url: options.get("oracle").cloned(),
            };
            let circle = match options.get("circle") {
                Some(raw) => TrustCircle::parse(raw).ok_or_else(|| {
                    (
                        2,
                        format!("unknown --circle `{raw}`; expected self_device, friend, or guest"),
                    )
                })?,
                None => TrustCircle::SelfDevice,
            };
            let label = options.get("label").cloned();
            let policy = build_peer_policy_from_cli(circle, options, multi_options)?;
            let summary = create_scoped_pairing_offer(
                state_dir,
                ttl_seconds,
                endpoints,
                allow_insecure_loopback,
                circle,
                label,
                policy,
                now,
            )
            .map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&summary).map_err(|error| (1, error.to_string()))?
            );
            Ok(())
        }
        "accept" => {
            let code = if let Some(arg) = positionals.get(1) {
                if positionals.len() > 2 {
                    return Err((
                        2,
                        "usage: a2a-node pair accept <code> [--allow-insecure-loopback]".into(),
                    ));
                }
                arg.as_str()
            } else {
                required(options, "code")?
            };
            let summary = accept_pairing_code(state_dir, code, allow_insecure_loopback, now)
                .map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&summary).map_err(|error| (1, error.to_string()))?
            );
            Ok(())
        }
        "list" => {
            if positionals.len() != 1 {
                return Err((2, "usage: a2a-node pair list".into()));
            }
            let pairings = list_pairings(state_dir, now).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "pairings": pairings }))
                    .map_err(|error| (1, error.to_string()))?
            );
            Ok(())
        }
        "revoke" => {
            let pairing_id = if let Some(arg) = positionals.get(1) {
                if positionals.len() > 2 {
                    return Err((2, "usage: a2a-node pair revoke <pairing-id>".into()));
                }
                arg.as_str()
            } else {
                required(options, "id")?
            };
            let view = revoke_pairing(state_dir, pairing_id).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "revoked": view }))
                    .map_err(|error| (1, error.to_string()))?
            );
            Ok(())
        }
        other => Err((
            2,
            format!("unknown pair subcommand `{other}`; expected create, accept, list, or revoke"),
        )),
    }
}

fn handle_agents_subcommand(
    state_dir: &Path,
    positionals: &[String],
    options: &Options,
    multi_options: &MultiOptions,
) -> Result<(), (u8, String)> {
    let Some(sub) = positionals.first().map(String::as_str) else {
        return Err((
            2,
            "usage: a2a-node [--state-dir <path>] agents <discover|select|mode|custom> ...".into(),
        ));
    };
    let ctx = ProbeContext::from_env();
    let existing = load_agent_surface_config(state_dir).map_err(to_exit)?;
    match sub {
        "discover" => {
            if positionals.len() != 1 {
                return Err((2, "usage: a2a-node agents discover [--json]".into()));
            }
            let registry = match &existing {
                Some(cfg) => LocalAgentRegistry::from_config(cfg, ctx.clone()).map_err(to_exit)?,
                None => LocalAgentRegistry::with_builtins(ctx.clone()),
            };
            let agents = registry.discover(&ctx, existing.as_ref());
            if options.contains_key("json") {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "state_dir": state_dir,
                        "selected_agents": existing.as_ref().map(|c| &c.selected_agents).cloned().unwrap_or_default(),
                        "default_agent": existing.as_ref().and_then(|c| c.default_agent.clone()),
                        "allowed_workdir": existing.as_ref().and_then(|c| c.allowed_workdir.clone()),
                        "agent_execution_modes": existing.as_ref().map(|c| &c.agent_execution_modes).cloned().unwrap_or_default(),
                        "agents": agents,
                    }))
                    .map_err(|error| (1, error.to_string()))?
                );
            } else {
                print_agents_table(&agents, existing.as_ref());
            }
            Ok(())
        }
        "select" => {
            let mut config = existing.unwrap_or_default();
            let registry =
                LocalAgentRegistry::from_config(&config, ctx.clone()).map_err(to_exit)?;
            let ids = &positionals[1..];
            if options.contains_key("clear") {
                config.selected_agents.clear();
                config.default_agent = None;
            } else if !ids.is_empty() {
                config.selected_agents = dedup_agent_ids(ids, &registry)?;
                if !options.contains_key("default") {
                    config.default_agent = config.selected_agents.first().cloned();
                }
            } else if !options.contains_key("default")
                && !options.contains_key("workdir")
                && std::io::stdin().is_terminal()
                && std::io::stdout().is_terminal()
            {
                let discovered = registry.discover(&ctx, Some(&config));
                print_agents_table(&discovered, Some(&config));
                print!("Select agent IDs (comma-separated, empty to keep current): ");
                let _ = std::io::stdout().flush();
                let mut line = String::new();
                std::io::stdin()
                    .read_line(&mut line)
                    .map_err(|error| (1, error.to_string()))?;
                let entered: Vec<String> = line
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
                if !entered.is_empty() {
                    config.selected_agents = dedup_agent_ids(&entered, &registry)?;
                    config.default_agent = config.selected_agents.first().cloned();
                }
            } else if !options.contains_key("default") && !options.contains_key("workdir") {
                return Err((
                    2,
                    "usage: a2a-node [--state-dir <path>] agents select [<id> ...] [--default <id>] [--workdir <dir>] [--clear]"
                        .into(),
                ));
            }

            if let Some(default_id) = options.get("default") {
                if !config.selected_agents.iter().any(|id| id == default_id) {
                    return Err((
                        2,
                        format!(
                            "--default `{default_id}` must be in selected agents {:?}",
                            config.selected_agents
                        ),
                    ));
                }
                config.default_agent = Some(default_id.clone());
            }
            if let Some(workdir) = options.get("workdir") {
                let normalized = validate_controlled_workdir(Path::new(workdir), Some(state_dir))
                    .map_err(|error| (2, error.to_string()))?;
                config.allowed_workdir = Some(normalized);
            }
            config.version = AGENT_SURFACE_VERSION.into();
            let saved_path = save_agent_surface_config(state_dir, &config).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "config_path": saved_path,
                    "selected_agents": config.selected_agents,
                    "default_agent": config.default_agent,
                    "allowed_workdir": config.allowed_workdir,
                    "agent_execution_modes": config.agent_execution_modes,
                    "custom_agents": config.custom_agents.iter().map(|c| &c.id).collect::<Vec<_>>(),
                }))
                .map_err(|error| (1, error.to_string()))?
            );
            Ok(())
        }
        "mode" => {
            let mut config = existing.unwrap_or_default();
            match positionals.len() {
                1 => {
                    let modes: BTreeMap<String, AgentExecutionMode> = BUILTIN_AGENT_IDS
                        .iter()
                        .map(|id| ((*id).to_string(), config.execution_mode_for(id)))
                        .collect();
                    if options.contains_key("json") {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "state_dir": state_dir,
                                "agent_execution_modes": modes,
                                "self_device_only": true,
                            }))
                            .map_err(|error| (1, error.to_string()))?
                        );
                    } else {
                        println!("{:<12} {:<12} SCOPE", "ID", "MODE");
                        for (id, mode) in &modes {
                            let scope = if *mode == AgentExecutionMode::AutoTools {
                                "self_device only (friend/guest forced safe)"
                            } else {
                                "chat only (all circles)"
                            };
                            println!("{:<12} {:<12} {}", id, mode.as_str(), scope);
                        }
                    }
                    Ok(())
                }
                2 => {
                    let id = positionals[1].trim();
                    if !BUILTIN_AGENT_IDS.contains(&id) {
                        return Err((
                            2,
                            format!(
                                "agent `{id}` is not a built-in CLI agent; built-ins are {BUILTIN_AGENT_IDS:?}"
                            ),
                        ));
                    }
                    let mode = config.execution_mode_for(id);
                    if options.contains_key("json") {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "agent": id,
                                "execution_mode": mode,
                                "self_device_only": true,
                            }))
                            .map_err(|error| (1, error.to_string()))?
                        );
                    } else {
                        println!("{id}: {}", mode.as_str());
                    }
                    Ok(())
                }
                3 => {
                    let id = positionals[1].trim();
                    if !BUILTIN_AGENT_IDS.contains(&id) {
                        return Err((
                            2,
                            format!(
                                "execution mode can only be set for built-in CLI agents ({BUILTIN_AGENT_IDS:?}); `{id}` is not built-in"
                            ),
                        ));
                    }
                    let Some(mode) = AgentExecutionMode::parse(&positionals[2]) else {
                        return Err((
                            2,
                            format!(
                                "invalid execution mode `{}`; expected `safe` or `auto_tools`",
                                positionals[2]
                            ),
                        ));
                    };
                    match mode {
                        AgentExecutionMode::AutoTools => {
                            config
                                .agent_execution_modes
                                .insert(id.to_string(), AgentExecutionMode::AutoTools);
                        }
                        AgentExecutionMode::Safe => {
                            config.agent_execution_modes.remove(id);
                        }
                    }
                    config.version = AGENT_SURFACE_VERSION.into();
                    let saved_path =
                        save_agent_surface_config(state_dir, &config).map_err(to_exit)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "config_path": saved_path,
                            "agent": id,
                            "execution_mode": mode,
                            "agent_execution_modes": config.agent_execution_modes,
                            "self_device_only": true,
                        }))
                        .map_err(|error| (1, error.to_string()))?
                    );
                    Ok(())
                }
                _ => Err((
                    2,
                    "usage: a2a-node [--state-dir <path>] agents mode [<id> [safe|auto_tools]] [--json]"
                        .into(),
                )),
            }
        }
        "custom" => {
            if positionals.len() != 2 {
                return Err((
                    2,
                    "usage: a2a-node [--state-dir <path>] agents custom <add|remove> ...".into(),
                ));
            }
            let mut config = existing.unwrap_or_default();
            match positionals[1].as_str() {
                "add" => {
                    let id = required(options, "id")?.to_string();
                    let command = required(options, "command")?.to_string();
                    let prompt_mode = match options
                        .get("prompt-mode")
                        .map(String::as_str)
                        .unwrap_or("arg")
                    {
                        "arg" => CustomPromptMode::Arg,
                        "stdin" => CustomPromptMode::Stdin,
                        "flag" => {
                            let flag = required(options, "prompt-flag")?.to_string();
                            CustomPromptMode::Flag { flag }
                        }
                        other => {
                            return Err((
                                2,
                                format!(
                                    "unknown --prompt-mode `{other}`; expected arg, flag, or stdin"
                                ),
                            ))
                        }
                    };
                    let args = multi_options.get("arg").cloned().unwrap_or_default();
                    let version_args = multi_options
                        .get("version-arg")
                        .cloned()
                        .unwrap_or_else(|| vec!["--version".to_string()]);
                    let description = options.get("description").cloned();
                    let spec = CustomAgentSpec {
                        id: id.clone(),
                        command,
                        args,
                        prompt_mode,
                        version_args,
                        description,
                    };
                    config.custom_agents.retain(|item| item.id != id);
                    config.custom_agents.push(spec);
                    let saved_path =
                        save_agent_surface_config(state_dir, &config).map_err(to_exit)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "config_path": saved_path,
                            "added": id,
                            "custom_agents": config.custom_agents,
                        }))
                        .map_err(|error| (1, error.to_string()))?
                    );
                    Ok(())
                }
                "remove" => {
                    let id = required(options, "id")?;
                    let before = config.custom_agents.len();
                    config.custom_agents.retain(|item| item.id != id);
                    if config.custom_agents.len() == before {
                        return Err((2, format!("custom agent `{id}` is not registered")));
                    }
                    config.selected_agents.retain(|item| item != id);
                    if config.default_agent.as_deref() == Some(id) {
                        config.default_agent = config.selected_agents.first().cloned();
                    }
                    let saved_path =
                        save_agent_surface_config(state_dir, &config).map_err(to_exit)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "config_path": saved_path,
                            "removed": id,
                            "selected_agents": config.selected_agents,
                        }))
                        .map_err(|error| (1, error.to_string()))?
                    );
                    Ok(())
                }
                other => Err((
                    2,
                    format!("unknown agents custom subcommand `{other}`; expected add or remove"),
                )),
            }
        }
        other => Err((
            2,
            format!(
                "unknown agents subcommand `{other}`; expected discover, select, mode, or custom"
            ),
        )),
    }
}

fn dedup_agent_ids(
    ids: &[String],
    registry: &LocalAgentRegistry,
) -> Result<Vec<String>, (u8, String)> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in ids {
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if registry.get(part).is_none() {
                return Err((
                    2,
                    format!(
                        "unknown agent `{part}`; built-ins are {:?} (or register via `agents custom add`)",
                        BUILTIN_AGENT_IDS
                    ),
                ));
            }
            if seen.insert(part.to_string()) {
                out.push(part.to_string());
            }
        }
    }
    if out.is_empty() {
        return Err((2, "at least one agent id is required".into()));
    }
    Ok(out)
}

fn print_agents_table(agents: &[AgentProbeResult], config: Option<&AgentSurfaceConfig>) {
    println!(
        "{:<12} {:<8} {:<20} {:<18} {:<10} {:<12} EXECUTABLE",
        "ID", "KIND", "STATUS", "VERSION", "SELECTED", "MODE"
    );
    for agent in agents {
        let kind = format!("{:?}", agent.kind).to_lowercase();
        let status = format!("{:?}", agent.readiness).to_lowercase();
        let version = agent.version.as_deref().unwrap_or("-");
        let selected = match (agent.selected, agent.default) {
            (true, true) => "yes*",
            (true, false) => "yes",
            (false, _) => "no",
        };
        let mode = agent.execution_mode.as_str();
        let exe = agent
            .executable
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "-".into());
        println!(
            "{:<12} {:<8} {:<20} {:<18} {:<10} {:<12} {}",
            agent.id, kind, status, version, selected, mode, exe
        );
    }
    if let Some(cfg) = config {
        if let Some(workdir) = &cfg.allowed_workdir {
            println!("Allowed workdir: {}", workdir.display());
        }
    }
    println!(
        "Tip: run `a2a-node agents select <id> --workdir <dir>` then `a2a-node serve --agent selected ...`"
    );
}

fn build_agent_surface_for_serve(
    state_dir: &Path,
    options: &Options,
    multi_options: &MultiOptions,
    scrubbed_env_vars: Vec<String>,
) -> Result<Option<AgentSurfaceRuntime>, (u8, String)> {
    let Some(agent_specs) = multi_options.get("agent") else {
        if options.contains_key("agent-workdir") {
            return Err((
                2,
                "--agent-workdir requires --agent <id[,id...]|selected>".into(),
            ));
        }
        return Ok(None);
    };
    let ctx = ProbeContext::from_env();
    let saved_config = load_agent_surface_config(state_dir).map_err(to_exit)?;
    let registry = match &saved_config {
        Some(cfg) => LocalAgentRegistry::from_config(cfg, ctx.clone()).map_err(to_exit)?,
        None => LocalAgentRegistry::with_builtins(ctx.clone()),
    };

    let mut tokens = Vec::new();
    for spec in agent_specs {
        for part in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            tokens.push(part.to_string());
        }
    }
    if tokens.is_empty() {
        return Err((2, "--agent requires an agent ID or `selected`".into()));
    }

    let (agent_ids, default_agent) = if tokens.len() == 1 && tokens[0] == "selected" {
        let cfg = saved_config.as_ref().ok_or((
            2,
            "no agent selection found; run `a2a-node agents select <id> --workdir <dir>` first"
                .to_string(),
        ))?;
        if cfg.selected_agents.is_empty() {
            return Err((
                2,
                "agent-surface.json has no selected_agents; run `a2a-node agents select <id>`"
                    .to_string(),
            ));
        }
        (cfg.selected_agents.clone(), cfg.default_agent.clone())
    } else {
        if tokens.iter().any(|t| t == "selected") {
            return Err((
                2,
                "`--agent selected` cannot be mixed with explicit agent IDs".into(),
            ));
        }
        let deduped = dedup_agent_ids(&tokens, &registry)?;
        let default = saved_config
            .as_ref()
            .and_then(|cfg| cfg.default_agent.as_ref())
            .filter(|def| deduped.iter().any(|id| id == *def))
            .cloned();
        (deduped, default)
    };

    let workdir = match options.get("agent-workdir") {
        Some(dir) => PathBuf::from(dir),
        None => saved_config
            .as_ref()
            .and_then(|cfg| cfg.allowed_workdir.clone())
            .ok_or((
                2,
                "--agent-workdir <dir> is required (or set --workdir in `a2a-node agents select`)"
                    .to_string(),
            ))?,
    };
    let timeout = millis_option(options, "agent-timeout-ms", DEFAULT_AGENT_TIMEOUT_MS)?;
    let max_output_bytes = positive_u64_option(
        options,
        "agent-max-output-bytes",
        DEFAULT_AGENT_MAX_OUTPUT_BYTES,
    )?;

    let runtime = AgentSurfaceRuntime::new(
        &registry,
        &agent_ids,
        default_agent.as_deref(),
        &workdir,
        Some(state_dir),
        timeout,
        max_output_bytes,
        scrubbed_env_vars,
        &ctx,
    )
    .map_err(|error| (2, error.to_string()))?
    .with_execution_modes(
        saved_config
            .as_ref()
            .map(|cfg| cfg.agent_execution_modes.clone())
            .unwrap_or_default(),
    );
    Ok(Some(runtime))
}

fn handle_compute_subcommand(
    state_dir: &Path,
    positionals: &[String],
    options: &Options,
    multi_options: &MultiOptions,
) -> Result<(), (u8, String)> {
    let Some(sub) = positionals.first().map(String::as_str) else {
        return Err((
            2,
            "usage: a2a-node [--state-dir <path>] compute <list|register|remove> ...".into(),
        ));
    };
    let ctx = ProbeContext::from_env();
    let existing = load_compute_surface_config(state_dir)
        .map_err(to_exit)?
        .unwrap_or_default();
    match sub {
        "list" => {
            if positionals.len() != 1 {
                return Err((2, "usage: a2a-node compute list [--json]".into()));
            }
            let jobs = inspect_compute_jobs(&existing, Some(state_dir), &ctx);
            if options.contains_key("json") {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "state_dir": state_dir,
                        "jobs": jobs,
                    }))
                    .map_err(|error| (1, error.to_string()))?
                );
            } else {
                print_compute_table(&jobs);
            }
            Ok(())
        }
        "register" => {
            if positionals.len() != 1 {
                return Err((
                    2,
                    "usage: a2a-node compute register (--from-json <path> | --id <id> --executable <abs-path> --workdir <dir> ...)"
                        .into(),
                ));
            }
            let job = if let Some(json_path) = options.get("from-json") {
                let raw = fs::read_to_string(json_path).map_err(|error| {
                    (
                        1,
                        format!("failed to read --from-json `{json_path}`: {error}"),
                    )
                })?;
                serde_json::from_str::<ComputeJobSpec>(&raw).map_err(|error| {
                    (
                        2,
                        format!("invalid ComputeJobSpec JSON `{json_path}`: {error}"),
                    )
                })?
            } else {
                let id = required(options, "id")?.to_string();
                let executable = PathBuf::from(required(options, "executable")?);
                let workdir = PathBuf::from(required(options, "workdir")?);
                let device = match options.get("device").map(String::as_str).unwrap_or("cpu") {
                    "cpu" => ComputeDevice::Cpu,
                    "gpu" => ComputeDevice::Gpu,
                    "npu" => ComputeDevice::Npu,
                    "auto" => ComputeDevice::Auto,
                    other => {
                        return Err((
                            2,
                            format!("unknown --device `{other}`; expected cpu, gpu, npu, or auto"),
                        ))
                    }
                };
                let approval_policy = match options
                    .get("approval-policy")
                    .map(String::as_str)
                    .unwrap_or("require_approval")
                {
                    "require_approval" => ComputeApprovalPolicy::RequireApproval,
                    "read_only_controlled" => ComputeApprovalPolicy::ReadOnlyControlled,
                    other => {
                        return Err((
                            2,
                            format!(
                                "unknown --approval-policy `{other}`; expected require_approval or read_only_controlled"
                            ),
                        ))
                    }
                };
                let mut params = Vec::new();
                if let Some(specs) = multi_options.get("param") {
                    for spec in specs {
                        params.push(parse_compute_param_cli(spec)?);
                    }
                }
                let args_template = multi_options.get("arg").cloned().unwrap_or_default();
                let timeout_ms = millis_option(options, "timeout-ms", DEFAULT_COMPUTE_TIMEOUT_MS)?
                    .as_millis() as u64;
                let max_output_bytes = positive_u64_option(
                    options,
                    "max-output-bytes",
                    DEFAULT_COMPUTE_MAX_OUTPUT_BYTES,
                )?;
                ComputeJobSpec {
                    id,
                    executable,
                    args_template,
                    params,
                    workdir,
                    device,
                    device_label: options.get("device-label").cloned(),
                    approval_policy,
                    timeout_ms,
                    max_output_bytes,
                    description: options.get("description").cloned(),
                    env: BTreeMap::new(),
                }
            };

            let mut config = existing;
            let job_id = job.id.clone();
            config.version = COMPUTE_SURFACE_VERSION.into();
            config.jobs.retain(|existing_job| existing_job.id != job_id);
            config.jobs.push(job);
            // Validate full runtime preconditions before saving.
            let _ = ComputeSurfaceExecutor::new(&config, Some(state_dir), Vec::new(), ctx)
                .map_err(|error| (2, error.to_string()))?;
            let saved_path = save_compute_surface_config(state_dir, &config).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "config_path": saved_path,
                    "registered": job_id,
                    "jobs": config.jobs.iter().map(|j| &j.id).collect::<Vec<_>>(),
                }))
                .map_err(|error| (1, error.to_string()))?
            );
            Ok(())
        }
        "remove" => {
            let id = if let Some(arg) = positionals.get(1) {
                if positionals.len() > 2 {
                    return Err((2, "usage: a2a-node compute remove <id>".into()));
                }
                arg.as_str()
            } else {
                required(options, "id")?
            };
            let mut config = existing;
            let before = config.jobs.len();
            config.jobs.retain(|job| job.id != id);
            if config.jobs.len() == before {
                return Err((2, format!("compute job `{id}` is not registered")));
            }
            let saved_path = save_compute_surface_config(state_dir, &config).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "config_path": saved_path,
                    "removed": id,
                    "jobs": config.jobs.iter().map(|j| &j.id).collect::<Vec<_>>(),
                }))
                .map_err(|error| (1, error.to_string()))?
            );
            Ok(())
        }
        other => Err((
            2,
            format!("unknown compute subcommand `{other}`; expected list, register, or remove"),
        )),
    }
}

fn parse_compute_param_cli(spec: &str) -> Result<ComputeParamSpec, (u8, String)> {
    let mut parts = spec.split(':');
    let name = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or((
            2,
            "--param expects <name>:<identifier|integer|number|boolean|relative_path|text>"
                .to_string(),
        ))?;
    let ty = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or((
            2,
            "--param expects <name>:<identifier|integer|number|boolean|relative_path|text>"
                .to_string(),
        ))?;
    if parts.next().is_some() {
        return Err((
            2,
            "--param expects <name>:<type>; use --from-json for advanced enum/bounds/default options"
                .into(),
        ));
    }
    let schema = match ty {
        "identifier" => ComputeParamType::Identifier { max_len: None },
        "integer" => ComputeParamType::Integer {
            min: None,
            max: None,
        },
        "number" => ComputeParamType::Number {
            min: None,
            max: None,
        },
        "boolean" => ComputeParamType::Boolean,
        "relative_path" => ComputeParamType::RelativePath { must_exist: false },
        "text" => ComputeParamType::Text { max_bytes: None },
        other => {
            return Err((
                2,
                format!("unknown --param type `{other}`; expected identifier, integer, number, boolean, relative_path, or text"),
            ))
        }
    };
    Ok(ComputeParamSpec {
        name: name.to_string(),
        schema,
        required: true,
        default: None,
        description: None,
    })
}

fn print_compute_table(jobs: &[ComputeJobAdminView]) {
    println!(
        "{:<18} {:<8} {:<22} {:<8} EXECUTABLE",
        "ID", "DEVICE", "POLICY", "READY"
    );
    for job in jobs {
        let device = match &job.device_label {
            Some(label) => format!("{:?}({label})", job.device).to_lowercase(),
            None => format!("{:?}", job.device).to_lowercase(),
        };
        let policy = job.approval_policy.as_str();
        let ready = if job.ready { "yes" } else { "no" };
        println!(
            "{:<18} {:<8} {:<22} {:<8} {}",
            job.id,
            device,
            policy,
            ready,
            job.executable.display()
        );
    }
}

fn build_compute_surface_for_serve(
    state_dir: &Path,
    options: &Options,
    multi_options: &MultiOptions,
    scrubbed_env_vars: Vec<String>,
) -> Result<Option<ComputeSurfaceExecutor>, (u8, String)> {
    let explicit_jobs = multi_options.get("compute-job");
    if !options.contains_key("compute") && explicit_jobs.is_none() {
        return Ok(None);
    }
    let mut config = load_compute_surface_config(state_dir)
        .map_err(to_exit)?
        .ok_or((
            2,
            "no compute-surface.json found; register jobs via `a2a-node compute register` first"
                .to_string(),
        ))?;
    if config.jobs.is_empty() {
        return Err((
            2,
            "compute-surface.json has no registered jobs; register at least one job first".into(),
        ));
    }
    if let Some(specs) = explicit_jobs {
        let mut selected = BTreeSet::new();
        for spec in specs {
            for part in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if !config.jobs.iter().any(|job| job.id == part) {
                    return Err((
                        2,
                        format!("unknown --compute-job `{part}` in compute-surface.json"),
                    ));
                }
                selected.insert(part.to_string());
            }
        }
        if selected.is_empty() {
            return Err((2, "--compute-job requires at least one job ID".into()));
        }
        config.jobs.retain(|job| selected.contains(&job.id));
    }
    let ctx = ProbeContext::from_env();
    let runtime = ComputeSurfaceExecutor::new(&config, Some(state_dir), scrubbed_env_vars, ctx)
        .map_err(|error| (2, error.to_string()))?;
    Ok(Some(runtime))
}

const CLIENT_PROXY_FILE: &str = "client-proxy.json";
const MAX_PROXY_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_PROXY_HTTP_BODY_BYTES: usize = 1024 * 1024;
const MAX_PROXY_CONCURRENT_CONNECTIONS: usize = 64;
const PROXY_CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(serde::Deserialize, serde::Serialize)]
struct ClientProxyInfo {
    url: String,
    token: String,
    pid: u32,
    org_id: String,
    relay: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestationFileSpec {
    #[serde(default)]
    grade: Option<String>,
    #[serde(default)]
    verified_by: Option<String>,
    #[serde(default)]
    key_id: Option<String>,
    #[serde(default)]
    signing_key_hex: Option<String>,
    #[serde(default)]
    signing_key_env: Option<String>,
}

enum LoadedAttestation {
    Claimed,
    Attested {
        signing_key: Box<SigningKey>,
        key_id: String,
        verified_by: String,
    },
}

impl LoadedAttestation {
    fn to_proxy(&self) -> ProxyAttestationInput {
        match self {
            Self::Claimed => ProxyAttestationInput::Claimed,
            Self::Attested {
                signing_key,
                key_id,
                verified_by,
            } => ProxyAttestationInput::Attested {
                verified_by: verified_by.clone(),
                key_id: key_id.clone(),
                signing_key_hex: signing_key
                    .to_bytes()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
            },
        }
    }
}

fn decode_hex_32(label: &str, raw: &str) -> Result<Zeroizing<[u8; 32]>, (u8, String)> {
    let trimmed = raw.trim();
    let cleaned = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if cleaned.len() != 64 || !cleaned.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err((2, format!("{label} must be 64 hex characters (32 bytes)")));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for (idx, chunk) in cleaned.as_bytes().chunks_exact(2).enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| (2, format!("invalid {label} hex")))?;
        out[idx] =
            u8::from_str_radix(pair, 16).map_err(|_| (2, format!("invalid {label} hex byte")))?;
    }
    Ok(out)
}

fn load_attestation_file(path: &str) -> Result<LoadedAttestation, (u8, String)> {
    let trimmed_path = path.trim();
    if trimmed_path.is_empty() {
        return Err((2, "--attestation-file path must not be empty".into()));
    }
    let meta = fs::metadata(trimmed_path).map_err(|error| {
        (
            2,
            format!("failed to read --attestation-file `{trimmed_path}`: {error}"),
        )
    })?;
    if !meta.is_file() || meta.len() > 16 * 1024 {
        return Err((
            2,
            format!("--attestation-file `{trimmed_path}` must be a regular file of at most 16 KiB"),
        ));
    }
    let raw = fs::read_to_string(trimmed_path).map_err(|error| {
        (
            2,
            format!("failed to read --attestation-file `{trimmed_path}`: {error}"),
        )
    })?;
    let spec: AttestationFileSpec = serde_json::from_str(&raw).map_err(|error| {
        (
            2,
            format!("invalid --attestation-file JSON `{trimmed_path}`: {error}"),
        )
    })?;
    let grade = spec.grade.as_deref().map(str::trim).unwrap_or("attested");
    match grade {
        "claimed" => {
            if spec.signing_key_hex.is_some() || spec.signing_key_env.is_some() {
                return Err((
                    2,
                    "attestation grade `claimed` must not supply a signing key".into(),
                ));
            }
            Ok(LoadedAttestation::Claimed)
        }
        "attested" => {
            let verified_by = spec
                .verified_by
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or((
                    2,
                    "attestation file requires non-empty `verified_by`".to_string(),
                ))?
                .to_string();
            let key_id = spec
                .key_id
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or((
                    2,
                    "attestation file requires non-empty `key_id`".to_string(),
                ))?
                .to_string();
            let key_hex: Zeroizing<String> = match (spec.signing_key_hex, spec.signing_key_env) {
                (Some(_), Some(_)) => {
                    return Err((
                        2,
                        "attestation file must specify only one of `signing_key_hex` or `signing_key_env`"
                            .into(),
                    ));
                }
                (Some(hex), None) => Zeroizing::new(hex),
                (None, Some(var)) => {
                    if var.is_empty()
                        || !var
                            .chars()
                            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
                    {
                        return Err((2, format!("invalid `signing_key_env` `{var}`")));
                    }
                    Zeroizing::new(std::env::var(&var).map_err(|_| {
                        (
                            2,
                            format!("attestation `signing_key_env` `{var}` is not set"),
                        )
                    })?)
                }
                (None, None) => {
                    return Err((
                        2,
                        "attestation file requires `signing_key_hex` or `signing_key_env`".into(),
                    ));
                }
            };
            let seed = decode_hex_32("signing_key_hex", &key_hex)?;
            Ok(LoadedAttestation::Attested {
                signing_key: Box::new(SigningKey::from_bytes(&seed)),
                key_id,
                verified_by,
            })
        }
        other => Err((
            2,
            format!("unknown attestation grade `{other}`; expected `attested` or `claimed`"),
        )),
    }
}

fn parse_attestation_key_spec(spec: &str) -> Result<(String, String, VerifyingKey), (u8, String)> {
    let (lhs, rhs) = spec.split_once('=').ok_or((
        2,
        "--attestation-key expects <verified_by>:<key_id>=<hex-or-file>".to_string(),
    ))?;
    let (verified_by, key_id) = lhs.split_once(':').ok_or((
        2,
        "--attestation-key expects <verified_by>:<key_id>=<hex-or-file>".to_string(),
    ))?;
    let verified_by = verified_by.trim();
    let key_id = key_id.trim();
    if verified_by.is_empty() || key_id.is_empty() {
        return Err((
            2,
            "--attestation-key requires non-empty verified_by and key_id".into(),
        ));
    }
    let rhs = rhs.trim();
    if rhs.is_empty() {
        return Err((
            2,
            "--attestation-key public key source must not be empty".into(),
        ));
    }
    let maybe_hex = rhs.strip_prefix("0x").unwrap_or(rhs);
    let key_bytes = if maybe_hex.len() == 64 && maybe_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        decode_hex_32("attestation verifying key", rhs)?
    } else {
        let meta = fs::metadata(rhs).map_err(|error| {
            (
                2,
                format!("failed to read --attestation-key file `{rhs}`: {error}"),
            )
        })?;
        if !meta.is_file() || meta.len() > 4096 {
            return Err((
                2,
                format!("--attestation-key file `{rhs}` must be a regular file <= 4096 bytes"),
            ));
        }
        let raw = fs::read_to_string(rhs).map_err(|error| {
            (
                2,
                format!("failed to read --attestation-key file `{rhs}`: {error}"),
            )
        })?;
        let trimmed = raw.trim();
        if trimmed.starts_with('{') {
            let value: serde_json::Value = serde_json::from_str(trimmed).map_err(|error| {
                (
                    2,
                    format!("invalid --attestation-key JSON file `{rhs}`: {error}"),
                )
            })?;
            let hex = value
                .get("public_key_hex")
                .and_then(serde_json::Value::as_str)
                .ok_or((
                    2,
                    format!("--attestation-key JSON file `{rhs}` missing `public_key_hex`"),
                ))?;
            decode_hex_32("public_key_hex", hex)?
        } else {
            decode_hex_32("attestation verifying key", trimmed)?
        }
    };
    let verifying_key = VerifyingKey::from_bytes(&key_bytes).map_err(|error| {
        (
            2,
            format!("invalid Ed25519 attestation verifying key: {error}"),
        )
    })?;
    Ok((verified_by.to_string(), key_id.to_string(), verifying_key))
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(tag = "grade", rename_all = "snake_case", deny_unknown_fields)]
enum ProxyAttestationInput {
    Claimed,
    Attested {
        verified_by: String,
        key_id: String,
        signing_key_hex: String,
    },
}

impl Drop for ProxyAttestationInput {
    fn drop(&mut self) {
        if let Self::Attested {
            signing_key_hex, ..
        } = self
        {
            signing_key_hex.zeroize();
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyCallInput {
    #[serde(default)]
    peer: Option<String>,
    capability: String,
    #[serde(default = "default_call_operation")]
    operation: String,
    resource: String,
    #[serde(default)]
    params: serde_json::Value,
    #[serde(default)]
    data_scope: Option<String>,
    #[serde(default)]
    attestation: Option<ProxyAttestationInput>,
}

fn default_call_operation() -> String {
    "resource.read".into()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn generate_proxy_token_hex() -> String {
    let (signing, _) = a2a_crypto::ed25519_generate_keypair();
    let bytes = signing.to_bytes();
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn encode_call_summary(
    summary: &a2a_runtime::L0CallSummary,
    peer_org_id: &str,
    relay_url: &str,
) -> serde_json::Value {
    json!({
        "relay": relay_url,
        "session_mode": a2a_transport::SESSION_EXTENSION_NAMESPACE,
        "peer_org_id": peer_org_id,
        "capability": summary.capability_id,
        "operation": summary.operation,
        "resource": summary.resource,
        "task_id": summary.task_id,
        "receipt": summary.receipt,
        "result": summary.result,
    })
}

async fn execute_proxy_call_input(
    persistent: &PersistentSessionClient,
    input: ProxyCallInput,
) -> Result<a2a_runtime::RemoteCallSummary, (u8, String)> {
    let data_scope = match input.data_scope.as_deref() {
        Some(scope) if scope.trim().is_empty() => {
            return Err((2, "--data-scope must not be empty".into()));
        }
        Some(scope) => Some(scope),
        None => None,
    };
    if input.attestation.is_some() && data_scope.is_none() {
        return Err((2, "attestation requires `data_scope`".into()));
    }
    let params_str = if input.params.is_null() {
        "{}".to_string()
    } else if let Some(raw) = input.params.as_str() {
        raw.to_string()
    } else {
        serde_json::to_string(&input.params).map_err(|error| (2, error.to_string()))?
    };
    let now = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|_| (1, "failed to read clock".to_string()))?;
    let loaded_att = match input.attestation {
        None => None,
        Some(ProxyAttestationInput::Claimed) => Some(LoadedAttestation::Claimed),
        Some(ProxyAttestationInput::Attested {
            ref verified_by,
            ref key_id,
            ref signing_key_hex,
        }) => {
            if verified_by.trim().is_empty() || key_id.trim().is_empty() {
                return Err((
                    2,
                    "attestation verified_by and key_id must not be empty".into(),
                ));
            }
            let seed = decode_hex_32("signing_key_hex", signing_key_hex)?;
            Some(LoadedAttestation::Attested {
                signing_key: Box::new(SigningKey::from_bytes(&seed)),
                key_id: key_id.clone(),
                verified_by: verified_by.clone(),
            })
        }
    };
    let (proof_grade, attestation_signer) = match loaded_att.as_ref() {
        Some(LoadedAttestation::Claimed) => (Some(ProofGrade::Claimed), None),
        Some(LoadedAttestation::Attested {
            signing_key,
            key_id,
            verified_by,
        }) => (
            Some(ProofGrade::Attested),
            Some((signing_key.as_ref(), key_id.as_str(), verified_by.as_str())),
        ),
        None => (None, None),
    };
    persistent
        .call_with_proof(
            input.peer.as_deref(),
            &input.capability,
            &input.operation,
            &input.resource,
            &params_str,
            &now,
            1,
            1,
            data_scope,
            proof_grade,
            attestation_signer,
        )
        .await
        .map_err(to_exit)
}

async fn run_client_stdio(
    persistent: Arc<PersistentSessionClient>,
    relay_url: &str,
) -> Result<(), (u8, String)> {
    use std::io::BufRead;
    println!(
        "{}",
        json!({
            "status": "ready",
            "mode": "stdio",
            "org_id": persistent.node_client().org_id(),
            "relay": relay_url,
            "session_mode": a2a_transport::SESSION_EXTENSION_NAMESPACE,
        })
    );
    let _ = std::io::stdout().flush();

    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<String, String>>(16);
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(text) => {
                    if tx.blocking_send(Ok(text)).is_err() {
                        break;
                    }
                }
                Err(error) => {
                    let _ = tx.blocking_send(Err(format!("stdin read error: {error}")));
                    break;
                }
            }
        }
    });

    while let Some(item) = rx.recv().await {
        let line = item.map_err(|msg| (1, msg))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<ProxyCallInput>(trimmed) {
            Ok(input) => match execute_proxy_call_input(&persistent, input).await {
                Ok(remote) => {
                    let mut body =
                        encode_call_summary(&remote.call, &remote.peer_org_id, relay_url);
                    body["ok"] = json!(true);
                    body
                }
                Err((_, message)) => json!({ "ok": false, "error": message }),
            },
            Err(error) => json!({ "ok": false, "error": format!("invalid request JSON: {error}") }),
        };
        println!("{response}");
        let _ = std::io::stdout().flush();
    }
    Ok(())
}

async fn run_client_proxy(
    state_dir: &Path,
    listen: &str,
    relay_url: &str,
    persistent: Arc<PersistentSessionClient>,
) -> Result<(), (u8, String)> {
    let addr: std::net::SocketAddr = listen
        .parse()
        .map_err(|error| (2, format!("invalid --listen `{listen}`: {error}")))?;
    if !addr.ip().is_loopback() {
        return Err((
            2,
            format!("client proxy refuses non-loopback listener `{addr}`"),
        ));
    }
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|error| (1, format!("failed to bind client proxy on {addr}: {error}")))?;
    let bound_addr = listener
        .local_addr()
        .map_err(|error| (1, format!("failed to read bound address: {error}")))?;
    let token = generate_proxy_token_hex();
    let call_url = format!("http://{bound_addr}/call");
    let proxy_info = ClientProxyInfo {
        url: call_url.clone(),
        token: token.clone(),
        pid: std::process::id(),
        org_id: persistent.node_client().org_id().to_string(),
        relay: relay_url.to_string(),
    };
    let info_bytes =
        serde_json::to_vec_pretty(&proxy_info).map_err(|error| (1, error.to_string()))?;
    write_restricted_state_file(&state_dir.join(CLIENT_PROXY_FILE), &info_bytes)
        .map_err(to_exit)?;

    println!(
        "{}",
        json!({
            "status": "listening",
            "listen": bound_addr.to_string(),
            "url": call_url,
            "org_id": persistent.node_client().org_id(),
            "relay": relay_url,
            "session_mode": a2a_transport::SESSION_EXTENSION_NAMESPACE,
        })
    );
    let _ = std::io::stdout().flush();

    let expected_token = Arc::new(token);
    let relay_url = Arc::new(relay_url.to_string());
    let semaphore = Arc::new(tokio::sync::Semaphore::new(
        MAX_PROXY_CONCURRENT_CONNECTIONS,
    ));
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|error| (1, format!("client proxy accept error: {error}")))?;
        let Ok(permit) = semaphore.clone().acquire_owned().await else {
            break;
        };
        let persistent = Arc::clone(&persistent);
        let expected_token = Arc::clone(&expected_token);
        let relay_url = Arc::clone(&relay_url);
        tokio::spawn(async move {
            let _permit = permit;
            let _ =
                handle_proxy_http_connection(stream, persistent, &expected_token, &relay_url).await;
        });
    }
    Ok(())
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    reason: &str,
    body: &serde_json::Value,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.flush().await
}

struct ParsedProxyHttpRequest {
    method: String,
    path: String,
    origin_present: bool,
    auth_header: Option<String>,
    body: Vec<u8>,
}

enum ProxyReadError {
    Response(u16, &'static str, &'static str),
    Io(std::io::Error),
}

async fn read_proxy_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Result<Option<ParsedProxyHttpRequest>, ProxyReadError> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_PROXY_HTTP_HEADER_BYTES {
            return Err(ProxyReadError::Response(
                431,
                "Request Header Fields Too Large",
                "header too large",
            ));
        }
        let read = stream.read(&mut chunk).await.map_err(ProxyReadError::Io)?;
        if read == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..read]);
    };

    let header_text = std::str::from_utf8(&buf[..header_end]).map_err(|_| {
        ProxyReadError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "non-utf8 headers",
        ))
    })?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

    let mut content_length: usize = 0;
    let mut auth_header: Option<String> = None;
    let mut origin_present = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse::<usize>().map_err(|_| {
                    ProxyReadError::Response(400, "Bad Request", "bad content-length")
                })?;
            } else if name.eq_ignore_ascii_case("authorization") {
                auth_header = Some(val.trim().to_string());
            } else if name.eq_ignore_ascii_case("origin") {
                origin_present = true;
            }
        }
    }

    if content_length > MAX_PROXY_HTTP_BODY_BYTES {
        return Err(ProxyReadError::Response(
            413,
            "Payload Too Large",
            "payload too large",
        ));
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        let read = stream
            .read(&mut chunk[..to_read])
            .await
            .map_err(ProxyReadError::Io)?;
        if read == 0 {
            return Err(ProxyReadError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated HTTP body",
            )));
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);

    Ok(Some(ParsedProxyHttpRequest {
        method,
        path,
        origin_present,
        auth_header,
        body,
    }))
}

async fn handle_proxy_http_connection(
    mut stream: tokio::net::TcpStream,
    persistent: Arc<PersistentSessionClient>,
    expected_token: &str,
    relay_url: &str,
) -> std::io::Result<()> {
    let parsed = match tokio::time::timeout(
        PROXY_CONNECTION_TIMEOUT,
        read_proxy_http_request(&mut stream),
    )
    .await
    {
        Ok(Ok(Some(req))) => req,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(ProxyReadError::Response(status, reason, msg))) => {
            return write_http_response(&mut stream, status, reason, &json!({"error": msg})).await;
        }
        Ok(Err(ProxyReadError::Io(err))) => return Err(err),
        Err(_) => {
            return write_http_response(
                &mut stream,
                408,
                "Request Timeout",
                &json!({"error": "request timeout"}),
            )
            .await;
        }
    };

    if parsed.origin_present {
        return write_http_response(
            &mut stream,
            403,
            "Forbidden",
            &json!({"error": "cross-origin requests are forbidden"}),
        )
        .await;
    }

    let presented = parsed
        .auth_header
        .as_deref()
        .and_then(|h| {
            h.strip_prefix("Bearer ")
                .or_else(|| h.strip_prefix("bearer "))
        })
        .unwrap_or("");
    if !constant_time_eq(presented.as_bytes(), expected_token.as_bytes()) {
        return write_http_response(
            &mut stream,
            401,
            "Unauthorized",
            &json!({"error": "unauthorized"}),
        )
        .await;
    }

    if parsed.method == "GET" && parsed.path == "/health" {
        return write_http_response(
            &mut stream,
            200,
            "OK",
            &json!({
                "status": "ok",
                "org_id": persistent.node_client().org_id(),
                "relay": relay_url,
            }),
        )
        .await;
    }

    if parsed.method != "POST" || parsed.path != "/call" {
        return write_http_response(
            &mut stream,
            404,
            "Not Found",
            &json!({"error": "unknown endpoint"}),
        )
        .await;
    }

    let input: ProxyCallInput = match serde_json::from_slice(&parsed.body) {
        Ok(input) => input,
        Err(error) => {
            return write_http_response(
                &mut stream,
                400,
                "Bad Request",
                &json!({"error": format!("invalid JSON: {error}")}),
            )
            .await;
        }
    };
    match execute_proxy_call_input(&persistent, input).await {
        Ok(remote) => {
            let payload = encode_call_summary(&remote.call, &remote.peer_org_id, relay_url);
            write_http_response(&mut stream, 200, "OK", &payload).await
        }
        Err((exit_code, message)) => {
            let status = if exit_code == 2 { 400 } else { 502 };
            let reason = if status == 400 {
                "Bad Request"
            } else {
                "Bad Gateway"
            };
            write_http_response(&mut stream, status, reason, &json!({"error": message})).await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn call_via_local_proxy(
    state_dir: &Path,
    proxy_spec: &str,
    token_override: Option<&str>,
    peer_org: Option<&str>,
    capability: &str,
    operation: &str,
    resource: &str,
    params: &str,
    data_scope: Option<&str>,
    attestation: Option<&ProxyAttestationInput>,
) -> Result<serde_json::Value, (u8, String)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let info_path = state_dir.join(CLIENT_PROXY_FILE);
    let saved_info: Option<ClientProxyInfo> = if info_path.exists() {
        let raw = fs::read_to_string(&info_path).map_err(|error| {
            (
                1,
                format!("failed to read {}: {error}", info_path.display()),
            )
        })?;
        Some(
            serde_json::from_str(&raw)
                .map_err(|error| (1, format!("invalid {}: {error}", info_path.display())))?,
        )
    } else {
        None
    };

    let url = if proxy_spec == "true" || proxy_spec == "auto" {
        saved_info
            .as_ref()
            .map(|info| info.url.clone())
            .ok_or_else(|| {
                (
                    1,
                    format!(
                        "no running client proxy metadata at {}; start `a2a-node client --relay <url>` first",
                        info_path.display()
                    ),
                )
            })?
    } else {
        proxy_spec.to_string()
    };
    let token = match token_override {
        Some(t) => t.to_string(),
        None => saved_info
            .as_ref()
            .map(|info| info.token.clone())
            .ok_or_else(|| {
                (
                    2,
                    "missing proxy token; start `a2a-node client` in this --state-dir or pass --proxy-token-env"
                        .into(),
                )
            })?,
    };

    let rest = url.strip_prefix("http://").ok_or_else(|| {
        (
            2,
            format!("local proxy URL must use http:// loopback: `{url}`"),
        )
    })?;
    let (host_port, req_path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/call".to_string()),
    };
    let addr: std::net::SocketAddr = host_port.parse().map_err(|error| {
        (
            2,
            format!("invalid loopback proxy socket address `{host_port}`: {error}"),
        )
    })?;
    if !addr.ip().is_loopback() {
        return Err((2, format!("refusing non-loopback proxy address `{addr}`")));
    }
    if req_path.contains(['\r', '\n']) || req_path.chars().any(|c| c.is_control()) {
        return Err((2, "invalid proxy URL path".into()));
    }
    if token.contains(['\r', '\n']) || token.chars().any(|c| c.is_control()) {
        return Err((2, "invalid proxy authorization token".into()));
    }

    let params_val: serde_json::Value = if params.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(params)
            .map_err(|error| (2, format!("invalid --params JSON: {error}")))?
    };
    let body = serde_json::to_vec(&json!({
        "peer": peer_org,
        "capability": capability,
        "operation": operation,
        "resource": resource,
        "params": params_val,
        "data_scope": data_scope,
        "attestation": attestation,
    }))
    .map_err(|error| (1, error.to_string()))?;

    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|error| {
            (
                1,
                format!("failed to connect to client proxy at {addr}: {error}"),
            )
        })?;
    let req = format!(
        "POST {req_path} HTTP/1.1\r\nHost: {host_port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|error| (1, format!("proxy write failed: {error}")))?;
    stream
        .write_all(&body)
        .await
        .map_err(|error| (1, format!("proxy write failed: {error}")))?;
    stream
        .flush()
        .await
        .map_err(|error| (1, format!("proxy flush failed: {error}")))?;

    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .await
        .map_err(|error| (1, format!("proxy read failed: {error}")))?;
    let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err((1, "invalid HTTP response from client proxy".into()));
    };
    let head = std::str::from_utf8(&resp[..pos])
        .map_err(|_| (1, "non-UTF-8 HTTP response from client proxy".to_string()))?;
    let status_code = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(500);
    let body_json: serde_json::Value = serde_json::from_slice(&resp[pos + 4..])
        .map_err(|error| (1, format!("invalid JSON from client proxy: {error}")))?;
    if status_code != 200 {
        let msg = body_json
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("client proxy call failed");
        return Err((1, msg.to_string()));
    }
    Ok(body_json)
}

fn to_exit(error: L0Error) -> (u8, String) {
    (1, error.to_string())
}

fn futures_block<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

fn futures_block_multi<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

fn is_allowed_loopback_launch_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    authority
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|addr| addr.ip().is_loopback())
}

fn open_browser_url(url: &str) -> bool {
    if !is_allowed_loopback_launch_url(url) {
        return false;
    }
    #[cfg(target_os = "linux")]
    let launch: (&str, Vec<&str>) = ("xdg-open", vec![url]);
    #[cfg(target_os = "macos")]
    let launch: (&str, Vec<&str>) = ("open", vec![url]);
    #[cfg(target_os = "windows")]
    let launch: (&str, Vec<&str>) = ("rundll32", vec!["url.dll,FileProtocolHandler", url]);

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        std::process::Command::new(launch.0)
            .args(&launch.1)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

fn build_peer_policy_from_cli(
    circle: TrustCircle,
    options: &Options,
    multi_options: &MultiOptions,
) -> Result<Option<PeerPolicy>, (u8, String)> {
    let has_policy_flags = multi_options.contains_key("allow-surface")
        || multi_options.contains_key("allow-id")
        || options.contains_key("approval-mode")
        || options.contains_key("max-calls")
        || options.contains_key("max-bytes")
        || options.contains_key("expires-at");
    if circle == TrustCircle::SelfDevice && !has_policy_flags {
        return Ok(None);
    }
    let mut allowed_surface_kinds = Vec::new();
    if let Some(kinds) = multi_options.get("allow-surface") {
        for raw in kinds {
            for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let kind = StandardSurfaceKind::parse(item).ok_or_else(|| {
                    (
                        2,
                        format!(
                            "unknown --allow-surface `{item}`; expected data, controlled_agent, transfer, storage_drop, or compute"
                        ),
                    )
                })?;
                allowed_surface_kinds.push(kind);
            }
        }
    }
    let mut allowed_surface_ids = Vec::new();
    if let Some(ids) = multi_options.get("allow-id") {
        for raw in ids {
            for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                allowed_surface_ids.push(item.to_string());
            }
        }
    }
    let approval_mode = match options.get("approval-mode") {
        Some(raw) => PeerApprovalMode::parse(raw).ok_or_else(|| {
            (
                2,
                format!(
                    "unknown --approval-mode `{raw}`; expected always_ask, auto_read_only, or bounded_budget"
                ),
            )
        })?,
        None => PeerApprovalMode::AlwaysAsk,
    };
    let max_calls = options
        .get("max-calls")
        .map(|s| {
            s.parse::<u64>()
                .map_err(|_| (2, format!("invalid --max-calls `{s}`")))
        })
        .transpose()?;
    let max_bytes = options
        .get("max-bytes")
        .map(|s| {
            s.parse::<u64>()
                .map_err(|_| (2, format!("invalid --max-bytes `{s}`")))
        })
        .transpose()?;
    let expires_at = options.get("expires-at").cloned();
    let label = options.get("label").cloned();
    Ok(Some(PeerPolicy {
        allowed_surface_kinds,
        allowed_surface_ids,
        approval_mode,
        max_calls,
        used_calls: 0,
        max_bytes,
        used_bytes: 0,
        expires_at,
        label,
    }))
}

fn handle_peer_policy_subcommand(
    state_dir: &Path,
    positionals: &[String],
    options: &Options,
    multi_options: &MultiOptions,
    now: &str,
) -> Result<(), (u8, String)> {
    let Some(action) = positionals.first().map(String::as_str) else {
        return Err((
            2,
            "usage: a2a-node peer policy <get|set> <org-id> [--circle ...]".into(),
        ));
    };
    let org_id = positionals
        .get(1)
        .map(String::as_str)
        .or_else(|| options.get("org").map(String::as_str))
        .ok_or((2, "peer policy requires <org-id>".to_string()))?;
    match action {
        "get" => {
            let meta = load_peer_metadata(state_dir, org_id);
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "org_id": org_id,
                    "metadata": meta,
                }))
                .map_err(|e| (1, e.to_string()))?
            );
            Ok(())
        }
        "set" => {
            let circle = match options.get("circle") {
                Some(raw) => TrustCircle::parse(raw).ok_or_else(|| {
                    (
                        2,
                        format!("unknown --circle `{raw}`; expected self_device, friend, or guest"),
                    )
                })?,
                None => load_peer_metadata(state_dir, org_id).circle,
            };
            let label = options.get("label").cloned();
            let policy = build_peer_policy_from_cli(circle, options, multi_options)?;
            let updated = update_peer_policy(state_dir, org_id, circle, label, policy, now)
                .map_err(to_exit)?;
            let _ = record_local_audit_event(
                state_dir,
                "peer.policy_updated",
                &json!({ "org_id": org_id, "circle": updated.circle.as_str() }),
                now,
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "org_id": org_id,
                    "metadata": updated,
                }))
                .map_err(|e| (1, e.to_string()))?
            );
            Ok(())
        }
        other => Err((
            2,
            format!("unknown peer policy action `{other}`; expected get or set"),
        )),
    }
}

fn handle_knock_subcommand(
    state_dir: &Path,
    positionals: &[String],
    options: &Options,
    multi_options: &MultiOptions,
    now: &str,
) -> Result<(), (u8, String)> {
    let Some(sub) = positionals.first().map(String::as_str) else {
        return Err((2, "usage: a2a-node knock <list|decide> ...".into()));
    };
    match sub {
        "list" => {
            let knocks = list_pending_knocks(state_dir).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "knocks": knocks }))
                    .map_err(|e| (1, e.to_string()))?
            );
            Ok(())
        }
        "decide" => {
            let knock_id = positionals
                .get(1)
                .map(String::as_str)
                .or_else(|| options.get("id").map(String::as_str))
                .ok_or((2, "knock decide requires <knock-id>".to_string()))?;
            let action = required(options, "action")?;
            let decision = match action {
                "reject" => KnockDecision::Reject {
                    reason: options.get("reason").cloned(),
                },
                "block" => KnockDecision::Block {
                    reason: options.get("reason").cloned(),
                },
                "allow_guest_once" => {
                    let ttl_secs = options
                        .get("ttl-secs")
                        .map(|s| {
                            s.parse::<u64>()
                                .map_err(|_| (2, format!("invalid --ttl-secs `{s}`")))
                        })
                        .transpose()?;
                    KnockDecision::AllowGuestOnce { ttl_secs }
                }
                "promote_friend" => {
                    let policy =
                        build_peer_policy_from_cli(TrustCircle::Friend, options, multi_options)?
                            .unwrap_or_default();
                    KnockDecision::PromoteFriend {
                        label: options.get("label").cloned(),
                        policy,
                    }
                }
                other => {
                    return Err((
                        2,
                        format!(
                            "unknown --action `{other}`; expected reject, block, allow_guest_once, or promote_friend"
                        ),
                    ));
                }
            };
            let summary = decide_knock(state_dir, knock_id, decision, now).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&summary).map_err(|e| (1, e.to_string()))?
            );
            Ok(())
        }
        other => Err((2, format!("unknown knock subcommand `{other}`"))),
    }
}

fn handle_doorbell_subcommand(
    state_dir: &Path,
    positionals: &[String],
    options: &Options,
    now: &str,
) -> Result<(), (u8, String)> {
    let Some(sub) = positionals.first().map(String::as_str) else {
        return Err((
            2,
            "usage: a2a-node doorbell <status|enable|disable|card|blocked|unblock>".into(),
        ));
    };
    match sub {
        "status" => {
            let cfg = load_doorbell_config(state_dir).map_err(to_exit)?;
            let blocked = list_blocked_peers(state_dir).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "config": cfg,
                    "blocked_peers": blocked,
                }))
                .map_err(|e| (1, e.to_string()))?
            );
            Ok(())
        }
        "enable" | "disable" => {
            let mut cfg = load_doorbell_config(state_dir).map_err(to_exit)?;
            cfg.enabled = sub == "enable";
            if let Some(hint) = options.get("relay-hint") {
                cfg.public_relay_hint = Some(hint.clone());
            }
            if let Some(surface_spec) = options.get("public-surface") {
                let (kind_raw, id_raw) = surface_spec.split_once(':').ok_or((
                    2,
                    "--public-surface expects <kind>:<surface_id>".to_string(),
                ))?;
                let kind = StandardSurfaceKind::parse(kind_raw)
                    .ok_or((2, format!("unknown surface kind `{kind_raw}`")))?;
                cfg.public_surfaces.push(PublicSurfaceEntry {
                    surface_kind: kind,
                    surface_id: id_raw.to_string(),
                    title: options
                        .get("title")
                        .cloned()
                        .unwrap_or_else(|| id_raw.to_string()),
                    summary: options.get("summary").cloned().unwrap_or_default(),
                    public_discoverable: true,
                });
            }
            let saved = save_doorbell_config(state_dir, cfg).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&saved).map_err(|e| (1, e.to_string()))?
            );
            Ok(())
        }
        "card" => {
            let card = export_public_agent_card(state_dir, now).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&card).map_err(|e| (1, e.to_string()))?
            );
            Ok(())
        }
        "blocked" => {
            let blocked = list_blocked_peers(state_dir).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "blocked_peers": blocked }))
                    .map_err(|e| (1, e.to_string()))?
            );
            Ok(())
        }
        "unblock" => {
            let target = positionals.get(1).map(String::as_str).ok_or((
                2,
                "doorbell unblock requires <fingerprint-or-org>".to_string(),
            ))?;
            let removed = unblock_peer(state_dir, target).map_err(to_exit)?;
            println!("{}", json!({ "ok": true, "removed": removed }));
            Ok(())
        }
        other => Err((2, format!("unknown doorbell subcommand `{other}`"))),
    }
}

fn handle_drop_subcommand(
    state_dir: &Path,
    positionals: &[String],
    options: &Options,
) -> Result<(), (u8, String)> {
    let Some(sub) = positionals.first().map(String::as_str) else {
        return Err((2, "usage: a2a-node drop <status|enable|disable> ...".into()));
    };
    let mut cfg = load_storage_drop_config(state_dir).map_err(to_exit)?;
    match sub {
        "status" => {
            println!(
                "{}",
                serde_json::to_string_pretty(&cfg).map_err(|e| (1, e.to_string()))?
            );
            Ok(())
        }
        "enable" => {
            cfg.enabled = true;
            if let Some(root) = options.get("root") {
                cfg.root_dir = Some(PathBuf::from(root));
            }
            if let Some(v) = options.get("max-total-bytes") {
                cfg.max_total_bytes = v
                    .parse()
                    .map_err(|_| (2, format!("invalid --max-total-bytes `{v}`")))?;
            }
            if let Some(v) = options.get("max-slot-bytes") {
                cfg.max_slot_bytes = v
                    .parse()
                    .map_err(|_| (2, format!("invalid --max-slot-bytes `{v}`")))?;
            }
            if let Some(v) = options.get("ttl-secs") {
                cfg.default_ttl_secs = v
                    .parse()
                    .map_err(|_| (2, format!("invalid --ttl-secs `{v}`")))?;
            }
            let saved = save_storage_drop_config(state_dir, cfg).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&saved).map_err(|e| (1, e.to_string()))?
            );
            Ok(())
        }
        "disable" => {
            cfg.enabled = false;
            let saved = save_storage_drop_config(state_dir, cfg).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&saved).map_err(|e| (1, e.to_string()))?
            );
            Ok(())
        }
        other => Err((2, format!("unknown drop subcommand `{other}`"))),
    }
}

fn handle_transfer_subcommand(
    state_dir: &Path,
    positionals: &[String],
    options: &Options,
) -> Result<(), (u8, String)> {
    let Some(sub) = positionals.first().map(String::as_str) else {
        return Err((
            2,
            "usage: a2a-node transfer <status|enable|disable> ...".into(),
        ));
    };
    let mut cfg = load_transfer_config(state_dir).map_err(to_exit)?;
    match sub {
        "status" => {
            println!(
                "{}",
                serde_json::to_string_pretty(&cfg).map_err(|e| (1, e.to_string()))?
            );
            Ok(())
        }
        "enable" => {
            cfg.enabled = true;
            if let Some(v) = options.get("max-bytes") {
                cfg.max_bytes = v
                    .parse()
                    .map_err(|_| (2, format!("invalid --max-bytes `{v}`")))?;
            }
            if let Some(v) = options.get("max-concurrent") {
                cfg.max_concurrent = v
                    .parse()
                    .map_err(|_| (2, format!("invalid --max-concurrent `{v}`")))?;
            }
            if let Some(v) = options.get("timeout-ms") {
                cfg.timeout_ms = v
                    .parse()
                    .map_err(|_| (2, format!("invalid --timeout-ms `{v}`")))?;
            }
            let saved = save_transfer_config(state_dir, cfg).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&saved).map_err(|e| (1, e.to_string()))?
            );
            Ok(())
        }
        "disable" => {
            cfg.enabled = false;
            let saved = save_transfer_config(state_dir, cfg).map_err(to_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&saved).map_err(|e| (1, e.to_string()))?
            );
            Ok(())
        }
        other => Err((2, format!("unknown transfer subcommand `{other}`"))),
    }
}

fn handle_jobs_subcommand(
    state_dir: &Path,
    positionals: &[String],
    options: &Options,
) -> Result<(), (u8, String)> {
    let Some(sub) = positionals.first().map(String::as_str) else {
        return Err((2, "usage: a2a-node jobs <list|cancel> [<job-id>]".into()));
    };
    let info_path = state_dir.join(control::CONTROL_API_FILE);
    if !info_path.exists() {
        return match sub {
            "list" => {
                println!("{}", json!({ "jobs": [], "active_count": 0 }));
                Ok(())
            }
            _ => Err((
                1,
                "no running control server found for jobs command (missing control-api.json)"
                    .into(),
            )),
        };
    }
    let raw = fs::read_to_string(&info_path).map_err(|e| (1, e.to_string()))?;
    let info: control::ControlApiInfo =
        serde_json::from_str(&raw).map_err(|e| (1, e.to_string()))?;
    let addr = info
        .url
        .strip_prefix("http://")
        .ok_or((1, "invalid control API url".to_string()))?;
    let sock_addr: std::net::SocketAddr = addr.parse().map_err(|e| (1, format!("{e}")))?;
    let (method, path, body) = match sub {
        "list" => ("GET", "/api/v1/jobs", String::new()),
        "cancel" => {
            let job_id = positionals
                .get(1)
                .map(String::as_str)
                .or_else(|| options.get("id").map(String::as_str))
                .ok_or((2, "jobs cancel requires <job-id>".to_string()))?;
            (
                "POST",
                "/api/v1/jobs/cancel",
                serde_json::to_string(&json!({ "job_id": job_id })).unwrap_or_default(),
            )
        }
        other => return Err((2, format!("unknown jobs subcommand `{other}`"))),
    };
    let mut stream = std::net::TcpStream::connect(sock_addr).map_err(|e| (1, e.to_string()))?;
    let req = if body.is_empty() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {sock_addr}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            info.token
        )
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {sock_addr}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            info.token,
            body.len()
        )
    };
    stream
        .write_all(req.as_bytes())
        .map_err(|e| (1, e.to_string()))?;
    let mut resp = String::new();
    use std::io::Read;
    stream
        .read_to_string(&mut resp)
        .map_err(|e| (1, e.to_string()))?;
    let (_, resp_body) = resp.split_once("\r\n\r\n").unwrap_or(("", "{}"));
    println!("{resp_body}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn parse_options_collects_repeated_revocation_oracles() {
        let args: Vec<String> = [
            "--relay",
            "wss://relay.example.com",
            "--revocation-oracle",
            "org-a=https://a.example.com/q",
            "--revocation-oracle=org-b=https://b.example.com/q",
            "--once",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let parsed = parse_options(&args).unwrap();
        assert_eq!(
            parsed.multi.get("revocation-oracle").unwrap(),
            &vec![
                "org-a=https://a.example.com/q".to_string(),
                "org-b=https://b.example.com/q".to_string(),
            ]
        );
        assert!(parsed.single.contains_key("once"));
    }

    #[test]
    fn parse_options_consumes_double_dash_values_for_value_flags() {
        let args: Vec<String> = [
            "custom",
            "add",
            "--id",
            "mycli",
            "--command",
            "ollama",
            "--prompt-mode",
            "flag",
            "--prompt-flag",
            "--prompt",
            "--arg",
            "--non-interactive",
            "--arg",
            "--quiet",
            "--version-arg",
            "--version",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let parsed = parse_options(&args).unwrap();
        assert_eq!(parsed.single.get("prompt-flag").unwrap(), "--prompt");
        assert_eq!(
            parsed.multi.get("arg").unwrap(),
            &vec!["--non-interactive".to_string(), "--quiet".to_string()]
        );
        assert_eq!(
            parsed.multi.get("version-arg").unwrap(),
            &vec!["--version".to_string()]
        );
        assert_eq!(parsed.positionals, vec!["custom", "add"]);

        let missing: Vec<String> = ["--prompt-flag"].into_iter().map(String::from).collect();
        let err = parse_options(&missing).err().unwrap();
        assert_eq!(err.0, 2);
    }

    #[tokio::test]
    async fn serve_reconnect_loop_backs_off_resets_after_connect_and_stops_on_fatal_error() {
        let outcomes = Arc::new(Mutex::new(std::collections::VecDeque::from([
            (
                true,
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "drop-1",
                )),
            ),
            (
                false,
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "down-2",
                )),
            ),
            (
                false,
                Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "down-3")),
            ),
            (
                false,
                Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "down-4")),
            ),
            (true, Ok(())),
            (
                false,
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "relay rejected registration: UNTRUSTED_ORG_KEY: bad key",
                )),
            ),
        ])));
        let connected = Arc::new(Mutex::new(Vec::new()));
        let connected_log = Arc::clone(&connected);
        let mut retries = Vec::new();

        let err = run_serve_loop_with(
            false,
            Duration::from_millis(10),
            Duration::from_millis(40),
            |on_ready| {
                let outcomes = Arc::clone(&outcomes);
                async move {
                    let (should_ready, result) = outcomes.lock().unwrap().pop_front().unwrap();
                    if should_ready {
                        on_ready();
                    }
                    result
                }
            },
            move |attempt| {
                connected_log.lock().unwrap().push(attempt);
            },
            |attempt, backoff, _reason| {
                retries.push((attempt, backoff));
            },
        )
        .await
        .unwrap_err();

        assert_eq!(err.0, 1);
        assert!(err.1.contains("UNTRUSTED_ORG_KEY"));
        assert_eq!(*connected.lock().unwrap(), vec![0, 4]);
        assert_eq!(
            retries,
            vec![
                (1, Duration::from_millis(10)),
                (2, Duration::from_millis(20)),
                (3, Duration::from_millis(40)),
                (4, Duration::from_millis(40)),
                (1, Duration::from_millis(10)),
            ]
        );

        // `--once` mode runs exactly once without sleeping/retrying.
        let mut once_retries = 0usize;
        let once_err = run_serve_loop_with(
            true,
            Duration::from_secs(1),
            Duration::from_secs(30),
            |_on_ready| async {
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "once-drop",
                ))
            },
            |_| {},
            |_, _, _| once_retries += 1,
        )
        .await
        .unwrap_err();
        assert_eq!(once_retries, 0);
        assert!(once_err.1.contains("once-drop"));
    }

    #[test]
    fn is_fatal_relay_error_only_exempts_exact_org_already_registered_prefix() {
        let transient = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "relay rejected registration: ORG_ALREADY_REGISTERED: already connected",
        );
        assert!(!is_fatal_relay_error(&transient));

        let non_matching_prefix = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "relay rejected registration: UNTRUSTED_ORG_KEY: ORG_ALREADY_REGISTERED spoofed",
        );
        assert!(is_fatal_relay_error(&non_matching_prefix));

        let untrusted = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "relay rejected registration: UNTRUSTED_ORG_KEY: mismatch",
        );
        assert!(is_fatal_relay_error(&untrusted));
    }

    #[test]
    fn loopback_launch_url_accepts_any_loopback_literal_and_rejects_others() {
        assert!(is_allowed_loopback_launch_url(
            "http://127.0.0.1:8080/#code=abc"
        ));
        assert!(is_allowed_loopback_launch_url(
            "http://127.0.0.2:8080/#code=abc"
        ));
        assert!(is_allowed_loopback_launch_url(
            "http://[::1]:8080/#code=abc"
        ));
        assert!(!is_allowed_loopback_launch_url("http://localhost:8080/"));
        assert!(!is_allowed_loopback_launch_url(
            "https://127.0.0.1:8080/#code=abc"
        ));
        assert!(!is_allowed_loopback_launch_url(
            "http://evil.example.com:8080/"
        ));
    }

    #[test]
    fn sanitize_terminal_text_escapes_c0_c1_csi_and_bidi_controls() {
        let evil = "ok\n\r\x1b[31mCSI\u{009b}31mRLO\u{202e}evil\u{2066}";
        let clean = sanitize_terminal_text(evil);
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\u{009b}'));
        assert!(!clean.contains('\u{202e}'));
        assert!(!clean.contains('\u{2066}'));
        assert!(clean.contains(r"\u{000a}"));
        assert!(clean.contains(r"\u{001b}"));
        assert!(clean.contains(r"\u{009b}"));
        assert!(clean.contains(r"\u{202e}"));
        assert!(clean.contains(r"\u{2066}"));
    }
}
