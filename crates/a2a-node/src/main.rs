#![forbid(unsafe_code)]

mod selfcheck;

use a2a_protocol::{
    DEFAULT_SURFACE_MAX_OUTPUT_BYTES, DEFAULT_SURFACE_TIMEOUT_MS, SPEC_PACKAGE_VERSION,
};
use a2a_runtime::{
    audit, call, complete_remote_call, default_state_dir, export_peer, find_with_peers,
    import_peer, init, migrate_legacy_keys, prepare_remote_call, rotate_keystore_passphrase,
    L0CardFormat, L0Error, NodeServer, OracleClientConfig, OracleIssuer, PeerBundle,
    ReferenceOracle, ReferenceOracleConfig, SurfaceConfig, PASSPHRASE_ENV_SELECTOR,
};
use a2a_transport::{
    bind_blind_relay_with_pins, send_envelope_with_config, serve_outbound_relay,
    validate_gateway_url, ClientConfig, RelayRegistration,
};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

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
  a2a-node [--state-dir <path>] init --org <org> --principal <principal> --harness <harness>
  a2a-node [--state-dir <path>] find [--format json|a2a-agent-card] [--peers]
  a2a-node [--state-dir <path>] call --capability <id> --operation <op> --resource <uri> [--params <json>] [--relay <url>] [--peer <org>] [--allow-insecure-loopback]
  a2a-node [--state-dir <path>] audit [--verify]
  a2a-node [--state-dir <path>] keys migrate
  a2a-node [--state-dir <path>] keys rotate --new-passphrase-env <VAR>
  a2a-node [--state-dir <path>] peer export [--out <path>]
  a2a-node [--state-dir <path>] peer import --file <path>
  a2a-node relay [--listen <addr>] [--org-keys org=hex,...] [--pin-file <path>]
  a2a-node [--state-dir <path>] oracle [--listen <addr>] [--issuer org=state-dir,...] [--issuer-key org=file-or-env:VAR,...] [--network-id <id>] [--proof-ttl-seconds <n>] [--admin-token-env <VAR>] [--allow-non-loopback]
  a2a-node [--state-dir <path>] serve --relay <url> --revocation-oracle <url-or-org=url,...> [--revocation-oracle <org=url> ...] [--surface-root <dir>] [--surface-max-output-bytes <n>] [--surface-timeout-ms <ms>] [--data-scope <scope>] [--allow-insecure-loopback] [--once]
  a2a-node surface-worker --surface-root <dir> --max-output-bytes <n>

All state-loading commands read the private-key passphrase from $A2A_KEY_PASSPHRASE by default.
Use --passphrase-env <VAR> to select another environment variable; never pass a passphrase on the command line.
Private keys are encrypted at rest in keys/keystore.json (0600, scrypt + ChaCha20-Poly1305).
Legacy plaintext keys fail closed with migration guidance; migrate with `keys migrate`.
Default state directory: $A2A_STATE_DIR or ~/.a2a-link.
Relay transport requires wss:// unless --allow-insecure-loopback is passed for ws://127.0.0.1 / [::1] IP literals.
Serve requires an https:// revocation oracle (plaintext http:// only for loopback IP literals with --allow-insecure-loopback).
Serve accepts repeated `--revocation-oracle` flags and/or comma-separated `org=url` mappings (plus an optional default `<url>`), and auto-reconnects with bounded exponential backoff unless `--once` is set.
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
            "init" | "find" | "call" | "audit" | "keys" | "peer" | "relay" | "oracle" | "serve"
            | "surface-worker" => break,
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
    if !matches!(subcommand, "peer" | "keys") && !positionals.is_empty() {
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
    if subcommand == "surface-worker" {
        return a2a_runtime::run_worker_stdio(&args[index + 1..]);
    }
    let now = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|_| (1, "failed to read clock".to_string()))?;

    match subcommand {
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
            println!(
                "{}",
                find_with_peers(&state_dir, format, include_peers).map_err(to_exit)?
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
            if let Some(relay_url) = options.get("relay").map(String::as_str) {
                let config = ClientConfig {
                    allow_insecure_loopback: options.contains_key("allow-insecure-loopback"),
                };
                validate_gateway_url(relay_url, config).map_err(|error| (2, error.to_string()))?;
                let peer_org = options.get("peer").map(String::as_str);
                let prepared = prepare_remote_call(
                    &state_dir, peer_org, capability, operation, resource, params, &now,
                )
                .map_err(to_exit)?;
                let response_wire = futures_block(send_envelope_with_config(
                    relay_url,
                    prepared.envelope_wire.clone(),
                    config,
                ))
                .map_err(|error| (1, format!("relay transport error: {error}")))?;
                let reply_now = OffsetDateTime::now_utc()
                    .format(&Rfc3339)
                    .map_err(|_| (1, "failed to read clock".to_string()))?;
                let summary =
                    complete_remote_call(&state_dir, &prepared, &response_wire, &reply_now)
                        .map_err(to_exit)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "relay": relay_url,
                        "peer_org_id": prepared.peer_org_id,
                        "capability": summary.capability_id,
                        "operation": summary.operation,
                        "resource": summary.resource,
                        "task_id": summary.task_id,
                        "receipt": summary.receipt,
                        "result": summary.result,
                    }))
                    .map_err(|error| (1, error.to_string()))?
                );
            } else {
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
                    "usage: a2a-node --state-dir <path> keys <migrate|rotate --new-passphrase-env <VAR>> --passphrase-env <VAR>".into(),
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
                        "usage: a2a-node --state-dir <path> keys <migrate|rotate --new-passphrase-env <VAR>> --passphrase-env <VAR>".into(),
                    ));
                }
            }
        }
        "peer" => {
            if positionals.len() != 1 {
                return Err((2, "usage: peer <export|import> ...".into()));
            }
            match positionals[0].as_str() {
                "export" => {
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
                other => {
                    return Err((
                        2,
                        format!("unknown peer subcommand `{other}`; expected export or import"),
                    ))
                }
            }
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
            let relay_url = required(&options, "relay")?.to_string();
            let allow_insecure_loopback = options.contains_key("allow-insecure-loopback");
            let config = ClientConfig {
                allow_insecure_loopback,
            };
            validate_gateway_url(&relay_url, config).map_err(|error| (2, error.to_string()))?;
            let once = options.contains_key("once");
            let oracle_endpoints: Vec<String> = match multi_options.get("revocation-oracle") {
                Some(values) if !values.is_empty() => values.clone(),
                _ => match std::env::var("A2A_REVOCATION_ORACLE_URL") {
                    Ok(value) if !value.trim().is_empty() => vec![value],
                    _ => {
                        return Err((
                            2,
                            "serve requires --revocation-oracle <https-url> (or <org>=<https-url>) or A2A_REVOCATION_ORACLE_URL (fail closed)"
                                .to_string(),
                        ))
                    }
                },
            };
            let oracle_config = OracleClientConfig {
                allow_insecure_loopback,
                timeout: millis_option(&options, "revocation-timeout-ms", 2000)?,
                cache_ttl: millis_option(&options, "revocation-cache-ttl-ms", 5000)?,
                ..OracleClientConfig::default()
            };
            let surface_config = match options.get("surface-root") {
                Some(root) => {
                    let worker_program = std::env::current_exe().map_err(|error| {
                        (1, format!("cannot resolve a2a-node executable: {error}"))
                    })?;
                    Some(SurfaceConfig::new(
                        PathBuf::from(root),
                        positive_u64_option(
                            &options,
                            "surface-max-output-bytes",
                            DEFAULT_SURFACE_MAX_OUTPUT_BYTES as u64,
                        )?,
                        millis_option(&options, "surface-timeout-ms", DEFAULT_SURFACE_TIMEOUT_MS)?,
                        worker_program,
                    ))
                }
                None => None,
            };
            let mut server = NodeServer::load_with_revocation_routes_and_surface(
                &state_dir,
                &oracle_endpoints,
                oracle_config,
                surface_config,
            )
            .map_err(to_exit)?;
            if let Some(scope) = options.get("data-scope") {
                if scope.trim().is_empty() {
                    return Err((2, "--data-scope must not be empty".to_string()));
                }
                server.set_remote_data_scope(scope.clone());
            }
            let org_id = server.org_id().to_string();
            let relay_key_id = server.relay_key_id().to_string();
            let relay_signing_key = server.relay_signing_key();
            let shared = Arc::new(server);

            futures_block_multi(async move {
                run_serve_with_reconnect(
                    &relay_url,
                    &org_id,
                    &relay_key_id,
                    &relay_signing_key,
                    config,
                    once,
                    SERVE_RECONNECT_INITIAL,
                    SERVE_RECONNECT_MAX,
                    shared,
                )
                .await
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
                "verify" | "allow-insecure-loopback" | "once" | "peers" | "allow-non-loopback"
            ) {
                single.insert(flag.into(), "true".into());
                multi.entry(flag.into()).or_default().push("true".into());
                index += 1;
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
                    if flag == "revocation-oracle" {
                        return Err((
                            2,
                            "--revocation-oracle requires <url> or <org>=<url>".into(),
                        ));
                    }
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

fn is_fatal_relay_error(error: &std::io::Error) -> bool {
    match error.kind() {
        std::io::ErrorKind::InvalidInput => true,
        std::io::ErrorKind::PermissionDenied => {
            // `ORG_ALREADY_REGISTERED` can occur transiently if an ungraceful
            // TCP drop has not yet cleared on the relay; key/proof mismatches
            // are fatal configuration errors.
            !error.to_string().contains("ORG_ALREADY_REGISTERED")
        }
        _ => false,
    }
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
    shared: Arc<NodeServer>,
) -> Result<(), (u8, String)> {
    let ready_org = org_id.to_string();
    let ready_relay = relay_url.to_string();
    let retry_org = org_id.to_string();
    let retry_relay = relay_url.to_string();
    run_serve_loop_with(
        once,
        initial_backoff,
        max_backoff,
        |on_ready| {
            let shared = Arc::clone(&shared);
            async move {
                serve_outbound_relay(
                    relay_url,
                    RelayRegistration {
                        org_id,
                        key_id: relay_key_id,
                        signing_key: relay_signing_key,
                    },
                    config,
                    once.then_some(1),
                    on_ready,
                    move |wire| {
                        let shared = Arc::clone(&shared);
                        async move {
                            let req_now = OffsetDateTime::now_utc()
                                .format(&Rfc3339)
                                .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into());
                            shared.handle_wire(&wire, &req_now).await
                        }
                    },
                )
                .await
            }
        },
        move |attempt| {
            let payload = if attempt == 0 {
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
            println!("{payload}");
            let _ = std::io::stdout().flush();
        },
        move |attempt, backoff, reason| {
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
    )
    .await
}

async fn run_serve_loop_with<F, Fut, OnConnected, OnRetry>(
    once: bool,
    initial_backoff: Duration,
    max_backoff: Duration,
    mut run_once: F,
    on_connected: OnConnected,
    mut on_retry: OnRetry,
) -> Result<(), (u8, String)>
where
    F: FnMut(Box<dyn FnOnce() + Send>) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<()>>,
    OnConnected: Fn(u32) + Send + Sync + 'static,
    OnRetry: FnMut(u32, Duration, &str),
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
        let ready = Arc::new(AtomicBool::new(false));
        let ready_flag = Arc::clone(&ready);
        let on_connected_cb = Arc::clone(&on_connected);
        let current_attempt = attempt;
        let result = run_once(Box::new(move || {
            ready_flag.store(true, Ordering::SeqCst);
            on_connected_cb(current_attempt);
        }))
        .await;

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
        tokio::time::sleep(backoff).await;
        backoff = backoff.saturating_mul(2).min(max_backoff);
    }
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
}
