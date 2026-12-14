#![forbid(unsafe_code)]

mod selfcheck;

use a2a_protocol::SPEC_PACKAGE_VERSION;
use a2a_runtime::{audit, call, default_state_dir, find, init, L0CardFormat, L0Error};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

type Options = BTreeMap<String, String>;
type ParsedOptions = (Options, Vec<String>);

const HELP: &str = "\
a2a-node - A2A-Link node and L0 local CLI

USAGE:
  a2a-node --self-check
  a2a-node --version
  a2a-node [--state-dir <path>] init --org <org> --principal <principal> --harness <harness>
  a2a-node [--state-dir <path>] find [--format json|a2a-agent-card]
  a2a-node [--state-dir <path>] call --capability <id> --operation <op> --resource <uri> [--params <json>]
  a2a-node [--state-dir <path>] audit [--verify]

Default state directory: $A2A_STATE_DIR or ~/.a2a-link (private keys are 0600).
L0 only executes A-class resource.read; B/C operations must use the L1 path.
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
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--state-dir" => {
                let value = args
                    .get(index + 1)
                    .ok_or((2, "--state-dir requires a path".to_string()))?;
                state_dir = PathBuf::from(value);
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
            "init" | "find" | "call" | "audit" => break,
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
    let (options, positionals) = parse_options(&args[index + 1..])?;
    if !positionals.is_empty() {
        return Err((2, format!("unexpected argument `{}`", positionals[0])));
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
            println!("{}", find(&state_dir, format).map_err(to_exit)?);
        }
        "call" => {
            let capability = required(&options, "capability")?;
            let operation = options
                .get("operation")
                .map(String::as_str)
                .unwrap_or("resource.read");
            let resource = required(&options, "resource")?;
            let params = options.get("params").map(String::as_str).unwrap_or("{}");
            let summary =
                call(&state_dir, capability, operation, resource, params, &now).map_err(to_exit)?;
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
        _ => unreachable!(),
    }
    Ok(())
}

fn required<'a>(options: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, (u8, String)> {
    options
        .get(key)
        .map(String::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| (2, format!("missing --{key}")))
}

fn parse_options(args: &[String]) -> Result<ParsedOptions, (u8, String)> {
    let mut options = BTreeMap::new();
    let mut positionals = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let token = &args[index];
        if let Some(flag) = token.strip_prefix("--") {
            if let Some((key, value)) = flag.split_once('=') {
                options.insert(key.to_string(), value.to_string());
                index += 1;
                continue;
            }
            if flag == "verify" {
                options.insert("verify".into(), "true".into());
                index += 1;
                continue;
            }
            match args.get(index + 1) {
                Some(value) if !value.starts_with("--") => {
                    options.insert(flag.to_string(), value.clone());
                    index += 2;
                }
                _ => {
                    options.insert(flag.to_string(), "true".into());
                    index += 1;
                }
            }
        } else {
            positionals.push(token.clone());
            index += 1;
        }
    }
    Ok((options, positionals))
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
