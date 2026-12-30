#![forbid(unsafe_code)]

use a2a_mcp::{serve_stdio_with_config, McpConfig, MAX_MCP_POOL_SIZE};
use a2a_runtime::{default_state_dir, PASSPHRASE_ENV_SELECTOR};
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut config = McpConfig::new(default_state_dir());
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--state-dir" => match args.next() {
                Some(path) => config.state_dir = PathBuf::from(path),
                None => {
                    eprintln!("--state-dir requires a path");
                    return ExitCode::from(2);
                }
            },
            "--allow-state-dir-override" => {
                config.allow_state_dir_override = true;
            }
            "--passphrase-env" => match args.next() {
                Some(var) => config.passphrase_env = Some(var),
                None => {
                    eprintln!("--passphrase-env requires an environment variable name");
                    return ExitCode::from(2);
                }
            },
            flag if flag == "--passphrase" || flag.starts_with("--passphrase=") => {
                eprintln!(
                    "--passphrase is not accepted; export the passphrase and use --passphrase-env <VAR>"
                );
                return ExitCode::from(2);
            }
            "--relay" => match args.next() {
                Some(url) => config.default_relay = Some(url),
                None => {
                    eprintln!("--relay requires a WebSocket URL");
                    return ExitCode::from(2);
                }
            },
            "--allow-relay-override" => {
                config.allow_relay_override = true;
            }
            "--follow-profile" => {
                config.follow_profile = true;
            }
            "--allow-insecure-loopback" => {
                config.allow_insecure_loopback = true;
            }
            "--pool-size" => match args.next() {
                Some(raw) => match raw
                    .parse::<usize>()
                    .ok()
                    .filter(|n| *n >= 1 && *n <= MAX_MCP_POOL_SIZE)
                {
                    Some(n) => config.pool_size = n,
                    None => {
                        eprintln!(
                            "--pool-size must be an integer between 1 and {MAX_MCP_POOL_SIZE}"
                        );
                        return ExitCode::from(2);
                    }
                },
                None => {
                    eprintln!("--pool-size requires an integer between 1 and {MAX_MCP_POOL_SIZE}");
                    return ExitCode::from(2);
                }
            },
            "--help" | "-h" => {
                println!(
                    "a2a-mcp {}\n\nUSAGE: a2a-mcp [--state-dir <path>] [--allow-state-dir-override] \
                     [--passphrase-env <VAR>] [--relay <url>] [--follow-profile] [--allow-relay-override] \
                     [--allow-insecure-loopback] [--pool-size <n>]\n\n\
                     Newline-delimited JSON-RPC 2.0 over stdio; exposes a2a_find, a2a_ask_peer, a2a_list_files, a2a_read_file, a2a_call, a2a_audit.\n\
                     When --relay is omitted (or --follow-profile is passed), dynamically tracks default_relay_url and allow_insecure_loopback from <state-dir>/node-profile.json.\n\
                     --state-dir is locked by default; pass --allow-state-dir-override to permit tool state_dir arguments.\n\
                     Per-call relay arguments are disabled by default; pass --allow-relay-override to permit them.\n\
                     --relay requires wss:// unless --allow-insecure-loopback is passed for ws://127.0.0.1 / [::1].\n\
                     Never pass a passphrase on the command line; use $A2A_KEY_PASSPHRASE or --passphrase-env <VAR>.\n\
                     L0 only executes A-class resource.read.",
                    env!("CARGO_PKG_VERSION")
                );
                return ExitCode::SUCCESS;
            }
            "--version" | "-V" => {
                println!("a2a-mcp {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            other => {
                let flag_name = other.split('=').next().unwrap_or(other);
                eprintln!("unknown option `{flag_name}`; use --help");
                return ExitCode::from(2);
            }
        }
    }
    if let Err(error) = config.validate() {
        eprintln!("{error}");
        return ExitCode::from(2);
    }
    if let Some(ref var) = config.passphrase_env {
        std::env::set_var(PASSPHRASE_ENV_SELECTOR, var);
    }
    match serve_stdio_with_config(config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("a2a-mcp stdio error: {error}");
            ExitCode::FAILURE
        }
    }
}
