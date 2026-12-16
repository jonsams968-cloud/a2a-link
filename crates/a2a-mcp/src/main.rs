#![forbid(unsafe_code)]

use a2a_mcp::{serve_stdio_with_config, McpConfig};
use a2a_runtime::default_state_dir;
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
            "--help" | "-h" => {
                println!(
                    "a2a-mcp {}\n\nUSAGE: a2a-mcp [--state-dir <path>] [--allow-state-dir-override]\n\n\
                     Newline-delimited JSON-RPC 2.0 over stdio; exposes a2a_find, a2a_call, a2a_audit.\n\
                     --state-dir is locked by default; pass --allow-state-dir-override to permit tool state_dir arguments.\n\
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
                eprintln!("unknown option `{other}`; use --help");
                return ExitCode::from(2);
            }
        }
    }
    match serve_stdio_with_config(config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("a2a-mcp stdio error: {error}");
            ExitCode::FAILURE
        }
    }
}
