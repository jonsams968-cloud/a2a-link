#![forbid(unsafe_code)]

mod selfcheck;

#[tokio::main]
async fn main() {
    let mode = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "--self-check".into());
    match mode.as_str() {
        "--version" | "-V" => println!("a2a-node {}", env!("CARGO_PKG_VERSION")),
        "--self-check" => match selfcheck::run().await {
            Ok(summary) => println!("SELF-CHECK PASS {summary}"),
            Err(error) => {
                eprintln!("SELF-CHECK FAIL {error:?}");
                std::process::exit(1);
            }
        },
        "--help" | "-h" => println!("a2a-node [--version|--self-check]"),
        _ => {
            eprintln!("unknown option: {mode}; use --help");
            std::process::exit(2);
        }
    }
}
