#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
exec cargo run --release -p a2a-transport --example transport_bench -- "$@"
