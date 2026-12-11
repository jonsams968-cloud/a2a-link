#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ZIG="$ROOT/toolchain/zig-aarch64-linux-0.15.2/zig"
if [[ ! -x "$ZIG" ]]; then
  echo "missing local Zig; run scripts/bootstrap-aarch64.sh" >&2
  exit 1
fi
args=()
for arg in "$@"; do
  case "$arg" in
    -Wl,--fix-cortex-a53-843419) ;;
    --target=aarch64-unknown-linux-gnu) args+=("--target=aarch64-linux-gnu") ;;
    --target=aarch64-unknown-linux-musl) args+=("--target=aarch64-linux-musl") ;;
    *) args+=("$arg") ;;
  esac
done
exec "$ZIG" cc -fno-sanitize=undefined "${args[@]}"
