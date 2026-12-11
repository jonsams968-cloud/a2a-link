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
  if [[ "$arg" != "-Wl,--fix-cortex-a53-843419" ]]; then
    args+=("$arg")
  fi
done
exec "$ZIG" cc "${args[@]}"
