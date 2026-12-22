#!/bin/sh
set -eu
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
ZIG_VERSION=0.15.2
ZIG_DIR="$ROOT/toolchain/zig-aarch64-linux-$ZIG_VERSION"
rustup target add aarch64-unknown-linux-musl
if [ ! -x "$ZIG_DIR/zig" ]; then
  mkdir -p "$ROOT/toolchain"
  curl --proto '=https' --tlsv1.2 -fL "https://ziglang.org/download/$ZIG_VERSION/zig-aarch64-linux-$ZIG_VERSION.tar.xz" -o "$ROOT/toolchain/zig.tar.xz"
  tar -xJf "$ROOT/toolchain/zig.tar.xz" -C "$ROOT/toolchain"
fi
chmod +x "$ROOT/scripts/zig-cc.sh" "$ROOT/scripts/rust-lld.sh"
printf '%s\n' 'Bootstrap complete. Native builds use the host target; for optional aarch64-musl cross builds copy .cargo/config.musl.toml to .cargo/config.toml.'
