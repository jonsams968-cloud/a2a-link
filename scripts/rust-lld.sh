#!/bin/sh
set -eu
SYSROOT="$(rustc --print sysroot)"
exec "$SYSROOT/lib/rustlib/aarch64-unknown-linux-gnu/bin/rust-lld" "$@"
