#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"

STATE_DIR="${A2A_DEMO_STATE_DIR:-/demo/state}"
SURFACE_DIR="${A2A_DEMO_SURFACE_DIR:-/demo/surface}"
BIN_DIR="${A2A_DEMO_BIN_DIR:-/demo/bin}"
export A2A_KEY_PASSPHRASE="${A2A_KEY_PASSPHRASE:-a2a-demo-local-passphrase}"

cargo build --locked -p a2a-node -p a2a-surface-worker
BIN="$ROOT/target/debug/a2a-node"
WORKER_BIN="$ROOT/target/debug/a2a-surface-worker"

mkdir -p "$STATE_DIR" "$SURFACE_DIR" "$BIN_DIR"
TMP_BIN="$BIN_DIR/.a2a-node.$$.tmp"
cp "$BIN" "$TMP_BIN"
chmod 0755 "$TMP_BIN"
mv -f "$TMP_BIN" "$BIN_DIR/a2a-node"
TMP_WORKER="$BIN_DIR/.a2a-surface-worker.$$.tmp"
cp "$WORKER_BIN" "$TMP_WORKER"
chmod 0755 "$TMP_WORKER"
mv -f "$TMP_WORKER" "$BIN_DIR/a2a-surface-worker"
for org in org-a org-b; do
  if [ ! -f "$STATE_DIR/$org/config.json" ]; then
    if [ "$org" = "org-a" ]; then
      "$BIN" --state-dir "$STATE_DIR/$org" init --org org-a --principal alice --harness harness-a >/dev/null
    else
      "$BIN" --state-dir "$STATE_DIR/$org" init --org org-b --principal bob --harness harness-b >/dev/null
    fi
  fi
done

"$BIN" --state-dir "$STATE_DIR/org-a" peer export --out "$STATE_DIR/peer-a.json" >/dev/null
"$BIN" --state-dir "$STATE_DIR/org-b" peer export --out "$STATE_DIR/peer-b.json" >/dev/null
"$BIN" --state-dir "$STATE_DIR/org-a" peer import --file "$STATE_DIR/peer-b.json" >/dev/null
"$BIN" --state-dir "$STATE_DIR/org-b" peer import --file "$STATE_DIR/peer-a.json" >/dev/null

if [ ! -f "$SURFACE_DIR/hello.txt" ]; then
  printf 'hello from the a2a-link compose demo surface\n' > "$SURFACE_DIR/hello.txt"
fi

touch "$STATE_DIR/.demo-ready"
printf '%s\n' 'compose demo initialized: org-a (alice), org-b (bob), /demo/surface/hello.txt'
