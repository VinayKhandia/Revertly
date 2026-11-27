#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/revertly"

if [ ! -x "$BIN" ]; then
  echo "Building revertly binary..."
  make -C "$ROOT_DIR" build
fi

STATE_DIR="$(mktemp -d)"
DAEMON_PID=""

cleanup() {
  if [ -n "$DAEMON_PID" ] && kill -0 "$DAEMON_PID" 2>/dev/null; then
    kill "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
  fi
  rm -rf "$STATE_DIR"
}
trap cleanup EXIT

"$BIN" daemon --state-dir "$STATE_DIR" 2>"${STATE_DIR}/daemon.log" &
DAEMON_PID=$!

# Wait up to 3s for Unix socket creation
for _ in $(seq 1 30); do
  if [ -S "${STATE_DIR}/hook.sock" ]; then
    break
  fi
  sleep 0.1
done

if [ ! -S "${STATE_DIR}/hook.sock" ]; then
  echo "Daemon socket failed to appear:" >&2
  cat "${STATE_DIR}/daemon.log" >&2 || true
  exit 1
fi

echo "=== 1. Safe Bash (git status) ==="
printf '%s\n' '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}' \
  | "$BIN" hook claude-code --state-dir "$STATE_DIR"

echo "=== 2. Wrapped Force Push (sudo bash -c 'git push -f') ==="
printf '%s\n' '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"sudo bash -c '\''git push -f origin main'\''"}}' \
  | "$BIN" hook claude-code --state-dir "$STATE_DIR"

echo "=== 3. Non-Bash Tool (Read) ==="
printf '%s\n' '{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"README.md"}}' \
  | "$BIN" hook claude-code --state-dir "$STATE_DIR"

echo "=== Ledger Rows (SQLite WAL, hash-chained) ==="
python3 - "${STATE_DIR}/ledger.db" <<'PY'
import sqlite3, sys

conn = sqlite3.connect(sys.argv[1])
rows = conn.execute(
    "SELECT seq, ts_utc, tool_name, decision, reason, prev_hash, entry_hash FROM ledger_entries ORDER BY seq ASC"
).fetchall()
for r in rows:
    seq, ts, tool, dec, reason, prev_h, h = r
    print(f"seq={seq} ts={ts} tool={tool} decision={dec} prev={prev_h[:18]}... hash={h[:18]}... reason={reason}")
PY
