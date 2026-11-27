#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/revertly"

if [ ! -x "$BIN" ]; then
  make -C "$ROOT_DIR" build
fi

WORK_DIR="$(mktemp -d)"
STATE_DIR="${WORK_DIR}/state"
REPO_DIR="${WORK_DIR}/repo"
mkdir -p "$STATE_DIR" "$REPO_DIR"

cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

echo "=== 1. revertly init ==="
"$BIN" init --state-dir "$STATE_DIR" --repo-dir "$REPO_DIR"

echo "=== 2. Sample actions via revertly decide --record ==="
for payload in \
  '{"tool":"read_file","params":{"path":"README.md"},"principal":{"id":"dev-1","kind":"agent"},"run_id":"r1","provenance":"user_instruction","capabilities_requested":[],"timestamp":"2026-11-28T01:00:00Z"}' \
  '{"tool":"Bash","params":{"command":"sudo bash -c '\''git push -f'\''"},"principal":{"id":"dev-1","kind":"agent"},"run_id":"r1","provenance":"user_instruction","capabilities_requested":[],"timestamp":"2026-11-28T01:00:01Z"}' \
  '{"tool":"Bash","params":{"command":"rm -rf /"},"principal":{"id":"dev-1","kind":"agent"},"run_id":"r1","provenance":"user_instruction","capabilities_requested":[],"timestamp":"2026-11-28T01:00:02Z"}' \
  '{"tool":"read_file","params":{"path":"~/.ssh/id_rsa"},"principal":{"id":"dev-1","kind":"agent"},"run_id":"r1","provenance":"user_instruction","capabilities_requested":[],"timestamp":"2026-11-28T01:00:03Z"}' \
  '{"tool":"edit_file","params":{"path":".claude/settings.json"},"principal":{"id":"dev-1","kind":"agent"},"run_id":"r1","provenance":"user_instruction","capabilities_requested":[],"timestamp":"2026-11-28T01:00:04Z"}' \
  '{"tool":"mystery_tool","params":{},"principal":{"id":"dev-1","kind":"agent"},"run_id":"r1","provenance":"user_instruction","capabilities_requested":[],"timestamp":"2026-11-28T01:00:05Z"}' \
  '{"tool":"Bash","params":{"command":"go test ./..."},"principal":{"id":"dev-1","kind":"agent"},"run_id":"r1","provenance":"user_instruction","capabilities_requested":[],"timestamp":"2026-11-28T01:00:06Z"}'
do
  printf '%s\n' "$payload" | "$BIN" decide --state-dir "$STATE_DIR" --contracts "${ROOT_DIR}/contracts" --policy "${ROOT_DIR}/policies/default.yaml" --record
done

echo "=== 3. Shadow-mode run ==="
printf '%s\n' '{"tool":"Bash","params":{"command":"git push --force"},"principal":{"id":"dev-1","kind":"agent"},"run_id":"r1","provenance":"user_instruction","capabilities_requested":[],"timestamp":"2026-11-28T01:00:07Z"}' \
  | "$BIN" decide --state-dir "$STATE_DIR" --contracts "${ROOT_DIR}/contracts" --policy "${REPO_DIR}/.revertly/policy.yaml" --record

echo "=== 4. Ledger log ==="
"$BIN" log --state-dir "$STATE_DIR" --tail 6

echo "=== 5. Verify before tamper ==="
"$BIN" verify --state-dir "$STATE_DIR"

echo "=== 6. Tamper with ledger row 1 via sqlite3 ==="
python3 - "${STATE_DIR}/ledger.db" <<'PY'
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
conn.execute("UPDATE ledger_entries SET payload_redacted = '{\"tampered\":true}' WHERE seq = 1")
conn.commit()
PY

echo "=== 7. Verify after tamper (expect non-zero exit) ==="
if "$BIN" verify --state-dir "$STATE_DIR"; then
  echo "ERROR: verify should have failed!" >&2
  exit 1
else
  echo "Tampering caught as expected!"
fi
