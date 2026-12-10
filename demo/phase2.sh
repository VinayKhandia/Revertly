#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/revertly"

if [ ! -x "$BIN" ]; then
  echo "Building revertly binary..."
  make -C "$ROOT_DIR" build
fi

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "ERROR: Docker daemon is unavailable. Start Docker Desktop / Colima / OrbStack to run demo/phase2.sh." >&2
  exit 1
fi

IMAGE="${REVERTLY_DOCKER_IMAGE:-revertly-runner:latest}"
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "Building runner image ${IMAGE} from docker/runner.Dockerfile..."
  docker build -t "$IMAGE" -f "${ROOT_DIR}/docker/runner.Dockerfile" "${ROOT_DIR}/docker"
fi

WORK_DIR="$(mktemp -d)"
STATE_DIR="${WORK_DIR}/state"
REPO_DIR="${WORK_DIR}/repo"
mkdir -p "$STATE_DIR" "$REPO_DIR"

cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

# Enable dev_mode in temp demo state for --local-approve demonstration (Phase 3 brings interactive approvals).
cat > "${STATE_DIR}/config.yaml" <<'YAML'
dev_mode: true
YAML

echo "=== 1. Initialize sample git repo ==="
git -C "$REPO_DIR" init -b main
git -C "$REPO_DIR" config user.name "Revertly Demo"
git -C "$REPO_DIR" config user.email "demo@revertly.local"
printf "# Sample App\n" > "${REPO_DIR}/README.md"
git -C "$REPO_DIR" add README.md
git -C "$REPO_DIR" commit -m "initial commit"

echo "=== 2. Run 1: begin transactional run ==="
"$BIN" run begin --state-dir "$STATE_DIR" --repo-dir "$REPO_DIR" --id demo-run-1

echo "=== 3. Edit and create files inside isolated container ==="
"$BIN" run exec --state-dir "$STATE_DIR" --id demo-run-1 -- sh -c \
  'echo "edited inside container" >> /work/README.md && echo "new artifact" > /work/created.txt'

echo "=== 4. Attempted outbound network call (blocked and logged) ==="
"$BIN" egress allow allowed.example --run demo-run-1 --state-dir "$STATE_DIR"
if "$BIN" run exec --state-dir "$STATE_DIR" --id demo-run-1 --timeout 15s -- \
  curl -fsS --max-time 5 http://blocked.example.invalid/secret; then
  echo "ERROR: non-allowlisted outbound curl unexpectedly succeeded!" >&2
  exit 1
else
  echo "Blocked non-allowlisted network call inside container as expected."
fi
"$BIN" log --state-dir "$STATE_DIR" --tail 4

echo "=== 5. Stage a PR (must NOT exist in fake forge yet) ==="
"$BIN" run stage --state-dir "$STATE_DIR" --contracts "${ROOT_DIR}/contracts" \
  --id demo-run-1 --tool open_pr --idempotency-key demo-pr-1 \
  --params-json '{"repo":"acme/sample","title":"Demo PR 1","branch":"revertly/run-demo-run-1"}' \
  --await-approval
"$BIN" run status --state-dir "$STATE_DIR" --id demo-run-1
"$BIN" run prs --state-dir "$STATE_DIR" --id demo-run-1

echo "=== 6. Rollback Run 1 and verify pre-run state hash equality ==="
"$BIN" run rollback --state-dir "$STATE_DIR" --id demo-run-1
"$BIN" run prs --state-dir "$STATE_DIR" --id demo-run-1

echo "=== 7. Run 2: edit, stage PR, show status, commit, and verify PR in fake forge ==="
"$BIN" run begin --state-dir "$STATE_DIR" --repo-dir "$REPO_DIR" --id demo-run-2
"$BIN" run exec --state-dir "$STATE_DIR" --id demo-run-2 -- sh -c 'echo "feature ready" > /work/feature.txt'
"$BIN" run stage --state-dir "$STATE_DIR" --contracts "${ROOT_DIR}/contracts" \
  --id demo-run-2 --tool open_pr --idempotency-key demo-pr-2 \
  --params-json '{"repo":"acme/sample","title":"Ship Phase 2 fix","branch":"revertly/run-demo-run-2"}' \
  --await-approval
"$BIN" run status --state-dir "$STATE_DIR" --id demo-run-2
"$BIN" run commit --state-dir "$STATE_DIR" --id demo-run-2 --local-approve

echo "=== Fake Forge PRs after commit ==="
"$BIN" run prs --state-dir "$STATE_DIR" --id demo-run-2

echo "=== Final ledger integrity verification ==="
"$BIN" verify --state-dir "$STATE_DIR"
