# Phase 2 Specification: Transactions, Run State Machine, and Execution Interfaces

## Goal

Phase 2 upgrades Revertly from single-action policy evaluation and logging into transactional **runs**. Every agent run executes inside an isolated workspace with an explicit lifecycle (`begun -> executing -> awaiting_approval -> committed | rolled_back | failed`), persistent run records in `internal/store`, hash-chained ledger audit entries for every transition, staged external effects (`Outbox`), ordered undo steps (`Compensator`), and a deterministic `Executor` abstraction verified initially with an in-memory fake before wiring Docker + git worktree isolation.

This specification covers the Phase 2 run state machine, core execution interfaces, store persistence, and the `revertly run` CLI skeleton.

---

## Architecture & Interfaces

### 1. Run State Machine (`internal/run`)

States align with `schemas/run.schema.json`:

| State | Terminal | Description |
|---|---|---|
| `begun` | No | Workspace prepared, initial snapshot captured, `pre_run_state_hash` computed. |
| `executing` | No | Agent run is actively invoking actions in the isolated workspace. |
| `awaiting_approval` | No | Execution finished or paused with staged effects awaiting human commit or rollback. |
| `committed` | Yes | Approval verified; approved outbox effects flushed; workspace finalized. |
| `rolled_back` | Yes | Compensations executed, outbox dropped, snapshot restored, `post_rollback_state_hash == pre_run_state_hash` verified. |
| `rolled_back_unverified` | Yes | Rollback restored workspace, but `post_rollback_state_hash != pre_run_state_hash`; ledger records path diff and CLI exits non-zero. |
| `failed` | Yes | Unrecoverable execution error, restore crash, or compensation failure preventing rollback completion. |

#### Allowed Transitions

```
begun             -> executing | rolled_back | rolled_back_unverified | failed
executing         -> awaiting_approval | rolled_back | rolled_back_unverified | failed
awaiting_approval -> committed | rolled_back | rolled_back_unverified | failed
committed         -> (none; terminal)
rolled_back       -> (none; terminal)
rolled_back_unverified -> (none; terminal)
failed            -> (none; terminal)
```

All other transitions (for example `begun -> committed`, `begun -> awaiting_approval`, backward transitions, self-transitions, or transitions referencing unknown states) MUST fail with an explicit error and leave persisted state unchanged.

#### Transition Persistence & Ledger Invariant

Every run creation (`Begin`) and state transition (`StartExecuting`, `AwaitApproval`, `Commit`, `Rollback`, `Fail`) MUST:
1. Persist the updated `Run` record in `store.Store` (`SaveRun`).
2. Append a hash-chained `ledger` entry describing the transition (`run_id`, `from_state`, `to_state`, `snapshot_id`, `pre_run_state_hash`, `post_rollback_state_hash`, `reason`) before returning.
3. On `Rollback`, run registered compensations in reverse (LIFO) order, drop pending outbox items, call `Executor.Restore(ctx, ws, run.SnapshotID)`, recompute `Executor.StateHash(ctx, ws)`, record `post_rollback_state_hash`, and assert `post_rollback_state_hash == pre_run_state_hash`. If restoration or hash equality fails, transition to `failed` instead of `rolled_back` and return an error.

---

### 2. Core Interfaces (`internal/run`)

#### `Executor`

```go
type Executor interface {
	Prepare(ctx context.Context, r Run) (Workspace, error)
	Exec(ctx context.Context, ws Workspace, cmd ExecCommand, limits ExecLimits) (ExecResult, error)
	Snapshot(ctx context.Context, ws Workspace) (SnapshotID, error)
	Restore(ctx context.Context, ws Workspace, id SnapshotID) error
	StateHash(ctx context.Context, ws Workspace) (string, error)
	Destroy(ctx context.Context, ws Workspace) error
}
```

- `Prepare` creates or attaches an isolated workspace for `r`.
- `Exec` executes a command inside `ws` subject to `ExecLimits` (timeout, memory/CPU caps, network disabled by default).
- `Snapshot` captures an immutable workspace snapshot identifier prior to mutations.
- `Restore` resets `ws` back to `id` (removing untracked files, restoring tracked/deleted files, permissions, symlinks, and empty directories).
- `StateHash` returns a canonical `"sha256:<64-hex>"` hash of `ws`.
- `Destroy` tears down ephemeral runtime resources (e.g., containers/worktrees).

Design note: Compared to minimal pseudocode signatures, `ctx context.Context` and `error` returns are included on `Prepare`, `Exec`, and `Snapshot` so real executors (Docker + worktree) can enforce timeouts and fail closed on setup errors.

#### `Outbox`

```go
type Outbox interface {
	Stage(ctx context.Context, item OutboxItem) error
	List(ctx context.Context, runID string) ([]OutboxItem, error)
	Flush(ctx context.Context, runID string, approvalDigest string) ([]OutboxReceipt, error)
	Drop(ctx context.Context, runID string) error
}
```

- Deferrable external effects (PRs, pushes, messages, comments) are recorded via `Stage` during `executing` and NEVER performed eagerly.
- `Flush` executes staged items only during `Commit` with an explicit approval binding (`approvalDigest` in production; dev local-approval marker only when `dev_mode=true`).
- `Drop` discards all staged items on `Rollback`.

#### `Compensator`

```go
type Compensator interface {
	Record(ctx context.Context, step CompensationStep) error
	List(ctx context.Context, runID string) ([]CompensationStep, error)
	Compensate(ctx context.Context, runID string) error
	Clear(ctx context.Context, runID string) error
}
```

- Actions of class `compensatable` register an inverse step via `Record`.
- `Compensate` executes recorded steps in LIFO order during `Rollback`.

#### `FakeExecutor` (+ `MemoryOutbox`, `MemoryCompensator`)

- In-memory implementations inside `internal/run` used to verify the state machine, rollback invariants, and higher-level packages deterministically with `go test -race` and zero Docker/network dependencies.

---

### 3. Store Persistence Extension (`internal/store`)

Extend `store.Store` and `SQLiteStore` with a `runs` table and three methods:
- `SaveRun(ctx context.Context, rec RunRecord) error`
- `GetRun(ctx context.Context, id string) (RunRecord, bool, error)`
- `ListRuns(ctx context.Context) ([]RunRecord, error)`

All existing `ledger_entries` and `ledger_checkpoints` tables and methods remain backward-compatible.

---

### 4. CLI Skeleton (`revertly run`)

Subcommands under `revertly run`:
- `revertly run begin [--repo <dir>] [--id <run-id>]`: begins a transactional run (`state: begun`), computes pre-run snapshot/hash, persists to store and ledger.
- `revertly run status [--id <run-id>] [--json]`: displays one run's state/hashes/budget or lists runs.
- `revertly run commit --id <run-id> [--local-approve]`: fails closed unless an approval exists (Phase 3) OR `--local-approve` is passed **and** `<state-dir>/config.yaml` (or `.revertly/config.yaml`) explicitly enables `dev_mode: true`. When `--local-approve` runs in `dev_mode: true`, it prints a loud warning to `stderr` before committing; in all other cases `commit` refuses and exits non-zero. Also rejects commits when the run is not in `awaiting_approval`.
- `revertly run rollback --id <run-id> [--reason <text>]`: rolls back a non-terminal run, verifies state hash restoration, persists state, and logs to the ledger.

Global/state config (`~/.revertly/config.yaml` or `<state-dir>/config.yaml`) defaults to `dev_mode: false`. Missing config is treated as `dev_mode: false` (fail closed).

---

### 5. Docker + Git Worktree Executor (`internal/executor/docker`)

`docker.Executor` implements `run.Executor` using OS subprocess calls (`os/exec` with fixed argument arrays; no shell string concatenation):

1. **Workspace Preparation (`Prepare`)**:
   - **Git repositories (default strong isolation)**: creates a dedicated worktree under `<state-dir>/runs/<id>/work` (default `~/.revertly/runs/<id>/work`) checked out onto a fresh branch `revertly/run-<id>` from `HEAD`. Metadata is stored outside `work` under `<state-dir>/runs/<id>/meta.json`.
   - **Non-git directories (weaker recovery fallback)**: when the source directory is not inside a git repository with a valid `HEAD`, files, directories, and symlinks are copied into `<state-dir>/runs/<id>/work` (`ModeCopy`). **Honest limitation (weaker recovery)**: non-git workspaces lack commit/branch isolation, git object-store integrity guarantees, and `.git` cleanup semantics (`git clean -fdx`); `Snapshot` and `Restore` rely on full host-side tree copies under `<state-dir>/runs/<id>/snapshots/<snapID>` and consume proportional disk space.
2. **Isolated Command Execution (`Exec`)**:
   - Runs a container built from `docker/runner.Dockerfile` (`git`, `bash`, `ripgrep`, `python3`, `pytest`, `node`).
   - Mounts ONLY the run's `work` directory at `/work` (`-v <work>:/work`). `~/.revertly`, host `$HOME`, `/var/run/docker.sock`, and parent `.git` directories are **never** mounted.
   - Enforces `--network=none` by default, `--cpus`, hard `--memory` + equal `--memory-swap` (disabling swap bypass), `--pids-limit`, non-root `--user`, `--read-only`, `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--pull=never`, and `--label revertly.run=<id>`.
   - Environment passthrough filters `cmd.Env` strictly against an explicit allowlist (`EnvAllowlist`); host secrets (`os.Environ()`) are never inherited.
   - Wall-clock timeout triggers active container termination (`docker rm -f <container_name>`) so sleepers cannot outlive timeout.
   - Captures `Stdout`, `Stderr`, and `ExitCode` with `MaxOutputBytes` caps (`len <= MaxOutputBytes`) per stream.
3. **Deterministic State Hashing & Rollback (`Snapshot`, `Restore`, `StateHash`, `Destroy`)**:
   - `StateHash` computes the canonical `internal/recovery` SHA-256 manifest hash (paths, modes, symlink targets, empty dirs, regular file content hashes, `.gitignored` files unless on explicit repo exclude list, plus `HEAD` and run-branch git refs).
   - `Restore` resets git worktree branch refs/`HEAD` + runs `git clean -fdx` (preserving explicit excludes), and restores pre-run non-git/dirty/ignored/empty-dir backups.
   - `Destroy` forcefully removes any containers labeled `revertly.run=<id>`, removes the git worktree (`git worktree remove --force`) and temporary `revertly/run-<id>` branch, and cleans `<state-dir>/runs/<id>`.

---

### 6. Recovery & Verified Undo (`internal/recovery`)

- `StateHash(ctx, workspace, opts)` and `ComputeManifest(...)` hash every tracked, untracked, and `.gitignored` file/symlink/empty directory unless explicitly matched by per-repo exclude rules (`.revertly/recovery.yaml` or `StateOptions.Excludes`), alongside `HEAD` and run branch refs.
- `Snapshot(ctx, spec, snapshotDir)` captures `PreRunHash`, branch/HEAD refs, full `PreManifest` (`manifest.json`), and a host-side directory backup (`backup/`) of non-git workspaces or pre-run dirty/untracked/ignored/empty-dir entries inside git workspaces.
- `Rollback` runs compensations in reverse (LIFO) order, drops pending outbox items, restores the workspace + git refs + backup entries, recomputes `StateHash`, and compares against `PreRunHash`. On inequality, `Rollback` marks the run `rolled_back_unverified`, records path diffs (`DiffManifests`) in the hash-chained ledger, never reports success, and makes `revertly run rollback <id>` print the mismatch list and exit non-zero. On equality, `revertly run rollback <id>` prints `verified: state hash matches <hash>`.

---

### 7. Persistent Outbox, Compensations, and Execution Broker (`internal/outbox`, `internal/compensation`, `internal/executor`)

1. **Outbox Persistence & Statuses (`outbox` SQLite table)**:
   - Fields: `id`, `run_id`, `seq`, `action_digest`, `contract_name`, `contract_version`, `params_json`, `effect_class`, `status` (`staged`, `approved`, `executing`, `done`, `failed`, `dropped`, `needs_human`), `idempotency_key` (unique per `run_id`), `attempts`, `last_error`, `result_json`, timestamps.
   - Deferrable actions (`open_pr`, `git_push`, `send_message`, plus any contract whose `EffectiveClass` is `deferrable`, e.g., deferrable-configured `post_comment`) are **never** executed on request; the broker stages them and returns a staged receipt (`status: staged`).
2. **Commit Replay & Crash-Safe Idempotency (`EffectRunner`)**:
   - At `Commit`, `Flush` executes items in FIFO `seq` order via `EffectRunner.Execute`.
   - Before invoking `Execute`, the store atomically transitions `approved -> executing` and increments `attempts`; after completion, it updates `done` with receipt JSON.
   - On process restart/recovery, any entry stuck in `executing` is NEVER re-executed blindly: `Reconcile`/`Flush` calls `EffectRunner.Check(ctx, entry)`. If `Check` confirms external completion (`Executed: true`), it marks `done` without duplicate execution; if `Check` returns unconfirmed or errors, it marks the row `needs_human` and fails closed.
3. **Host Credential Boundary & Providers (`internal/executor`)**:
   - Real `git_push` runs on the host inside the broker (`HostGitPushRunner`) with host credentials, never inside the agent container.
   - `open_pr`, `send_message`, and `post_comment` ship with fake/log-only runners plus `ForgeProvider` / `MessagingProvider` interfaces for future GitHub/Slack integrations.
   - `FakeForgeProvider` persists created PRs into SQLite (`forge_prs` table) via `store.Store` so commit immediately surfaces the created PR.
4. **Compensations (`internal/compensation`)**:
   - `compensatable` actions (e.g. `post_comment` -> inverse `delete_comment`) execute immediately in the broker and persist inverse params in SQLite (`compensations` table).
   - `Rollback` runs recorded compensations in reverse (`seq DESC`) LIFO order; any compensation failure is recorded (`status: failed`, `last_error`), logged to the ledger, and returned cleanly without swallowing errors.
5. **Single Broker Effect Boundary**:
   - Only documented packages (`internal/executor`, `internal/executor/docker`, `internal/recovery`, `internal/egress`, and Phase 0 `spikes/04-docker-worktree`) may import `os/exec` or `net/http`, enforced by an automated `go/ast` module boundary test.

---

### 8. Controlled Egress Proxy (`internal/egress`)

- Daemon-hosted forward HTTP and `CONNECT` proxy reached from run containers ONLY over a per-run `--internal` Docker network when a non-empty domain allowlist exists. When the allowlist is empty (default), containers run with `--network=none` and zero `HTTP(S)_PROXY` env vars.
- Domain allowlist matches exact hosts and `*.suffix` labels (rejecting bare `*`, single-label `*.com`, IP literals, loopback, private RFC1918, link-local, metadata `169.254.169.254`, CGNAT, and non-public IPv6 ranges).
- DNS rebinding defense resolves the target hostname once, verifies every resolved IP is public, and connects directly to that validated public IP without re-resolving. Redirect responses (`3xx` `Location`) re-check destination domains and IPs and block forbidden targets with `403`.
- Every allowed or denied egress request logs a `"egress"` entry to the hash-chained ledger (`domain`, `method`, `bytes`, `decision`).
- `revertly egress allow <domain> --run <id>` persists an explicit allowlist entry and records an `"egress"` decision in the ledger.

---

### 9. Startup Reconciliation & Crash Recovery (`internal/recovery/reconcile.go`)

- Run state `needs_review` added (`begun | executing | awaiting_approval -> needs_review`; human can inspect and `rollback` or `fail`, never silently continue `executing` or auto-commit).
- At daemon startup and via `revertly reconcile --dry-run|--apply [--prune]`:
  - Scans for unfinished ledger intents (`intent` without matching `result` or `recovery`), runs stuck in `executing` or `awaiting_approval`, orphaned containers labelled `revertly.run=<id>`, outbox rows stuck in `executing`, and worktrees without a run record.
  - Unfinished intents receive a hash-chained `"recovery"` entry `"unknown_after_crash"` linked by `intent_seq` and transition active non-terminal runs to `needs_review`.
  - Runs in `executing` at startup always transition to `needs_review` on `--apply`; runs in `awaiting_approval` transition to `needs_review` when crash evidence exists (unfinished intent, stuck/interrupted outbox/compensation state, or active `executing` crash) and are otherwise surfaced in the scan report.
  - Orphan containers labelled `revertly.run=<id>` are stopped and removed on `--apply`.
  - Orphan worktrees without a run record are listed by default and removed only when both `--apply` and `--prune` are set.
  - Outbox rows stuck in `executing` invoke `EffectRunner.Check(key)` to resolve idempotently to `done`, `failed`, or `needs_human`.
  - Daemon startup runs reconcile in `--apply` mode when `dev_mode: true` and runs `--dry-run` with a warning on `stderr` in production configuration (`dev_mode: false` or missing config).

---

## Edge Cases

1. **Illegal state transitions**: Calling `Commit` on `begun` or `executing`, or calling any transition on `committed` / `rolled_back` / `rolled_back_unverified` / `failed`, returns an error and leaves SQLite `runs` and `ledger_entries` untouched.
2. **Process restart**: Closing `store.SQLiteStore` and reopening with a fresh `run.Manager` preserves every `Run`'s state, snapshot ID, hashes, and budget across restarts.
3. **Rollback hash mismatch**: If `StateHash` after restore differs from `pre_run_state_hash`, `Rollback` transitions the run to `rolled_back_unverified` (never `rolled_back`), records the exact path diff in the ledger, prints the mismatch list on CLI, and exits non-zero.
4. **Compensation failure on rollback**: If `Compensator.Compensate` returns an error, rollback fails closed (`failed`), logs the failure, and preserves evidence.
5. **Approval gating in CLI**: `revertly run commit --local-approve` when `dev_mode: false` or when `config.yaml` is absent/invalid MUST fail closed without modifying the run state.
6. **Run ID validation**: Run IDs passed from CLI or API must match safe identifier characters (`[a-zA-Z0-9._-]`) with bounded length and no path traversal characters.
7. **Concurrent access**: `Manager` protects in-process operations with synchronization while SQLite WAL (`MaxOpenConns(1)`) serializes writes cleanly under `-race`.

---

## Non-Goals (Deferred Beyond This Task)

- Concrete remote HTTP API integrations for GitHub/GitLab/Slack (`ForgeProvider` / `MessagingProvider` implementations live behind interfaces until Phase 3/4 network egress wiring).
- Phase 3 approval plane daemon listener, single-use signed approval tokens, digest-bound interactive approval prompts, and Mission Control console UI.
- Git backstops (`internal/backstop`).

---

## Verification & Open Questions

### Acceptance Criteria
- Exhaustive state-transition test matrix covering all 6x6 `(from, to)` state combinations passes under `go test -race`.
- Persistence-across-restart test with SQLite WAL verifies run recovery and full ledger verification (`ledger.Verify`).
- Every state transition produces a valid ledger entry with secret redaction and unbroken hash chain.
- CLI tests verify `begin`, `status`, `rollback`, `commit` denial without approval, `--local-approve` denial when `dev_mode` is false/missing, and loud warning + success when `dev_mode: true` on an `awaiting_approval` run.

### Open Questions
- When CLI `revertly run` runs against a stateful repo later in Phase 2, which workspace provider should be selected when Docker is unavailable locally? (Default fail-closed unless an explicit local non-container dev workspace mode is added later.)
- Should `RunRecord` eventually persist serialized `OutboxItem` and `CompensationStep` queues in dedicated SQLite tables alongside `runs`? (Tracked for the outbox/recovery Phase 2 task.)
