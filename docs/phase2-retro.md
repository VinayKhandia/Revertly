# Phase 2 Retrospective (`docs/phase2-retro.md`)

## 1. Evidence & Verification Summary

- **Run State Machine & Persistence (`internal/run`, `internal/store`, `cmd/revertly/run.go`)**:
  - Verified 8x8 state transition matrix in `TestExhaustiveStateTransitions` (`begun`, `executing`, `awaiting_approval`, `needs_review`, `committed`, `rolled_back`, `rolled_back_unverified`, `failed`) with SQLite WAL persistence across restarts and strict single-transition ledger recording under `go test -race`.
  - Verified `--local-approve` fail-closed gating unless `config.yaml` sets `dev_mode: true` (`TestRunCLICommitApprovalAndDevModeGating`).
- **Verified Rollback & Deterministic Hashing (`internal/recovery`, `docs/architecture/recovery.md`)**:
  - `TestRollbackProperty500Iterations` passed 500 randomized filesystem/git mutation sequences and verified `post_rollback_state_hash == pre_run_state_hash` across tracked, untracked, `.gitignored`, binary, permission, symlink, and empty-directory changes.
  - `TestRollbackNegativeCorruptedBackupDetectedAndLogged` and `TestRunCLIRollbackVerifiedOutputAndCorruptedMismatch` confirmed backup tampering is caught, marked `rolled_back_unverified`, logged with per-path diffs (`DiffManifests`), and exits non-zero.
- **Staged Outbox, Compensations & Execution Broker (`internal/outbox`, `internal/compensation`, `internal/executor`)**:
  - `TestBrokerStagesDeferrableAndReplaysWithFakeForgeAndHostGitPush` and `TestOutboxCrashBetweenExecutingAndDoneDoesNotDuplicate` verified deferrable effects (`open_pr`, `git_push`, `send_message`) remain unstaged externally until `Commit`, replay in FIFO order via `EffectRunner`, resolve stuck `executing` rows via `Check(key)` (`done`/`failed`/`needs_human`), and roll back compensatable effects in LIFO order.
  - `TestImportBoundaryOnlyAllowlistedPackagesUseExecOrHTTP` (`go/parser` AST check) enforces that no production package imports `os/exec` or `net/http` outside the documented allowlist (`internal/executor`, `internal/executor/docker`, `internal/recovery`, `internal/egress`, `spikes/04-docker-worktree`).
- **Controlled Egress Proxy & Docker Arg Hardening (`internal/egress`, `internal/executor/docker`, `docs/architecture/egress.md`)**:
  - `internal/egress` unit suite verified fail-closed empty allowlists (`403`), `exact`/`*.suffix` matching, SSRF private/metadata IP blocking (`169.254.169.254`, RFC1918, loopback, CGNAT, non-public IPv6), single-shot anti-rebinding DNS verification, `3xx` redirect target checks, and hash-chained `"egress"` ledger entries without external network calls.
  - `internal/executor/docker` unit/fake-binary suite verified hardened container flags (`--network=none` by default, `--internal` proxy network + `HTTP(S)_PROXY` only when allowlisted, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--cpus`, `--memory`/`--memory-swap`, `--pids-limit`, output caps, timeout `docker rm -f`), git worktree isolation, and non-git copy fallback.
- **Startup Crash Reconciliation & Real `SIGKILL` Fault Injection (`internal/recovery/reconcile.go`, `cmd/revertly/reconcile.go`)**:
  - `TestDaemonCrashRecoveryKillAtEveryPoint` passed real OS `syscall.SIGKILL` crashes across all four points (`kill_after_intent`, `kill_after_exec`, `kill_mid_commit_done`, `kill_mid_commit_needs_human`, `kill_mid_rollback`), confirming daemon restart reconciliation appends `"unknown_after_crash"`, flags interrupted runs `needs_review`, avoids duplicate FakeForge PR creation via `Check(key)`, and passes `revertly verify`.
  - Verified `--dry-run`, `--apply`, `--prune`, `dev_mode: true` auto-apply startup, and prod config dry-run warning.
- **Phase 2 Acceptance & Build Verification (`test/acceptance/phase2_test.go`, `demo/phase2.sh`)**:
  - All 4 acceptance suites in `test/acceptance/phase2_test.go` passed under `go test -race`: random sequence rollback hash equality, kill-daemon mid-action crash reconciliation, non-allowlisted HTTP proxy block + ledger logging, and staged PR absence before commit.
  - `make lint` (`go vet`, `golangci-lint fmt`, `golangci-lint run`), `make test` (`go test -race -count=1 ./...`), `make build`, and `make build-all` (`darwin/arm64`, `linux/amd64`) passed with `0` lint issues.

---

## 2. Gaps & Unverified Items

- **Live Docker Container Execution Unverified Locally**: Colima / Docker daemon was stopped during verification (`Docker daemon unavailable`), so live container tests (`TestDockerContainerSecurityAndIsolation`, `TestDockerContainerCurlNonAllowlistedFails`, `TestAcceptanceRandomSequenceAndRollbackGivesIdenticalHash/inside_docker_container`, `TestAcceptanceNonAllowlistedNetworkCallFailsAndIsLogged/docker_container_curl_non_allowlisted_fails_and_logs`, `TestDockerWorktreeSnapshotAndRollback`) skipped cleanly via `requireDocker`, and `demo/phase2.sh` has only been syntax-checked (`bash -n`), not executed against a live container runtime.
- **Phase 3 Approval Plane & Daemon API Deferred**: `revertly run commit` currently relies on `--local-approve` gated by `dev_mode: true`; separate approval-plane listeners (`internal/api`), single-use digest-bound approval tokens (`internal/approval`), and interactive previews belong to Phase 3.
- **Daemon Proxy Lifecycle Integration**: `revertly run exec` starts an ephemeral per-command `egress.Proxy` when egress rules exist; long-lived `revertly daemon` management of per-run egress proxy listeners will be integrated with Phase 3 daemon API run orchestration.
- **Remote Providers & Non-Git Fallback**: `ForgeProvider` (`FakeForgeProvider`) and `MessagingProvider` (`LogMessagingProvider`) remain local adapters until real GitHub/Slack providers are implemented; non-git directories (`ModeCopy`) have weaker isolation and higher snapshot disk cost than git worktrees.

---

## 3. Risks & Mitigations

| Risk | Impact | Current Mitigation | Planned Next Step |
|---|---|---|---|
| **Docker `--internal` + `host.docker.internal` variance across Linux Engine vs macOS Desktop/Colima** | Allowlisted container egress or blocked-call proxy tests could fail closed with connection errors on differing host-gateway bridges | Unit-tested `BuildRunArgs` flags and fail-closed `403` proxy behavior; `make test-docker` targets `./internal/executor/docker`, `./spikes/04-docker-worktree`, and `./test/acceptance` | Run `make test-docker` and `./demo/phase2.sh` on both Apple silicon (Colima/Docker Desktop) and Linux CI |
| **Non-persistent provider `Check(key)` across crashes** | `mid_commit` crashes for in-memory providers cannot prove whether a remote call ran and fail closed to `needs_human` | Crash reconciliation marks outbox rows `needs_human` + run `needs_review` instead of double-executing | Require remote Phase 3/4 providers to support server-side idempotency keys or lookup APIs |
| **HTTPS `CONNECT` tunnel opacity & broad domain allowlists** | Proxy cannot inspect paths or redirects inside TLS tunnels, and broad allowlists (e.g. `*.googleapis.com`) permit exfiltration to any endpoint on that domain | Default allowlist is empty (`--network=none`); explicit `CONNECT` port `443` restriction + DNS rebinding checks + byte-count audit logs | Keep run-scoped allowlists minimal and combine with Phase 3/4 path/scope grants |
| **Uncaptured POSIX metadata & `.revertly/recovery.yaml` excludes** | Timestamps, `uid`/`gid`, xattrs, ACLs, and explicitly excluded paths are omitted from `StateHash` and restoration | Documented honestly in `docs/architecture/recovery.md`; `.revertly/**` protected from exclusion and policy tampering | Surface excluded-path coverage warnings in Mission Control previews |
