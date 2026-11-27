# Phase 0 Retrospective (`docs/phase0-retro.md`)

## 1. Spike-by-Spike Outcomes

| Component | Status | What Worked | What Remains Unverified / Caveats |
|---|---|---|---|
| **Repo Scaffold & Schemas** | **Worked** | Go `1.27.4` module, Cobra CLI, Makefile (`lint`, `test`, `fuzz-smoke`, `build-all`), CI YAML, Draft 2020-12 schemas (`internal/schemas` with `56` fixture tests), threat model, name-check sheet. | `github.com/your-org/revertly` placeholder still needs org replacement; `bench-scenario` schema is an empty placeholder; `Phase 0` open questions in `docs/specs/phase-0.md` await sign-off. |
| **Spike 01: Claude Code Hook** | **Worked (unit/stdio); manual pending** | Verified live official docs (`code.claude.com/docs/en/hooks.md`), built `stubhook`, unit-tested `PreToolUse` `hookSpecificOutput` JSON and `(time, tool, decision)` logging, and identified `"onFailure": "block"` (`>= v2.1.295`) for fail-closed behavior. | Live Claude Code CLI execution using `TEST_PLAN.txt` and real hook latency inside `claude --debug hooks` remain unverified until manually run. |
| **Spike 02: MCP in Antigravity** | **Worked (stdio); manual pending** | Selected official `github.com/modelcontextprotocol/go-sdk` `v1.8.0`, built `stubmcp` (`echo`, `fake_delete`), verified OS-pipe stdio round-trips via `mcp.CommandTransport`, and documented Antigravity `mcp_config.json` & `hooks.json`. | Live Antigravity App/IDE/CLI registration, lazy/eager tool loading, and whether Antigravity's `PreToolUse` hook fires for MCP tools remain unverified until manual test. |
| **Spike 03: Shell Parse + CEL** | **Worked** | `mvdan.cc/sh/v3` `v3.14.1` + `cel-go` `v0.30.0` passed all 54 table cases (wrappers, pipelines, subshells, short flags, safe commands, `Unknown` fail-closed) and 466,244 fuzz executions (`FuzzEvaluate`). | Static analysis cannot resolve dynamic vars (`$FLAG`), scripts, git aliases, or arbitrary interpreters (`python -c`). Sandbox remains the real wall. |
| **Spike 04: Docker + Worktree** | **Worked with caveat** | Deterministic SHA-256 state hash (`permissions`, `symlinks`, `empty dirs`, `100 MB` file in `0.39s`) and `git worktree` rollback (`0.12s`) passed cleanly. | Local Docker/Colima daemon was stopped (`TestDockerWorktreeSnapshotAndRollback` skipped cleanly); container startup/bind-mount timing on Apple silicon not yet measured. |
| **Walking Skeleton** | **Worked** | `revertly daemon` (`0600` UDS) -> `internal/policy` (`cmdparse` + `cel-go`) -> `internal/ledger` (`modernc.org/sqlite` WAL hash chain) -> `revertly hook claude-code` (fail-closed on daemon-down) + `demo/phase0.sh`. | Uses hard-coded force-push policy and single-phase `ledger_entries` table; two-phase write-ahead `intent`/`result`, YAML policy loader, and ed25519 checkpoints belong to Phases 1–4. |

## 2. Go Review Burden Assessment
- **Security-critical surface (`cmdparse`, `policy`, `ledger`, `hook`)**: Moderate and manageable, provided changes stay small and table-tested per `AGENTS.md` Rule 6.
  - `internal/cmdparse`: Highest subtlety (~400 lines). Unwrapping wrapper flags (`sudo`, `env`, `xargs`, `find -exec`) and handling `CmdSubst`/`ProcSubst`/`ParamExp` requires careful human review and continuous fuzzing (`make fuzz-smoke`).
  - `internal/policy`: Low-to-moderate burden (~100 lines currently); will grow in Phase 1 when layered YAML (`org > repo > grant`) + `EffectiveClass()` + invariants are added.
  - `internal/ledger`: Low burden (~170 lines); `modernc.org/sqlite` keeps `CGO_ENABLED=0` cross-compilation working, though `modernc.org/sqlite` pulls in 8 transitive runtime modules.
  - `internal/hook`: Low burden (~160 lines); simple newline-delimited JSON over `0600` UDS with `io.LimitReader` and fail-closed defaults.
- **Linter & race discipline**: `golangci-lint` v2 (`gosec`, `gocritic`, `revive`, `errcheck`) + `go test -race` caught real issues early (`os.OpenRoot` vs `os.ReadFile`, slice aliasing in `append`), keeping review overhead predictable.

## 3. Recommendation to Continue
**Recommendation: Proceed to Phase 1**, after completing three quick manual prerequisites:
1. Run `spikes/01-claude-hook/TEST_PLAN.txt` and `spikes/02-mcp-antigravity/TEST_PLAN.txt` once locally to confirm live Claude Code `"onFailure": "block"` and Antigravity MCP/hook behavior.
2. Start Colima / Docker Desktop (`colima start`) and run `go test -v ./spikes/04-docker-worktree/...` to record real container bind-mount timings on Apple silicon.
3. Resolve the open schema naming questions in `docs/specs/phase-0.md` Section 7 before freezing `internal/action`, `internal/contracts`, and `internal/policy` in `docs/specs/phase-1.md`.
