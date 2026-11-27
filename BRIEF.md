# BRIEF: Revertly Phase 0 Monorepo Scaffold

Mode: build | Type: Go + Python + TypeScript monorepo scaffold & CLI stub

## 1. Goal and Success
Bootstrap the open-source `revertly` monorepo inside `scratch/revertly/` with the full Phase 0–N directory layout, Go 1.27.4 module, Cobra CLI (`version` subcommand only), Makefile automation, GitHub Actions CI, Apache-2.0 license, project brief (`AGENTS.md`), and Phase 0 specification (`docs/specs/phase-0.md`).
Success criteria:
- Every requested directory exists and contains `doc.go` (Go packages) or `.gitkeep` (non-Go dirs without files).
- `AGENTS.md` matches the authoritative project brief verbatim.
- `docs/specs/phase-0.md` specifies goal, frozen contract targets, the four spikes, the walking skeleton, edge cases, and non-goals.
- `revertly version` tests are written first, pass under `go test -race`, and `make lint test build-all` succeeds.
- `.github/workflows/ci.yml` passes YAML syntax validation and covers `golangci-lint`, `go test -race`, `fuzz-smoke`, and build matrix.

## 2. Scope
- Must: exact directory tree, valid Go 1.27.4 `go.mod`, `cmd/revertly` Cobra `version` command, Makefile (`lint`, `test`, `fuzz-smoke`, `build`, `build-all`, `test-docker`), CI workflow, `LICENSE`, `README.md`, `CONTRIBUTING.md`, `.gitignore`, `.editorconfig`, `docs/dependencies.md`, `AGENTS.md`, `docs/specs/phase-0.md`.
- Should: `.golangci.yml` (v2) aligned with security-critical code standards.
- Will not: implement daemon, policy engine, SQLite ledger, MCP gateway, hooks, Python SDK/crew, or React console (deferred to Phase 0 spikes and subsequent phases).

## 3. Users and Flows
- Coding agents & contributors: read `AGENTS.md` and `docs/specs/phase-0.md` before building any spike or kernel package; run `make lint test build-all` to verify baseline health.
- Operator / developer: builds `revertly` and invokes `revertly version` to verify binary metadata; unknown subcommands exit non-zero (fail closed).

## 4. Architecture & Assumptions
- Module path assumption: Go rejects angle brackets in module paths (`go: malformed module path "github.com/<org>/revertly": invalid char '<'`). Using `github.com/your-org/revertly` as the valid Go literal placeholder for the user to replace.
- Go version: verified latest stable Go release is `1.27.4` (local binary `1.27.2` with `GOTOOLCHAIN=auto` downloads and runs `1.27.4`).
- Linter: `golangci-lint` v2.15.0; `make lint` uses installed `golangci-lint` or falls back to `go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0`.
- Environment/Docker assumption: Docker daemon is not running locally; `make test-docker` skips cleanly when Docker is unavailable.

## 5. Data, API, Auth, Security
- No persistent storage, network listeners, or credentials in Phase 0 scaffold.
- Binary embeds only build metadata (`version`, `commit`, `date`) via `-ldflags`; never reads or logs secrets.

## 6. Quality Plan
- Tests first: write `cmd/revertly/main_test.go` before `cmd/revertly/main.go`.
- Run `make lint`, `make test` (`-race`), `make fuzz-smoke`, `make build`, `make build-all` (`darwin/arm64`, `linux/amd64`), `make test-docker`, and Ruby YAML parser check on `.github/workflows/ci.yml`.

## 7. Delivery & Working Agreement
- Build vertical slices end to end, then widen.
- Run the code: build, invoke tests, validate CI YAML. Never report done on code that was not executed.
- Write tests before implementation.
- Read documentation and source instead of guessing an API.
- If the same error blocks twice, change approach and say why.
- Handle failure states everywhere.
- State what was not verified.

## 8. Risks & Open Questions
- Risk: `github.com/your-org/revertly` placeholder differs literally from `<org>` because `<` is illegal in Go module paths; documented in `go.mod`, `README.md`, and final summary.
- Risk: `fuzz-smoke` must handle zero fuzz targets gracefully in Phase 0 without failing while still running 10s per target once fuzz tests exist.

## 9. Teaching Hooks
- Why Go rejects `<org>` in `go.mod` (`golang.org/x/mod/module` path escaping/security rules).
- How `GOTOOLCHAIN=auto` ensures deterministic Go compiler versions across developer machines.
- Why `CGO_ENABLED=0` simplifies cross-compilation (`darwin/arm64` -> `linux/amd64`) and aligns with pure-Go SQLite.
- Why `fuzz-smoke` must iterate per target for `go test -fuzz`.

---

## Phase 0 Schema Contract Addition
- JSON Schema Draft 2020-12 files in `schemas/*.schema.json` (`additionalProperties: false`) embedded in `internal/schemas` (`go:embed`) with `Validate(kind string, doc []byte) error` backed by `github.com/santhosh-tekuri/jsonschema/v6`.
- At least 3 valid and 5 invalid fixtures per defined schema in `testdata/schemas/<kind>/{valid,invalid}/` covering missing field, bad enum, unknown field, wrong type, and bad nesting.

---

## Phase 0 Threat Model & Name-Check Addition
- `docs/threat-model.md`: assets, trust boundaries (agent plane, daemon, approval plane), attacker types, STRIDE threat table with phase/accepted labels, non-goals, self-targeting threats, multi-agent threats, and honest residual risks.
- `docs/name-check.md`: unverified availability checklist for "Revertly" across GitHub, PyPI, npm, Homebrew, domains, and trademark databases with empty result cells.

---

## Phase 0 Spike 01: Claude Code `PreToolUse` Hook (`spikes/01-claude-hook/`)
- Throwaway spike proving Claude Code `PreToolUse` invokes a Go binary (`stubhook`), passes stdin JSON, honors `hookSpecificOutput.permissionDecision` (`allow`/`deny`), and logs `(time, tool, decision)` to a file.
- Verified current official contract at `https://code.claude.com/docs/en/hooks` (`hooks.md`), including `"onFailure": "block"` for fail-closed handling when a hook crashes or is missing.

---

## Phase 0 Spike 02: Antigravity MCP Server (`spikes/02-mcp-antigravity/`)
- Throwaway spike proving an official Go MCP SDK (`github.com/modelcontextprotocol/go-sdk` `v1.8.0`) stdio server (`stubmcp`) exposes `echo` and `fake_delete`, logs every `tools/call`, round-trips over stdio client tests, and documents exact Antigravity `mcp_config.json` configuration (`~/.gemini/config/mcp_config.json` / `.agents/mcp_config.json`).

---

## Phase 0 Spike 03: Shell AST Parse + CEL Rule (`spikes/03-parse-cel/`)
- Throwaway spike proving `mvdan.cc/sh/v3` (`v3.14.1`) AST decomposition + recursive wrapper unwrapping + `github.com/google/cel-go` (`v0.30.0`) policy rule blocks `git push` force variants (`--force`, `-f`, `--force-with-lease`) even when wrapped (`bash -c`, `sh -c`, `sudo`, `env`, `xargs`, `find -exec`, `nohup`, `time`, pipelines, subshells, command substitution) and marks dynamic/unparseable/base64-exec constructs `Unknown`, tested across 40+ table cases plus fuzzing.

---

## Phase 0 Spike 04 & Walking Skeleton
- `spikes/04-docker-worktree/`: `docker` CLI + `git worktree` snapshot/rollback + deterministic state hash (permissions, symlinks, empty dirs, 100MB streaming hash).
- Walking skeleton: `revertly daemon` (UDS `0600`) + `revertly hook claude-code` (fail-closed) + `internal/policy` (hard-coded force-push rule) + `internal/ledger` (pure-Go `modernc.org/sqlite` WAL hash-chained table) + `demo/phase0.sh` + `docs/phase0-retro.md`.
