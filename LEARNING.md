# Learning Log

### T-01: Initialize Go 1.27.4 module and monorepo scaffold

- **What we did**: Created the Revertly directory tree, `doc.go` package stubs, `.gitkeep` placeholders, and `go.mod` targeting Go 1.27.4.
- **Why**: Establishes strict Go package boundaries and verifies Go module path validity before writing code.
- **Core concept**: Go validates module paths against `golang.org/x/mod/module.CheckPath` and rejects `<` or `>`, so `github.com/<org>/revertly` fails `go build` while `github.com/your-org/revertly` passes.
- **Analogy**: Like a postal address format check—brackets are invalid street characters even on a draft envelope.
- **Try it yourself**: Run `go mod init 'github.com/<org>/revertly'` in a temp directory to observe Go's `invalid char '<'` validation error.

### T-02: Author AGENTS.md and Phase 0 Specification

- **What we did**: Wrote `AGENTS.md` verbatim with Revertly's core invariants and authored `docs/specs/phase-0.md` defining frozen Phase 1 contracts, four validation spikes, and the walking skeleton.
- **Why**: Spec-first development forces contract clarity (Unix socket IPC, `EffectiveClass()`, fail-closed policy, SQLite WAL ledger) before writing runtime code.
- **Core concept**: A walking skeleton validates end-to-end trust boundaries early with minimal scope before building full features.
- **Analogy**: Building a single load-bearing bridge span and walking across it before erecting all decorative arches.
- **Try it yourself**: Review `docs/specs/phase-0.md` Section 2.1 and trace what happens if the daemon Unix socket is missing (`deny`, fail closed).

### T-03: Write Acceptance Tests First for `revertly version`

- **What we did**: Wrote table-driven tests in `cmd/revertly/main_test.go` and confirmed compilation failed before implementation.
- **Why**: Tests-first locks the CLI contract (`version` subcommand only, arg rejection, injected metadata) before writing code.
- **Core concept**: Dependency injection of `buildInfo` into `newRootCmd` keeps CLI tests parallel-safe (`t.Parallel()`) and avoids mutating globals.
- **Analogy**: Blueprinting exact door frame measurements and testing the template before cutting timber.
- **Try it yourself**: Inspect `TestVersionCommand` in `cmd/revertly/main_test.go` and add a new table case to check custom build dates.

### T-04: Implement Cobra CLI `version` Subcommand

- **What we did**: Added `github.com/spf13/cobra@v1.10.2` and implemented `cmd/revertly/main.go` with only the `version` subcommand.
- **Why**: Establishes the CLI entrypoint with link-time version injection (`-ldflags`) and fail-closed rejection of unknown commands or stray args.
- **Core concept**: `CompletionOptions.DisableDefaultCmd = true` prevents Cobra from auto-registering extra subcommands until intentionally enabled.
- **Analogy**: Locking unused doors in a lobby so only the reception desk (`version`) is open on day one.
- **Try it yourself**: Run `go run ./cmd/revertly version` and `go run ./cmd/revertly foo` to compare exit codes.

### T-04: Verify Cross-Compilation, Linting, and CI Scaffold

- **What we did**: Configured `golangci-lint` v2, Makefile targets (`lint`, `test`, `fuzz-smoke`, `build`, `build-all`, `test-docker`), Apache-2.0 `LICENSE`, docs, and GitHub Actions CI.
- **Why**: Automating race tests, linting, 10s-per-target fuzz smoke checks, and static cross-builds catches regressions on every commit.
- **Core concept**: Setting `CGO_ENABLED=0` produces statically linked binaries for `linux/amd64` directly from `darwin/arm64` without a C cross-compiler.
- **Analogy**: Shipping a self-contained toolbox instead of requiring every job site to supply matching wrenches.
- **Try it yourself**: Run `make build-all && file bin/revertly-*` to inspect the Mach-O ARM64 and ELF x86-64 binaries.

### T-07: Draft 2020-12 JSON Schemas and `internal/schemas` Validator

- **What we did**: Authored 7 Draft 2020-12 schemas plus the `bench-scenario` placeholder in `schemas/`, embedded synced copies in `internal/schemas`, and implemented `Validate(kind, doc)` with `santhosh-tekuri/jsonschema/v6`.
- **Why**: Strict `additionalProperties: false` and `AssertFormat()` enforce contract boundaries at ingestion time and fail closed on unknown fields or placeholder schemas.
- **Core concept**: Go's `//go:embed` cannot traverse `../` parent paths, so parity testing enforces byte-for-byte equivalence between `schemas/` and `internal/schemas/embedded/`.
- **Analogy**: Sealing laminated copies of the master blueprints inside the engine room while auditing them against the vault copies.
- **Try it yourself**: Add a stray key to any fixture under `testdata/schemas/*/valid/` and run `go test -race ./internal/schemas`.

### T-09 & T-10: Threat Model & Unverified Name-Check Docs

- **What we did**: Authored `docs/threat-model.md` (STRIDE table, self-targeting threats, multi-agent threats, trust boundaries, honest residual risks) and `docs/name-check.md` (registry/domain/trademark checklist with blank `Result` cells).
- **Why**: Mapping trust boundaries and multi-agent confused-deputy risks before runtime code ensures invariants, provenance tainting, and separate approval credentials remain explicit across Phases 0–8.
- **Core concept**: Provenance taint propagation prevents untrusted external text read by one agent from silently gaining user-instruction trust in downstream agents.
- **Analogy**: Quarantine stamps on incoming mail that follow every copy through an office—even if a manager forwards it.
- **Try it yourself**: Trace `T-04` and `Cross-agent prompt injection propagation` in `docs/threat-model.md` to see how provenance and approval digests interact.

### T-11 & T-12: Claude Code `PreToolUse` Hook Spike (`stubhook`)

- **What we did**: Researched `https://code.claude.com/docs/en/hooks.md`, wrote tests first in `spikes/01-claude-hook/main_test.go`, and built `stubhook`, `settings.snippet.json`, `TEST_PLAN.txt`, and `RESULT.md`.
- **Why**: Claude Code hooks fail open on non-exit-2 crashes unless `"onFailure": "block"` (`>= v2.1.295`) is configured and stdin errors fail closed inside the binary.
- **Core concept**: `PreToolUse` reads stdin JSON and signals structured `allow`/`deny`/`ask`/`defer` decisions via `hookSpecificOutput.permissionDecision` on exit `0`.
- **Analogy**: A security gate guard returning a signed slip (`allow`/`deny` JSON) instead of merely slamming the gate (`exit 2`).
- **Try it yourself**: Pipe `{"tool_name":"Bash","tool_input":{"command":"git push --force"}}` into `bin/stubhook --log /tmp/test.log`.

### T-13 & T-14: Antigravity Stdio MCP Server Spike (`stubmcp`)

- **What we did**: Added `github.com/modelcontextprotocol/go-sdk@v1.8.0`, built `stubmcp` (`echo` and `fake_delete`), verified OS-pipe stdio round-trips via `mcp.CommandTransport`, and documented Antigravity's `mcp_config.json` & `hooks.json` specs.
- **Why**: MCP stdio servers must reserve `stdout` strictly for JSON-RPC frames while logging `tools/call` telemetry safely to a separate file.
- **Core concept**: `AddReceivingMiddleware` intercepts every `tools/call` centrally before tool handlers run, enabling fail-closed audit logging.
- **Analogy**: Recording every phone call at the switchboard before transferring to an extension.
- **Try it yourself**: Run `go build -o bin/stubmcp ./spikes/02-mcp-antigravity` and add `mcp_config.snippet.json` to `.agents/mcp_config.json`.

### T-15 & T-16: Shell AST Parsing + `cel-go` Policy Rule (`spikes/03-parse-cel/`)

- **What we did**: Parsed POSIX/Bash commands via `mvdan.cc/sh/v3@v3.14.1`, recursively unwrapped `bash -c`, `sh -c`, `sudo`, `env`, `xargs`, `find -exec`, `nohup`, `time`, and subshells, and evaluated a `cel-go@v0.30.0` force-push rule across 54 test cases plus `FuzzEvaluate`.
- **Why**: Naive string matching misses wrapped `git push -f` while false-positiving on `echo "git push --force"` or `git checkout -f push`.
- **Core concept**: Extracting `subcmd` after global flags and `flags` before `--` separates flag semantics from arbitrary arguments inside CEL.
- **Analogy**: X-raying nested Russian dolls and reading each doll's actual command badge rather than checking paint on the outer shell.
- **Try it yourself**: Run `make fuzz-smoke` to watch `FuzzEvaluate` mutate shell inputs for 10 seconds without panicking.

### T-17 to T-20: Spike 04, Walking Skeleton, and Phase 0 Retro

- **What we did**: Implemented `spikes/04-docker-worktree` (state hash + `git worktree` rollback + Docker skip), promoted `cmdparse`/`policy` + `modernc.org/sqlite` WAL `ledger` + `0600` UDS `hook` + `revertly daemon`/`hook claude-code`, verified `demo/phase0.sh`, and wrote `docs/phase0-retro.md`.
- **Why**: Proves the full Phase 0 vertical slice end-to-end with fail-closed daemon-down handling and hash-chained SQLite persistence.
- **Core concept**: macOS `sockaddr_un` caps Unix socket paths at 104 bytes, so test sockets must use short paths rather than long `t.TempDir()` names.
- **Analogy**: A tamper-evident cash register tape (`prev_hash` -> `entry_hash`) wired directly to the store's front door lock.
- **Try it yourself**: Run `./demo/phase0.sh` to watch the daemon, 3 hook payloads, and hash-chained SQLite rows execute live.
