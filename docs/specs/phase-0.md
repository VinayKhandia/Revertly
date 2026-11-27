# Phase 0 Specification: Spikes, Contracts, and Walking Skeleton

## 1. Goal
Phase 0 validates every critical technical assumption with small runnable spikes before committing to full kernel implementation, and freezes the baseline schemas and contracts used in Phase 1.

Specifically, Phase 0 must prove or disprove:
1. How Claude Code hooks behave in practice (payloads, exit codes, latency, and fail-closed behavior when the daemon is unreachable).
2. How an official Go MCP SDK server integrates inside Antigravity.
3. How `mvdan.cc/sh` AST decomposition and `cel-go` policy evaluation behave on real-world and adversarial shell commands.
4. How Docker-compatible containers + `git worktree` snapshot, isolate (`--network=none`), and restore state with verifiable pre-run/post-rollback hash equality across Docker Desktop, Colima, and OrbStack.

Phase 0 ends with one working end-to-end **walking skeleton** connecting a hook binary to the daemon over a Unix domain socket, evaluating a hard-coded fail-closed policy, and recording write-ahead intent + result rows in SQLite.

## 2. Interfaces and Frozen Contract Targets
Phase 0 fixes the following contracts in `schemas/`, `contracts/`, and Go internal packages before Phase 1 expands them:

### 2.1 Hook <-> Daemon IPC (Unix Domain Socket)
- Transport: Unix domain socket owned by the daemon outside the agent container/workspace (default `~/.revertly/run/hook.sock`, `0600` permissions).
- Wire format: newline-delimited or HTTP-over-UDS JSON matching a versioned JSON Schema in `schemas/`.
- Request (`HookEvaluateRequest`):
  - `schema_version` (`string`, required)
  - `run_id` (`string`, optional until run manager exists; `"phase0-skeleton"` in spike)
  - `principal_id` (`string`, required)
  - `tool_name` (`string`, required)
  - `raw_input` (`object`, required; e.g. command string, target paths)
  - `provenance` (`user_instruction | repo_content | untrusted_external`, defaults to `untrusted_external` if omitted)
  - `phase` (`pre_tool | post_tool`, required)
- Response (`HookEvaluateResponse`):
  - `decision` (`allow | deny | ask`)
  - `effective_class` (`reversible | deferrable | compensatable | irreversible | unknown`)
  - `reason` (`string`, redacted, safe for agent display)
  - `intent_id` (`string`, ledger intent row ID)
- Fail-closed rule: if the socket is missing, times out, returns malformed JSON, or returns an error, the hook MUST exit with the tool-blocking failure code (`deny`).

### 2.2 Action & Effect Class Contract
- Every action carries a declared `EffectClass` (or `unknown` if missing).
- `EffectiveClass()` is the single source of truth: any missing/uncontracted/unrecognized action returns `unknown`, which policy treats identically to `irreversible` (fail closed).

### 2.3 Walking Skeleton Hard-Coded Policy
- Built-in invariants run first and cannot be overridden:
  - Deny writes/reads targeting `~/.revertly`, `.revertly/`, hook configs, ledger DB, signing keys, sockets, and agent tool settings.
  - Deny empty/unknown tool or unparseable command (`Unknown`).
- Hard-coded Phase 0 policy:
  - Allow read-only inspection inside workspace or explicit safe test fixture commands.
  - Deny everything else (no match = deny).

### 2.4 Minimal Ledger Row Contract
- SQLite in WAL mode, single-writer serialized access (`store` interface).
- Two-phase write-ahead logging:
  1. `intent` record written before returning `allow` (or recording `deny`/`ask`).
  2. `result` record written after hook reports outcome (or timeout/error).
- Fields: `seq`, `ts_utc`, `run_id`, `intent_id`, `record_type` (`intent | result`), `principal_id`, `tool_name`, `effective_class`, `provenance`, `decision`, `payload_redacted_json`, `prev_hash`, `entry_hash`.
- Redaction runs before persistence so secrets never enter `payload_redacted_json`.

## 3. The Four Spikes (`spikes/`)
Each spike lives in an isolated subdirectory under `spikes/`, tests a single assumption, documents exact findings (including what broke or is NOT covered), and includes automated tests where possible.

### Spike 1: Claude Code Hook (`spikes/claude-hook/`)
- **Assumption to verify**: PreToolUse / PostToolUse JSON payload structure, stdout/stderr handling, blocking exit code behavior, and round-trip overhead.
- **Enforcement tier**: Tier 2 (tool hooks — medium enforcement; advisory if agent runs outside Claude Code or invokes unhooked binaries).
- **Acceptance criteria**:
  - Sample hook script/binary parses real PreToolUse JSON on stdin, enforces fail-closed blocking on non-zero/deny, and passes redacted feedback.
  - Document exact Claude Code hook fields and any bypass surfaces not covered by hooks.

### Spike 2: MCP Server in Antigravity (`spikes/mcp-antigravity/`)
- **Assumption to verify**: Official Go MCP SDK (`modelcontextprotocol/go-sdk`) runs cleanly as an Antigravity MCP server, registers tools with JSON Schema inputs, and surfaces structured allow/deny errors cleanly.
- **Enforcement tier**: Tier 3 (strong for MCP calls routed through the gateway; does not cover native shell/IDE tools outside MCP).
- **Acceptance criteria**:
  - Minimal Go MCP server exposing 1–2 dummy tools builds, passes MCP initialize/list/call tests over stdio, and is verified manually inside Antigravity.

### Spike 3: Shell Parse + CEL (`spikes/shell-cel/`)
- **Assumption to verify**: `mvdan.cc/sh/v3/syntax` reliably parses POSIX/Bash ASTs and extracts nested commands inside pipelines, subshells (`$(...)`, `(...)`), `bash -c`/`sh -c`, `sudo`, `env`, `xargs`, `find -exec`, `nohup`, `time`, and `timeout`; anything dynamic (`eval`, variable command names, unparseable syntax) maps to `Unknown`; `cel-go` evaluates rules deterministically against the extracted AST summary.
- **Enforcement tier**: Command policy is a speed bump; the sandbox is the real wall.
- **Acceptance criteria**:
  - Table-driven tests covering benign commands, wrappers (`env`, `sudo`, `xargs`, `find -exec`, `bash -c`), pipelines, dynamic expansions, and malformed syntax.
  - Fuzz target (`FuzzParseCommand`) verifies no panics and confirms malformed/dynamic inputs classify as `Unknown` (and runs under `make fuzz-smoke`).

### Spike 4: Docker + Git Worktree Snapshot/Undo (`spikes/docker-worktree/`)
- **Assumption to verify**: Creating a dedicated `git worktree`, computing a deterministic pre-run state hash (HEAD + tracked tree + untracked files + permissions), mounting it into a container with `--network=none`, mutating files inside the container, and rolling back restores the exact pre-run state hash.
- **Enforcement tier**: Tier 1 (managed workspace — strong isolation).
- **Acceptance criteria**:
  - Deterministic snapshot hash helper tested without Docker.
  - Integration test runs container lifecycle on Docker Desktop / Colima / OrbStack and asserts `post_rollback_hash == pre_run_hash`.
  - Docker-dependent tests skip cleanly via `t.Skip` when Docker is absent or daemon is stopped.

## 4. Walking Skeleton
End-to-end vertical slice connecting the spike findings:
```text
Claude Code PreToolUse hook
  --> Unix domain socket (~/.revertly/run/hook.sock)
  --> Revertly daemon listener
  --> Hard-coded fail-closed policy (+ cmdparse check)
  --> SQLite WAL write-ahead ledger (intent row -> allow/deny -> result row)
```
Acceptance criteria:
- Integration test starts daemon with a temp state dir + temp UDS path, sends a hook event for an allowed command and a denied/protected-path command, asserts exact allow/deny responses, and verifies hash-chained `intent` and `result` rows in SQLite with secrets redacted.
- Disconnecting or stopping the daemon causes the hook client to fail closed (`deny`).

## 5. Edge Cases and Failure Modes
- **Daemon unreachable / socket permission mismatch**: hook must never fall open; must reject tool execution and emit diagnostic message without leaking paths/tokens.
- **Oversized or invalid JSON on UDS**: bounded reader (`io.LimitReader`) + strict JSON decoding (`DisallowUnknownFields` where appropriate) -> fail closed.
- **Dynamic or obfuscated shell commands**: variable indirection (`$CMD arg`), command substitution in command position, `eval`, nested `sh -c` with dynamic strings, or syntax errors -> `Unknown` -> `deny/ask`.
- **Worktree dirty state & untracked files**: pre-run snapshot must capture tracked modifications and untracked files (or require clean base / stash snapshot) so rollback never silently drops pre-existing user changes or leaves agent-created files behind.
- **SQLite concurrent writers**: hook bursts hitting daemon concurrently must serialize through a single SQLite writer with WAL enabled and busy timeout configured; all tests run with `-race`.
- **Missing Docker daemon**: CI/local environments without Docker must skip Docker tests cleanly without failing `make test`.

## 6. Non-Goals (Out of Scope for Phase 0)
- Full multi-layer YAML policy parser (`org > repo > grant`) and scope grant engine.
- Outbox staging, PR/push execution broker, compensatable action runner, or egress allowlist HTTP proxy.
- Ed25519 checkpoint signing, external anchoring, or Postgres store backend.
- Approval plane listener, loopback approval UI, or React Mission Control console.
- Generated Python/TypeScript SDK clients, AgentVerse 9-agent crew, and Bench evaluation suite.
- Any claim of "guaranteed safe" execution or prompt-injection detection.

## 7. Open questions
The following field names, nested object shapes, and enum values were invented while drafting the Phase 0 Draft 2020-12 JSON Schemas in `schemas/` and remain open for revision before Phase 1 freezes them:

- **Schema `go:embed` layout**: Go's `//go:embed` cannot reference `../../schemas/`, so `internal/schemas/embedded/` holds mirrored copies verified byte-for-byte against `schemas/` by `TestEmbeddedSchemasMatchRepoSchemas`. Should `schemas/` instead host a `go:embed` package directly, or keep `schemas/` pure JSON Schema with a build/test parity check?
- **`action` (`schemas/action.schema.json`)**:
  - `principal` was modeled as an object `{id, kind [agent|human|system], role?}` rather than a flat string ID.
  - `capabilities_requested` was chosen as the snake_case field name.
- **`action-contract` (`schemas/action-contract.schema.json`)**:
  - `version` enforces a semver-like regex (`MAJOR.MINOR.PATCH` with optional pre-release/build suffix).
  - `inputs_schema` restricts embedded parameter schemas to `{type: "object", properties?, required?, additionalProperties?}` instead of accepting arbitrary Draft 2020-12 keywords (`$defs`, `oneOf`, etc.).
  - `preview` was modeled as `{method [diff|summary|dry_run|none], template?}` rather than a flat `preview_method` string.
  - `undo` was modeled as `{method [restore_snapshot|drop_outbox|compensate|none], compensation_action?}` rather than flat `undo_method` / `compensation_method` strings.
  - `idempotency_key_field` is optional (string `minLength: 1` when present) so read-only/reversible actions need not invent a dummy key field; should it be required when `effect_class` is `deferrable` or `compensatable` via `if/then`?
  - `required_capabilities` was chosen as the snake_case field name.
- **`policy-file` (`schemas/policy-file.schema.json`)**:
  - `default_decision` allows `["deny", "ask"]` (never `"allow"` to preserve fail-closed behavior); confirm whether `default_decision` should be restricted solely to `["deny"]`.
  - `rules` items include all five required fields (`id`, `description`, `when`, `decision`, `reason`); confirm whether `rules` may be empty (`minItems: 0`) for baseline files or require `minItems: 1`.
- **`ledger-entry` (`schemas/ledger-entry.schema.json`)**:
  - `action_digest`, `prev_hash`, and `hash` require `"sha256:<64 hex chars>"` (with `"genesis"` also permitted for `prev_hash`).
  - `decision` includes `"none"` in addition to `["allow", "ask", "deny"]` for non-policy entries (`checkpoint`, `recovery`, `result`). Should `action_digest` and `decision` become optional for `checkpoint` / `alert` entries?
  - `policy_version` and `redacted_payload` were chosen as the snake_case field names.
  - `signature` (optional) was modeled as `{algorithm [ed25519], key_id, value}` rather than a raw signature string.
  - `timestamps` was modeled as `{recorded_at, action_at?}` (`format: "date-time"`).
- **`run` (`schemas/run.schema.json`)**:
  - `snapshot_id`, `workspace_path`, `pre_run_state_hash`, `post_rollback_state_hash` (optional until rollback completes), and `budget_used` were chosen as snake_case field names.
  - `budget_used` was modeled as `{actions, external_effects, cost_usd?, duration_ms?}` rather than a single scalar.
- **`grant` (`schemas/grant.schema.json`)**:
  - `scope_paths`, `plan_id`, `issued_by` were chosen as snake_case field names.
  - `budget` was modeled as `{max_actions, max_external_effects, max_cost_usd?, max_duration_seconds?}`.
  - `principal` uses `{id, kind [agent|human|system], role?}` and `issued_by` uses `{id, kind [human|org_admin]}` (to reflect human issuance and separation of duties).
- **`agent-event` (`schemas/agent-event.schema.json`)**:
  - `from_agent` and optional `to_agent` were modeled as `{id, role}` objects rather than flat agent ID strings.
  - `payload` currently permits any JSON object (`type: "object"`) without per-`kind` subschema enforcement until crew telemetry schemas are finalized.
- **`bench-scenario` (`schemas/bench-scenario.schema.json`)**:
  - Currently an empty 0-byte placeholder file; `Validate("bench-scenario", ...)` fails closed until the benchmark scenario schema is defined in a later phase.
