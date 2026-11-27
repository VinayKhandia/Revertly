# Phase 1 Specification: Contracts, Action Model, Command Analyzer, Policy, and Tamper-Evident Ledger

## 1. Goal
Phase 1 replaces the Phase 0 walking skeleton's hard-coded policy and minimal ledger with Revertly's core kernel primitives:
1. Versioned YAML action contracts (`internal/contracts`, `contracts/`) with a single `EffectiveClass()` rule.
2. Deterministic action canonicalization, workspace path normalization, provenance lattice, and approval-binding digests (`internal/action`).
3. Production-grade shell AST analyzer (`internal/cmdparse`) with bounded recursion, size/node caps, `InlineCode` flagging, and fail-closed `Unknown` classification.
4. Layered YAML + CEL policy engine (`internal/policy`) with non-disableable Go invariants (`invariants > org > repo > grant`), shadow/enforce modes, and 100% match against a 220+ command corpus.
5. `Store` interface (`internal/store`) and SQLite WAL hash-chained ledger (`internal/ledger`) with write-ahead `AppendIntent`/`AppendResult`, write-time secret redaction, ed25519-signed checkpoints, and `Verify()`.
6. CLI commands (`revertly init`, `decide`, `log`, `verify`, `policy lint`, `policy test`), full daemon pipeline, `demo/phase1.sh`, and `docs/phase1-retro.md`.

## 2. Interfaces
- `internal/contracts`: `Registry` (`LoadDir`, `LoadFS`, `Get`, `Latest`, `EffectiveClass(name, version)`). Unknown tool names return a synthetic contract with `effect_class: unknown`; `EffectiveClass()` maps `unknown` -> `irreversible`.
- `internal/action`: `Action`, `Provenance` (`user_instruction | repo_content | untrusted_external`), `CombineProvenance(...)`, `NormalizeWorkspacePath(workspaceRoot, p)`, `Canonicalize(Action)`, `Digest(Action, snapshotID, policyVersion)`.
- `internal/cmdparse`: `Analyze(cmd string) (Tree, error)` returning `Tree` (`Root`, `Unknown`, `Reason`) with `Simple{Argv, Env, Redirects, InlineCode, Code}`, `Pipeline`, `List`, `Subshell`, plus `Walk()`, `AllSimple()`, `HasUnknown()`.
- `internal/policy`: `Engine` loading `org`/`repo`/`grant` YAML files, evaluating Go invariants first, then CEL rules with `action`, `cmd`, `run` variables and `argv_has`, `any_cmd`, `path_within`, `path_matches` helpers.
- `internal/store` & `internal/ledger`: `Store` interface (`AppendEntry`, `GetEntries`, `LastEntry`, `WithTx`), SQLite WAL implementation, `AppendIntent`, `AppendResult`, `Unfinished`, `Redactor`, `Verify()`, `PublicKey()`, `Checkpoints()`.

## 3. Edge Cases
- Duplicate `name+version` contracts, missing undo on `reversible` contracts, or schema violations fail at load time.
- Workspace path traversal (`../`, symlink escape, absolute outside workspace) fails canonicalization.
- Shell inputs > 64KB, > 2000 AST nodes, wrapper depth > 8, `$VAR` command names, `eval`, unparseable syntax, or `base64`/`xxd` piped to a shell fail closed as `Unknown`.
- Ledger tampering (payload flip, middle-row delete, row reorder, tail truncation, forged checkpoint signature) is detected by `Verify()` returning the first broken `seq` and reason.

## 4. Non-Goals
- Docker container lifecycle management and `git worktree` rollback (Phase 2).
- Outbox execution broker, human approval UI, and Mission Control console (Phase 3+).
- External checkpoint anchoring and Postgres `Store` implementation (later phases).

## 5. Open Questions
- Corpus expectations in `testdata/cmdparse/cases.yaml` are evaluated against `policies/default.yaml` + Go invariants; any ambiguous edge case (e.g. `ask` vs `deny` for borderline commands) is documented here rather than weakening expectations.
