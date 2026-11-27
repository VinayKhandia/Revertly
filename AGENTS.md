# Revertly: project brief for coding agents
Revertly makes AI agent runs transactional: every run happens in an isolated workspace, every action is checked, risky external effects are staged, a human approves the commit with a real preview, and the whole run can be rolled back with verified undo. It is built for the AgentVerse hackathon (multi-agent challenge) and has three layers: (1) the Revertly kernel in Go (policy, ledger, sandbox executor, recovery, approvals, API), (2) the AgentVerse crew in Python (a team of 9 specialized AI agents that autonomously fixes bugs, running entirely under the kernel), (3) Mission Control, a React console for watching and approving runs.
Honest positioning: policy, approval and audit logs are table stakes that other tools already offer. Our wedge is verified undo, staged effects and run-level transactions. Never write "guaranteed safe". Command policy is a speed bump; the sandbox is the real wall. Prompt injection cannot be reliably detected, so we limit capability and tag provenance. A local hash chain only detects partial tampering; external anchoring is optional.

## Core concepts
- Run = transaction: begin (snapshot + isolated workspace: Docker container + git worktree, network off by default) -> actions execute inside the workspace (reversible) -> external effects go to the OUTBOX (staged, not executed) -> commit (human reviews diff + staged effects, approved effects execute) or rollback (workspace discarded, outbox dropped, compensations run, then the state hash is recomputed and MUST equal the pre-run hash).
- Run states: begun, executing, awaiting_approval, committed, rolled_back, failed.
- Effect classes: reversible (inside workspace; undo = restore snapshot), deferrable (open PR, push, message: staged in outbox, executed at commit), compensatable (executes now but has a defined compensation), irreversible (default deny; needs scoped grant plus approval), unknown (no contract: treated as irreversible, fail closed). One function EffectiveClass() encodes that rule. Every UI element shows the class.
- Principal: an agent identity with least-privilege capabilities.
- Action contract (YAML): inputs, effect class, preview method, undo/compensation method, idempotency key, required capabilities.
- Provenance tag per action: user_instruction | repo_content | untrusted_external (issue text, web page, tool output). Combination rule: any untrusted input makes the action untrusted_external. Policy can use it to be stricter.
- Scope grant: plan id + path globs + budget + expiry; approve once, prompt only when an action leaves scope.
- Approval: bound to the digest sha256(canonical action + params + workspace snapshot id + policy version). What you approve is what runs. Expiring, single use, separation of duties.
- Ledger: SQLite (pure-Go driver, WAL, single writer), write-ahead intent then result, hash-chained, ed25519-signed checkpoints, secret redaction at write time. Store interface so Postgres can replace SQLite later.
- Policy: YAML + CEL (cel-go). Layers evaluated invariants > org > repo > grant; deny at any layer wins; no match = deny (fail closed). Modes: enforce or shadow (shadow computes the real decision, returns allow, logs would-have). Policies are versioned, unit-testable and replayable against past runs.
- Command analyzer: mvdan.cc/sh parse into a tree (pipelines, subshells, bash -c, sudo, env, xargs, find -exec, nohup, time, timeout...). Anything dynamic or unparseable becomes Unknown (deny/ask).
- Lessons: proposed rules or playbook entries derived from outcomes. Proposals only; a human accepts.

## Trust boundaries and invariants
- The daemon owns the ledger, keys and the approval plane. Agent processes run inside the container and cannot see ~/.revertly, the ledger DB or signing keys.
- Approval plane is separate from the agent plane: different listener, different credential (per-install token on loopback), never present in the agent environment or container.
- Built-in invariants implemented in Go, NOT disable-able by any policy layer: protect Revertly's own config/hook/ledger/key/socket files and agent tool settings from agent writes; no self-approval; unknown = deny/ask; no reading secret paths into agent output unless granted.
- Enforcement tiers: 1 managed workspace (strong), 2 tool hooks (medium), 3 MCP gateway (strong for MCP), 4 SDK (cooperative), 5 git backstop (strong but narrow). State them honestly in docs.

## Tech stack (do not change without a written reason in docs/dependencies.md)
Go core (daemon, CLI, policy, ledger, gateway, executor broker); JSON Schema + OpenAPI 3.1 as source of truth; SSE for live streams; generated Python and TypeScript clients; cel-go; mvdan.cc/sh; SQLite; Docker-compatible containers + git worktree (Docker Desktop, Colima, OrbStack); egress via a Revertly proxy with domain allowlist; official Go MCP SDK; Python SDK (httpx + pydantic); crew in Python + LangGraph behind our own CrewRuntime interface; repo analysis with ripgrep + tree-sitter + SQLite FTS5 (no vector DB); console in React + TypeScript + Vite + Tailwind + shadcn/ui + TanStack Query + React Flow, embedded with go:embed; Bench in Python; Playwright for console e2e; Go native fuzzing; GoReleaser + cosign + SBOM.

## Naming
CLI `revertly`; state dir ~/.revertly; per-repo config .revertly/; env vars REVERTLY_*; Python packages revertly_sdk, revertly_crew, revertly_bench.

## Rules for every task
1. Fail closed. Never weaken or remove a security invariant or a test to make something pass.
2. Spec first: each phase has docs/specs/phase-N.md (goal, interfaces, edge cases, non-goals). Write it if missing.
3. Tests first: write the acceptance tests before the implementation. "Done" means those tests pass.
4. No network in tests. Docker-dependent tests must skip cleanly when Docker is missing.
5. No new dependency without a one-line justification in docs/dependencies.md.
6. Security-critical packages (policy, cmdparse, ledger, approval, executor, recovery) need small, readable code; no clever code. Humans review every change to them.
7. Every exported Go function has a doc comment. Prefer table-driven tests. Run with -race.
8. Secrets never in logs, ledger, previews or agent-visible output.
9. Only the execution broker performs real external effects.
10. Be honest in docs: label effect classes and limits; list what is NOT covered.
11. Before finishing a task, run make lint test and report what you could not verify.
