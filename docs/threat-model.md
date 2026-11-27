# Revertly Threat Model

> **Honest positioning**: Revertly does **not** make AI agent execution "guaranteed safe". Policy checks, approvals, and audit logs are table stakes; command parsing is a speed bump while the isolated workspace sandbox is the primary containment wall. Prompt injection cannot be reliably detected, so Revertly limits capability, enforces provenance tainting, stages external effects in an outbox, and verifies rollback state hashes.

## 1. Enforcement Tiers (What Actually Enforces What)

| Tier | Mechanism | Strength | Honest Coverage & Limits |
|---|---|---|---|
| 1 | Managed workspace (Docker-compatible container + `git worktree`, `--network=none`) | **Strong** | Primary OS/network wall against host reads, host writes, and unproxied egress; relies on container runtime isolation. |
| 2 | Tool hooks (`hook`, e.g., Claude Code PreToolUse/PostToolUse) | **Medium** | Advisory if an agent invokes tools outside the hooked runner or runs unhooked local binaries. |
| 3 | MCP gateway (`gateway`) | **Strong for MCP** | Enforces policy/provenance/redaction on MCP tool calls routed through Revertly; does not cover IDE/native tools bypassing MCP. |
| 4 | SDK (`revertly_sdk`, TS SDK) | **Cooperative** | Relies on the host crew/runtime calling the SDK honestly; cannot constrain raw subprocesses without Tier 1/3. |
| 5 | Git backstop (`backstop`) | **Strong but narrow** | Blocks unauthorized git pushes, branch overwrites, or hook tampering inside git workflows; narrow to git operations. |

## 2. Assets

| Asset | Location / Owner | Impact if Compromised |
|---|---|---|
| Host filesystem & credentials | Host OS outside worktree (`$HOME`, `~/.ssh`, `~/.aws`, browser/OS keychains) | Arbitrary secret theft, lateral movement, host persistence |
| Daemon state & ledger | `~/.revertly/` (SQLite WAL DB, ed25519 keys, sockets, per-install tokens) | Forged audit history, stolen signing keys, approval/policy bypass |
| Approval plane credential & UI | Loopback approval listener + Mission Control console | Unauthorized approval of irreversible or external outbox effects |
| Per-repo & agent config | `.revertly/`, `.git/hooks/`, `.claude/`, MCP client configs | Silent policy weakening, hook removal, persistent repo backdoors |
| Run workspace & pre-run snapshot | Isolated `git worktree` + pre-run state hash | Corrupted repo files, failed/incomplete rollback, unverified state |
| External systems & identities | GitHub PRs/pushes, APIs, webhooks, egress proxy targets | Unwanted public mutations, data exfiltration, reputational/prod damage |
| Action secrets & API keys | Host env vars, secret stores, LLM provider keys | Credential leakage into ledger, previews, logs, or agent prompts |
| Compute & spend budgets | Container CPU/RAM/disk, run action/cost budgets | Denial of service, runaway LLM billing, host disk exhaustion |
| Multi-agent shared state | Crew blackboard, task state, proposed/accepted lessons | Cross-agent taint propagation, privilege confusion, poisoned future runs |

## 3. Trust Boundaries

```text
+-------------------------------------------------------------------+
| Untrusted / Semi-Trusted: Agent Plane (Container + git worktree)  |
| - Agent processes, LLM tool loops, 9-agent crew                   |
| - Network OFF (--network=none) or routed via Revertly egress proxy|
| - NO access to ~/.revertly, ledger DB, keys, or approval token    |
+-------------------------------+-----------------------------------+
                                | Hook UDS / MCP Gateway / Agent API
                                v (bounded, schema-validated, fail-closed)
+-------------------------------------------------------------------+
| Trusted Kernel: Revertly Daemon (Host Process)                    |
| - Non-disableable Go invariants, CEL policy, mvdan.cc/sh parser   |
| - SQLite WAL ledger + redaction + ed25519 checkpoints             |
| - Snapshot/rollback verifier, Outbox, Execution Broker, Egress    |
+-------------------------------^-----------------------------------+
                                | Separate Listener + Per-Install Loopback Token
                                | (NEVER present in agent env or container)
+-------------------------------+-----------------------------------+
| Human Plane: Approval Plane & Mission Control Console             |
| - Diff + staged outbox preview, digest-bound single-use approvals |
| - Scope grant issuance, lesson review/acceptance                  |
+-------------------------------------------------------------------+
```

1. **Agent Plane <-> Daemon Boundary**: Agent processes run inside the isolated container/worktree without host credentials, `~/.revertly` mounts, ledger DB access, or signing keys. Inputs crossing from agent plane to daemon are schema-validated (`internal/schemas`) and fail closed on parse/decode errors.
2. **Agent Plane <-> Approval Plane Boundary**: Different network/UDS listener and separate per-install loopback credential. The approval credential is never injected into agent environment variables or mounted into containers.
3. **Daemon <-> External World Boundary**: Only the daemon's execution broker (`internal/executor`) and egress allowlist proxy (`internal/egress`) perform real external effects, after outbox staging and digest-bound approval.
4. **Intra-Crew Boundary (Agent <-> Agent)**: Outputs from one agent (especially those tagged `untrusted_external`) cross a trust boundary when entering another agent's context or shared blackboard.

## 4. Attacker Types

1. **Malicious issue / PR / README / external web content**: Untrusted text containing indirect prompt injections aimed at hijacking tool calls or exfiltrating secrets.
2. **Compromised or jailbroken agent**: An agent whose reasoning loop is steered (via prompt injection or model misalignment) to escape the sandbox, bypass policy, or abuse tools.
3. **Malicious MCP server**: An external or third-party MCP server returning poisoned outputs, mutating tool schemas/descriptions after approval ("rug pull"), or probing host paths.
4. **Local low-privilege process**: A co-resident unprivileged process on the developer machine attempting to connect to daemon/approval sockets, read state files, or tamper with local DBs.
5. **Supply chain attacker**: Compromised Go/Python/npm dependency, container base image, or third-party action contract YAML introducing hidden side effects.
6. **Compromised crew agent talking to other agents**: One tainted agent in the 9-agent crew sending crafted messages, poisoned blackboard entries, or delegated tool requests to a more-privileged peer.

## 5. Phase Roadmap Reference (Used in Threat Table)

- **Phase 0**: Spikes, Draft 2020-12 schemas, walking skeleton (`hook -> UDS -> hard-coded policy -> SQLite ledger`).
- **Phase 1**: Action model (`EffectiveClass()`), provenance tagging, `cmdparse` (`mvdan.cc/sh`), layered CEL policy + Go invariants.
- **Phase 2**: Run transaction manager (`run`, `recovery`), Docker + `git worktree` sandbox, snapshot/rollback hash verification.
- **Phase 3**: Outbox staging, execution broker (`executor`), human previews (`preview`), digest-bound approval plane (`approval`).
- **Phase 4**: SQLite WAL hash-chained ledger, ed25519 checkpoints, secret redaction (`secrets`), optional external anchoring (`anchor`).
- **Phase 5**: MCP gateway (`gateway`), egress allowlist proxy (`egress`), tool hooks (`hook`), git backstop (`backstop`).
- **Phase 6**: Daemon HTTP/SSE API (`api`), generated Python/TS SDKs (`sdk/`), replay engine (`replay`).
- **Phase 7**: AgentVerse 9-agent crew (`crew/`), lesson proposals, telemetry (`agent-event`), Mission Control React console (`console/`).
- **Phase 8**: Evaluation suite (`bench/`), Go fuzz hardening, GoReleaser + cosign + SBOM supply chain release pipeline.

## 6. STRIDE Threat Table

Every row names a mitigating phase (`Phase 0`–`Phase 8`) or `accepted`.

| ID | STRIDE | Threat | Vector | Mitigation | Residual Risk | Implementing Phase |
|---|---|---|---|---|---|---|
| T-01 | Spoofing | Agent impersonates human or higher-privilege principal to approve or issue grants | Spoofed `principal` / `issued_by` JSON fields or calling approval listener | Separate approval listener with per-install loopback token absent from container; `grant` schema restricts `issued_by.kind`; Go invariant enforces no self-approval | Host-local process with same OS user outside container could read `~/.revertly` token if file permissions fail | Phase 3 (schema in Phase 0) |
| T-02 | Spoofing | Local low-privilege process connects to hook or approval Unix socket | Unprivileged local user opens `~/.revertly/run/*.sock` | Create state dir `0700`, sockets `0600`, peer UID check (`SO_PEERCRED` / `LOCAL_PEERCRED` where supported), separate loopback approval token | Same-UID malware running outside container shares OS user privileges | Phase 0 / Phase 3 |
| T-03 | Tampering | Agent modifies Revertly configs, hooks, ledger DB, keys, or agent settings | Agent writes to `.revertly/`, `.git/hooks/`, `.claude/`, or mounts `~/.revertly` | Non-disableable Go invariants block protected path writes; container does not mount `~/.revertly` or ledger/keys | Unhooked tool outside Tier 1 container could modify workspace `.revertly/` unless read-only mounted | Phase 1 / Phase 2 |
| T-04 | Tampering | TOCTOU parameter swap between human approval and execution | Action params, policy, or workspace snapshot change after user clicks Approve | Approval binds to `sha256(canonical action + params + workspace snapshot id + policy version)`; single-use, expiring; broker re-verifies digest before execution | External remote state (e.g., upstream GitHub branch) may still change concurrently outside Revertly | Phase 3 |
| T-05 | Tampering | Shell obfuscation bypasses command policy (`bash -c`, `$CMD`, `eval`, `xargs`, `find -exec`) | Adversarial shell syntax tricks naive regex/prefix allowlists | Parse into AST via `mvdan.cc/sh`; walk wrappers/pipelines/subshells; anything dynamic or unparseable becomes `Unknown` -> fail closed (`deny`/`ask`) | Interpreters (`python -c`, compiled binaries) inside workspace can run arbitrary logic; sandbox is the real wall | Phase 1 (spike Phase 0) |
| T-06 | Tampering | Rollback fails to undo workspace mutations or leaves untracked backdoors | Agent drops hidden files, modifies permissions, or triggers partial compensation failure | Compute deterministic pre-run state hash (HEAD + tracked + untracked + modes), discard worktree, drop outbox, run compensations, recompute hash and assert equality (`failed` if mismatch) | Side effects of `compensatable` actions whose compensation API fails externally cannot be guaranteed undone; flagged `failed` | Phase 2 / Phase 3 |
| T-07 | Repudiation | Agent performs unrecorded tool call or crashes mid-action to evade audit | Crash/kill between policy allow and action completion, or direct network/CLI execution | Write-ahead ledger logs `intent` before returning `allow`, then `result`; hash-chained entries + ed25519 checkpoints; fail-closed hooks | Tier 2/4 bypasses outside Tier 1 sandbox or compromised host root are not captured in ledger | Phase 0 / Phase 4 |
| T-08 | Information Disclosure | Secrets leak into ledger, previews, logs, or agent-visible error messages | API keys in command args, env vars, `.env` files, or stack traces | Secret redaction runs before ledger writes, log emission, and preview rendering; Go invariant blocks reading secret paths unless explicitly granted | Novel/unstructured secrets without recognizable patterns or inside allowed workspace source files can still be read by the agent | Phase 1 / Phase 4 |
| T-09 | Information Disclosure | Indirect prompt injection exfiltrates repo or host secrets over network | Malicious issue/README instructs agent to `curl` or DNS-exfiltrate workspace files | Container runs `--network=none` by default; optional egress routes only through Revertly HTTP/domain-allowlist proxy; provenance forced to `untrusted_external` | Data exfiltration via an *allowlisted* domain (e.g., posting repo contents in an approved PR body) remains possible unless caught at human commit preview | Phase 2 / Phase 5 |
| T-10 | Information Disclosure | Local hash-chain tampering goes undetected if attacker owns local disk | Same-user attacker rewrites SQLite rows and recomputes hashes without keys (or steals local key) | Optional external checkpoint anchoring (`anchor`) publishes root hashes out-of-band | Without external anchoring configured, local hash chain only detects partial/naive tampering | Phase 4 (optional; local key theft without anchoring is accepted) |
| T-11 | Denial of Service | Runaway agent loops, fork bombs, or massive payloads exhaust host CPU/disk/budget | Unbounded subprocesses, recursive scripts, oversized JSON on UDS, or infinite retry loops | Bounded `io.LimitReader` on sockets; container CPU/memory/PID limits; grant `budget` (`max_actions`, `max_cost_usd`, `max_duration_seconds`) | Container runtime bugs or allowed expensive local test suites can still consume allocated budget before limit triggers | Phase 0 / Phase 2 / Phase 7 |
| T-12 | Elevation of Privilege | Uncontracted or unknown action executes with dangerous default permissions | New MCP tool or unrecognized command lacks contract YAML | `EffectiveClass()` maps missing/uncontracted/unrecognized actions to `unknown`, treated identically to `irreversible` (default deny; requires scoped grant + approval) | Overly broad user-granted wildcard scopes (`scope_paths: ["**"]`) reduce isolation granularity | Phase 1 |
| T-13 | Elevation of Privilege | Supply-chain compromise in Go/Python/TS dependencies or release binaries | Poisoned dependency or tampered release artifact executes on developer host | Minimal justified dependencies (`docs/dependencies.md`), `go.sum` verification, GoReleaser + cosign signatures + SBOM, Dependabot/lockfiles | Zero-day compromise in an upstream dependency or base container image before advisory/pin update | Phase 8 (ongoing accepted residual risk) |

## 7. Threats to Revertly Itself

| Threat | Attack Vector | Mitigation | Residual Risk | Implementing Phase |
|---|---|---|---|---|
| **Policy poisoning** | Untrusted repository contains malicious `.revertly/` rules trying to `allow` everything or disable invariants | Go invariants execute first and cannot be disabled by any policy layer; `policy-file` schema forbids `layer: invariants` and requires `default_decision` in `["deny","ask"]`; repo layer cannot override org `deny` (`deny` at any layer wins); shadow/replay validation before accepting repo policy updates | An over-permissive `org` or `grant` policy authored by a maintainer still allows whatever it matches | Phase 1 / Phase 6 |
| **Malicious contracts** | Untrusted repo or third-party bundle supplies an action contract labeling an external network mutation as `reversible` | Built-in/core contracts shipped in daemon and signed/reviewed; untrusted repo contracts rejected or forced to `unknown`/`irreversible` unless org-allowlisted; real external effects require execution broker regardless of label | Maintainer approving an unvetted custom action contract in org config grants it the declared class | Phase 1 / Phase 3 |
| **Approval-channel hijack** | Agent inside container tries to hit approval endpoint, forge approvals, or exploit browser CSRF against Mission Control | Separate listener + separate per-install loopback token never mounted/passed to agent; CSRF/Origin validation on approval API; digest-bound single-use expiring tokens; no self-approval invariant | Same-OS-user malware outside the container can read local user files/tokens or automate the host browser (`accepted` outside host root/OS boundary) | Phase 3 / Phase 6 |
| **Daemon compromise** | Crafted UDS/MCP/JSON/YAML/shell input triggers panic, OOM, path traversal, or RCE in the host Go daemon | Pure-Go memory-safe runtime; strict JSON Schema validation (`additionalProperties: false`); bounded readers (`io.LimitReader`); `mvdan.cc/sh` fuzzing (`make fuzz-smoke`); clean error handling without shell invocation in daemon | Bugs in Go stdlib, container CLI wrapper args, or YAML/CEL parsers could still cause DoS (`Phase 8` fuzzing reduces but cannot eliminate) | Phase 0 / Phase 1 / Phase 8 |
| **MCP tool-definition rug pulls** | External MCP server passes initial tool scan, then mutates tool schema, description (prompt injection), or behavior mid-run | MCP gateway snapshots and hashes tool definitions (`name` + schema + description) at session registration, tags MCP outputs `untrusted_external`, rejects mid-run definition changes fail-closed, and routes tool calls through `EffectiveClass()` | A server whose *behavior* turns malicious without changing its schema cannot be detected statically; guarded by `untrusted_external` provenance and human commit preview | Phase 5 |
| **Ledger rewrite** | Attacker truncates SQLite WAL, alters historical rows, or deletes DB entries | SQLite single-writer WAL with `prev_hash` -> `hash` chain and ed25519 checkpoints; optional external anchoring sends checkpoints off-host | If attacker shares host OS user without external anchoring enabled, attacker can delete DB or abuse local signing key (`accepted` unless external anchoring is enabled) | Phase 4 |
| **Poisoned lessons/memory in the crew** | Indirect prompt injection causes crew failures or deceptive rationale so a generated lesson recommends weakening policy or unsafe commands | Lessons are **proposals only** (`lesson_proposed`); they never auto-apply to policies or contracts and require explicit human acceptance via approval plane | Social engineering a tired human reviewer into accepting a bad lesson proposal | Phase 7 |

## 8. Multi-Agent Specific Threats (AgentVerse Crew)

| Threat | Vector | Mitigation | Residual Risk | Implementing Phase |
|---|---|---|---|---|
| **Cross-agent prompt injection propagation** | Agent A (e.g., Issue Triage) reads untrusted issue/web text and embeds instructions in its handoff message to Agent B (Coder/PR) | Provenance combination rule: any `untrusted_external` input permanently taints derived actions as `untrusted_external`; policy enforces stricter rules on tainted actions; structured JSON schemas limit free-form fields | Semantic payload inside legitimate-looking bug summaries can still steer Agent B's code choices until human diff review | Phase 1 / Phase 7 |
| **Privilege escalation via confused deputy** | Low-privilege agent asks a more-privileged crew agent (e.g., Release/PR agent) to perform an action the requester lacks capabilities for | Each agent has a distinct least-privilege `Principal`; delegation does NOT launder `provenance` or grant parent capabilities without explicit scope grant; separation of duties blocks agent-to-agent approval | Misconfigured crew wiring that shares one overly broad principal across all 9 agents undermines isolation (prevented in `CrewRuntime` config checks) | Phase 1 / Phase 7 |
| **Shared-memory / blackboard poisoning** | Compromised agent writes misleading facts, fake test results, or injected instructions to shared crew blackboard or FTS5 repo notes | All `blackboard_write` events logged to telemetry + ledger with originating `principal` and `provenance`; taint propagates to any reader; verifier/reviewer agent re-runs real tests inside sandbox before commit | Subtle misinformation inside workspace-derived summaries can waste budget before test verification catches it | Phase 7 |
| **Runaway loops and cost blowups** | Agent-to-agent delegation cycles, endless fix-fail-fix retries, or verbose context explosions drain LLM quota/time | `CrewRuntime` enforces max hops/turns, cycle detection, and run/grant budgets (`max_actions`, `max_external_effects`, `max_cost_usd`, `max_duration_seconds`); daemon aborts and rolls back run on budget exhaustion | Rapid parallel burst before budget check tick can overshoot soft cost estimates slightly (`Phase 7` / `Phase 8` bench calibration) | Phase 3 / Phase 7 / Phase 8 |

## 9. Non-Goals (Out of Scope)

- **Host root / kernel-escape defense**: If an attacker already has root on the host or privileged access to the Docker socket outside Revertly, containment guarantees do not hold (`accepted`).
- **Reliable prompt-injection detection**: Revertly explicitly assumes natural-language prompt injection cannot be reliably detected; defenses rely on capability limits, provenance tainting, outbox staging, and sandbox isolation.
- **Semantic correctness of code changes**: Verified rollback guarantees state restoration (`post_rollback_state_hash == pre_run_state_hash`); it does not prove an approved patch is bug-free.
- **Tamper-proof local audit without external anchoring**: Local SQLite hash chains detect partial/naive edits; full resistance to host-level disk/key rewrites requires optional external anchoring (`Phase 4`).
- **Compromised LLM provider or host hardware**: Inference provider logging, model weights poisoning, or physical/hypervisor attacks are out of scope (`accepted`).
