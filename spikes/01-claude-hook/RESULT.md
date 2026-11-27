# Spike 01 Result: Claude Code `PreToolUse` Hook

- **Official documentation consulted**: [Claude Code Hooks Reference](https://code.claude.com/docs/en/hooks) ([Markdown source](https://code.claude.com/docs/en/hooks.md)), fetched 2026-11-28.
- **Status**: Throwaway spike built and unit-tested (`stubhook` in `spikes/01-claude-hook/`). Live execution inside Claude Code remains unverified pending manual run (see below).

## Official Claude Code Hooks Contract (Verified from Docs)

### 1. Config File Locations
Hooks are declared under `"hooks"` in JSON settings files (entries merge across scopes):

| Location | Scope | Shareable |
|---|---|---|
| `~/.claude/settings.json` | All projects for current user | No |
| `.claude/settings.json` | Single project | Yes (committable) |
| `.claude/settings.local.json` | Single project | No (gitignored) |
| Managed policy settings | Organization-wide (`allowManagedHooksOnly` can lock down user/project hooks) | Admin-controlled |
| Plugin `hooks/hooks.json`, Skill/Subagent frontmatter | Plugin / skill / subagent lifecycle | Yes |

### 2. `PreToolUse` Stdin JSON Shape
Claude Code pipes JSON to `stdin` of `"type": "command"` handlers:

- **Common fields**: `session_id`, `prompt_id` (optional), `transcript_path`, `cwd`, `scratchpad_dir` (optional, v2.1.257+), `permission_mode` (`"default"`, `"plan"`, `"acceptEdits"`, `"auto"`, `"dontAsk"`, `"bypassPermissions"`), `effort` (`{"level": ...}` when supported), `hook_event_name` (`"PreToolUse"`), and `agent_id` / `agent_type` when running inside a subagent/teammate/`--agent`.
- **`PreToolUse`-specific fields**:
  - `tool_name` (e.g. `"Bash"`, `"Read"`, `"Edit"`, `"Write"`)
  - `tool_input` (object; for `"Bash"`: `command`, `description`, `timeout`, `run_in_background`)
  - `tool_use_id`

### 3. Output & Exit-Code Contract (`allow`, `deny`, `ask`, `defer`)

#### Preferred JSON output (`exit 0`, stdout must contain ONLY JSON)
`PreToolUse` uses `hookSpecificOutput` (top-level `decision`/`reason` are deprecated for `PreToolUse`):

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "allow | deny | ask | defer",
    "permissionDecisionReason": "Human- or model-visible explanation"
  }
}
```

- **`allow`**: Skips the permission prompt (except actions no mode auto-approves, reads from network paths, `always_ask` Agent SDK tools, and static `deny`/`ask` rules which still evaluate). `permissionDecisionReason` goes to the debug log only. Can pair with `updatedInput` and `additionalContext`.
- **`deny`**: Blocks the tool call; `permissionDecisionReason` is shown to Claude.
- **`ask`**: Prompts the user for confirmation with `permissionDecisionReason` (or in `-p` headless mode where denied, shows the reason to Claude).
- **`defer`**: Ends the turn for later resumption (`-p` non-interactive mode only).
- **Precedence across multiple hooks**: `deny` > `defer` > `ask` > `allow`.

#### Exit-code behavior
- **Exit `0` with no/plain stdout**: No hook opinion; normal permission flow proceeds.
- **Exit `2`**: Blocking error on `PreToolUse`. Tool call is blocked even if stdout JSON returned `"allow"`; `stderr` becomes the denial reason shown to Claude.
- **Any other non-zero exit code (e.g. `1`), spawn failure, timeout, or invalid JSON**: **Non-blocking error by default** (tool call proceeds!), **unless** `"onFailure": "block"` is set on the hook handler (requires Claude Code `>= v2.1.295` for `command`/`http` hooks).

## Spike Implementation Notes (`stubhook`)
- Binary source: [main.go](main.go), unit tests: [main_test.go](main_test.go), settings snippet: [settings.snippet.json](settings.snippet.json), manual steps: [TEST_PLAN.txt](TEST_PLAN.txt).
- `stubhook` fails closed (`deny` on malformed/empty stdin or missing `tool_name`, exit `2` if audit log write fails).
- Logs JSONL entries containing only `(time, tool, decision)` (no raw command strings or secrets) to `--log` / `$REVERTLY_STUBHOOK_LOG` (default `$TMPDIR/revertly-stubhook.log`).
- **Honest Tier 2 limits**: This spike uses a trivial substring check (`strings.Contains(cmd, "git push --force")`) strictly to verify hook wiring—it does NOT catch `git push -f`, `--force-with-lease`, aliases, scripts, or tools invoked outside Claude Code. Real command analysis uses `mvdan.cc/sh` inside the daemon (Tier 1 workspace remains the primary wall).

## Unverified until I run the manual test
- Live Claude Code CLI invocation of `stubhook` via `.claude/settings.json` using [TEST_PLAN.txt](TEST_PLAN.txt).
- Confirmation of which local Claude Code version is installed and whether `"onFailure": "block"` (`>= v2.1.295`) is accepted by that local build.
- Verification that Claude Code honors `"allow"` (skipping prompt) and `"deny"` (blocking `git push --force` and displaying `permissionDecisionReason`).
- Measured process-spawn + hook round-trip latency under real Claude Code `--debug hooks`.
- Confirmation that `stubhook` inherits expected `PATH`/environment and writes `$TMPDIR/revertly-stubhook.log` (or `/tmp/revertly-stubhook.log` when `TMPDIR` is unset) inside a live Claude Code session.
