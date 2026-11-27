# Spike 02 Result: Go MCP Server in Antigravity (`stubmcp`)

- **Status**: Throwaway spike implemented and verified over real OS `stdin`/`stdout` pipes using the Go MCP SDK client test. Live registration and invocation inside Antigravity remain unverified until manual execution (see below).

## Go MCP SDK Selection & Maturity

| Module | Version Verified | Maturity / Governance | Notes |
|---|---|---|---|
| `github.com/modelcontextprotocol/go-sdk` (Selected) | `v1.8.0` (released `2026-09-14`; repo pushed `2026-11-27`) | **Official Tier-1 SDK** maintained by the Model Context Protocol organization in collaboration with Google; past `v1.0` | Supports MCP specs `2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`. Matches `AGENTS.md`. |
| `github.com/mark3labs/mcp-go` (Alternative) | `v1.6.0` (tagged `2026-11-18`) | Mature community-led SDK | Predated the official SDK; remains viable, but official spec alignment favors `modelcontextprotocol/go-sdk`. |
| `github.com/metoro-io/mcp-golang`, `github.com/ThinkInAIXYZ/go-mcp` | Listed in official README acknowledgements | Community alternatives | Smaller ecosystem footprint compared to `go-sdk` and `mcp-go`. |

Sources verified:
- `https://proxy.golang.org/github.com/modelcontextprotocol/go-sdk/@latest` (`v1.8.0`)
- `https://github.com/modelcontextprotocol/go-sdk` (README and `go.mod` at `v1.8.0`)

## Antigravity MCP Configuration (Verified from Official Docs)

Sources verified:
- [Antigravity MCP Documentation](https://antigravity.google/docs/mcp) (`https://antigravity.google/docs/mcp.md`)
- [Antigravity Hooks Documentation](https://antigravity.google/docs/hooks) (`https://antigravity.google/docs/hooks.md`)
- Built-in skill references: `agy-customizations/docs/mcp_servers.md` and `agy-customizations/docs/hooks.md`

### Config file locations
- **Global**: `~/.gemini/config/mcp_config.json` (Antigravity App, IDE, CLI)
- **Workspace**: `<workspace>/.agents/mcp_config.json` (Antigravity CLI, IDE, SDK)
- **Plugin**: `<plugin-root>/mcp_config.json`

### Schema (`mcpServers`)
Each entry under `mcpServers` uses `"command"`, `"args"`, `"env"`, `"cwd"` for local `stdio` servers (or `"serverUrl"` / `"url"` for Streamable HTTP; legacy HTTP+SSE is unsupported). Exact snippet is in [mcp_config.snippet.json](mcp_config.snippet.json).

### Note on Antigravity Pre-Tool Hooks
- Antigravity documentation (`https://antigravity.google/docs/hooks.md`) documents `hooks.json` (`~/.gemini/config/hooks.json`, `<workspace>/.agents/hooks.json`, or plugin `hooks.json`) supporting `SessionStart`, `PreToolUse`, `PostToolUse`, `PreInvocation`, `PostInvocation`, and `Stop`, with `PreToolUse` returning `"decision": "allow" | "deny" | "ask" | "force_ask"` and optional `"overwrite"`.
- Whether `PreToolUse` intercepts MCP tool calls (such as `revertly-stubmcp`) in addition to built-in tools like `run_command`, and how Antigravity loads workspace `.agents/mcp_config.json` in your local install, must be confirmed manually in [TEST_PLAN.txt](TEST_PLAN.txt).

## Spike Implementation (`stubmcp`)
- [main.go](main.go): stdio MCP server using `mcp.NewServer` + `&mcp.StdioTransport{}` with `echo` and `fake_delete` (returns `"would delete <target>"`, performs no filesystem operations).
- Logs every `tools/call` via `server.AddReceivingMiddleware` as JSONL (`time`, `method`, `tool`) to `--log` / `$REVERTLY_STUBMCP_LOG` (default `$TMPDIR/revertly-stubmcp.log`) without writing logs to `stdout` (which carries JSON-RPC).
- [main_test.go](main_test.go): spawns the compiled test binary in a subprocess over OS stdio pipes (`&mcp.CommandTransport{Command: cmd}`), calls `ListTools`, `CallTool("echo")`, and `CallTool("fake_delete")`, and asserts the JSONL log entries.

## Unverified until manual Antigravity test
- Registering `revertly-stubmcp` via `mcp_config.json` in your live Antigravity App / IDE / CLI session and confirming tool discovery (`echo`, `fake_delete`).
- End-to-end tool execution from a live Antigravity prompt and confirming `/tmp/revertly-stubmcp.log` records each `tools/call`.
- Confirming lazy vs eager tool loading behavior (without `"tools": {"...": {"eager": true}}`) for `stubmcp` in Antigravity.
- Answering the empirical question in [TEST_PLAN.txt](TEST_PLAN.txt): whether Antigravity exposes and triggers a `PreToolUse` hook on MCP tool calls (`hooks.json`).
