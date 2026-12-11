# Trust Boundary Architecture

> **Honest positioning**: Revertly's isolated container + git worktree (`Tier 1`) is the primary containment wall between untrusted/compromised agents and the host. Policy checks, browser CSRF headers, and CLI token hygiene reduce attack surface inside the boundary, while same-OS-user local malware outside the container remains out of scope (`docs/threat-model.md`).

---

## 1. Two Strictly Separated Control Planes

```text
+------------------------------------------------------------------------+
| Agent Plane (Sandboxed Container / Git Worktree)                       |
| - Listener: Dedicated Unix socket (`agent.sock`, 0600, outside ~/.rev) |
|   or loopback port (`--agent-addr`, verified loopback)                 |
| - Credential: Per-run or daemon ephemeral `rvt_agent_*` token          |
| - Access: ONLY `/work` mounted + optional `/run/revertly/agent.sock`    |
| - Blocked: ~/.revertly, ledger DB, ed25519 keys, approval token        |
+-------------------------------+----------------------------------------+
                                |
                                | Agent Plane HTTP routes only
                                | (Approval routes return 404;
                                |  Approval token returns 401)
                                v
+------------------------------------------------------------------------+
| Trusted Host Kernel (`revertly daemon`)                                |
| - Shared `auth.Authenticator` interface (`internal/auth`)              |
| - `TokenAuthenticator`: constant-time cross-plane rejection + lockout  |
| - Non-disableable Go invariants, CEL policy, SQLite WAL ledger         |
| - `docker.Executor` pre-launch env & mount guards                      |
+-------------------------------^----------------------------------------+
                                |
                                | Loopback-only HTTP + Host/Origin/CSRF
                                | (`Agent` token returns 401;
                                |  DNS rebinding / cross-site -> 403)
                                |
+-------------------------------+----------------------------------------+
| Approval Plane (Host Operator CLI & Mission Control Console)           |
| - Listener: Loopback ONLY (`127.0.0.1` / `[::1]` / `localhost`)        |
| - Credential: Per-install `rvt_appr_*` token (`0600` in ~/.revertly)   |
| - Protected against: DNS rebinding, `Origin: null`, cross-site CSRF,   |
|   form simple-requests, cookie auth, brute-force token guessing        |
+------------------------------------------------------------------------+
```

---

## 2. Token Lifecycle, Storage, and Redaction

| Credential | Scope & Creation | Storage & Permissions | Secret Exposure Rules |
|---|---|---|---|
| **Approval Token** (`rvt_appr_<64-hex>`) | Per-install operator credential created by `revertly init` or daemon startup (`internal/auth/tokens.go`) | `~/.revertly/tokens/approval.token` inside `0700` dir, `0600` regular file; refuses symlinks or group/world bits (`0o077`) | Never printed to stdout/stderr, never logged (`TokenFingerprint` `tok-...` only), redacted by `ledger.DefaultRedactor`, refused in container env |
| **Token Rotation** | `revertly token rotate [--state-dir ...]` | Atomic temp-file `0600` write + sync + rename replacing `approval.token`; logs non-secret fingerprint in ledger | Old token becomes invalid immediately after rotation/reload; raw secret never appears in CLI output or ledger |
| **Agent Token** (`rvt_agent_<64-hex>`) | Ephemeral per-run (`Server.SetAgentRunToken`) or daemon-session agent token | Daemon memory (`auth.TokenAuthenticator`), revoked immediately on run completion/rollback (`RevokeRunToken`) | Per-run `Identity.RunID` restricts caller to its own `run_id` (`403 run_scope_mismatch` otherwise); redacted by `ledger.DefaultRedactor` |

---

## 3. Pluggable `auth.Authenticator` Contract (`internal/auth`)

HTTP handlers in `internal/api` never decode bearer tokens or verify credentials directly; they read `auth.Identity` resolved by:

```go
type Authenticator interface {
    Authenticate(ctx context.Context, req Request) (Identity, error)
}
```

- Built-in implementation: `auth.TokenAuthenticator` verifies credentials on both `PlaneAgent` and `PlaneApproval` using `subtle.ConstantTimeCompare` across all tokens, returning explicit `ErrCrossPlaneToken` (`401 Unauthorized` without echoing tokens) if a credential from the opposite plane is presented.
- Extension path: `api.Config.ApprovalAuthenticator` and `api.Config.AgentAuthenticator` accept custom implementations (e.g., WebAuthn assertions or OIDC/SSO tokens) without changing any API handler logic, provided Approval Plane callers resolve an `Identity` with valid operator role (`owner` or `reviewer`).

---

## 4. Approval Plane Browser, CSRF, Host/Origin, and Lockout Protections

`internal/api/middleware.go` wraps the entire Approval Plane handler chain (`requireApprovalBrowserSecurity` -> routing -> `requirePlaneAuth`) with fail-closed defenses:

1. **Loopback Binding (`auth.CheckLoopbackAddr`)**: `ListenApprovalLoopback` / `ServeApprovalLoopback` and `revertly daemon --approval-addr` reject non-loopback hosts (`0.0.0.0`, `::`, LAN IPs) before opening a socket.
2. **DNS Rebinding Defense (`auth.ValidateLoopbackHost`)**: Requests with non-loopback `Host` headers (unless explicitly configured in `AllowedHosts`) fail with `403 Forbidden` (including `/healthz` and `/version`).
3. **Origin & Preflight CORS (`auth.ValidateBrowserOrigin`)**:
   - Rejects `Origin: null`, non-HTTP(S) schemes, external origins, or non-allowlisted origins with `403 Forbidden`.
   - Never emits `Access-Control-Allow-Origin: *` or `Access-Control-Allow-Credentials: true`.
   - Echoes exact validated origin only for loopback UI origins (or `AllowedOrigins`) and requires valid `Origin` on `OPTIONS` preflight (`204 No Content`).
4. **CSRF-Safe Design**:
   - Rejects `Sec-Fetch-Site: cross-site` (`403 Forbidden`).
   - Authentication accepts **only** `Authorization: Bearer <token>`; ambient cookies and `?token=` URL query parameters are never honored (`401 Unauthorized`).
   - Mutations (`POST`/`PUT`/`PATCH`/`DELETE`) with non-JSON `Content-Type` (`application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain`) fail with `415 Unsupported Media Type`.
   - All Approval Plane responses carry `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy: frame-ancestors 'none'`.
5. **Rate Limiting & Brute-Force Lockout (`auth.LockoutLimiter`)**:
   - Keys per `(plane, clientHostIP)` (preventing ephemeral-port bypass on loopback).
   - Default `5` consecutive authentication failures within `1m` trigger a `5m` lockout (`429 Too Many Requests` + `Retry-After`), rejecting even valid tokens from that client until the lockout window expires.

---

## 5. Docker Executor Guards (`internal/executor/docker`)

Before invoking `docker run`, `Executor.BuildRunArgs` and `Executor.Exec` run `guardContainerLaunch`:

1. **Approval Credential Env Guard (`guardContainerEnv`)**:
   - `docker.New` rejects `EnvAllowlist` containing `REVERTLY_APPROVAL_TOKEN`, `REVERTLY_APPROVAL_*`, `REVERTLY_SIGNING_KEY`, `REVERTLY_MASTER_KEY`, or `REVERTLY_PRIVATE_KEY`.
   - Container launch refuses (`ErrTrustBoundaryViolation`) if any `cmd.Env` entry (even under an allowlisted key name) contains:
     - `Config.ApprovalToken` or `Config.ForbiddenTokens`
     - `os.Getenv("REVERTLY_APPROVAL_TOKEN")`
     - on-disk `<StateDir>/tokens/approval.token` or `~/.revertly/tokens/approval.token`
     - the `rvt_appr_` token prefix
2. **State & Mount Guard (`guardContainerMounts`)**:
   - Resolves raw paths and symlink targets (`EvalSymlinks` including non-existent leaf ancestor resolution).
   - Refuses `ExtraMounts`, `AgentSocketPath`, or `ws.Path` referencing `~/.revertly`, `StateDir`, `.revertly` path segments, or `docker.sock`—with the sole exception of the container's own isolated workspace directory `<StateDir>/runs/<runID>/work` mounted as `/work`.
   - Optional Agent Plane Unix socket (`AgentSocketPath`) is **not mounted by default** (`ExposeAgentSocket: false`) and must reside outside `~/.revertly` / `StateDir` when enabled.

---

## 6. Honest Limits & What Is Not Covered

- **macOS / Windows Docker Desktop Unix sockets**: Containerized workloads running inside a Linux VM on macOS or Windows cannot `connect()` directly to a host macOS/Windows `AF_UNIX` socket over VirtioFS/bind mounts. Native Linux containers support direct `AF_UNIX` mounting with `--network=none`; macOS setups needing container->daemon API calls must opt into an explicit loopback/proxy transport rather than UDS.
- **Same-OS-user local compromise**: If malicious code executes on the developer host outside the container under the same OS user, it can read `0600` files in `~/.revertly` and send loopback HTTP requests. The trust boundary protects against **in-container / agent-plane** compromise and cross-origin browser attacks.
- **Single-process rate-limit memory**: `LockoutLimiter` state lives in memory inside the daemon process and resets across daemon restarts.
- **Browser extension / XSS on allowed origin**: Origin/CSRF defenses cannot protect against malicious JS executing inside an already-allowlisted Mission Control origin (handled by strict CSP/no-unsafe-inline hygiene in Mission Control).
