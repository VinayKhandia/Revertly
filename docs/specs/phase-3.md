# Phase 3 Specification: OpenAPI 3.1 Control Plane, Approvals, Previews, and SSE

## Goal

Phase 3 turns the Revertly kernel into a network-addressable transactional daemon with two strictly separated HTTP planes defined in a single OpenAPI 3.1 specification (`schemas/openapi.yaml`):

1. **Agent Plane** (`internal/api` agent listener / router, authenticated with an agent credential): lets sandboxed agents or SDK callers begin/commit/rollback their own runs, submit actions for fail-closed policy decisions and automatic outbox staging, list staged effects, publish crew telemetry (`POST /v1/agent-events`, validated against `schemas/agent-event.schema.json`), and read blackboard snapshot pointers.
2. **Approval Plane** (`internal/api` operator listener / router, bound to loopback with a separate per-install operator token never exposed inside agent containers): lets human operators and Mission Control inspect pending approvals with real workspace/outbox previews, approve/reject bindings, issue/revoke scoped grants, inspect runs/ledger/policies/shadow reports, trigger verified run undo, replay historical run agent events (`GET /runs/{id}/events`), and subscribe to live events over Server-Sent Events (`GET /events`).

---

## Architecture & Interfaces

### 1. API Design Choice: Hand-Written `net/http` Handlers + `libopenapi-validator` Contract Enforcement

**Decision**: Implement handlers directly on Go's standard library `http.ServeMux` (`Go 1.22+` method+path routing) and validate both requests and responses against `schemas/openapi.yaml` (OpenAPI `3.1.0`) using `github.com/pb33f/libopenapi` and `github.com/pb33f/libopenapi-validator`.

**Justification**:
- Code generators such as `oapi-codegen` depend primarily on `kin-openapi`, whose OpenAPI 3.1 / JSON Schema Draft 2020-12 support is incomplete; `schemas/*.schema.json` and `schemas/openapi.yaml` standardize on Draft 2020-12 / OpenAPI 3.1.
- Security-critical plane separation, constant-time bearer auth, `http.MaxBytesReader` body limits, per-request deadlines, and custom SSE streaming (`Last-Event-ID`, per-listener bounded buffers, explicit drop policy) remain concise, readable, and directly auditable (`AGENTS.md` Rule 6).
- Contract tests exercise live handlers against `schemas/openapi.yaml` for every documented endpoint and fail immediately on any schema, header, status code, or parameter drift.

---

### 2. Plane Separation & Security Invariants

| Concern | Agent Plane | Approval Plane | System |
|---|---|---|---|
| **Authentication** | `agentToken` (`Bearer`) | `approvalToken` (`Bearer`, distinct credential) | Unauthenticated read-only |
| **Listener** | Dedicated Unix socket or agent mux | Dedicated loopback listener or operator mux | Shared on both |
| **Exposed Routes** | `/v1/actions`, `/v1/runs`, `/v1/runs/{id}/commit`, `/v1/runs/{id}/rollback`, `/v1/runs/{id}/effects`, `/v1/agent-events`, `/v1/runs/{id}/blackboard` | `/v1/approvals`, `/v1/approvals/{id}/preview`, `/v1/approvals/{id}/approve`, `/v1/approvals/{id}/reject`, `/v1/grants`, `/v1/grants/{id}/revoke`, `/runs`, `/runs/{id}`, `/runs/{id}/undo`, `/runs/{id}/events`, `/v1/ledger`, `/v1/policies`, `/v1/reports/shadow`, `/events` | `/healthz`, `/version` |
| **Self-Approval Guard** | Cannot mount approval routes; presenting `agentToken` on Approval Plane yields `401 Unauthorized`; submitting agent identity to approve/grant fails closed | Rejects approvals where `approved_by` matches action principal or `principal.kind == "agent"`; enforces single-use + expiry + digest binding | — |

Run commit (`POST /v1/runs/{id}/commit`) MUST verify an `approval_id` and `approval_digest` issued by `internal/approval` in `approved` state, non-expired, single-use (consumed atomically on commit), and matching the digest bound at approval time.

---

### 3. Domain Packages

#### `internal/approval`
Manages approval bindings and scoped grants backed by `store.Store`:
- **Approval record**: `id`, `run_id`, `action_digest`, `tool`, `effect_class`, `provenance`, `principal_id`, `principal_kind`, `params_redacted_json`, `snapshot_id`, `policy_version`, `outbox_id` (optional), `status` (`pending|approved|rejected|expired|consumed`), `approved_by`, `reason`, `expires_at`, `created_at`, `updated_at`.
- **Digest binding**: binds approval to `action.Digest(act, snapshotID, policyVersion)`. Approving or committing with mismatched parameters, snapshot, or policy version fails closed.
- **Separation of duties**: `Approve` rejects when `approvedBy == rec.PrincipalID` (or empty, or matches an agent caller).
- **Single-use & expiration**: `Approve` rejects expired or non-`pending` records; `ConsumeForCommit` atomically checks `status == "approved"` and non-expired, transitioning to `consumed`.
- **Scope grants**: validates incoming grants strictly against `schemas/grant`, enforces `issued_by.kind` in `human|org_admin`, records `id`, `run_id` (optional), `active`, `revoked_at`, and checks active non-expired grants when evaluating secret path or scope exceptions.

#### `internal/preview`
Generates deterministic human-reviewable previews (`Build`) for pending approvals:
- Summarizes `tool`, `effect_class`, `provenance`, secret-redacted `params`, `action_digest`, `snapshot_id`, `policy_version`, and `expires_at`.
- Reads staged outbox items for the run (`staged_effects`) so the reviewer sees every deferred external side effect queued for commit.
- Inspects workspace diff / changed files (via `git diff` / `git status` when workspace path is a git repository or worktree on disk; cleanly degrades to empty diff with reason when using in-memory `FakeExecutor` or removed workspaces).

#### `internal/store` Extensions
Extend `store.Store` and `SQLiteStore` with four additive tables and methods (keeping Postgres swap compatibility):
- `approvals` (`SaveApproval`, `GetApproval`, `ListApprovals`)
- `grants` (`SaveGrant`, `GetGrant`, `ListGrants`)
- `agent_events` (`SaveAgentEvent`, `ListAgentEvents` ordered by `seq ASC`, filterable by `run_id`, `after_seq`, `kind`, `limit`)

---

### 4. HTTP Server, Timeouts, Limits, and Standard Errors (`internal/api`)

- **Request IDs**: accepts caller-supplied safe `X-Request-Id` (`[A-Za-z0-9._-]{1,64}`) or generates `req-<16-hex>`; echoes `X-Request-Id` on all responses and includes `error.request_id` in every error JSON body.
- **Body Limits**: wraps every request body with `http.MaxBytesReader(w, r.Body, maxBodyBytes)` (default `1 MiB`, configurable via `Config.MaxBodyBytes`); oversized payloads return `413 Request Entity Too Large` with standard JSON `ErrorResponse`.
- **Timeouts**:
  - HTTP server sets `ReadHeaderTimeout` (default `5s`), `ReadTimeout` (default `15s`), and `IdleTimeout` (default `60s`).
  - Unary JSON handlers enforce `Config.RequestTimeout` (default `10s`) via request `context.WithTimeout` + deadline monitoring, returning `504 Gateway Timeout` (`request_timeout`) cleanly if exceeded before headers are written.
  - Streaming SSE (`GET /events`) clears any connection write deadline via `http.NewResponseController(w).SetWriteDeadline(time.Time{})` so long-lived streams remain open while inactive.
- **Standard Error Format**:
  ```json
  {
    "error": {
      "code": "invalid_request",
      "message": "human readable message",
      "request_id": "req-...",
      "details": ["optional validation failures"]
    }
  }
  ```

---

### 5. Live SSE Stream (`GET /events`) & Replay History (`GET /runs/{id}/events`)

- **Carried Event Types**:
  - Kernel events: `run`, `action`, `approval`, `outbox`, `ledger`
  - Crew / agent events: `agent_message`, `task_update`, `blackboard_write`, `agent_status`, `evaluation`, `lesson_proposed`
- **SSE Frame Format**:
  ```
  id: <monotonic-uint64>
  event: <event-type>
  data: <JSON envelope matching schemas/openapi.yaml#components/schemas/StreamEvent>

  ```
- **`Last-Event-ID` Resume**:
  - `SSEHub` maintains a bounded in-memory replay ring (`HistorySize`, default `1024`).
  - When a client connects with `Last-Event-ID: N` (valid non-negative integer):
    - If `N` is within or right before the retained window, all events with `id > N` are flushed first in order before live streaming resumes.
    - If `N` falls before the oldest retained event in memory (or events were evicted), the hub immediately emits a synthetic `event: gap` notification indicating the requested cursor, earliest retained ID, and instructions to query `GET /runs/{id}/events` for durable agent-event history before streaming available retained + live events.
- **Per-Listener Bounded Buffers & Drop Policy**:
  - Every subscriber gets a dedicated buffered channel of capacity `ListenerBufferSize` (default `64`, configurable for testing).
  - **Documented Drop Policy (`drop-oldest`, non-blocking)**: `Publish` MUST never block kernel execution. If a slow listener's buffer is full, `Publish` atomically pops the oldest queued event from that listener's buffer, enqueues the newest event, increments `listener.dropped` / hub `DroppedCount()`, and preserves non-blocking delivery so fast listeners and run handlers are never stalled by one slow client.
- **Durable Agent-Event Replay (`GET /runs/{id}/events`)**:
  - Every valid `POST /v1/agent-events` payload is validated against `schemas/agent-event.schema.json`, redacted for secrets before persistence, stored synchronously in `store.Store` (`SaveAgentEvent`), and broadcast via `SSEHub`.
  - Late-joining Mission Control UIs query `GET /runs/{id}/events` (with optional `after_seq`, `kind`, and `limit`) to replay full run history even across restarts or hub buffer eviction.

---

## Edge Cases & Failure Modes

- **Agent attempts Approval Plane endpoint or submits self-approval**: Agent listener omits approval endpoints (`404`); using `agentToken` against Approval Plane listener returns `401 Unauthorized`; attempting `Approve` as the action principal or `agent` kind returns `403 Forbidden`.
- **Approval replay or stale snapshot/policy commit**: Reusing a `consumed` or `rejected` approval fails (`409 Conflict`); expired approval fails (`409 Conflict`); commit with mismatched `approval_digest` fails (`403`/`409`).
- **Invalid `agent-event` or `grant` or `action` JSON**: Fails closed (`400 Bad Request` / `422 Unprocessable Entity` with Draft 2020-12 schema error details), never persisted, never broadcast.
- **Secret leakage prevention**: Secret patterns in submitted `agent_events` payloads, approval previews, and ledger payloads pass through `ledger.DefaultRedactor` before persistence or broadcast.
- **Malformed `Last-Event-ID`**: Non-integer `Last-Event-ID` header returns `400 Bad Request` (`invalid_request`) rather than silently dropping or resuming incorrectly.
- **Closed client during SSE**: Listener cleanly unsubscribes on `r.Context().Done()` without leaking goroutines (`go test -race`).

---

## Non-Goals (Deferred to Phases 4+)

- React Mission Control frontend bundle & `go:embed` static serving (Phase 5).
- Python / TypeScript generated client packages in `sdk/python` and `sdk/ts` (Phase 4/5).
- Daemon CLI subcommand integration wiring every flag into `revertly daemon` beyond optional API listener helpers cleanly covered here; full `crew` and `bench` integration (Phases 6–7).
- Postgres implementation of `store.Store` (SQLite remains the storage backend behind the `store.Store` interface).
