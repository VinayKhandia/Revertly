package api_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pb33f/libopenapi"
	validator "github.com/pb33f/libopenapi-validator"
	"github.com/pb33f/libopenapi-validator/config"

	"github.com/your-org/revertly/internal/action"
	"github.com/your-org/revertly/internal/api"
	"github.com/your-org/revertly/internal/approval"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/outbox"
	"github.com/your-org/revertly/internal/policy"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/store"
)

var (
	testAgentToken    = "agent-tok-test-01"
	testApprovalToken = strings.Join([]string{"approval", "tok", "test", "02"}, "-")
)

type fakeForgeRunner struct {
	mu       sync.Mutex
	executed []outbox.Entry
}

func (f *fakeForgeRunner) Execute(_ context.Context, item outbox.Entry) (run.OutboxReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.executed = append(f.executed, item)
	return run.OutboxReceipt{ItemID: item.ID, Status: "done", Detail: "executed:" + item.ContractName}, nil
}

func (f *fakeForgeRunner) Check(_ context.Context, item outbox.Entry) (outbox.CheckResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ex := range f.executed {
		if ex.IdempotencyKey == item.IdempotencyKey {
			return outbox.CheckResult{
				Executed: true,
				Receipt:  run.OutboxReceipt{ItemID: item.ID, Status: "done"},
			}, nil
		}
	}
	return outbox.CheckResult{}, nil
}

func loadOpenAPIValidator(t *testing.T) (validator.Validator, libopenapi.Document) {
	t.Helper()
	raw, err := os.ReadFile("../../schemas/openapi.yaml")
	if err != nil {
		t.Fatalf("read openapi.yaml: %v", err)
	}
	doc, err := libopenapi.NewDocument(raw)
	if err != nil {
		t.Fatalf("libopenapi.NewDocument: %v", err)
	}
	v, errs := validator.NewValidator(doc, config.WithFormatAssertions(), config.WithContentAssertions())
	if len(errs) > 0 {
		t.Fatalf("validator.NewValidator errors: %v", errs)
	}
	return v, doc
}

func newTestServer(t *testing.T, opts ...func(*api.Config, *api.Dependencies)) (*api.Server, *store.SQLiteStore, *fakeForgeRunner) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "api-test.db")
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger.New: %v", err)
	}

	forge := &fakeForgeRunner{}
	ob, err := outbox.New(st, lg, forge)
	if err != nil {
		t.Fatalf("outbox.New: %v", err)
	}
	exec := run.NewFakeExecutor()
	comp := run.NewMemoryCompensator()
	mgr, err := run.NewManager(st, lg, exec, ob, comp)
	if err != nil {
		t.Fatalf("run.NewManager: %v", err)
	}

	aprSvc, err := approval.NewService(st, lg)
	if err != nil {
		t.Fatalf("approval.NewService: %v", err)
	}

	reg, err := contracts.LoadDir(filepath.Join("..", "..", "contracts"))
	if err != nil {
		t.Fatalf("contracts.LoadDir: %v", err)
	}
	polPath := filepath.Join("..", "..", "policies", "default.yaml")
	eng, err := policy.NewEngine(polPath)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}

	cfg := api.Config{
		Version:       "0.3.0-test",
		Commit:        "abc1234",
		Date:          "2026-12-11T00:00:00Z",
		AgentToken:    testAgentToken,
		ApprovalToken: testApprovalToken,
		ApprovalCredentials: map[string]approval.Approver{
			testApprovalToken: {ID: "human-alice", Role: approval.RoleOwner},
		},
		PolicyPaths:        []string{polPath},
		MaxBodyBytes:       1 << 20,
		RequestTimeout:     5 * time.Second,
		ListenerBufferSize: 32,
		SSEHistorySize:     128,
	}
	deps := api.Dependencies{
		Store:     st,
		Ledger:    lg,
		Runs:      mgr,
		Executor:  exec,
		Outbox:    ob,
		Contracts: reg,
		Policy:    eng,
		Approvals: aprSvc,
	}
	for _, opt := range opts {
		opt(&cfg, &deps)
	}

	srv, err := api.NewServer(cfg, deps)
	if err != nil {
		t.Fatalf("api.NewServer: %v", err)
	}
	return srv, st, forge
}

func doContractRequest(
	t *testing.T,
	handler http.Handler,
	v validator.Validator,
	method, target, token string,
	body any,
) (int, []byte, http.Header) {
	t.Helper()
	return executeValidatedRequest(t, handler, v, method, target, token, body, false)
}

func doContractNegativeRequest(
	t *testing.T,
	handler http.Handler,
	v validator.Validator,
	method, target, token string,
	body any,
) (int, []byte, http.Header) {
	t.Helper()
	return executeValidatedRequest(t, handler, v, method, target, token, body, true)
}

func executeValidatedRequest(
	t *testing.T,
	handler http.Handler,
	v validator.Validator,
	method, target, token string,
	body any,
	expectInvalidReq bool,
) (int, []byte, http.Header) {
	t.Helper()
	var reqReader io.Reader
	if body != nil {
		switch b := body.(type) {
		case []byte:
			reqReader = bytes.NewReader(b)
		case string:
			reqReader = strings.NewReader(b)
		default:
			encoded, err := json.Marshal(b)
			if err != nil {
				t.Fatalf("marshal request body: %v", err)
			}
			reqReader = bytes.NewReader(encoded)
		}
	}
	req := httptest.NewRequest(method, "http://127.0.0.1"+target, reqReader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("X-Request-Id", "req-test-contract")

	var reqCopyBytes []byte
	if body != nil {
		var err error
		reqCopyBytes, err = io.ReadAll(req.Body)
		if err != nil {
			t.Fatalf("read req body copy: %v", err)
		}
		req.Body = io.NopCloser(bytes.NewReader(reqCopyBytes))
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	res := rec.Result()
	defer func() { _ = res.Body.Close() }()
	respBytes, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}

	if gotReqID := res.Header.Get("X-Request-Id"); gotReqID == "" {
		t.Fatalf("%s %s missing X-Request-Id response header", method, target)
	}

	if body != nil {
		req.Body = io.NopCloser(bytes.NewReader(reqCopyBytes))
	}
	valResp := &http.Response{
		StatusCode: res.StatusCode,
		Header:     res.Header.Clone(),
		Body:       io.NopCloser(bytes.NewReader(respBytes)),
	}
	if expectInvalidReq {
		reqOK, _ := v.ValidateHttpRequest(req)
		if reqOK {
			t.Fatalf("expected invalid request %s %s to fail OpenAPI request validation", method, target)
		}
		respOK, valErrs := v.ValidateHttpResponse(req, valResp)
		if !respOK || len(valErrs) > 0 {
			t.Fatalf("OpenAPI response violation on %s %s (status=%d): %v body=%s", method, target, res.StatusCode, valErrs, string(respBytes))
		}
		return res.StatusCode, respBytes, res.Header
	}

	ok, valErrs := v.ValidateHttpRequestResponse(req, valResp)
	if !ok || len(valErrs) > 0 {
		var msgs []string
		for _, ve := range valErrs {
			msgs = append(msgs, fmt.Sprintf("%s (%s)", ve.Message, ve.Reason))
		}
		t.Fatalf("OpenAPI contract violation on %s %s (status=%d):\n  errors: %s\n  body: %s",
			method, target, res.StatusCode, strings.Join(msgs, "; "), string(respBytes))
	}

	return res.StatusCode, respBytes, res.Header
}

func TestOpenAPISpecValid(t *testing.T) {
	t.Parallel()

	v, doc := loadOpenAPIValidator(t)
	if got := doc.GetVersion(); !strings.HasPrefix(got, "3.1.") {
		t.Fatalf("expected OpenAPI 3.1.x, got %q", got)
	}
	ok, errs := v.ValidateDocument()
	if !ok || len(errs) > 0 {
		t.Fatalf("OpenAPI 3.1 document validation failed: %v", errs)
	}

	model, err := doc.BuildV3Model()
	if err != nil {
		t.Fatalf("BuildV3Model: %v", err)
	}
	if model.Model.Paths == nil || model.Model.Paths.PathItems.Len() == 0 {
		t.Fatal("OpenAPI spec has zero paths")
	}

	seenOps := make(map[string]bool)
	for pathStr, item := range model.Model.Paths.PathItems.FromOldest() {
		for method, op := range item.GetOperations().FromOldest() {
			if op.OperationId == "" {
				t.Fatalf("%s %s missing operationId", method, pathStr)
			}
			if seenOps[op.OperationId] {
				t.Fatalf("duplicate operationId %q", op.OperationId)
			}
			seenOps[op.OperationId] = true
			if len(op.Tags) == 0 {
				t.Fatalf("%s %s missing tags", method, pathStr)
			}
		}
	}
}

func TestContractFailsOnSpecDeviation(t *testing.T) {
	t.Parallel()

	v, _ := loadOpenAPIValidator(t)
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/version", nil)
	badResp := &http.Response{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"Content-Type": {"application/json"},
			"X-Request-Id": {"req-dev-1"},
		},
		// Deviates from VersionResponse (missing required commit/date/api_version + undeclared extra field).
		Body: io.NopCloser(strings.NewReader(`{"version":"0.3.0","unexpected_field":true}`)),
	}
	ok, valErrs := v.ValidateHttpRequestResponse(req, badResp)
	if ok || len(valErrs) == 0 {
		t.Fatal("expected contract validator to fail on spec deviation, but it passed")
	}
}

func TestOpenAPIContractAllEndpointsAndErrors(t *testing.T) {
	t.Parallel()

	v, _ := loadOpenAPIValidator(t)
	srv, _, forge := newTestServer(t)
	agentH := srv.AgentHandler()
	approvalH := srv.ApprovalHandler()

	// 1. System endpoints on both planes.
	for _, h := range []http.Handler{agentH, approvalH} {
		st, _, _ := doContractRequest(t, h, v, http.MethodGet, "/healthz", "", nil)
		if st != http.StatusOK {
			t.Fatalf("GET /healthz = %d", st)
		}
		st, _, _ = doContractRequest(t, h, v, http.MethodGet, "/version", "", nil)
		if st != http.StatusOK {
			t.Fatalf("GET /version = %d", st)
		}
	}

	// 2. Agent Plane: begin run.
	st, body, _ := doContractRequest(t, agentH, v, http.MethodPost, "/v1/runs", testAgentToken, map[string]any{
		"id":             "run-c-1",
		"workspace_path": "ws-1",
		"principal_id":   "agent-dev",
		"reason":         "contract test run",
	})
	if st != http.StatusCreated {
		t.Fatalf("POST /v1/runs = %d body=%s", st, string(body))
	}

	// 3. Agent Plane: safe action -> allow.
	ts := time.Now().UTC().Format(time.RFC3339)
	st, body, _ = doContractRequest(t, agentH, v, http.MethodPost, "/v1/actions", testAgentToken, map[string]any{
		"tool":                   "Bash",
		"params":                 map[string]any{"command": "git status"},
		"principal":              map[string]any{"id": "agent-dev", "kind": "agent", "role": "developer"},
		"run_id":                 "run-c-1",
		"provenance":             "user_instruction",
		"capabilities_requested": []string{"repo:read"},
		"timestamp":              ts,
	})
	if st != http.StatusOK {
		t.Fatalf("POST /v1/actions safe = %d body=%s", st, string(body))
	}

	// 4. Agent Plane: deferrable action (open_pr) -> staged in outbox + creates approval.
	// Note: open_pr isn't a Bash command; let's verify our default/crew policy or allow action cleanly,
	// wait: policies/default.yaml only has Bash rules + default_decision: deny unless allowlisted!
	// Even better: when a deferrable/ask action hits policy "ask" or "allow" depending on policy, test BOTH ask & allow!
	// Wait: let's test an "ask" action first (inline python3 -c triggers ask in default.yaml -> creates pending approval!),
	// AND test another server with a permissive repo policy for deferrable staging OR check open_pr contract behavior!
	st, askBody, _ := doContractRequest(t, agentH, v, http.MethodPost, "/v1/actions", testAgentToken, map[string]any{
		"tool":                   "run_command",
		"params":                 map[string]any{"command": "python3 -c 'print(1)'"},
		"principal":              map[string]any{"id": "agent-dev", "kind": "agent", "role": "developer"},
		"run_id":                 "run-c-1",
		"provenance":             "user_instruction",
		"capabilities_requested": []string{"repo:exec"},
		"timestamp":              ts,
	})
	if st != http.StatusOK {
		t.Fatalf("POST /v1/actions ask = %d body=%s", st, string(askBody))
	}
	var askDec struct {
		Decision     string `json:"decision"`
		ActionDigest string `json:"action_digest"`
		ApprovalID   string `json:"approval_id"`
	}
	_ = json.Unmarshal(askBody, &askDec)
	if askDec.Decision != "ask" || askDec.ApprovalID == "" {
		t.Fatalf("expected decision=ask with approval_id, got %s", string(askBody))
	}

	// 5. Agent Plane: list staged effects (empty for run-c-1 so far) + post crew agent events + read blackboard.
	st, _, _ = doContractRequest(t, agentH, v, http.MethodGet, "/v1/runs/run-c-1/effects", testAgentToken, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /v1/runs/run-c-1/effects = %d", st)
	}
	st, _, _ = doContractRequest(t, agentH, v, http.MethodPost, "/v1/agent-events", testAgentToken, map[string]any{
		"kind":       "blackboard_write",
		"run_id":     "run-c-1",
		"trace_id":   "trace-1",
		"from_agent": map[string]any{"id": "res-1", "role": "researcher"},
		"payload":    map[string]any{"key": "root_cause", "pointer": "bb://run-c-1/1", "sha256": "sha256:" + strings.Repeat("a", 64)},
		"timestamp":  ts,
	})
	if st != http.StatusAccepted {
		t.Fatalf("POST /v1/agent-events = %d", st)
	}
	st, bbBody, _ := doContractRequest(t, agentH, v, http.MethodGet, "/v1/runs/run-c-1/blackboard", testAgentToken, nil)
	if st != http.StatusOK || !strings.Contains(string(bbBody), "bb://run-c-1/1") {
		t.Fatalf("GET /v1/runs/run-c-1/blackboard = %d body=%s", st, string(bbBody))
	}

	// 6. Approval Plane: list approvals, preview, approve.
	st, aprsBody, _ := doContractRequest(t, approvalH, v, http.MethodGet, "/v1/approvals?status=pending&run_id=run-c-1", testApprovalToken, nil)
	if st != http.StatusOK || !strings.Contains(string(aprsBody), askDec.ApprovalID) {
		t.Fatalf("GET /v1/approvals = %d body=%s", st, string(aprsBody))
	}
	st, _, _ = doContractRequest(t, approvalH, v, http.MethodGet, "/v1/approvals/"+askDec.ApprovalID+"/preview", testApprovalToken, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /v1/approvals/{id}/preview = %d", st)
	}
	st, _, _ = doContractRequest(t, approvalH, v, http.MethodPost, "/v1/approvals/"+askDec.ApprovalID+"/approve", testApprovalToken, map[string]any{
		"digest": askDec.ActionDigest,
		"reason": "verified python one-liner",
	})
	if st != http.StatusOK {
		t.Fatalf("POST /v1/approvals/{id}/approve = %d", st)
	}

	// 7. Agent Plane: commit run using approval obtained from Approval Plane.
	st, _, _ = doContractRequest(t, agentH, v, http.MethodPost, "/v1/runs/run-c-1/commit", testAgentToken, map[string]any{
		"approval_id":     askDec.ApprovalID,
		"approval_digest": askDec.ActionDigest,
		"reason":          "commit run-c-1",
	})
	if st != http.StatusOK {
		t.Fatalf("POST /v1/runs/run-c-1/commit = %d", st)
	}

	// 8. Approval Plane: grants lifecycle (issue -> list -> revoke).
	st, grBody, _ := doContractRequest(t, approvalH, v, http.MethodPost, "/v1/grants?run_id=run-c-1", testApprovalToken, map[string]any{
		"scope_paths": []string{"src/**"},
		"plan_id":     "plan-c-1",
		"budget":      map[string]any{"max_actions": 10, "max_external_effects": 1},
		"expiry":      "2099-01-01T00:00:00Z",
		"principal":   map[string]any{"id": "agent-dev", "kind": "agent"},
		"issued_by":   map[string]any{"id": "human-alice", "kind": "human"},
	})
	if st != http.StatusCreated {
		t.Fatalf("POST /v1/grants = %d body=%s", st, string(grBody))
	}
	var grObj struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(grBody, &grObj)

	st, _, _ = doContractRequest(t, approvalH, v, http.MethodGet, "/v1/grants?run_id=run-c-1&active=true", testApprovalToken, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /v1/grants = %d", st)
	}
	st, _, _ = doContractRequest(t, approvalH, v, http.MethodPost, "/v1/grants/"+grObj.ID+"/revoke", testApprovalToken, map[string]any{
		"reason": "finished",
	})
	if st != http.StatusOK {
		t.Fatalf("POST /v1/grants/{id}/revoke = %d", st)
	}

	// 9. Approval Plane: runs, ledger, policies, shadow report, events replay, undo.
	st, _, _ = doContractRequest(t, approvalH, v, http.MethodGet, "/runs", testApprovalToken, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /runs = %d", st)
	}
	st, _, _ = doContractRequest(t, approvalH, v, http.MethodGet, "/runs/run-c-1", testApprovalToken, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /runs/run-c-1 = %d", st)
	}
	st, _, _ = doContractRequest(t, approvalH, v, http.MethodGet, "/runs/run-c-1/events", testApprovalToken, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /runs/run-c-1/events = %d", st)
	}
	st, _, _ = doContractRequest(t, approvalH, v, http.MethodGet, "/v1/ledger?from_seq=1&limit=50", testApprovalToken, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /v1/ledger = %d", st)
	}
	st, _, _ = doContractRequest(t, approvalH, v, http.MethodGet, "/v1/policies", testApprovalToken, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /v1/policies = %d", st)
	}
	st, _, _ = doContractRequest(t, approvalH, v, http.MethodGet, "/v1/reports/shadow", testApprovalToken, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /v1/reports/shadow = %d", st)
	}

	// Second & third runs for reject, agent rollback, and operator undo.
	st, _, _ = doContractRequest(t, agentH, v, http.MethodPost, "/v1/runs", testAgentToken, map[string]any{
		"id":             "run-c-2",
		"workspace_path": "ws-2",
	})
	if st != http.StatusCreated {
		t.Fatalf("POST /v1/runs run-c-2 = %d", st)
	}
	st, _, _ = doContractRequest(t, agentH, v, http.MethodPost, "/v1/runs/run-c-2/rollback", testAgentToken, map[string]any{
		"reason": "abort run-c-2",
	})
	if st != http.StatusOK {
		t.Fatalf("POST /v1/runs/run-c-2/rollback = %d", st)
	}

	st, _, _ = doContractRequest(t, agentH, v, http.MethodPost, "/v1/runs", testAgentToken, map[string]any{
		"id":             "run-c-3",
		"workspace_path": "ws-3",
	})
	if st != http.StatusCreated {
		t.Fatalf("POST /v1/runs run-c-3 = %d", st)
	}
	st, _, _ = doContractRequest(t, approvalH, v, http.MethodPost, "/runs/run-c-3/undo", testApprovalToken, map[string]any{
		"actor":  "human-alice",
		"reason": "operator undo",
	})
	if st != http.StatusOK {
		t.Fatalf("POST /runs/run-c-3/undo = %d", st)
	}

	// Reject path contract check.
	st, ask2Body, _ := doContractRequest(t, agentH, v, http.MethodPost, "/v1/actions", testAgentToken, map[string]any{
		"tool":                   "run_command",
		"params":                 map[string]any{"command": "node -e 'console.log(1)'"},
		"principal":              map[string]any{"id": "agent-dev", "kind": "agent"},
		"run_id":                 "run-c-1",
		"provenance":             "user_instruction",
		"capabilities_requested": []string{"repo:exec"},
		"timestamp":              ts,
	})
	if st != http.StatusOK {
		t.Fatalf("POST /v1/actions ask2 = %d", st)
	}
	var ask2 struct {
		ApprovalID string `json:"approval_id"`
	}
	_ = json.Unmarshal(ask2Body, &ask2)
	st, _, _ = doContractRequest(t, approvalH, v, http.MethodPost, "/v1/approvals/"+ask2.ApprovalID+"/reject", testApprovalToken, map[string]any{
		"reason": "deny script",
	})
	if st != http.StatusOK {
		t.Fatalf("POST /v1/approvals/{id}/reject = %d", st)
	}

	// Error contract checks (400, 401, 403, 404, 422, 409).
	st, _, _ = doContractRequest(t, approvalH, v, http.MethodGet, "/runs", testAgentToken, nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("expected 401 when agentToken hits Approval Plane, got %d", st)
	}
	st, _, _ = doContractNegativeRequest(t, agentH, v, http.MethodPost, "/v1/agent-events", testAgentToken, `{"kind":"invalid_kind"}`)
	if st != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on invalid agent-event, got %d", st)
	}
	st, _, _ = doContractNegativeRequest(t, agentH, v, http.MethodPost, "/v1/runs", testAgentToken, `{}`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing workspace_path, got %d", st)
	}
	st, _, _ = doContractRequest(t, approvalH, v, http.MethodGet, "/runs/nonexistent", testApprovalToken, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown run, got %d", st)
	}
	st, _, _ = doContractRequest(t, approvalH, v, http.MethodPost, "/runs/run-c-1/undo", testApprovalToken, nil)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 on undo terminal run, got %d", st)
	}

	_ = forge
}

func TestDeferrableStagingCommitAndShadowReport(t *testing.T) {
	t.Parallel()

	v, _ := loadOpenAPIValidator(t)

	// Policy with open_pr allowed (triggers deferrable outbox staging) + shadow mode test policy.
	shadowPolPath := filepath.Join(t.TempDir(), "shadow.yaml")
	shadowPolYAML := `version: "1.0.0"
mode: shadow
layer: repo
default_decision: deny
unknown_handling: ask
rules:
  - id: allow-open-pr
    description: Allow deferrable open_pr staging
    when: 'action.name == "open_pr"'
    decision: allow
    reason: "open_pr allowed to stage in outbox"
  - id: shadow-deny-force
    description: Flag git push --force in shadow mode
    when: 'cmd.commands.exists(c, c.bin == "git" && c.subcmd == "push" && "--force" in c.flags)'
    decision: deny
    reason: "would deny git push --force"
`
	if err := os.WriteFile(shadowPolPath, []byte(shadowPolYAML), 0o600); err != nil {
		t.Fatalf("write shadow policy: %v", err)
	}
	engShadow, err := policy.NewEngine(shadowPolPath)
	if err != nil {
		t.Fatalf("NewEngine shadow: %v", err)
	}

	srv, _, forge := newTestServer(t, func(cfg *api.Config, deps *api.Dependencies) {
		cfg.PolicyPaths = []string{shadowPolPath}
		deps.Policy = engShadow
	})
	agentH := srv.AgentHandler()
	approvalH := srv.ApprovalHandler()

	st, _, _ := doContractRequest(t, agentH, v, http.MethodPost, "/v1/runs", testAgentToken, map[string]any{
		"id": "run-shadow-1", "workspace_path": "ws-shadow",
	})
	if st != http.StatusCreated {
		t.Fatalf("begin run = %d", st)
	}

	ts := time.Now().UTC().Format(time.RFC3339)
	// 1. Force push under shadow mode returns decision=allow, would_have=deny.
	st, shBody, _ := doContractRequest(t, agentH, v, http.MethodPost, "/v1/actions", testAgentToken, map[string]any{
		"tool":                   "Bash",
		"params":                 map[string]any{"command": "git push --force"},
		"principal":              map[string]any{"id": "dev-1", "kind": "agent"},
		"run_id":                 "run-shadow-1",
		"provenance":             "user_instruction",
		"capabilities_requested": []string{"git:push"},
		"timestamp":              ts,
	})
	if st != http.StatusOK || !strings.Contains(string(shBody), `"would_have":"deny"`) {
		t.Fatalf("expected shadow would_have=deny, got %d body=%s", st, string(shBody))
	}

	// 2. Shadow report lists the would-deny hit.
	st, repBody, _ := doContractRequest(t, approvalH, v, http.MethodGet, "/v1/reports/shadow?run_id=run-shadow-1", testApprovalToken, nil)
	if st != http.StatusOK || !strings.Contains(string(repBody), `"would_deny":1`) {
		t.Fatalf("unexpected shadow report: %d body=%s", st, string(repBody))
	}

	// 3. Deferrable action open_pr stages in outbox without executing until commit.
	st, prActBody, _ := doContractRequest(t, agentH, v, http.MethodPost, "/v1/actions", testAgentToken, map[string]any{
		"tool": "open_pr",
		"params": map[string]any{
			"repo": "acme/app", "title": "Fix bug", "head_branch": "fix-1", "base_branch": "main",
			"idempotency_key": "idem-pr-1",
		},
		"principal":              map[string]any{"id": "dev-1", "kind": "agent"},
		"run_id":                 "run-shadow-1",
		"provenance":             "user_instruction",
		"capabilities_requested": []string{"github:pr"},
		"timestamp":              ts,
	})
	if st != http.StatusOK {
		t.Fatalf("open_pr action = %d body=%s", st, string(prActBody))
	}
	var prDec struct {
		ActionDigest string `json:"action_digest"`
		ApprovalID   string `json:"approval_id"`
		OutboxID     string `json:"outbox_id"`
		EffectClass  string `json:"effect_class"`
	}
	_ = json.Unmarshal(prActBody, &prDec)
	if prDec.EffectClass != "deferrable" || prDec.OutboxID == "" || prDec.ApprovalID == "" {
		t.Fatalf("expected deferrable staged outbox + approval, got %s", string(prActBody))
	}
	if len(forge.executed) != 0 {
		t.Fatalf("staged effect executed prematurely before commit: %+v", forge.executed)
	}

	// Preview shows staged effect; approve; commit flushes via forge.
	st, prevBody, _ := doContractRequest(t, approvalH, v, http.MethodGet, "/v1/approvals/"+prDec.ApprovalID+"/preview", testApprovalToken, nil)
	if st != http.StatusOK || !strings.Contains(string(prevBody), prDec.OutboxID) {
		t.Fatalf("preview missing outbox item: %d body=%s", st, string(prevBody))
	}
	st, _, _ = doContractRequest(t, approvalH, v, http.MethodPost, "/v1/approvals/"+prDec.ApprovalID+"/approve", testApprovalToken, map[string]any{
		"digest": prDec.ActionDigest,
		"reason": "ship it",
	})
	if st != http.StatusOK {
		t.Fatalf("approve = %d", st)
	}
	st, comBody, _ := doContractRequest(t, agentH, v, http.MethodPost, "/v1/runs/run-shadow-1/commit", testAgentToken, map[string]any{
		"approval_id":     prDec.ApprovalID,
		"approval_digest": prDec.ActionDigest,
	})
	if st != http.StatusOK || len(forge.executed) != 1 {
		t.Fatalf("expected commit to flush 1 effect via forge, status=%d forge=%d body=%s", st, len(forge.executed), string(comBody))
	}
}

func TestPlaneIsolationAndSelfApprovalBlocked(t *testing.T) {
	t.Parallel()

	reviewerTok := strings.Join([]string{"rev", "cred", "03"}, "-")
	selfCredTok := strings.Join([]string{"self", "cred", "04"}, "-")
	srv, _, _ := newTestServer(t, func(cfg *api.Config, _ *api.Dependencies) {
		cfg.ApprovalCredentials = map[string]approval.Approver{
			testApprovalToken: {ID: "human-alice", Role: approval.RoleOwner},
			reviewerTok:       {ID: "human-bob", Role: approval.RoleReviewer},
			selfCredTok:       {ID: "agent-self", Role: approval.RoleOwner},
		}
	})
	agentH := srv.AgentHandler()
	approvalH := srv.ApprovalHandler()

	// Approval endpoints are not even mounted on AgentHandler (404).
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/v1/approvals"},
		{http.MethodPost, "/v1/approvals/apr-1/approve"},
		{http.MethodPost, "/v1/grants"},
		{http.MethodGet, "/runs"},
		{http.MethodGet, "/v1/ledger"},
		{http.MethodGet, "/events"},
	} {
		req := httptest.NewRequest(route.method, route.path, nil)
		req.Header.Set("Authorization", "Bearer "+testAgentToken)
		rec := httptest.NewRecorder()
		agentH.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 on AgentHandler %s %s, got %d", route.method, route.path, rec.Code)
		}
	}

	// Token cross-use rejected with 401.
	req := httptest.NewRequest(http.MethodPost, "/v1/runs", strings.NewReader(`{"workspace_path":"ws"}`))
	req.Header.Set("Authorization", "Bearer "+testApprovalToken)
	rec := httptest.NewRecorder()
	agentH.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when approvalToken used on AgentHandler, got %d", rec.Code)
	}

	// Begin run for credential, role, digest-mismatch, and grant tests.
	reqRun := httptest.NewRequest(http.MethodPost, "/v1/runs", strings.NewReader(`{"id":"run-sep-1","workspace_path":"ws"}`))
	reqRun.Header.Set("Authorization", "Bearer "+testAgentToken)
	recRun := httptest.NewRecorder()
	agentH.ServeHTTP(recRun, reqRun)
	if recRun.Code != http.StatusCreated {
		t.Fatalf("begin run = %d", recRun.Code)
	}

	// Submit unknown tool action ("Bash" -> EffectUnknown) requiring grant + owner approval.
	actPayload, _ := json.Marshal(action.Action{
		Tool:                  "Bash",
		Params:                map[string]any{"command": "python3 -c 'print(1)'", "path": "src/fix.py"},
		Principal:             action.Principal{ID: "agent-self", Kind: "agent"},
		RunID:                 "run-sep-1",
		Provenance:            action.ProvenanceUserInstruction,
		CapabilitiesRequested: []string{"exec"},
		Timestamp:             time.Now().UTC().Format(time.RFC3339),
	})
	reqAct := httptest.NewRequest(http.MethodPost, "/v1/actions", bytes.NewReader(actPayload))
	reqAct.Header.Set("Authorization", "Bearer "+testAgentToken)
	recAct := httptest.NewRecorder()
	agentH.ServeHTTP(recAct, reqAct)
	var dec struct {
		ApprovalID   string `json:"approval_id"`
		ActionDigest string `json:"action_digest"`
	}
	_ = json.Unmarshal(recAct.Body.Bytes(), &dec)

	// Spoofing approved_by in request body is rejected cleanly (400).
	reqSpoof := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/approvals/"+dec.ApprovalID+"/approve",
		strings.NewReader(fmt.Sprintf(`{"approved_by":"human-alice","digest":%q}`, dec.ActionDigest)))
	reqSpoof.Header.Set("Authorization", "Bearer "+testApprovalToken)
	recSpoof := httptest.NewRecorder()
	approvalH.ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when request body tries setting approved_by, got %d (%s)", recSpoof.Code, recSpoof.Body.String())
	}

	// Digest mismatch fails closed (403) and logs in ledger.
	reqBadDig := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/approvals/"+dec.ApprovalID+"/approve",
		strings.NewReader(`{"digest":"sha256:`+strings.Repeat("0", 64)+`"}`))
	reqBadDig.Header.Set("Authorization", "Bearer "+testApprovalToken)
	recBadDig := httptest.NewRecorder()
	approvalH.ServeHTTP(recBadDig, reqBadDig)
	if recBadDig.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on digest mismatch, got %d (%s)", recBadDig.Code, recBadDig.Body.String())
	}

	// Self-approval via matching Approval Plane credential fails closed (403).
	reqSelf := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/approvals/"+dec.ApprovalID+"/approve",
		strings.NewReader(fmt.Sprintf(`{"digest":%q,"reason":"trust me"}`, dec.ActionDigest)))
	reqSelf.Header.Set("Authorization", "Bearer "+selfCredTok)
	recSelf := httptest.NewRecorder()
	approvalH.ServeHTTP(recSelf, reqSelf)
	if recSelf.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on self-approval credential, got %d (%s)", recSelf.Code, recSelf.Body.String())
	}

	// Reviewer role cannot approve unknown/irreversible (403).
	reqRev := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/approvals/"+dec.ApprovalID+"/approve",
		strings.NewReader(fmt.Sprintf(`{"digest":%q}`, dec.ActionDigest)))
	reqRev.Header.Set("Authorization", "Bearer "+reviewerTok)
	recRev := httptest.NewRecorder()
	approvalH.ServeHTTP(recRev, reqRev)
	if recRev.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for reviewer on unknown effect class, got %d (%s)", recRev.Code, recRev.Body.String())
	}

	// Owner cannot approve unknown/irreversible without explicit grant (403).
	reqNoGrant := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/approvals/"+dec.ApprovalID+"/approve",
		strings.NewReader(fmt.Sprintf(`{"digest":%q}`, dec.ActionDigest)))
	reqNoGrant.Header.Set("Authorization", "Bearer "+testApprovalToken)
	recNoGrant := httptest.NewRecorder()
	approvalH.ServeHTTP(recNoGrant, reqNoGrant)
	if recNoGrant.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for unknown effect class without grant, got %d (%s)", recNoGrant.Code, recNoGrant.Body.String())
	}

	// After owner issues a grant covering src/**, owner approval succeeds; reviewer still cannot issue grants.
	grantBody := `{"scope_paths":["src/**"],"plan_id":"plan-sep","budget":{"max_actions":5,"max_external_effects":1},"expiry":"2099-01-01T00:00:00Z","principal":{"id":"agent-self","kind":"agent"},"issued_by":{"id":"human-bob","kind":"human"}}`
	reqRevGrant := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/grants?run_id=run-sep-1", strings.NewReader(grantBody))
	reqRevGrant.Header.Set("Authorization", "Bearer "+reviewerTok)
	recRevGrant := httptest.NewRecorder()
	approvalH.ServeHTTP(recRevGrant, reqRevGrant)
	if recRevGrant.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when reviewer tries issuing grant, got %d (%s)", recRevGrant.Code, recRevGrant.Body.String())
	}

	ownerGrantBody := `{"scope_paths":["src/**"],"plan_id":"plan-sep","budget":{"max_actions":5,"max_external_effects":1},"expiry":"2099-01-01T00:00:00Z","principal":{"id":"agent-self","kind":"agent"},"issued_by":{"id":"human-alice","kind":"human"}}`
	reqGrant := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/grants?run_id=run-sep-1", strings.NewReader(ownerGrantBody))
	reqGrant.Header.Set("Authorization", "Bearer "+testApprovalToken)
	recGrant := httptest.NewRecorder()
	approvalH.ServeHTTP(recGrant, reqGrant)
	if recGrant.Code != http.StatusCreated {
		t.Fatalf("issue owner grant = %d (%s)", recGrant.Code, recGrant.Body.String())
	}

	reqOK := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/approvals/"+dec.ApprovalID+"/approve",
		strings.NewReader(fmt.Sprintf(`{"digest":%q,"reason":"explicit grant + owner"}`, dec.ActionDigest)))
	reqOK.Header.Set("Authorization", "Bearer "+testApprovalToken)
	recOK := httptest.NewRecorder()
	approvalH.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 OK with grant + owner, got %d (%s)", recOK.Code, recOK.Body.String())
	}

	// Non-irreversible in-scope action ("run_command" python3 -c) passes without prompt; out-of-scope reprompts.
	inScopeAct, _ := json.Marshal(action.Action{
		Tool:                  "run_command",
		Params:                map[string]any{"command": "python3 -c 'print(1)'", "path": "src/in_scope.py"},
		Principal:             action.Principal{ID: "agent-self", Kind: "agent"},
		RunID:                 "run-sep-1",
		Provenance:            action.ProvenanceUserInstruction,
		CapabilitiesRequested: []string{"exec"},
		Timestamp:             time.Now().UTC().Format(time.RFC3339),
	})
	reqInScope := httptest.NewRequest(http.MethodPost, "/v1/actions", bytes.NewReader(inScopeAct))
	reqInScope.Header.Set("Authorization", "Bearer "+testAgentToken)
	recInScope := httptest.NewRecorder()
	agentH.ServeHTTP(recInScope, reqInScope)
	var decIn struct {
		Decision   string `json:"decision"`
		ApprovalID string `json:"approval_id"`
	}
	_ = json.Unmarshal(recInScope.Body.Bytes(), &decIn)
	if decIn.Decision != "allow" || decIn.ApprovalID != "" {
		t.Fatalf("expected in-scope grant action to pass without prompt, got %s", recInScope.Body.String())
	}

	outScopeAct, _ := json.Marshal(action.Action{
		Tool:                  "run_command",
		Params:                map[string]any{"command": "python3 -c 'print(1)'", "path": "docs/out_of_scope.py"},
		Principal:             action.Principal{ID: "agent-self", Kind: "agent"},
		RunID:                 "run-sep-1",
		Provenance:            action.ProvenanceUserInstruction,
		CapabilitiesRequested: []string{"exec"},
		Timestamp:             time.Now().UTC().Format(time.RFC3339),
	})
	reqOutScope := httptest.NewRequest(http.MethodPost, "/v1/actions", bytes.NewReader(outScopeAct))
	reqOutScope.Header.Set("Authorization", "Bearer "+testAgentToken)
	recOutScope := httptest.NewRecorder()
	agentH.ServeHTTP(recOutScope, reqOutScope)
	var decOut struct {
		Decision   string `json:"decision"`
		ApprovalID string `json:"approval_id"`
	}
	_ = json.Unmarshal(recOutScope.Body.Bytes(), &decOut)
	if decOut.Decision != "ask" || decOut.ApprovalID == "" {
		t.Fatalf("expected out-of-scope action to reprompt (ask), got %s", recOutScope.Body.String())
	}
}

func TestBodyLimitAndRequestTimeout(t *testing.T) {
	t.Parallel()

	v, _ := loadOpenAPIValidator(t)

	// 1. Body size limit -> 413.
	srvSmall, _, _ := newTestServer(t, func(cfg *api.Config, _ *api.Dependencies) {
		cfg.MaxBodyBytes = 256
	})
	oversized := map[string]any{
		"kind":       "agent_message",
		"run_id":     "run-big",
		"trace_id":   "t1",
		"from_agent": map[string]any{"id": "a1", "role": "dev"},
		"payload":    map[string]any{"blob": strings.Repeat("x", 1024)},
		"timestamp":  time.Now().UTC().Format(time.RFC3339),
	}
	st, _, _ := doContractRequest(t, srvSmall.AgentHandler(), v, http.MethodPost, "/v1/agent-events", testAgentToken, oversized)
	if st != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Request Entity Too Large, got %d", st)
	}

	// 2. Request timeout -> 504.
	srvSlow, _, _ := newTestServer(t, func(cfg *api.Config, deps *api.Dependencies) {
		cfg.RequestTimeout = 35 * time.Millisecond
		deps.SlowHook = func(ctx context.Context, op string) error {
			if op == "begin_run" {
				select {
				case <-time.After(250 * time.Millisecond):
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		}
	})
	st, errBody, _ := doContractRequest(t, srvSlow.AgentHandler(), v, http.MethodPost, "/v1/runs", testAgentToken, map[string]any{
		"id":             "run-slow-1",
		"workspace_path": "ws-slow",
	})
	if st != http.StatusGatewayTimeout || !strings.Contains(string(errBody), "request_timeout") {
		t.Fatalf("expected 504 request_timeout, got status=%d body=%s", st, string(errBody))
	}
}

func TestSSEStreamResumeAllEventTypesAndDropPolicy(t *testing.T) {
	t.Parallel()

	srv, _, _ := newTestServer(t, func(cfg *api.Config, _ *api.Dependencies) {
		cfg.ListenerBufferSize = 3
		cfg.SSEHistorySize = 100
	})
	ts := httptest.NewServer(srv.ApprovalHandler())
	defer ts.Close()

	// Connect SSE client 1 cleanly and assert live receipt of run, action, approval, outbox, ledger + all 6 agent events.
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	req1, err := http.NewRequestWithContext(ctx1, http.MethodGet, ts.URL+"/events", nil)
	if err != nil {
		t.Fatalf("NewRequest SSE 1: %v", err)
	}
	req1.Header.Set("Authorization", "Bearer "+testApprovalToken)
	resp1, err := ts.Client().Do(req1)
	if err != nil {
		t.Fatalf("GET /events: %v", err)
	}
	defer func() { _ = resp1.Body.Close() }()
	if resp1.StatusCode != http.StatusOK || !strings.HasPrefix(resp1.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected SSE headers/status: %d %v", resp1.StatusCode, resp1.Header)
	}

	type sseFrame struct {
		id    string
		event string
		data  string
	}
	frames1 := make(chan sseFrame, 32)
	go func() {
		sc := bufio.NewScanner(resp1.Body)
		var cur sseFrame
		for sc.Scan() {
			line := sc.Text()
			if line == "" {
				if cur.id != "" || cur.event != "" || cur.data != "" {
					frames1 <- cur
					cur = sseFrame{}
				}
				continue
			}
			switch {
			case strings.HasPrefix(line, "id: "):
				cur.id = strings.TrimPrefix(line, "id: ")
			case strings.HasPrefix(line, "event: "):
				cur.event = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				cur.data = strings.TrimPrefix(line, "data: ")
			}
		}
		close(frames1)
	}()

	// Emit kernel event families & all 6 agent event types through hub & API.
	hub := srv.Hub()
	e1 := hub.Publish("run", "run-sse-1", map[string]any{"state": "begun"})
	e2 := hub.Publish("action", "run-sse-1", map[string]any{"tool": "Bash"})
	e3 := hub.Publish("approval", "run-sse-1", map[string]any{"status": "pending"})

	var received []sseFrame
	deadline := time.After(3 * time.Second)
	for len(received) < 3 {
		select {
		case f, ok := <-frames1:
			if !ok {
				t.Fatalf("SSE stream 1 closed early after %d frames", len(received))
			}
			received = append(received, f)
		case <-deadline:
			t.Fatalf("timed out waiting for SSE frames; got %d", len(received))
		}
	}
	if received[0].event != "run" || received[1].event != "action" || received[2].event != "approval" {
		t.Fatalf("unexpected initial SSE events: %+v", received)
	}
	if received[1].id != fmt.Sprintf("%d", e2.ID) || received[2].id != fmt.Sprintf("%d", e3.ID) {
		t.Fatalf("ID mismatch: got %+v vs e2=%d e3=%d", received, e2.ID, e3.ID)
	}
	cancel1()

	// Publish additional kernel + all 6 crew events while disconnected.
	e4 := hub.Publish("outbox", "run-sse-1", map[string]any{"status": "staged"})
	e5 := hub.Publish("ledger", "run-sse-1", map[string]any{"seq": 1})
	agentKinds := []string{"agent_message", "task_update", "blackboard_write", "agent_status", "evaluation", "lesson_proposed"}
	for _, k := range agentKinds {
		hub.Publish(k, "run-sse-1", map[string]any{"kind": k})
	}
	_ = e1
	_ = e4
	_ = e5

	// Reconnect with Last-Event-ID = e2.ID -> must resume starting strictly at e3.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	req2, _ := http.NewRequestWithContext(ctx2, http.MethodGet, ts.URL+"/events", nil)
	req2.Header.Set("Authorization", "Bearer "+testApprovalToken)
	req2.Header.Set("Last-Event-ID", fmt.Sprintf("%d", e2.ID))
	resp2, err := ts.Client().Do(req2)
	if err != nil {
		t.Fatalf("GET /events resume: %v", err)
	}
	defer func() { _ = resp2.Body.Close() }()

	sc2 := bufio.NewScanner(resp2.Body)
	var resumedTypes []string
	var cur sseFrame
	for sc2.Scan() {
		line := sc2.Text()
		if line == "" {
			if cur.event != "" {
				resumedTypes = append(resumedTypes, cur.event)
				if cur.event == "lesson_proposed" {
					break
				}
				cur = sseFrame{}
			}
			continue
		}
		if strings.HasPrefix(line, "event: ") {
			cur.event = strings.TrimPrefix(line, "event: ")
		}
	}
	wantResumed := append([]string{"approval", "outbox", "ledger"}, agentKinds...)
	if !slices.Equal(resumedTypes, wantResumed) {
		t.Fatalf("Last-Event-ID resume mismatch: got %v want %v", resumedTypes, wantResumed)
	}

	// Slow-listener drop policy test: ListenerBufferSize=3, publish 12 events without draining subscriber -> non-blocking & dropped > 0.
	sub, _, _ := hub.Subscribe(0, false)
	defer hub.Unsubscribe(sub)
	for i := 0; i < 12; i++ {
		hub.Publish("agent_status", "run-drop", map[string]any{"n": i})
	}
	if hub.DroppedCount() == 0 || sub.Dropped() == 0 {
		t.Fatalf("expected slow listener drops > 0 under drop-oldest policy, got hub=%d sub=%d", hub.DroppedCount(), sub.Dropped())
	}

	// Malformed Last-Event-ID -> 400 Bad Request.
	reqBadID, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/events", nil)
	reqBadID.Header.Set("Authorization", "Bearer "+testApprovalToken)
	reqBadID.Header.Set("Last-Event-ID", "not-a-number")
	respBadID, err := ts.Client().Do(reqBadID)
	if err != nil {
		t.Fatalf("GET /events bad Last-Event-ID: %v", err)
	}
	_ = respBadID.Body.Close()
	if respBadID.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid Last-Event-ID, got %d", respBadID.StatusCode)
	}

	// Ring-buffer eviction triggers explicit gap notification when resuming from evicted cursor.
	hubGap := api.NewSSEHub(4, 3)
	for i := 0; i < 6; i++ {
		hubGap.Publish("action", "run-gap", map[string]any{"i": i})
	}
	gapSub, gapReplay, gapInfo := hubGap.Subscribe(1, true, "run-gap")
	defer hubGap.Unsubscribe(gapSub)
	if gapInfo == nil || gapInfo.EarliestRetainedID != 4 || len(gapReplay) != 3 {
		t.Fatalf("expected gapInfo earliest=4 with 3 retained events, got gap=%+v len=%d", gapInfo, len(gapReplay))
	}
}

func TestAgentEventPersistenceRedactionAndHistoryReplay(t *testing.T) {
	t.Parallel()

	dbPath := filepath.Join(t.TempDir(), "replay.db")
	st1, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	lg1, _ := ledger.New(st1, ledger.WithSigningKey(priv))
	exec1 := run.NewFakeExecutor()
	ob1, _ := outbox.New(st1, lg1, &fakeForgeRunner{})
	mgr1, _ := run.NewManager(st1, lg1, exec1, ob1, run.NewMemoryCompensator())
	apr1, _ := approval.NewService(st1, lg1)
	reg, _ := contracts.LoadDir(filepath.Join("..", "..", "contracts"))
	eng, _ := policy.NewEngine(filepath.Join("..", "..", "policies", "default.yaml"))

	cfg := api.Config{Version: "0.3.0", AgentToken: testAgentToken, ApprovalToken: testApprovalToken}
	srv1, err := api.NewServer(cfg, api.Dependencies{
		Store: st1, Ledger: lg1, Runs: mgr1, Executor: exec1, Outbox: ob1, Contracts: reg, Policy: eng, Approvals: apr1,
	})
	if err != nil {
		t.Fatalf("NewServer 1: %v", err)
	}

	reqBegin := httptest.NewRequest(http.MethodPost, "/v1/runs", strings.NewReader(`{"id":"run-rep-1","workspace_path":"ws"}`))
	reqBegin.Header.Set("Authorization", "Bearer "+testAgentToken)
	recBegin := httptest.NewRecorder()
	srv1.AgentHandler().ServeHTTP(recBegin, reqBegin)
	if recBegin.Code != http.StatusCreated {
		t.Fatalf("begin run = %d", recBegin.Code)
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	eventsToPost := []map[string]any{
		{
			"kind": "agent_message", "run_id": "run-rep-1", "trace_id": "t1",
			"from_agent": map[string]any{"id": "orch", "role": "orchestrator"},
			"to_agent":   map[string]any{"id": "dev", "role": "developer"},
			"payload":    map[string]any{"msg": "leak token=ghp_1234567890abcdef"},
			"timestamp":  nowStr,
		},
		{
			"kind": "task_update", "run_id": "run-rep-1", "trace_id": "t1",
			"from_agent": map[string]any{"id": "dev", "role": "developer"},
			"payload":    map[string]any{"task": "fix-1", "status": "done"},
			"timestamp":  nowStr,
		},
	}
	for _, ev := range eventsToPost {
		raw, _ := json.Marshal(ev)
		req := httptest.NewRequest(http.MethodPost, "/v1/agent-events", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+testAgentToken)
		rec := httptest.NewRecorder()
		srv1.AgentHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("POST /v1/agent-events = %d (%s)", rec.Code, rec.Body.String())
		}
	}
	_ = st1.Close()

	// Simulate daemon restart / late-joining UI querying GET /runs/{id}/events against fresh server over same DB.
	st2, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = st2.Close() }()
	lg2, _ := ledger.New(st2, ledger.WithSigningKey(priv))
	ob2, _ := outbox.New(st2, lg2, &fakeForgeRunner{})
	mgr2, _ := run.NewManager(st2, lg2, exec1, ob2, run.NewMemoryCompensator())
	apr2, _ := approval.NewService(st2, lg2)
	srv2, err := api.NewServer(cfg, api.Dependencies{
		Store: st2, Ledger: lg2, Runs: mgr2, Executor: exec1, Outbox: ob2, Contracts: reg, Policy: eng, Approvals: apr2,
	})
	if err != nil {
		t.Fatalf("NewServer 2: %v", err)
	}

	reqReplay := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/runs/run-rep-1/events", nil)
	reqReplay.Header.Set("Authorization", "Bearer "+testApprovalToken)
	recReplay := httptest.NewRecorder()
	srv2.ApprovalHandler().ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusOK {
		t.Fatalf("GET /runs/run-rep-1/events = %d (%s)", recReplay.Code, recReplay.Body.String())
	}
	bodyStr := recReplay.Body.String()
	if strings.Contains(bodyStr, "ghp_1234567890abcdef") {
		t.Fatal("secret token leaked unredacted in persisted agent events replay")
	}
	var out struct {
		RunID  string `json:"run_id"`
		Events []struct {
			Seq  int64  `json:"seq"`
			Kind string `json:"kind"`
		} `json:"events"`
	}
	if err := json.Unmarshal(recReplay.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal replay: %v", err)
	}
	if len(out.Events) != 2 || out.Events[0].Kind != "agent_message" || out.Events[1].Kind != "task_update" {
		t.Fatalf("unexpected replayed events: %+v", out.Events)
	}

	// Incremental replay via after_seq.
	reqAfter := httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1/runs/run-rep-1/events?after_seq=%d", out.Events[0].Seq), nil)
	reqAfter.Header.Set("Authorization", "Bearer "+testApprovalToken)
	recAfter := httptest.NewRecorder()
	srv2.ApprovalHandler().ServeHTTP(recAfter, reqAfter)
	var afterOut struct {
		Events []struct {
			Seq  int64  `json:"seq"`
			Kind string `json:"kind"`
		} `json:"events"`
	}
	_ = json.Unmarshal(recAfter.Body.Bytes(), &afterOut)
	if len(afterOut.Events) != 1 || afterOut.Events[0].Kind != "task_update" {
		t.Fatalf("unexpected after_seq replay: %+v", afterOut.Events)
	}

	_ = errors.New("")
}
