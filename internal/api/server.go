// Package api implements the separated Agent Plane and Approval Plane HTTP/SSE control servers
// backed by OpenAPI 3.1 contracts (schemas/openapi.yaml), bounded request middleware,
// digest-bound approvals, agent-event persistence, and resumable SSE telemetry.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/your-org/revertly/internal/action"
	"github.com/your-org/revertly/internal/approval"
	"github.com/your-org/revertly/internal/auth"
	"github.com/your-org/revertly/internal/cmdparse"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/outbox"
	"github.com/your-org/revertly/internal/policy"
	"github.com/your-org/revertly/internal/preview"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/schemas"
	"github.com/your-org/revertly/internal/store"
)

const (
	defaultMaxBodyBytes   int64 = 1 << 20 // 1 MiB
	defaultRequestTimeout       = 10 * time.Second
	apiSpecVersion              = "0.3.0"
)

// Config configures separated Agent Plane and Approval Plane HTTP servers, timeouts, and limits.
type Config struct {
	Version               string
	Commit                string
	Date                  string
	AgentToken            string
	ApprovalToken         string
	ApprovalCredentials   map[string]approval.Approver
	AgentAuthenticator    auth.Authenticator
	ApprovalAuthenticator auth.Authenticator
	AllowedHosts          []string
	AllowedOrigins        []string
	Lockout               auth.LockoutConfig
	ContractsDir          string
	PolicyPaths           []string
	MaxBodyBytes          int64
	RequestTimeout        time.Duration
	ListenerBufferSize    int
	SSEHistorySize        int
}

// Dependencies injects Revertly kernel services consumed by the HTTP API handlers.
type Dependencies struct {
	Store     store.Store
	Ledger    *ledger.Store
	Runs      *run.Manager
	Executor  run.Executor
	Outbox    *outbox.Store
	Contracts *contracts.Registry
	Policy    *policy.Engine
	Approvals *approval.Service
	Hub       *SSEHub

	// Optional hook invoked during operations in tests to simulate slow execution cleanly.
	SlowHook func(ctx context.Context, op string) error
}

// Server serves Revertly's separated Agent Plane and Approval Plane routers.
type Server struct {
	cfg           Config
	deps          Dependencies
	hub           *SSEHub
	redactor      ledger.Redactor
	tokenAuth     *auth.TokenAuthenticator
	agentAuth     auth.Authenticator
	approvAuth    auth.Authenticator
	agentMux      *http.ServeMux
	approvalMux   *http.ServeMux
	agentHandler  http.Handler
	approvHandler http.Handler
}

// NewServer validates configuration and dependencies and builds separated Agent and Approval handlers.
// It fails closed when tokens are empty, malformed, or identical across planes.
func NewServer(cfg Config, deps Dependencies) (*Server, error) {
	if strings.TrimSpace(cfg.AgentToken) == "" && cfg.AgentAuthenticator == nil {
		return nil, errors.New("agent bearer token or custom AgentAuthenticator must be provided")
	}
	creds := make(map[string]approval.Approver, len(cfg.ApprovalCredentials)+1)
	for tok, ap := range cfg.ApprovalCredentials {
		if strings.TrimSpace(tok) == "" {
			return nil, errors.New("approval credential token must be non-empty")
		}
		if tok == cfg.AgentToken {
			return nil, errors.New("separation of duties invariant: agent and approval tokens must be distinct")
		}
		if strings.TrimSpace(ap.ID) == "" || !approval.ValidRole(ap.Role) {
			return nil, fmt.Errorf("approval credential for %q must have non-empty id and valid role", ap.ID)
		}
		creds[tok] = ap
	}
	if strings.TrimSpace(cfg.ApprovalToken) != "" {
		if cfg.ApprovalToken == cfg.AgentToken {
			return nil, errors.New("separation of duties invariant: agent and approval tokens must be distinct")
		}
		if _, exists := creds[cfg.ApprovalToken]; !exists {
			creds[cfg.ApprovalToken] = approval.Approver{ID: "operator", Role: approval.RoleOwner}
		}
	}
	if len(creds) == 0 && cfg.ApprovalAuthenticator == nil {
		return nil, errors.New("at least one approval credential token or custom ApprovalAuthenticator is required")
	}
	cfg.ApprovalCredentials = creds

	agentIdentities := make(map[string]auth.Identity)
	if strings.TrimSpace(cfg.AgentToken) != "" {
		agentIdentities[cfg.AgentToken] = auth.Identity{ID: "agent", Kind: "agent", Plane: auth.PlaneAgent}
	}
	approvalIdentities := make(map[string]auth.Identity, len(creds))
	for tok, ap := range creds {
		approvalIdentities[tok] = auth.Identity{
			ID:    ap.ID,
			Kind:  "human",
			Role:  string(ap.Role),
			Plane: auth.PlaneApproval,
		}
	}
	tokenAuth, err := auth.NewTokenAuthenticator(auth.TokenAuthenticatorConfig{
		AgentTokens:    agentIdentities,
		ApprovalTokens: approvalIdentities,
		Lockout:        cfg.Lockout,
	})
	if err != nil {
		return nil, err
	}
	agentAuth := cfg.AgentAuthenticator
	if agentAuth == nil {
		agentAuth = tokenAuth
	}
	approvAuth := cfg.ApprovalAuthenticator
	if approvAuth == nil {
		approvAuth = tokenAuth
	}

	if deps.Store == nil || deps.Ledger == nil || deps.Runs == nil || deps.Outbox == nil || deps.Approvals == nil {
		return nil, errors.New("store, ledger, runs, outbox, and approvals dependencies are required")
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = defaultRequestTimeout
	}
	hub := deps.Hub
	if hub == nil {
		hub = NewSSEHub(cfg.ListenerBufferSize, cfg.SSEHistorySize)
	}

	s := &Server{
		cfg:        cfg,
		deps:       deps,
		hub:        hub,
		redactor:   ledger.DefaultRedactor{},
		tokenAuth:  tokenAuth,
		agentAuth:  agentAuth,
		approvAuth: approvAuth,
	}
	s.agentMux = s.buildAgentMux()
	s.approvalMux = s.buildApprovalMux()
	s.agentHandler = withRequestID(s.wrapJSONFallback(s.agentMux))
	s.approvHandler = withRequestID(requireApprovalBrowserSecurity(cfg.AllowedHosts, cfg.AllowedOrigins, s.wrapJSONFallback(s.approvalMux)))
	return s, nil
}

// SetAgentRunToken registers an ephemeral per-run Agent Plane credential scoped to runID.
func (s *Server) SetAgentRunToken(runID, token, principalID string) error {
	if s.tokenAuth == nil {
		return errors.New("default TokenAuthenticator unavailable")
	}
	return s.tokenAuth.SetRunToken(runID, token, principalID)
}

// RevokeAgentRunToken revokes any ephemeral per-run Agent Plane token bound to runID.
func (s *Server) RevokeAgentRunToken(runID string) {
	if s.tokenAuth != nil {
		s.tokenAuth.RevokeRunToken(runID)
	}
}

// RotateApprovalToken atomically replaces oldToken with newToken in the default TokenAuthenticator.
func (s *Server) RotateApprovalToken(oldToken, newToken string) error {
	if s.tokenAuth == nil {
		return errors.New("default TokenAuthenticator unavailable")
	}
	return s.tokenAuth.RotateApprovalToken(oldToken, newToken)
}

// AgentHandler returns the HTTP handler for the sandboxed Agent Plane listener.
func (s *Server) AgentHandler() http.Handler {
	return s.agentHandler
}

// ApprovalHandler returns the HTTP handler for the loopback operator Approval Plane listener.
func (s *Server) ApprovalHandler() http.Handler {
	return s.approvHandler
}

// Hub returns the live SSEHub broadcasting kernel and crew events.
func (s *Server) Hub() *SSEHub {
	return s.hub
}

func (s *Server) wrapJSONFallback(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := mux.Handler(r)
		if pattern == "" {
			writeError(w, r, http.StatusNotFound, "not_found", "endpoint not available on this listener", nil)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) buildAgentMux() *http.ServeMux {
	mux := http.NewServeMux()
	unary := func(fn http.HandlerFunc) http.Handler {
		return requirePlaneAuth(auth.PlaneAgent, s.agentAuth, withRequestTimeout(s.cfg.RequestTimeout, fn))
	}

	mux.Handle("GET /healthz", withRequestTimeout(s.cfg.RequestTimeout, http.HandlerFunc(s.handleHealthz)))
	mux.Handle("GET /version", withRequestTimeout(s.cfg.RequestTimeout, http.HandlerFunc(s.handleVersion)))
	mux.Handle("POST /v1/actions", unary(s.handlePostAction))
	mux.Handle("POST /v1/runs", unary(s.handleBeginRun))
	mux.Handle("POST /v1/runs/{id}/commit", unary(s.handleCommitRun))
	mux.Handle("POST /v1/runs/{id}/rollback", unary(s.handleRollbackRun))
	mux.Handle("GET /v1/runs/{id}/effects", unary(s.handleListRunEffects))
	mux.Handle("POST /v1/agent-events", unary(s.handlePostAgentEvent))
	mux.Handle("GET /v1/runs/{id}/blackboard", unary(s.handleGetBlackboard))
	return mux
}

func (s *Server) buildApprovalMux() *http.ServeMux {
	mux := http.NewServeMux()
	unary := func(fn http.HandlerFunc) http.Handler {
		return requirePlaneAuth(auth.PlaneApproval, s.approvAuth, withRequestTimeout(s.cfg.RequestTimeout, fn))
	}

	mux.Handle("GET /healthz", withRequestTimeout(s.cfg.RequestTimeout, http.HandlerFunc(s.handleHealthz)))
	mux.Handle("GET /version", withRequestTimeout(s.cfg.RequestTimeout, http.HandlerFunc(s.handleVersion)))
	mux.Handle("GET /v1/approvals", unary(s.handleListApprovals))
	mux.Handle("GET /v1/approvals/{id}/preview", unary(s.handleApprovalPreview))
	mux.Handle("POST /v1/approvals/{id}/approve", unary(s.handleApprove))
	mux.Handle("POST /v1/approvals/{id}/reject", unary(s.handleReject))
	mux.Handle("GET /v1/grants", unary(s.handleListGrants))
	mux.Handle("POST /v1/grants", unary(s.handleIssueGrant))
	mux.Handle("POST /v1/grants/{id}/revoke", unary(s.handleRevokeGrant))
	mux.Handle("GET /runs", unary(s.handleListRuns))
	mux.Handle("GET /runs/{id}", unary(s.handleGetRun))
	mux.Handle("POST /runs/{id}/undo", unary(s.handleUndoRun))
	mux.Handle("GET /runs/{id}/events", unary(s.handleListRunAgentEvents))
	mux.Handle("GET /v1/ledger", unary(s.handleReadLedger))
	mux.Handle("GET /v1/policies", unary(s.handleReadPolicies))
	mux.Handle("GET /v1/reports/shadow", unary(s.handleShadowReport))
	// SSE bypasses buffered RequestTimeout so streams stay open indefinitely.
	mux.Handle("GET /events", requirePlaneAuth(auth.PlaneApproval, s.approvAuth, http.HandlerFunc(s.handleSSE)))
	return mux
}

func (s *Server) enforceAgentRunScope(w http.ResponseWriter, r *http.Request, targetRunID string) bool {
	id := identityFromContext(r.Context())
	if id.RunID != "" && id.RunID != targetRunID {
		writeError(w, r, http.StatusForbidden, "run_scope_mismatch",
			fmt.Sprintf("per-run agent token is scoped to run %q and cannot access %q", id.RunID, targetRunID), nil)
		return false
	}
	return true
}

// --- Shared System Handlers ---

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	status := "ok"
	ledgerOK := true
	if _, err := s.deps.Store.GetEntries(r.Context(), 1, 1); err != nil {
		status = "degraded"
		ledgerOK = false
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    status,
		"time":      time.Now().UTC().Format(time.RFC3339),
		"ledger_ok": ledgerOK,
	})
}

func (s *Server) handleVersion(w http.ResponseWriter, _ *http.Request) {
	v := s.cfg.Version
	if v == "" {
		v = "0.1.0-dev"
	}
	c := s.cfg.Commit
	if c == "" {
		c = "none"
	}
	d := s.cfg.Date
	if d == "" {
		d = "unknown"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":     v,
		"commit":      c,
		"date":        d,
		"api_version": apiSpecVersion,
	})
}

// --- Agent Plane Handlers ---

func (s *Server) handleBeginRun(w http.ResponseWriter, r *http.Request) {
	if s.deps.SlowHook != nil {
		if err := s.deps.SlowHook(r.Context(), "begin_run"); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return
			}
			writeError(w, r, http.StatusInternalServerError, "internal_error", err.Error(), nil)
			return
		}
	}

	raw, err := readBoundedBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		s.handleBodyReadErr(w, r, err)
		return
	}
	var req struct {
		ID            string `json:"id"`
		WorkspacePath string `json:"workspace_path"`
		PrincipalID   string `json:"principal_id"`
		Reason        string `json:"reason"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || strings.TrimSpace(req.WorkspacePath) == "" {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "workspace_path is required in valid JSON body", nil)
		return
	}
	if req.ID == "" {
		req.ID = identityFromContext(r.Context()).RunID
	}
	if !s.enforceAgentRunScope(w, r, req.ID) {
		return
	}

	created, err := s.deps.Runs.Begin(r.Context(), run.BeginOptions{
		ID:            req.ID,
		WorkspacePath: req.WorkspacePath,
		Reason:        req.Reason,
	})
	if err != nil {
		if errors.Is(err, run.ErrRunExists) {
			writeError(w, r, http.StatusConflict, "conflict", err.Error(), nil)
			return
		}
		if errors.Is(err, run.ErrInvalidRunID) {
			writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
			return
		}
		writeError(w, r, http.StatusInternalServerError, "internal_error", err.Error(), nil)
		return
	}

	if strings.TrimSpace(req.PrincipalID) != "" {
		if rec, ok, gErr := s.deps.Store.GetRun(r.Context(), created.ID); gErr == nil && ok {
			rec.PrincipalID = req.PrincipalID
			_ = s.deps.Store.SaveRun(r.Context(), rec)
		}
	}

	s.hub.Publish("run", created.ID, map[string]any{
		"state":          string(created.State),
		"snapshot_id":    created.SnapshotID,
		"workspace_path": created.WorkspacePath,
	})
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handlePostAction(w http.ResponseWriter, r *http.Request) {
	raw, err := readBoundedBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		s.handleBodyReadErr(w, r, err)
		return
	}
	if err := schemas.Validate("action", raw); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "schema_validation_failed", "action payload failed schema validation", []string{err.Error()})
		return
	}

	var act action.Action
	if err := json.Unmarshal(raw, &act); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if !s.enforceAgentRunScope(w, r, act.RunID) {
		return
	}

	runState, err := s.deps.Runs.Get(r.Context(), act.RunID)
	if err != nil {
		if errors.Is(err, run.ErrRunNotFound) {
			writeError(w, r, http.StatusNotFound, "not_found", err.Error(), nil)
			return
		}
		writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if rec, ok, gErr := s.deps.Store.GetRun(r.Context(), act.RunID); gErr == nil && ok && rec.PrincipalID != "" && rec.PrincipalID != act.Principal.ID {
		writeError(w, r, http.StatusBadRequest, "ownership_mismatch", "principal does not own target run", nil)
		return
	}

	act.WorkspaceRoot = runState.WorkspacePath
	polVersion := s.currentPolicyVersion()
	digest, err := action.Digest(act, runState.SnapshotID, polVersion)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "canonicalize_failed", err.Error(), nil)
		return
	}
	if !strings.HasPrefix(digest, "sha256:") {
		digest = "sha256:" + digest
	}

	declaredClass := contracts.EffectUnknown
	if s.deps.Contracts != nil {
		c, _ := s.deps.Contracts.Latest(act.Tool)
		declaredClass = c.EffectClass
	}
	effClass := contracts.EffectiveClass(declaredClass)

	var tree cmdparse.Tree
	if cmdStr, ok := act.Params["command"].(string); ok {
		tree, _ = cmdparse.Analyze(cmdStr)
	}

	grantedPaths, _ := s.deps.Approvals.GrantedSecretPaths(r.Context(), act.RunID, act.Principal.ID)
	res := s.deps.Policy.Decide(act, effClass, tree, policy.RunContext{
		ID: act.RunID,
		BudgetUsed: map[string]any{
			"actions":          runState.BudgetUsed.Actions,
			"external_effects": runState.BudgetUsed.ExternalEffects,
		},
		BudgetLimit:        map[string]any{},
		GrantedSecretPaths: grantedPaths,
	})

	if !res.Shadow && res.Decision == policy.DecisionAsk {
		planID, _ := act.Params["plan_id"].(string)
		scopeRes, scopeErr := s.deps.Approvals.CheckAndConsumeScope(r.Context(), approval.ScopeCheckRequest{
			RunID:       act.RunID,
			PlanID:      strings.TrimSpace(planID),
			PrincipalID: act.Principal.ID,
			EffectClass: declaredClass,
			Paths:       approval.ExtractActionPaths(act.Params),
			IsExternal:  declaredClass == contracts.EffectDeferrable || declaredClass == contracts.EffectCompensatable,
		})
		if scopeErr != nil {
			writeError(w, r, http.StatusInternalServerError, "approval_error", scopeErr.Error(), nil)
			return
		}
		if scopeRes.WithinScope {
			res.Decision = policy.DecisionAllow
			res.Reason = scopeRes.Reason
			res.Reasons = append(res.Reasons, scopeRes.Reason)
		}
	}

	ledgerPayloadMap := map[string]any{
		"run_id":        act.RunID,
		"tool":          act.Tool,
		"digest":        digest,
		"effect_class":  string(declaredClass),
		"decision":      string(res.Decision),
		"would_have":    string(res.WouldHave),
		"shadow":        res.Shadow,
		"policy_ver":    polVersion,
		"reason":        res.Reason,
		"matched_rules": res.MatchedRules,
	}
	ledgerPayloadBytes, _ := json.Marshal(ledgerPayloadMap)
	intentEntry, lErr := s.deps.Ledger.AppendIntent(r.Context(), act.Tool, string(res.Decision), res.Reason, string(ledgerPayloadBytes))
	if lErr != nil {
		writeError(w, r, http.StatusInternalServerError, "ledger_error", lErr.Error(), nil)
		return
	}
	_, _ = s.deps.Ledger.AppendResult(r.Context(), intentEntry.Seq, string(res.Decision), res.Reason)

	if runState.State == run.StateBegun && res.Decision != policy.DecisionDeny {
		_, _ = s.deps.Runs.StartExecuting(r.Context(), act.RunID, "action admitted")
	}

	var outboxID, approvalID string
	if effClass == contracts.EffectDeferrable && res.Decision == policy.DecisionAllow {
		idemKey, _ := act.Params["idempotency_key"].(string)
		if strings.TrimSpace(idemKey) == "" {
			idemKey = digest
		}
		obEntry, obErr := s.deps.Outbox.StageEntry(r.Context(), outbox.Entry{
			RunID:          act.RunID,
			ActionDigest:   digest,
			ContractName:   act.Tool,
			Params:         act.Params,
			EffectClass:    string(effClass),
			IdempotencyKey: idemKey,
		})
		if obErr != nil {
			writeError(w, r, http.StatusInternalServerError, "outbox_error", obErr.Error(), nil)
			return
		}
		outboxID = obEntry.ID
		s.hub.Publish("outbox", act.RunID, map[string]any{
			"outbox_id": outboxID,
			"contract":  act.Tool,
			"status":    string(obEntry.Status),
		})
	}

	if res.Decision == policy.DecisionAsk || outboxID != "" {
		aprRec, aprErr := s.deps.Approvals.CreatePending(r.Context(), approval.CreatePendingRequest{
			RunID:         act.RunID,
			Kind:          approval.KindAction,
			Action:        act,
			EffectClass:   declaredClass,
			ActionDigest:  digest,
			SnapshotID:    runState.SnapshotID,
			PolicyVersion: polVersion,
			OutboxID:      outboxID,
			Reason:        res.Reason,
		})
		if aprErr != nil {
			writeError(w, r, http.StatusInternalServerError, "approval_error", aprErr.Error(), nil)
			return
		}
		approvalID = aprRec.ID
		s.hub.Publish("approval", act.RunID, map[string]any{
			"approval_id": approvalID,
			"status":      string(aprRec.Status),
			"tool":        act.Tool,
			"digest":      digest,
		})
	}

	s.hub.Publish("ledger", act.RunID, map[string]any{
		"seq":      intentEntry.Seq,
		"tool":     act.Tool,
		"decision": string(res.Decision),
	})
	s.hub.Publish("action", act.RunID, map[string]any{
		"tool":         act.Tool,
		"decision":     string(res.Decision),
		"effect_class": string(declaredClass),
		"digest":       digest,
		"approval_id":  approvalID,
		"outbox_id":    outboxID,
	})

	resp := map[string]any{
		"decision":       string(res.Decision),
		"effect_class":   string(declaredClass),
		"action_digest":  digest,
		"policy_version": polVersion,
		"reason":         res.Reason,
		"ledger_seq":     intentEntry.Seq,
	}
	if res.Shadow {
		resp["shadow"] = true
		resp["would_have"] = string(res.WouldHave)
	}
	if len(res.Reasons) > 0 {
		resp["reasons"] = res.Reasons
	}
	if len(res.MatchedRules) > 0 {
		resp["matched_rules"] = res.MatchedRules
	}
	if approvalID != "" {
		resp["approval_id"] = approvalID
	}
	if outboxID != "" {
		resp["outbox_id"] = outboxID
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCommitRun(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if !s.enforceAgentRunScope(w, r, runID) {
		return
	}
	raw, err := readBoundedBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		s.handleBodyReadErr(w, r, err)
		return
	}
	var req struct {
		ApprovalID     string `json:"approval_id"`
		ApprovalDigest string `json:"approval_digest"`
		Reason         string `json:"reason"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}

	curRun, err := s.deps.Runs.Get(r.Context(), runID)
	if err != nil {
		s.mapRunLookupErr(w, r, err)
		return
	}
	if run.IsTerminal(curRun.State) {
		writeError(w, r, http.StatusConflict, "conflict", fmt.Sprintf("run %s is terminal (%s)", runID, curRun.State), nil)
		return
	}

	if aprCur, getErr := s.deps.Approvals.Get(r.Context(), req.ApprovalID); getErr == nil {
		curPolVer := s.currentPolicyVersion()
		if aprCur.SnapshotID != curRun.SnapshotID || aprCur.PolicyVersion != curPolVer {
			_, _ = s.deps.Ledger.AppendEvent(r.Context(), "approval", aprCur.Tool, "deny",
				"snapshot or policy changed since preview; new approval required",
				fmt.Sprintf(`{"approval_id":%q,"run_id":%q}`, aprCur.ID, aprCur.RunID))
			s.mapApprovalErr(w, r, approval.ErrNewRequestRequired)
			return
		}
	}

	apr, err := s.deps.Approvals.ConsumeForCommit(r.Context(), runID, req.ApprovalID, req.ApprovalDigest)
	if err != nil {
		s.mapApprovalErr(w, r, err)
		return
	}

	if curRun.State == run.StateBegun {
		if curRun, err = s.deps.Runs.StartExecuting(r.Context(), runID, "transitioned for commit"); err != nil {
			writeError(w, r, http.StatusConflict, "conflict", err.Error(), nil)
			return
		}
	}
	if curRun.State == run.StateExecuting {
		if _, err = s.deps.Runs.AwaitApproval(r.Context(), runID, "approval binding verified"); err != nil {
			writeError(w, r, http.StatusConflict, "conflict", err.Error(), nil)
			return
		}
	}

	committed, receipts, err := s.deps.Runs.Commit(r.Context(), runID, run.CommitApproval{
		ApprovalDigest: apr.ActionDigest,
		ApprovedBy:     apr.ApprovedBy,
		Reason:         req.Reason,
	})
	if err != nil {
		if errors.Is(err, run.ErrIllegalTransition) {
			writeError(w, r, http.StatusConflict, "conflict", err.Error(), nil)
			return
		}
		if errors.Is(err, run.ErrApprovalRequired) {
			writeError(w, r, http.StatusForbidden, "forbidden", err.Error(), nil)
			return
		}
		writeError(w, r, http.StatusInternalServerError, "internal_error", err.Error(), nil)
		return
	}
	if receipts == nil {
		receipts = []run.OutboxReceipt{}
	}

	s.hub.Publish("outbox", runID, map[string]any{"status": "flushed", "count": len(receipts)})
	s.hub.Publish("run", runID, map[string]any{"state": string(committed.State), "approved_by": apr.ApprovedBy})
	writeJSON(w, http.StatusOK, map[string]any{
		"run":      committed,
		"receipts": receipts,
	})
}

func (s *Server) handleRollbackRun(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if !s.enforceAgentRunScope(w, r, runID) {
		return
	}
	s.doRollback(w, r, runID)
}

func (s *Server) handleUndoRun(w http.ResponseWriter, r *http.Request) {
	s.doRollback(w, r, r.PathValue("id"))
}

func (s *Server) doRollback(w http.ResponseWriter, r *http.Request, runID string) {
	raw, err := readBoundedBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		s.handleBodyReadErr(w, r, err)
		return
	}
	var req struct {
		Actor  string `json:"actor"`
		Reason string `json:"reason"`
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
			return
		}
	}

	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "rollback requested"
	}
	if req.Actor != "" {
		reason = req.Actor + ": " + reason
	}

	rolled, err := s.deps.Runs.Rollback(r.Context(), runID, reason)
	var rbErr *run.RollbackError
	if err != nil {
		if errors.As(err, &rbErr) {
			diffs := rbErr.Diffs
			if diffs == nil {
				diffs = []run.PathDiff{}
			}
			updatedRun, _ := s.deps.Runs.Get(r.Context(), runID)
			s.hub.Publish("run", runID, map[string]any{"state": string(updatedRun.State), "verified": false})
			writeJSON(w, http.StatusOK, map[string]any{
				"run":                      updatedRun,
				"verified":                 false,
				"pre_run_state_hash":       rbErr.PreHash,
				"post_rollback_state_hash": rbErr.PostHash,
				"diffs":                    diffs,
			})
			return
		}
		if errors.Is(err, run.ErrRunNotFound) {
			writeError(w, r, http.StatusNotFound, "not_found", err.Error(), nil)
			return
		}
		if errors.Is(err, run.ErrIllegalTransition) {
			writeError(w, r, http.StatusConflict, "conflict", err.Error(), nil)
			return
		}
		if errors.Is(err, run.ErrInvalidRunID) {
			writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
			return
		}
		writeError(w, r, http.StatusInternalServerError, "internal_error", err.Error(), nil)
		return
	}

	s.hub.Publish("outbox", runID, map[string]any{"status": "dropped"})
	s.hub.Publish("run", runID, map[string]any{"state": string(rolled.State), "verified": true})
	writeJSON(w, http.StatusOK, map[string]any{
		"run":                      rolled,
		"verified":                 true,
		"pre_run_state_hash":       rolled.PreRunStateHash,
		"post_rollback_state_hash": rolled.PostRollbackStateHash,
		"diffs":                    []run.PathDiff{},
	})
}

func (s *Server) handleListRunEffects(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if !s.enforceAgentRunScope(w, r, runID) {
		return
	}
	if _, err := s.deps.Runs.Get(r.Context(), runID); err != nil {
		s.mapRunLookupErr(w, r, err)
		return
	}
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	items, err := s.deps.Store.ListOutboxItems(r.Context(), runID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "internal_error", err.Error(), nil)
		return
	}
	effects := make([]store.OutboxRecord, 0, len(items))
	for _, it := range items {
		if statusFilter != "" && it.Status != statusFilter {
			continue
		}
		effects = append(effects, it)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run_id":  runID,
		"effects": effects,
	})
}

func (s *Server) handlePostAgentEvent(w http.ResponseWriter, r *http.Request) {
	raw, err := readBoundedBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		s.handleBodyReadErr(w, r, err)
		return
	}
	if err := schemas.Validate("agent-event", raw); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "schema_validation_failed", "agent-event failed schema validation", []string{err.Error()})
		return
	}

	var ev struct {
		Kind      string          `json:"kind"`
		RunID     string          `json:"run_id"`
		TraceID   string          `json:"trace_id"`
		FromAgent json.RawMessage `json:"from_agent"`
		ToAgent   json.RawMessage `json:"to_agent"`
		Payload   map[string]any  `json:"payload"`
		Timestamp string          `json:"timestamp"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if !s.enforceAgentRunScope(w, r, ev.RunID) {
		return
	}

	redactedPayload := redactMap(s.redactor, ev.Payload)
	redactedPayloadBytes, _ := json.Marshal(redactedPayload)

	saved, err := s.deps.Store.SaveAgentEvent(r.Context(), store.AgentEventRecord{
		Kind:          ev.Kind,
		RunID:         ev.RunID,
		TraceID:       ev.TraceID,
		FromAgentJSON: string(ev.FromAgent),
		ToAgentJSON:   string(ev.ToAgent),
		PayloadJSON:   string(redactedPayloadBytes),
		Timestamp:     ev.Timestamp,
	})
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "store_error", err.Error(), nil)
		return
	}

	var fromObj any
	_ = json.Unmarshal([]byte(saved.FromAgentJSON), &fromObj)
	sseData := map[string]any{
		"seq":        saved.Seq,
		"kind":       saved.Kind,
		"trace_id":   saved.TraceID,
		"from_agent": fromObj,
		"payload":    redactedPayload,
		"timestamp":  saved.Timestamp,
	}
	if len(ev.ToAgent) > 0 {
		var toObj any
		_ = json.Unmarshal(ev.ToAgent, &toObj)
		sseData["to_agent"] = toObj
	}
	s.hub.Publish(saved.Kind, saved.RunID, sseData)

	writeJSON(w, http.StatusAccepted, map[string]any{
		"seq":       saved.Seq,
		"event_id":  strconv.FormatInt(saved.Seq, 10),
		"kind":      saved.Kind,
		"run_id":    saved.RunID,
		"trace_id":  saved.TraceID,
		"timestamp": saved.Timestamp,
	})
}

func (s *Server) handleGetBlackboard(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if !s.enforceAgentRunScope(w, r, runID) {
		return
	}
	if _, err := s.deps.Runs.Get(r.Context(), runID); err != nil {
		s.mapRunLookupErr(w, r, err)
		return
	}
	keyFilter := strings.TrimSpace(r.URL.Query().Get("key"))
	rows, err := s.deps.Store.ListAgentEvents(r.Context(), runID, 0, "blackboard_write", 2000)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "store_error", err.Error(), nil)
		return
	}

	type bbPointer struct {
		Seq       int64           `json:"seq"`
		RunID     string          `json:"run_id"`
		TraceID   string          `json:"trace_id"`
		Key       string          `json:"key"`
		Pointer   string          `json:"pointer"`
		SHA256    string          `json:"sha256,omitempty"`
		FromAgent json.RawMessage `json:"from_agent"`
		Timestamp string          `json:"timestamp"`
	}
	snapshots := make([]bbPointer, 0, len(rows))
	for _, row := range rows {
		var p map[string]any
		_ = json.Unmarshal([]byte(row.PayloadJSON), &p)
		key, _ := p["key"].(string)
		if key == "" {
			key = "default"
		}
		if keyFilter != "" && key != keyFilter {
			continue
		}
		ptr, _ := p["pointer"].(string)
		if ptr == "" {
			ptr = fmt.Sprintf("bb://%s/%d", row.RunID, row.Seq)
		}
		sha, _ := p["sha256"].(string)
		snapshots = append(snapshots, bbPointer{
			Seq:       row.Seq,
			RunID:     row.RunID,
			TraceID:   row.TraceID,
			Key:       key,
			Pointer:   ptr,
			SHA256:    sha,
			FromAgent: json.RawMessage(row.FromAgentJSON),
			Timestamp: row.Timestamp,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run_id":    runID,
		"snapshots": snapshots,
	})
}

// --- Approval Plane Handlers ---

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	runID := strings.TrimSpace(r.URL.Query().Get("run_id"))
	aprs, err := s.deps.Approvals.List(r.Context(), status, runID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "store_error", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": aprs})
}

func (s *Server) handleApprovalPreview(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	apr, err := s.deps.Approvals.Get(r.Context(), id)
	if err != nil {
		s.mapApprovalErr(w, r, err)
		return
	}
	wsPath := ""
	if rState, rErr := s.deps.Runs.Get(r.Context(), apr.RunID); rErr == nil {
		wsPath = rState.WorkspacePath
	}
	bundle, err := preview.Build(r.Context(), s.deps.Store, apr, wsPath)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "preview_error", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	approver := approverFromContext(r.Context())
	raw, err := readBoundedBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		s.handleBodyReadErr(w, r, err)
		return
	}
	var req struct {
		Digest string `json:"digest"`
		Reason string `json:"reason"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if strings.TrimSpace(req.Digest) == "" {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "digest is required", nil)
		return
	}

	if aprCur, getErr := s.deps.Approvals.Get(r.Context(), id); getErr == nil && aprCur.Status == approval.StatusPending {
		if curRun, runErr := s.deps.Runs.Get(r.Context(), aprCur.RunID); runErr == nil {
			curPolVer := s.currentPolicyVersion()
			if aprCur.SnapshotID != curRun.SnapshotID || aprCur.PolicyVersion != curPolVer {
				_, _ = s.deps.Ledger.AppendEvent(r.Context(), "approval", aprCur.Tool, "deny",
					"snapshot or policy changed since preview; new approval required",
					fmt.Sprintf(`{"approval_id":%q,"run_id":%q,"approver":%q}`, aprCur.ID, aprCur.RunID, approver.ID))
				s.mapApprovalErr(w, r, approval.ErrNewRequestRequired)
				return
			}
		}
	}

	apr, err := s.deps.Approvals.Approve(r.Context(), id, approver, req.Digest, req.Reason)
	if err != nil {
		s.mapApprovalErr(w, r, err)
		return
	}
	s.hub.Publish("approval", apr.RunID, map[string]any{
		"approval_id":   apr.ID,
		"status":        string(apr.Status),
		"approved_by":   apr.ApprovedBy,
		"approved_role": string(apr.ApprovedRole),
	})
	writeJSON(w, http.StatusOK, apr)
}

func (s *Server) handleReject(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	approver := approverFromContext(r.Context())
	raw, err := readBoundedBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		s.handleBodyReadErr(w, r, err)
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
			return
		}
	}

	apr, err := s.deps.Approvals.Reject(r.Context(), id, approver.ID, req.Reason)
	if err != nil {
		s.mapApprovalErr(w, r, err)
		return
	}
	s.hub.Publish("approval", apr.RunID, map[string]any{
		"approval_id": apr.ID,
		"status":      string(apr.Status),
		"rejected_by": apr.ApprovedBy,
	})
	writeJSON(w, http.StatusOK, apr)
}

func (s *Server) handleListGrants(w http.ResponseWriter, r *http.Request) {
	runID := strings.TrimSpace(r.URL.Query().Get("run_id"))
	activeOnly := strings.EqualFold(r.URL.Query().Get("active"), "true")
	grants, err := s.deps.Approvals.ListGrants(r.Context(), runID, activeOnly)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "store_error", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": grants})
}

func (s *Server) handleIssueGrant(w http.ResponseWriter, r *http.Request) {
	approver := approverFromContext(r.Context())
	if approver.Role != approval.RoleOwner {
		writeError(w, r, http.StatusForbidden, "forbidden", "only owner credentials may issue grants", nil)
		return
	}
	raw, err := readBoundedBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		s.handleBodyReadErr(w, r, err)
		return
	}
	var meta struct {
		Principal struct {
			ID string `json:"id"`
		} `json:"principal"`
		IssuedBy struct {
			ID string `json:"id"`
		} `json:"issued_by"`
	}
	if err := json.Unmarshal(raw, &meta); err == nil && meta.IssuedBy.ID != "" {
		if meta.IssuedBy.ID != approver.ID {
			writeError(w, r, http.StatusForbidden, "forbidden", "grant issued_by must match authenticated Approval Plane credential", nil)
			return
		}
		if strings.EqualFold(meta.IssuedBy.ID, meta.Principal.ID) {
			writeError(w, r, http.StatusForbidden, "forbidden", "separation of duties: agent cannot issue grant to itself", nil)
			return
		}
	}
	runID := strings.TrimSpace(r.URL.Query().Get("run_id"))
	gr, err := s.deps.Approvals.IssueGrant(r.Context(), raw, runID)
	if err != nil {
		if errors.Is(err, approval.ErrInvalidInput) || errors.Is(err, approval.ErrExpired) {
			writeError(w, r, http.StatusUnprocessableEntity, "schema_validation_failed", err.Error(), nil)
			return
		}
		writeError(w, r, http.StatusInternalServerError, "store_error", err.Error(), nil)
		return
	}
	s.hub.Publish("approval", gr.RunID, map[string]any{
		"grant_id": gr.ID,
		"plan_id":  gr.PlanID,
		"active":   gr.Active,
	})
	writeJSON(w, http.StatusCreated, gr)
}

func (s *Server) handleRevokeGrant(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	approver := approverFromContext(r.Context())
	raw, err := readBoundedBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		s.handleBodyReadErr(w, r, err)
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
			return
		}
	}

	gr, err := s.deps.Approvals.RevokeGrant(r.Context(), id, approver.ID, req.Reason)
	if err != nil {
		s.mapApprovalErr(w, r, err)
		return
	}
	s.hub.Publish("approval", gr.RunID, map[string]any{
		"grant_id":   gr.ID,
		"active":     gr.Active,
		"revoked_by": gr.RevokedBy,
	})
	writeJSON(w, http.StatusOK, gr)
}

func (s *Server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	stateFilter := strings.TrimSpace(r.URL.Query().Get("state"))
	all, err := s.deps.Runs.List(r.Context())
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "store_error", err.Error(), nil)
		return
	}
	filtered := make([]run.Run, 0, len(all))
	for _, item := range all {
		if stateFilter != "" && string(item.State) != stateFilter {
			continue
		}
		filtered = append(filtered, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": filtered})
}

func (s *Server) handleGetRun(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	rState, err := s.deps.Runs.Get(r.Context(), runID)
	if err != nil {
		s.mapRunLookupErr(w, r, err)
		return
	}
	effects, err := s.deps.Store.ListOutboxItems(r.Context(), runID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "store_error", err.Error(), nil)
		return
	}
	if effects == nil {
		effects = []store.OutboxRecord{}
	}
	pendingAprs, err := s.deps.Approvals.List(r.Context(), string(approval.StatusPending), runID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "store_error", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run":               rState,
		"staged_effects":    effects,
		"pending_approvals": pendingAprs,
	})
}

func (s *Server) handleListRunAgentEvents(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if _, err := s.deps.Runs.Get(r.Context(), runID); err != nil {
		s.mapRunLookupErr(w, r, err)
		return
	}

	var afterSeq int64
	if rawAfter := strings.TrimSpace(r.URL.Query().Get("after_seq")); rawAfter != "" {
		parsed, err := strconv.ParseInt(rawAfter, 10, 64)
		if err != nil || parsed < 0 {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "after_seq must be a non-negative integer", nil)
			return
		}
		afterSeq = parsed
	}
	limit := 500
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 1 || parsed > 2000 {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "limit must be between 1 and 2000", nil)
			return
		}
		limit = parsed
	}
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))

	rows, err := s.deps.Store.ListAgentEvents(r.Context(), runID, afterSeq, kind, limit)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "store_error", err.Error(), nil)
		return
	}

	type storedEvent struct {
		Seq       int64           `json:"seq"`
		Kind      string          `json:"kind"`
		RunID     string          `json:"run_id"`
		TraceID   string          `json:"trace_id"`
		FromAgent json.RawMessage `json:"from_agent"`
		ToAgent   json.RawMessage `json:"to_agent,omitempty"`
		Payload   json.RawMessage `json:"payload"`
		Timestamp string          `json:"timestamp"`
	}
	events := make([]storedEvent, 0, len(rows))
	for _, row := range rows {
		se := storedEvent{
			Seq:       row.Seq,
			Kind:      row.Kind,
			RunID:     row.RunID,
			TraceID:   row.TraceID,
			FromAgent: json.RawMessage(row.FromAgentJSON),
			Payload:   json.RawMessage(row.PayloadJSON),
			Timestamp: row.Timestamp,
		}
		if strings.TrimSpace(row.ToAgentJSON) != "" {
			se.ToAgent = json.RawMessage(row.ToAgentJSON)
		}
		events = append(events, se)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run_id": runID,
		"events": events,
	})
}

func (s *Server) handleReadLedger(w http.ResponseWriter, r *http.Request) {
	var fromSeq, toSeq int64 = 1, 0
	if raw := strings.TrimSpace(r.URL.Query().Get("from_seq")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 1 {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "from_seq must be >= 1", nil)
			return
		}
		fromSeq = parsed
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("to_seq")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 0 {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "to_seq must be >= 0", nil)
			return
		}
		toSeq = parsed
	}
	limit := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 2000 {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "limit must be between 1 and 2000", nil)
			return
		}
		limit = parsed
	}
	kindFilter := strings.TrimSpace(r.URL.Query().Get("kind"))

	entries, err := s.deps.Store.GetEntries(r.Context(), fromSeq, toSeq)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "store_error", err.Error(), nil)
		return
	}
	type entryView struct {
		Seq             int64  `json:"seq"`
		Timestamp       string `json:"timestamp"`
		Kind            string `json:"kind"`
		IntentSeq       int64  `json:"intent_seq,omitempty"`
		ToolName        string `json:"tool_name"`
		Decision        string `json:"decision"`
		Reason          string `json:"reason"`
		PayloadRedacted string `json:"payload_redacted"`
		PrevHash        string `json:"prev_hash"`
		EntryHash       string `json:"entry_hash"`
	}
	outEntries := make([]entryView, 0, len(entries))
	for _, e := range entries {
		if kindFilter != "" && e.Kind != kindFilter {
			continue
		}
		outEntries = append(outEntries, entryView{
			Seq:             e.Seq,
			Timestamp:       e.Timestamp,
			Kind:            e.Kind,
			IntentSeq:       e.IntentSeq,
			ToolName:        e.ToolName,
			Decision:        e.Decision,
			Reason:          e.Reason,
			PayloadRedacted: e.PayloadRedacted,
			PrevHash:        e.PrevHash,
			EntryHash:       e.EntryHash,
		})
		if len(outEntries) >= limit {
			break
		}
	}

	cps, err := s.deps.Ledger.Checkpoints(r.Context())
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "ledger_error", err.Error(), nil)
		return
	}
	type cpView struct {
		Seq       int64  `json:"seq"`
		EntryHash string `json:"entry_hash"`
		Signature string `json:"signature"`
		KeyID     string `json:"key_id"`
		CreatedAt string `json:"created_at"`
	}
	outCPs := make([]cpView, 0, len(cps))
	for _, cp := range cps {
		outCPs = append(outCPs, cpView{
			Seq:       cp.Seq,
			EntryHash: cp.EntryHash,
			Signature: cp.Signature,
			KeyID:     cp.KeyID,
			CreatedAt: cp.CreatedAt,
		})
	}

	badSeq, vErr := s.deps.Ledger.Verify(r.Context())
	resp := map[string]any{
		"entries":     outEntries,
		"checkpoints": outCPs,
		"verified":    vErr == nil,
	}
	if vErr != nil {
		resp["verify_error"] = fmt.Sprintf("seq %d: %v", badSeq, vErr)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleReadPolicies(w http.ResponseWriter, _ *http.Request) {
	snap := s.deps.Policy.Snapshot()
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleShadowReport(w http.ResponseWriter, r *http.Request) {
	runFilter := strings.TrimSpace(r.URL.Query().Get("run_id"))
	entries, err := s.deps.Store.GetEntries(r.Context(), 1, 0)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "store_error", err.Error(), nil)
		return
	}

	type shadowItem struct {
		Seq       int64  `json:"seq"`
		Timestamp string `json:"timestamp"`
		RunID     string `json:"run_id,omitempty"`
		ToolName  string `json:"tool_name"`
		Decision  string `json:"decision"`
		WouldHave string `json:"would_have"`
		Reason    string `json:"reason"`
	}
	items := make([]shadowItem, 0)
	var totalEvaluated, shadowEntries, wouldDeny, wouldAsk, wouldAllow int

	for _, e := range entries {
		if e.Kind != "intent" {
			continue
		}
		totalEvaluated++
		var parsed struct {
			RunID     string `json:"run_id"`
			Shadow    bool   `json:"shadow"`
			WouldHave string `json:"would_have"`
		}
		if err := json.Unmarshal([]byte(e.PayloadRedacted), &parsed); err != nil || !parsed.Shadow {
			continue
		}
		if runFilter != "" && parsed.RunID != runFilter {
			continue
		}
		shadowEntries++
		switch parsed.WouldHave {
		case "deny":
			wouldDeny++
		case "ask":
			wouldAsk++
		case "allow":
			wouldAllow++
		}
		items = append(items, shadowItem{
			Seq:       e.Seq,
			Timestamp: e.Timestamp,
			RunID:     parsed.RunID,
			ToolName:  e.ToolName,
			Decision:  e.Decision,
			WouldHave: parsed.WouldHave,
			Reason:    e.Reason,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total_evaluated": totalEvaluated,
		"shadow_entries":  shadowEntries,
		"would_deny":      wouldDeny,
		"would_ask":       wouldAsk,
		"would_allow":     wouldAllow,
		"items":           items,
	})
}

// --- Shared Error Helpers ---

func (s *Server) handleBodyReadErr(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errBodyTooLarge) {
		writeError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", err.Error(), nil)
		return
	}
	writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
}

func (s *Server) mapRunLookupErr(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, run.ErrRunNotFound) {
		writeError(w, r, http.StatusNotFound, "not_found", err.Error(), nil)
		return
	}
	writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
}

func (s *Server) currentPolicyVersion() string {
	if s.deps.Policy == nil {
		return "phase0-inline"
	}
	polVersion := s.deps.Policy.PolicyVersion()
	if polVersion == "" {
		return "phase0-inline"
	}
	return polVersion
}

func (s *Server) mapApprovalErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, approval.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "not_found", err.Error(), nil)
	case errors.Is(err, approval.ErrSelfApproval),
		errors.Is(err, approval.ErrInsufficientRole),
		errors.Is(err, approval.ErrGrantRequired),
		errors.Is(err, approval.ErrDigestMismatch),
		errors.Is(err, approval.ErrRunMismatch):
		writeError(w, r, http.StatusForbidden, "forbidden", err.Error(), nil)
	case errors.Is(err, approval.ErrAlreadyResolved),
		errors.Is(err, approval.ErrExpired),
		errors.Is(err, approval.ErrNewRequestRequired):
		writeError(w, r, http.StatusConflict, "conflict", err.Error(), nil)
	case errors.Is(err, approval.ErrInvalidInput):
		writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
	default:
		writeError(w, r, http.StatusInternalServerError, "internal_error", err.Error(), nil)
	}
}
