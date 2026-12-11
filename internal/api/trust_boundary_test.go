package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/your-org/revertly/internal/action"
	"github.com/your-org/revertly/internal/api"
	"github.com/your-org/revertly/internal/approval"
	"github.com/your-org/revertly/internal/auth"
)

func TestCrossPlaneTokensRejectedAndPerRunScopeEnforced(t *testing.T) {
	t.Parallel()

	srv, _, _ := newTestServer(t)
	agentH := srv.AgentHandler()
	approvalH := srv.ApprovalHandler()

	// Every Agent Plane route must reject the Approval Plane token with 401 and never echo it.
	agentRoutes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/v1/runs", `{"workspace_path":"ws"}`},
		{http.MethodPost, "/v1/actions", `{}`},
		{http.MethodPost, "/v1/runs/r-1/commit", `{}`},
		{http.MethodPost, "/v1/runs/r-1/rollback", `{}`},
		{http.MethodGet, "/v1/runs/r-1/effects", ""},
		{http.MethodPost, "/v1/agent-events", `{}`},
		{http.MethodGet, "/v1/runs/r-1/blackboard", ""},
	}
	for i, rt := range agentRoutes {
		req := httptest.NewRequest(rt.method, "http://127.0.0.1"+rt.path, strings.NewReader(rt.body))
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:4100", 10+i)
		req.Header.Set("Authorization", "Bearer "+testApprovalToken)
		rec := httptest.NewRecorder()
		agentH.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for approval token on agent %s %s, got %d (%s)", rt.method, rt.path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), testApprovalToken) {
			t.Fatalf("approval token echoed in error response for %s %s", rt.method, rt.path)
		}
	}

	// Every Approval Plane route must reject the Agent Plane token with 401 and never echo it.
	approvalRoutes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/v1/approvals", ""},
		{http.MethodGet, "/v1/approvals/apr-1/preview", ""},
		{http.MethodPost, "/v1/approvals/apr-1/approve", `{"digest":"sha256:` + strings.Repeat("0", 64) + `"}`},
		{http.MethodPost, "/v1/approvals/apr-1/reject", `{}`},
		{http.MethodGet, "/v1/grants", ""},
		{http.MethodPost, "/v1/grants", `{}`},
		{http.MethodPost, "/v1/grants/gr-1/revoke", `{}`},
		{http.MethodGet, "/runs", ""},
		{http.MethodGet, "/runs/r-1", ""},
		{http.MethodPost, "/runs/r-1/undo", `{}`},
		{http.MethodGet, "/runs/r-1/events", ""},
		{http.MethodGet, "/v1/ledger", ""},
		{http.MethodGet, "/v1/policies", ""},
		{http.MethodGet, "/v1/reports/shadow", ""},
		{http.MethodGet, "/events", ""},
	}
	for i, rt := range approvalRoutes {
		req := httptest.NewRequest(rt.method, "http://127.0.0.1"+rt.path, strings.NewReader(rt.body))
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:4200", 50+i)
		req.Header.Set("Authorization", "Bearer "+testAgentToken)
		rec := httptest.NewRecorder()
		approvalH.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for agent token on approval %s %s, got %d (%s)", rt.method, rt.path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), testAgentToken) {
			t.Fatalf("agent token echoed in error response for %s %s", rt.method, rt.path)
		}
	}

	// Per-run agent tokens cannot access a different run_id or pass approval tokens in URL/cookies.
	perRunTok, err := auth.GenerateAgentToken()
	if err != nil {
		t.Fatalf("GenerateAgentToken: %v", err)
	}
	if err := srv.SetAgentRunToken("run-owned-1", perRunTok, "agent-run-1"); err != nil {
		t.Fatalf("SetAgentRunToken: %v", err)
	}

	// Begin owned run succeeds with its own token.
	reqOwn := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/runs", strings.NewReader(`{"id":"run-owned-1","workspace_path":"ws"}`))
	reqOwn.Header.Set("Authorization", "Bearer "+perRunTok)
	recOwn := httptest.NewRecorder()
	agentH.ServeHTTP(recOwn, reqOwn)
	if recOwn.Code != http.StatusCreated {
		t.Fatalf("expected 201 for own run token, got %d (%s)", recOwn.Code, recOwn.Body.String())
	}

	// Same per-run token targeting a different run ID fails closed with 403.
	reqOther := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/runs", strings.NewReader(`{"id":"run-other-2","workspace_path":"ws"}`))
	reqOther.Header.Set("Authorization", "Bearer "+perRunTok)
	recOther := httptest.NewRecorder()
	agentH.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when per-run token targets different run_id, got %d (%s)", recOther.Code, recOther.Body.String())
	}

	otherAct, _ := json.Marshal(action.Action{
		Tool:                  "read_file",
		Params:                map[string]any{"path": "README.md"},
		Principal:             action.Principal{ID: "agent-run-1", Kind: "agent"},
		RunID:                 "run-other-2",
		Provenance:            action.ProvenanceUserInstruction,
		CapabilitiesRequested: []string{"repo:read"},
		Timestamp:             time.Now().UTC().Format(time.RFC3339),
	})
	reqOtherAct := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/actions", bytes.NewReader(otherAct))
	reqOtherAct.Header.Set("Authorization", "Bearer "+perRunTok)
	recOtherAct := httptest.NewRecorder()
	agentH.ServeHTTP(recOtherAct, reqOtherAct)
	if recOtherAct.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when per-run token submits action for different run_id, got %d (%s)", recOtherAct.Code, recOtherAct.Body.String())
	}
}

func TestApprovalPlaneHostOriginAndCSRFSafeDesign(t *testing.T) {
	t.Parallel()

	srv, _, _ := newTestServer(t, func(cfg *api.Config, _ *api.Dependencies) {
		cfg.AllowedOrigins = []string{"http://127.0.0.1:5173"}
	})
	approvalH := srv.ApprovalHandler()

	// 1. DNS rebinding / non-loopback Host headers fail closed (403).
	for _, host := range []string{"evil.attacker.com:8080", "example.com", "rebind.local"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/approvals", nil)
		req.Host = host
		req.Header.Set("Authorization", "Bearer "+testApprovalToken)
		rec := httptest.NewRecorder()
		approvalH.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on untrusted Host %q, got %d (%s)", host, rec.Code, rec.Body.String())
		}
	}

	// 2. Disallowed / null origins fail closed (403).
	for _, origin := range []string{"null", "https://evil.com", "http://127.0.0.1:9999"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/approvals", nil)
		req.Header.Set("Authorization", "Bearer "+testApprovalToken)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		approvalH.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on disallowed Origin %q, got %d (%s)", origin, rec.Code, rec.Body.String())
		}
	}

	// 3. Cross-site Sec-Fetch-Site header blocked (403).
	reqCrossSite := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/approvals/apr-1/reject", strings.NewReader(`{}`))
	reqCrossSite.Header.Set("Authorization", "Bearer "+testApprovalToken)
	reqCrossSite.Header.Set("Content-Type", "application/json")
	reqCrossSite.Header.Set("Sec-Fetch-Site", "cross-site")
	recCrossSite := httptest.NewRecorder()
	approvalH.ServeHTTP(recCrossSite, reqCrossSite)
	if recCrossSite.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on Sec-Fetch-Site: cross-site, got %d (%s)", recCrossSite.Code, recCrossSite.Body.String())
	}

	// 4. Form / simple-request Content-Types blocked against browser CSRF (415).
	for _, ct := range []string{"application/x-www-form-urlencoded", "multipart/form-data; boundary=abc", "text/plain"} {
		reqForm := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/approvals/apr-1/reject", strings.NewReader(`{}`))
		reqForm.Header.Set("Authorization", "Bearer "+testApprovalToken)
		reqForm.Header.Set("Content-Type", ct)
		recForm := httptest.NewRecorder()
		approvalH.ServeHTTP(recForm, reqForm)
		if recForm.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("expected 415 on CSRF-unsafe Content-Type %q, got %d (%s)", ct, recForm.Code, recForm.Body.String())
		}
	}

	// 5. Cookies / query token never authenticate (401).
	reqCookie := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/approvals?token="+testApprovalToken, nil)
	reqCookie.AddCookie(&http.Cookie{
		Name:     "revertly_token",
		Value:    testApprovalToken,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
	recCookie := httptest.NewRecorder()
	approvalH.ServeHTTP(recCookie, reqCookie)
	if recCookie.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when relying on cookie/query token, got %d", recCookie.Code)
	}

	// 6. Valid allowed Origin OPTIONS preflight succeeds (204) with strict CORS & security headers.
	reqPreflight := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1/v1/approvals/apr-1/approve", nil)
	reqPreflight.Header.Set("Origin", "http://127.0.0.1:5173")
	reqPreflight.Header.Set("Access-Control-Request-Method", "POST")
	recPreflight := httptest.NewRecorder()
	approvalH.ServeHTTP(recPreflight, reqPreflight)
	if recPreflight.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on allowed Origin preflight, got %d (%s)", recPreflight.Code, recPreflight.Body.String())
	}
	if got := recPreflight.Header().Get("Access-Control-Allow-Origin"); got != "http://127.0.0.1:5173" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want exact allowlisted origin", got)
	}
	if recPreflight.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatal("Access-Control-Allow-Credentials must not be enabled for bearer-only approval plane")
	}
	if recPreflight.Header().Get("X-Frame-Options") != "DENY" || recPreflight.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers on approval response: %v", recPreflight.Header())
	}
}

func TestApprovalPlaneRateLimitAndLockout(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	srv, _, _ := newTestServer(t, func(cfg *api.Config, _ *api.Dependencies) {
		cfg.Lockout = auth.LockoutConfig{
			MaxFailures:     3,
			Window:          time.Minute,
			LockoutDuration: 5 * time.Minute,
			RateLimitPerMin: 100,
			Now:             func() time.Time { return now },
		}
	})
	approvalH := srv.ApprovalHandler()

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/approvals", nil)
		req.RemoteAddr = "127.0.0.1:50001"
		req.Header.Set("Authorization", "Bearer bad-token")
		rec := httptest.NewRecorder()
		approvalH.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401", i+1, rec.Code)
		}
	}

	// Next attempt even with VALID approval token is locked out (429 Too Many Requests + Retry-After).
	reqValidLocked := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/approvals", nil)
	reqValidLocked.RemoteAddr = "127.0.0.1:50002"
	reqValidLocked.Header.Set("Authorization", "Bearer "+testApprovalToken)
	recLocked := httptest.NewRecorder()
	approvalH.ServeHTTP(recLocked, reqValidLocked)
	if recLocked.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 during lockout window, got %d (%s)", recLocked.Code, recLocked.Body.String())
	}
	if recLocked.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 lockout response")
	}

	// After lockout window elapses, valid token succeeds again.
	now = now.Add(6 * time.Minute)
	reqUnlocked := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/approvals", nil)
	reqUnlocked.RemoteAddr = "127.0.0.1:50002"
	reqUnlocked.Header.Set("Authorization", "Bearer "+testApprovalToken)
	recUnlocked := httptest.NewRecorder()
	approvalH.ServeHTTP(recUnlocked, reqUnlocked)
	if recUnlocked.Code != http.StatusOK {
		t.Fatalf("expected 200 after lockout expires, got %d (%s)", recUnlocked.Code, recUnlocked.Body.String())
	}
}

func TestLoopbackListenerRejectionAndUnixAgentSocket(t *testing.T) {
	t.Parallel()

	srv, _, _ := newTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Non-loopback approval listener addresses must fail closed immediately.
	for _, badAddr := range []string{"0.0.0.0:0", "[::]:0", "192.168.1.10:0"} {
		if err := srv.ServeApprovalLoopback(ctx, badAddr, nil); !errors.Is(err, auth.ErrNonLoopbackAddress) {
			t.Fatalf("ServeApprovalLoopback(%q) err=%v, want ErrNonLoopbackAddress", badAddr, err)
		}
	}

	// Agent Unix socket mounts only agent endpoints (0600 permissions), returning 404 on every approval route.
	sockDir, err := os.MkdirTemp("/tmp", "rvt-uds-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "agent.sock")

	ready := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ServeAgentUnix(ctx, sockPath, ready)
	}()

	select {
	case <-ready:
	case serveErr := <-errCh:
		t.Fatalf("ServeAgentUnix exited early: %v", serveErr)
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for agent unix socket")
	}

	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat agent socket: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("agent unix socket perm = %o, want 0600", perm)
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dCtx, "unix", sockPath)
			},
		},
	}

	respVer, err := client.Get("http://agent.unix/version")
	if err != nil {
		t.Fatalf("GET /version over unix socket: %v", err)
	}
	_ = respVer.Body.Close()
	if respVer.StatusCode != http.StatusOK {
		t.Fatalf("GET /version status = %d, want 200", respVer.StatusCode)
	}

	for _, apprPath := range []string{"/v1/approvals", "/v1/grants", "/v1/ledger", "/v1/policies", "/runs", "/events"} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://agent.unix"+apprPath, nil)
		req.Header.Set("Authorization", "Bearer "+testAgentToken)
		resp, reqErr := client.Do(req)
		if reqErr != nil {
			t.Fatalf("GET %s over agent unix socket: %v", apprPath, reqErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for approval path %s on agent unix socket, got %d", apprPath, resp.StatusCode)
		}
	}

	cancel()
	select {
	case serveErr := <-errCh:
		if serveErr != nil {
			t.Fatalf("ServeAgentUnix shutdown error: %v", serveErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for ServeAgentUnix shutdown")
	}
}

type mockWebAuthnAuthenticator struct {
	expectedToken string
	identity      auth.Identity
}

func (m mockWebAuthnAuthenticator) Authenticate(_ context.Context, req auth.Request) (auth.Identity, error) {
	if req.Plane == auth.PlaneApproval && req.Token == m.expectedToken {
		return m.identity, nil
	}
	return auth.Identity{}, auth.ErrUnauthorized
}

func TestPluggableWebAuthnSSOAuthenticator(t *testing.T) {
	t.Parallel()

	ssoTok := "webauthn-assertion-" + strings.Repeat("f", 16)
	srv, _, _ := newTestServer(t, func(cfg *api.Config, _ *api.Dependencies) {
		cfg.ApprovalAuthenticator = mockWebAuthnAuthenticator{
			expectedToken: ssoTok,
			identity: auth.Identity{
				ID:    "sso-alice@example.com",
				Kind:  "human",
				Role:  string(approval.RoleOwner),
				Plane: auth.PlaneApproval,
			},
		}
	})

	// Create pending approval through Agent Plane, then approve using injected WebAuthn/SSO authenticator.
	reqRun := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/runs", strings.NewReader(`{"id":"run-sso-1","workspace_path":"ws"}`))
	reqRun.Header.Set("Authorization", "Bearer "+testAgentToken)
	recRun := httptest.NewRecorder()
	srv.AgentHandler().ServeHTTP(recRun, reqRun)
	if recRun.Code != http.StatusCreated {
		t.Fatalf("begin run = %d (%s)", recRun.Code, recRun.Body.String())
	}

	actBytes, _ := json.Marshal(action.Action{
		Tool:                  "run_command",
		Params:                map[string]any{"command": "python3 -c 'print(1)'"},
		Principal:             action.Principal{ID: "agent-sso", Kind: "agent"},
		RunID:                 "run-sso-1",
		Provenance:            action.ProvenanceUserInstruction,
		CapabilitiesRequested: []string{"exec"},
		Timestamp:             time.Now().UTC().Format(time.RFC3339),
	})
	reqAct := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/actions", bytes.NewReader(actBytes))
	reqAct.Header.Set("Authorization", "Bearer "+testAgentToken)
	recAct := httptest.NewRecorder()
	srv.AgentHandler().ServeHTTP(recAct, reqAct)
	var dec struct {
		ApprovalID   string `json:"approval_id"`
		ActionDigest string `json:"action_digest"`
	}
	_ = json.Unmarshal(recAct.Body.Bytes(), &dec)
	if dec.ApprovalID == "" {
		t.Fatalf("expected approval_id for ask action, got %s", recAct.Body.String())
	}

	reqAppr := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/approvals/"+dec.ApprovalID+"/approve",
		bytes.NewReader([]byte(`{"digest":"`+dec.ActionDigest+`","reason":"webauthn touch"}`)))
	reqAppr.Header.Set("Authorization", "Bearer "+ssoTok)
	reqAppr.Header.Set("Content-Type", "application/json")
	recAppr := httptest.NewRecorder()
	srv.ApprovalHandler().ServeHTTP(recAppr, reqAppr)
	if recAppr.Code != http.StatusOK {
		t.Fatalf("expected 200 with pluggable authenticator, got %d (%s)", recAppr.Code, recAppr.Body.String())
	}
	var approved approval.Record
	_ = json.Unmarshal(recAppr.Body.Bytes(), &approved)
	if approved.ApprovedBy != "sso-alice@example.com" {
		t.Fatalf("approved_by = %q, want sso-alice@example.com", approved.ApprovedBy)
	}
}
