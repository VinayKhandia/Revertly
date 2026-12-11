package auth_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/your-org/revertly/internal/auth"
)

func TestApprovalTokenCreateLoadRotateAndPermissions(t *testing.T) {
	t.Parallel()

	stateDir := filepath.Join(t.TempDir(), ".revertly")

	tok1, created, err := auth.LoadOrCreateApprovalToken(stateDir)
	if err != nil {
		t.Fatalf("LoadOrCreateApprovalToken initial: %v", err)
	}
	if !created {
		t.Fatal("expected created=true on first initialization")
	}
	if !strings.HasPrefix(tok1, "rvt_appr_") || len(tok1) < 40 {
		t.Fatalf("unexpected token format/length: len=%d", len(tok1))
	}

	tokPath := auth.ApprovalTokenPath(stateDir)
	info, err := os.Stat(tokPath)
	if err != nil {
		t.Fatalf("stat token file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("token file mode = %o, want 0600", perm)
	}

	tok2, created2, err := auth.LoadOrCreateApprovalToken(stateDir)
	if err != nil {
		t.Fatalf("LoadOrCreateApprovalToken reload: %v", err)
	}
	if created2 || tok2 != tok1 {
		t.Fatalf("expected existing token reuse (created=%v same=%v)", created2, tok2 == tok1)
	}

	rotated, err := auth.RotateApprovalToken(stateDir)
	if err != nil {
		t.Fatalf("RotateApprovalToken: %v", err)
	}
	if rotated == tok1 || !strings.HasPrefix(rotated, "rvt_appr_") {
		t.Fatal("expected distinct rotated approval token")
	}
	loaded, err := auth.LoadApprovalToken(stateDir)
	if err != nil || loaded != rotated {
		t.Fatalf("LoadApprovalToken after rotate err=%v match=%v", err, loaded == rotated)
	}
	if infoAfter, err := os.Stat(tokPath); err != nil || infoAfter.Mode().Perm() != 0o600 {
		t.Fatalf("token mode after rotate = %v (err=%v), want 0600", infoAfter, err)
	}

	// Refuse symlink or permissive file modes fail-closed.
	badState := filepath.Join(t.TempDir(), ".revertly-bad")
	badTokDir := filepath.Join(badState, "tokens")
	if err := os.MkdirAll(badTokDir, 0o700); err != nil {
		t.Fatalf("mkdir badTokDir: %v", err)
	}
	badPath := auth.ApprovalTokenPath(badState)
	// #nosec G306 -- intentional insecure 0644 mode to verify loader rejects permissive permissions
	if err := os.WriteFile(badPath, []byte("rvt_appr_looseperms1234567890\n"), 0o644); err != nil {
		t.Fatalf("write loose token file: %v", err)
	}
	if _, _, err := auth.LoadOrCreateApprovalToken(badState); !errors.Is(err, auth.ErrUnsafeTokenFile) {
		t.Fatalf("expected ErrUnsafeTokenFile on 0644 token file, got %v", err)
	}
}

func TestLoopbackAndHostOriginValidation(t *testing.T) {
	t.Parallel()

	loopbackTests := []struct {
		addr    string
		wantErr bool
	}{
		{"127.0.0.1:0", false},
		{"127.0.0.1:8080", false},
		{"[::1]:8080", false},
		{"localhost:9000", false},
		{"0.0.0.0:8080", true},
		{"[::]:8080", true},
		{":8080", true},
		{"192.168.1.10:8080", true},
		{"evil.example:8080", true},
	}
	for _, tc := range loopbackTests {
		err := auth.CheckLoopbackAddr(tc.addr)
		if (err != nil) != tc.wantErr {
			t.Errorf("CheckLoopbackAddr(%q) err=%v wantErr=%v", tc.addr, err, tc.wantErr)
		}
	}

	hostTests := []struct {
		host    string
		wantErr bool
	}{
		{"127.0.0.1:8080", false},
		{"127.0.0.1", false},
		{"localhost:5173", false},
		{"[::1]:8080", false},
		{"evil.attacker.com:8080", true},
		{"example.com", true},
		{"", true},
	}
	for _, tc := range hostTests {
		err := auth.ValidateLoopbackHost(tc.host, nil)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateLoopbackHost(%q) err=%v wantErr=%v", tc.host, err, tc.wantErr)
		}
	}

	originTests := []struct {
		origin    string
		allowlist []string
		wantHas   bool
		wantErr   bool
	}{
		{"", nil, false, false},
		{"null", nil, false, true},
		{"http://127.0.0.1:5173", nil, true, false},
		{"http://localhost:3000", nil, true, false},
		{"http://[::1]:5173", nil, true, false},
		{"https://evil.example", nil, false, true},
		{"http://192.168.1.5:5173", nil, false, true},
		{"file://localhost/app", nil, false, true},
		{"http://127.0.0.1:5173", []string{"http://localhost:9999"}, false, true},
		{"http://localhost:9999", []string{"http://localhost:9999"}, true, false},
	}
	for _, tc := range originTests {
		_, has, err := auth.ValidateBrowserOrigin(tc.origin, tc.allowlist)
		if (err != nil) != tc.wantErr || has != tc.wantHas {
			t.Errorf("ValidateBrowserOrigin(%q, %v) has=%v err=%v (want has=%v err=%v)",
				tc.origin, tc.allowlist, has, err, tc.wantHas, tc.wantErr)
		}
	}
}

func TestTokenAuthenticatorCrossPlaneRunScopeAndLockout(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	agentTok := "rvt_agent_0123456789abcdef0123456789abcdef"
	runTok := "rvt_agent_run_fedcba9876543210fedcba9876543210"
	apprTok := "rvt_appr_aaaabbbbccccddddeeeeffff00001111"

	authenticator, err := auth.NewTokenAuthenticator(auth.TokenAuthenticatorConfig{
		AgentTokens: map[string]auth.Identity{
			agentTok: {ID: "agent-default", Kind: "agent"},
		},
		ApprovalTokens: map[string]auth.Identity{
			apprTok: {ID: "human-alice", Kind: "human", Role: "owner"},
		},
		Lockout: auth.LockoutConfig{
			MaxFailures:     3,
			Window:          time.Minute,
			LockoutDuration: 2 * time.Minute,
			Now:             func() time.Time { return now },
		},
	})
	if err != nil {
		t.Fatalf("NewTokenAuthenticator: %v", err)
	}
	if err := authenticator.SetRunToken("run-scoped-1", runTok, "agent-crew-1"); err != nil {
		t.Fatalf("SetRunToken: %v", err)
	}

	ctx := context.Background()

	// Cross-plane rejection in both directions.
	if _, err := authenticator.Authenticate(ctx, auth.Request{
		Plane:      auth.PlaneAgent,
		Token:      apprTok,
		RemoteAddr: "127.0.0.1:40001",
	}); !errors.Is(err, auth.ErrCrossPlaneToken) {
		t.Fatalf("expected ErrCrossPlaneToken when approval token hits agent plane, got %v", err)
	}
	if _, err := authenticator.Authenticate(ctx, auth.Request{
		Plane:      auth.PlaneApproval,
		Token:      agentTok,
		RemoteAddr: "127.0.0.1:40002",
	}); !errors.Is(err, auth.ErrCrossPlaneToken) {
		t.Fatalf("expected ErrCrossPlaneToken when agent token hits approval plane, got %v", err)
	}

	// Valid per-run agent token carries RunID scoping; revocation invalidates immediately.
	id, err := authenticator.Authenticate(ctx, auth.Request{
		Plane:      auth.PlaneAgent,
		Token:      runTok,
		RemoteAddr: "127.0.0.1:40003",
	})
	if err != nil || id.RunID != "run-scoped-1" || id.ID != "agent-crew-1" {
		t.Fatalf("expected per-run agent identity, got id=%+v err=%v", id, err)
	}
	authenticator.RevokeRunToken("run-scoped-1")
	if _, err := authenticator.Authenticate(ctx, auth.Request{
		Plane:      auth.PlaneAgent,
		Token:      runTok,
		RemoteAddr: "127.0.0.1:40003",
	}); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized after run token revoke, got %v", err)
	}

	// Lockout after 3 consecutive bad guesses from same client IP (regardless of ephemeral source port).
	for i := 0; i < 3; i++ {
		if _, err := authenticator.Authenticate(ctx, auth.Request{
			Plane:      auth.PlaneApproval,
			Token:      "wrong-guess",
			RemoteAddr: "127.0.0.2:45555",
		}); !errors.Is(err, auth.ErrUnauthorized) {
			t.Fatalf("attempt %d: expected ErrUnauthorized, got %v", i+1, err)
		}
	}
	// Even with the valid approval token from a different source port, client stays locked out until expiry.
	if _, err := authenticator.Authenticate(ctx, auth.Request{
		Plane:      auth.PlaneApproval,
		Token:      apprTok,
		RemoteAddr: "127.0.0.2:49999",
	}); !errors.Is(err, auth.ErrLockedOut) {
		t.Fatalf("expected ErrLockedOut during lockout window, got %v", err)
	}

	now = now.Add(3 * time.Minute)
	okID, err := authenticator.Authenticate(ctx, auth.Request{
		Plane:      auth.PlaneApproval,
		Token:      apprTok,
		RemoteAddr: "127.0.0.2:49999",
	})
	if err != nil || okID.ID != "human-alice" || okID.Role != "owner" {
		t.Fatalf("expected successful auth after lockout expires, got id=%+v err=%v", okID, err)
	}
}
