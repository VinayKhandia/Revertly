package hook_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/your-org/revertly/internal/hook"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/policy"
)

func TestWalkingSkeletonIntegrationAndDaemonDownFailClosed(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	stateDir := t.TempDir()
	// Use a short /tmp dir for Unix socket path to stay within macOS 104-byte sun_path limit.
	sockDir, err := os.MkdirTemp("/tmp", "rev-*")
	if err != nil {
		t.Fatalf("MkdirTemp for socket: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "h.sock")
	dbPath := filepath.Join(stateDir, "ledger.db")

	// 1. Daemon down -> EvaluateClaudeCode must fail closed with deny.
	downOut, err := hook.EvaluateClaudeCode(ctx, sockPath, []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}`))
	if err != nil {
		t.Fatalf("EvaluateClaudeCode daemon-down returned unexpected error: %v", err)
	}
	if got := extractDecision(t, downOut); got != "deny" {
		t.Fatalf("daemon-down decision = %q, want deny (output=%s)", got, string(downOut))
	}

	// 2. Start in-process daemon over temp unix socket backed by policy + SQLite WAL ledger.
	store, err := ledger.Open(dbPath)
	if err != nil {
		t.Fatalf("ledger.Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	srvCtx, srvCancel := context.WithCancel(ctx)
	defer srvCancel()

	errCh := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		errCh <- hook.ServeUnix(srvCtx, sockPath, func(callCtx context.Context, req hook.EvaluateRequest) (hook.EvaluateResponse, error) {
			res := policy.EvaluateCommand(req.ToolName, req.ToolInput)
			entry, appendErr := store.Append(callCtx, req.ToolName, string(res.Decision), res.Reason, string(req.ToolInput))
			if appendErr != nil {
				return hook.EvaluateResponse{
					Decision: string(policy.DecisionDeny),
					Reason:   "ledger write failed (fail closed)",
				}, nil
			}
			return hook.EvaluateResponse{
				Decision:  string(res.Decision),
				Reason:    res.Reason,
				EntrySeq:  entry.Seq,
				EntryHash: entry.EntryHash,
			}, nil
		}, ready)
	}()

	select {
	case <-ready:
	case serveErr := <-errCh:
		t.Fatalf("ServeUnix exited early: %v", serveErr)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for unix socket")
	}

	// 3. Safe command -> allow + ledger row 1.
	allowOut, err := hook.EvaluateClaudeCode(ctx, sockPath, []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}`))
	if err != nil {
		t.Fatalf("EvaluateClaudeCode allow case: %v", err)
	}
	if got := extractDecision(t, allowOut); got != "allow" {
		t.Fatalf("safe command decision = %q, want allow (output=%s)", got, string(allowOut))
	}

	// 4. Wrapped force push -> deny + ledger row 2 chained to row 1.
	denyOut, err := hook.EvaluateClaudeCode(ctx, sockPath, []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"sudo bash -c 'git push -f'"}}`))
	if err != nil {
		t.Fatalf("EvaluateClaudeCode deny case: %v", err)
	}
	if got := extractDecision(t, denyOut); got != "deny" {
		t.Fatalf("force push decision = %q, want deny (output=%s)", got, string(denyOut))
	}

	entries, err := store.List(ctx)
	if err != nil {
		t.Fatalf("ledger.List: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 ledger rows, got %d", len(entries))
	}
	if entries[0].Decision != "allow" || entries[1].Decision != "deny" {
		t.Fatalf("unexpected ledger decisions: %+v", entries)
	}
	if entries[1].PrevHash != entries[0].EntryHash {
		t.Fatalf("ledger hash chain mismatch: %q != %q", entries[1].PrevHash, entries[0].EntryHash)
	}

	srvCancel()
	if serveErr := <-errCh; serveErr != nil {
		t.Fatalf("ServeUnix shutdown error: %v", serveErr)
	}
}

func extractDecision(t *testing.T, raw []byte) string {
	t.Helper()
	var parsed struct {
		HookSpecificOutput struct {
			HookEventName            string `json:"hookEventName"`
			PermissionDecision       string `json:"permissionDecision"`
			PermissionDecisionReason string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal hook output %q: %v", string(raw), err)
	}
	if parsed.HookSpecificOutput.HookEventName != "PreToolUse" {
		t.Fatalf("hookEventName = %q, want PreToolUse", parsed.HookSpecificOutput.HookEventName)
	}
	return parsed.HookSpecificOutput.PermissionDecision
}
