package approval_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/your-org/revertly/internal/action"
	"github.com/your-org/revertly/internal/approval"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/store"
)

func setupApprovalTestDeps(t *testing.T) (*store.SQLiteStore, *ledger.Store, context.Context) {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "approval.db"))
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
	return st, lg, ctx
}

func makeTestAction(tool, runID, principalID string, params map[string]any, ts string) action.Action {
	return action.Action{
		Tool:                  tool,
		Params:                params,
		Principal:             action.Principal{ID: principalID, Kind: "agent", Role: "developer"},
		RunID:                 runID,
		Provenance:            action.ProvenanceUserInstruction,
		CapabilitiesRequested: []string{"repo:write"},
		Timestamp:             ts,
	}
}

func TestApprovalCreateKindsDefaultExpiryAndPreviewRef(t *testing.T) {
	t.Parallel()

	st, lg, ctx := setupApprovalTestDeps(t)
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	svc, err := approval.NewService(st, lg, approval.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	kinds := []approval.Kind{
		approval.KindAction,
		approval.KindCommit,
		approval.KindToolDefinitionChanged,
		approval.KindCrewEscalation,
		approval.KindLesson,
	}
	for i, k := range kinds {
		act := makeTestAction("open_pr", fmt.Sprintf("run-k-%d", i), "dev-1", map[string]any{"title": "t"}, now.Format(time.RFC3339))
		digest, dErr := approval.ComputeDigest(act, "snap-1", "sha256:pv1")
		if dErr != nil {
			t.Fatalf("ComputeDigest: %v", dErr)
		}
		rec, cErr := svc.CreatePending(ctx, approval.CreatePendingRequest{
			RunID:         act.RunID,
			Kind:          k,
			Action:        act,
			EffectClass:   contracts.EffectDeferrable,
			ActionDigest:  digest,
			SnapshotID:    "snap-1",
			PolicyVersion: "sha256:pv1",
		})
		if cErr != nil {
			t.Fatalf("CreatePending kind=%s: %v", k, cErr)
		}
		if rec.Kind != k {
			t.Fatalf("kind mismatch: got %q want %q", rec.Kind, k)
		}
		if rec.PreviewRef == "" {
			t.Fatalf("expected non-empty preview_ref for kind=%s", k)
		}
		exp, pErr := time.Parse(time.RFC3339Nano, rec.ExpiresAt)
		if pErr != nil || !exp.Equal(now.Add(15*time.Minute)) {
			t.Fatalf("expected default 15m expiry, got %q (err=%v)", rec.ExpiresAt, pErr)
		}
	}

	// Invalid kind rejected fail-closed.
	act := makeTestAction("open_pr", "run-k-bad", "dev-1", map[string]any{"title": "t"}, now.Format(time.RFC3339))
	digest, _ := approval.ComputeDigest(act, "snap-1", "sha256:pv1")
	if _, err := svc.CreatePending(ctx, approval.CreatePendingRequest{
		RunID:         "run-k-bad",
		Kind:          approval.Kind("arbitrary"),
		Action:        act,
		EffectClass:   contracts.EffectDeferrable,
		ActionDigest:  digest,
		SnapshotID:    "snap-1",
		PolicyVersion: "sha256:pv1",
	}); !errors.Is(err, approval.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bad kind, got %v", err)
	}
}

func TestApprovalDigestMismatchAndContextChangeRequiresNewRequest(t *testing.T) {
	t.Parallel()

	st, lg, ctx := setupApprovalTestDeps(t)
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	svc, err := approval.NewService(st, lg, approval.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	act := makeTestAction("edit_file", "run-dig-1", "dev-1", map[string]any{"path": "main.go", "token": "ghp_secret123456789012"}, now.Format(time.RFC3339))
	digest, err := approval.ComputeDigest(act, "snap-1", "sha256:pv1")
	if err != nil {
		t.Fatalf("ComputeDigest: %v", err)
	}

	pending, err := svc.CreatePending(ctx, approval.CreatePendingRequest{
		RunID:         "run-dig-1",
		Kind:          approval.KindAction,
		Action:        act,
		EffectClass:   contracts.EffectReversible,
		ActionDigest:  digest,
		PreviewRef:    "/v1/approvals/preview/custom-1",
		SnapshotID:    "snap-1",
		PolicyVersion: "sha256:pv1",
	})
	if err != nil {
		t.Fatalf("CreatePending: %v", err)
	}
	if tok, ok := pending.ParamsRedacted["token"].(string); !ok || strings.Contains(tok, "ghp_") {
		t.Fatalf("expected secret token redacted in approval params, got %+v", pending.ParamsRedacted)
	}

	// Wrong digest at Approve -> rejects with ErrDigestMismatch AND writes a ledger deny entry.
	reviewer := approval.Approver{ID: "alice", Role: approval.RoleReviewer}
	beforeEntries, _ := lg.List(ctx)
	if _, err := svc.Approve(ctx, pending.ID, reviewer, "sha256:"+strings.Repeat("0", 64), "bad digest"); !errors.Is(err, approval.ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch, got %v", err)
	}
	afterEntries, _ := lg.List(ctx)
	if len(afterEntries) <= len(beforeEntries) {
		t.Fatal("expected ledger deny entry to be recorded on digest mismatch")
	}
	last := afterEntries[len(afterEntries)-1]
	if last.Kind != "approval" || last.Decision != "deny" || !strings.Contains(strings.ToLower(last.Reason), "digest") {
		t.Fatalf("unexpected ledger entry on digest mismatch: %+v", last)
	}

	// If params, snapshot, or policy version changed since preview -> VerifyBinding rejects and demands new request.
	changedParamsAct := act
	changedParamsAct.Params = map[string]any{"path": "other.go"}
	if err := approval.VerifyBinding(pending, changedParamsAct, "snap-1", "sha256:pv1"); !errors.Is(err, approval.ErrNewRequestRequired) {
		t.Fatalf("expected ErrNewRequestRequired when params changed, got %v", err)
	}
	if err := approval.VerifyBinding(pending, act, "snap-2", "sha256:pv1"); !errors.Is(err, approval.ErrNewRequestRequired) {
		t.Fatalf("expected ErrNewRequestRequired when snapshot changed, got %v", err)
	}
	if err := approval.VerifyBinding(pending, act, "snap-1", "sha256:pv2"); !errors.Is(err, approval.ErrNewRequestRequired) {
		t.Fatalf("expected ErrNewRequestRequired when policy version changed, got %v", err)
	}
	if err := approval.VerifyBinding(pending, act, "snap-1", "sha256:pv1"); err != nil {
		t.Fatalf("expected VerifyBinding nil for unchanged request, got %v", err)
	}

	// Matching digest succeeds.
	approved, err := svc.Approve(ctx, pending.ID, reviewer, digest, "verified")
	if err != nil || approved.Status != approval.StatusApproved {
		t.Fatalf("Approve failed: got=%+v err=%v", approved, err)
	}

	// Replay: cannot be approved twice.
	if _, err := svc.Approve(ctx, pending.ID, reviewer, digest, "replay"); !errors.Is(err, approval.ErrAlreadyResolved) {
		t.Fatalf("expected ErrAlreadyResolved on second approve, got %v", err)
	}

	// Single-use consumption on Commit.
	consumed, err := svc.ConsumeForCommit(ctx, "run-dig-1", pending.ID, digest)
	if err != nil || consumed.Status != approval.StatusConsumed {
		t.Fatalf("ConsumeForCommit: got=%+v err=%v", consumed, err)
	}
	if _, err := svc.ConsumeForCommit(ctx, "run-dig-1", pending.ID, digest); !errors.Is(err, approval.ErrAlreadyResolved) {
		t.Fatalf("expected ErrAlreadyResolved on second consume, got %v", err)
	}

	// Verify ledger chain intact across every transition.
	if badSeq, vErr := lg.Verify(ctx); vErr != nil {
		t.Fatalf("ledger Verify failed at %d: %v", badSeq, vErr)
	}
}

func TestApprovalRolesSelfApprovalExpiryAndIrreversibleNeedsGrantAndOwner(t *testing.T) {
	t.Parallel()

	st, lg, ctx := setupApprovalTestDeps(t)
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	svc, err := approval.NewService(st, lg,
		approval.WithNow(func() time.Time { return now }),
		approval.WithTTL(15*time.Minute),
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// 1. Wrong role: reviewer CANNOT approve irreversible or unknown; owner CAN (with grant).
	for _, tc := range []struct {
		name     string
		tool     string
		effClass contracts.EffectClass
		paths    []string
	}{
		{"irreversible", "git_push_force", contracts.EffectIrreversible, []string{"repo/main"}},
		{"unknown", "mcp_call", contracts.EffectUnknown, []string{"repo/external"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			act := makeTestAction(tc.tool, "run-role-"+tc.name, "agent-dev", map[string]any{"path": tc.paths[0]}, now.Format(time.RFC3339))
			dig, _ := approval.ComputeDigest(act, "snap-r", "sha256:pv1")
			req, err := svc.CreatePending(ctx, approval.CreatePendingRequest{
				RunID:         act.RunID,
				Kind:          approval.KindAction,
				Action:        act,
				EffectClass:   tc.effClass,
				ActionDigest:  dig,
				SnapshotID:    "snap-r",
				PolicyVersion: "sha256:pv1",
				Paths:         tc.paths,
			})
			if err != nil {
				t.Fatalf("CreatePending: %v", err)
			}

			// Reviewer fails with ErrInsufficientRole.
			if _, err := svc.Approve(ctx, req.ID, approval.Approver{ID: "rev-bob", Role: approval.RoleReviewer}, dig, "try review"); !errors.Is(err, approval.ErrInsufficientRole) {
				t.Fatalf("expected ErrInsufficientRole for reviewer on %s, got %v", tc.effClass, err)
			}

			// Owner STILL fails with ErrGrantRequired because NO explicit grant exists yet!
			if _, err := svc.Approve(ctx, req.ID, approval.Approver{ID: "owner-alice", Role: approval.RoleOwner}, dig, "no grant yet"); !errors.Is(err, approval.ErrGrantRequired) {
				t.Fatalf("expected ErrGrantRequired for owner without grant on %s, got %v", tc.effClass, err)
			}

			// Self-approval fails with ErrSelfApproval even with grant and owner role.
			grantPayload := fmt.Sprintf(`{"scope_paths":[%q],"plan_id":"plan-irr","budget":{"max_actions":5,"max_external_effects":1},"expiry":"2099-01-01T00:00:00Z","principal":{"id":"agent-dev","kind":"agent"},"issued_by":{"id":"owner-alice","kind":"human"}}`, tc.paths[0])
			if _, err := svc.IssueGrant(ctx, []byte(grantPayload), act.RunID); err != nil {
				t.Fatalf("IssueGrant: %v", err)
			}
			if _, err := svc.Approve(ctx, req.ID, approval.Approver{ID: "agent-dev", Role: approval.RoleOwner}, dig, "self"); !errors.Is(err, approval.ErrSelfApproval) {
				t.Fatalf("expected ErrSelfApproval, got %v", err)
			}

			// With active grant AND owner role AND distinct identity -> succeeds!
			okRec, err := svc.Approve(ctx, req.ID, approval.Approver{ID: "owner-alice", Role: approval.RoleOwner}, dig, "explicit owner+grant")
			if err != nil || okRec.Status != approval.StatusApproved || okRec.ApprovedRole != approval.RoleOwner {
				t.Fatalf("expected approved with owner role, got rec=%+v err=%v", okRec, err)
			}
		})
	}

	// 2. Expiry rejection.
	actExp := makeTestAction("run_command", "run-exp-1", "agent-dev", map[string]any{"command": "echo hi"}, now.Format(time.RFC3339))
	digExp, _ := approval.ComputeDigest(actExp, "snap-e", "sha256:pv1")
	reqExp, err := svc.CreatePending(ctx, approval.CreatePendingRequest{
		RunID:         "run-exp-1",
		Kind:          approval.KindAction,
		Action:        actExp,
		EffectClass:   contracts.EffectReversible,
		ActionDigest:  digExp,
		SnapshotID:    "snap-e",
		PolicyVersion: "sha256:pv1",
	})
	if err != nil {
		t.Fatalf("CreatePending exp: %v", err)
	}
	now = now.Add(16 * time.Minute)
	if _, err := svc.Approve(ctx, reqExp.ID, approval.Approver{ID: "rev-bob", Role: approval.RoleReviewer}, digExp, "too late"); !errors.Is(err, approval.ErrExpired) {
		t.Fatalf("expected ErrExpired after 15m TTL, got %v", err)
	}
}

func TestScopeGrantInScopeOutOfScopeBudgetAndImmediateRevocation(t *testing.T) {
	t.Parallel()

	st, lg, ctx := setupApprovalTestDeps(t)
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	svc, err := approval.NewService(st, lg, approval.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Issue grant scoped to src/** with budget max_actions=2, max_external_effects=1.
	grantJSON := []byte(`{"scope_paths":["src/**"],"plan_id":"plan-fix-42","budget":{"max_actions":2,"max_external_effects":1},"expiry":"2026-12-12T00:00:00Z","principal":{"id":"dev-agent","kind":"agent"},"issued_by":{"id":"alice","kind":"human"}}`)
	gr, err := svc.IssueGrant(ctx, grantJSON, "run-gr-1")
	if err != nil {
		t.Fatalf("IssueGrant: %v", err)
	}

	// 1. In-scope non-irreversible action passes without prompt & increments budget.
	res1, err := svc.CheckAndConsumeScope(ctx, approval.ScopeCheckRequest{
		RunID:       "run-gr-1",
		PlanID:      "plan-fix-42",
		PrincipalID: "dev-agent",
		EffectClass: contracts.EffectReversible,
		Paths:       []string{"src/pkg/handler.go"},
	})
	if err != nil || !res1.WithinScope {
		t.Fatalf("expected first in-scope action to pass without prompt, got res=%+v err=%v", res1, err)
	}

	// 2. Out-of-scope path reprompts (WithinScope == false) and does NOT consume budget.
	resOut, err := svc.CheckAndConsumeScope(ctx, approval.ScopeCheckRequest{
		RunID:       "run-gr-1",
		PlanID:      "plan-fix-42",
		PrincipalID: "dev-agent",
		EffectClass: contracts.EffectReversible,
		Paths:       []string{"docs/secrets.txt"},
	})
	if err != nil || resOut.WithinScope {
		t.Fatalf("expected out-of-scope path to reprompt, got res=%+v err=%v", resOut, err)
	}

	// 3. Second in-scope action hits budget=2 (passes), third exceeds budget -> reprompts!
	res2, err := svc.CheckAndConsumeScope(ctx, approval.ScopeCheckRequest{
		RunID:       "run-gr-1",
		PlanID:      "plan-fix-42",
		PrincipalID: "dev-agent",
		EffectClass: contracts.EffectDeferrable,
		Paths:       []string{"src/main.go"},
		IsExternal:  true,
	})
	if err != nil || !res2.WithinScope {
		t.Fatalf("expected second in-scope action within budget=2 to pass, got res=%+v err=%v", res2, err)
	}
	resOverBudget, err := svc.CheckAndConsumeScope(ctx, approval.ScopeCheckRequest{
		RunID:       "run-gr-1",
		PlanID:      "plan-fix-42",
		PrincipalID: "dev-agent",
		EffectClass: contracts.EffectReversible,
		Paths:       []string{"src/other.go"},
	})
	if err != nil || resOverBudget.WithinScope {
		t.Fatalf("expected over-budget action to reprompt, got res=%+v err=%v", resOverBudget, err)
	}

	// 4. Issue fresh grant and verify immediate revocation blocks immediately.
	gr2, err := svc.IssueGrant(ctx, grantJSON, "run-gr-2")
	if err != nil {
		t.Fatalf("IssueGrant 2: %v", err)
	}
	if _, err := svc.RevokeGrant(ctx, gr2.ID, "alice", "immediate stop"); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	resRevoked, err := svc.CheckAndConsumeScope(ctx, approval.ScopeCheckRequest{
		RunID:       "run-gr-2",
		PlanID:      "plan-fix-42",
		PrincipalID: "dev-agent",
		EffectClass: contracts.EffectReversible,
		Paths:       []string{"src/main.go"},
	})
	if err != nil || resRevoked.WithinScope {
		t.Fatalf("expected revoked grant to fail immediately, got res=%+v err=%v", resRevoked, err)
	}

	// 5. Reject also transitions cleanly & drops linked outbox.
	act := makeTestAction("send_message", "run-gr-2", "dev-agent", map[string]any{"body": "hi"}, now.Format(time.RFC3339))
	dig, _ := approval.ComputeDigest(act, "snap-g", "sha256:pv1")
	_ = st.SaveOutboxItem(ctx, store.OutboxRecord{
		ID: "ob-gr-1", RunID: "run-gr-2", Seq: 1, ActionDigest: dig,
		ContractName: "send_message", EffectClass: "deferrable", Status: "staged",
		IdempotencyKey: "k-1", CreatedAt: now.Format(time.RFC3339), UpdatedAt: now.Format(time.RFC3339),
	})
	pend, err := svc.CreatePending(ctx, approval.CreatePendingRequest{
		RunID: "run-gr-2", Kind: approval.KindAction, Action: act, EffectClass: contracts.EffectDeferrable,
		ActionDigest: dig, SnapshotID: "snap-g", PolicyVersion: "sha256:pv1", OutboxID: "ob-gr-1",
	})
	if err != nil {
		t.Fatalf("CreatePending rej: %v", err)
	}
	rej, err := svc.Reject(ctx, pend.ID, "alice", "stop")
	if err != nil || rej.Status != approval.StatusRejected {
		t.Fatalf("Reject: got=%+v err=%v", rej, err)
	}
	obItem, _, _ := st.GetOutboxItem(ctx, "ob-gr-1")
	if obItem.Status != "dropped" {
		t.Fatalf("expected dropped outbox on reject, got %s", obItem.Status)
	}

	// Verify ledger integrity & presence of grant issue/revoke entries.
	entries, _ := lg.List(ctx)
	var tools []string
	for _, e := range entries {
		tools = append(tools, e.ToolName+":"+e.Decision)
	}
	if !slices.Contains(tools, "grant.issue:allow") || !slices.Contains(tools, "grant.revoke:deny") {
		t.Fatalf("expected grant.issue and grant.revoke in ledger, got %v", tools)
	}
	if badSeq, vErr := lg.Verify(ctx); vErr != nil {
		t.Fatalf("ledger Verify: seq=%d err=%v", badSeq, vErr)
	}
	_ = gr
}

func TestApprovalConcurrentApproveRaceExactlyOneWins(t *testing.T) {
	t.Parallel()

	st, lg, ctx := setupApprovalTestDeps(t)
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	svc, err := approval.NewService(st, lg, approval.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	act := makeTestAction("open_pr", "run-race-1", "dev-agent", map[string]any{"title": "fix race"}, now.Format(time.RFC3339))
	dig, _ := approval.ComputeDigest(act, "snap-race", "sha256:pv1")
	pending, err := svc.CreatePending(ctx, approval.CreatePendingRequest{
		RunID:         "run-race-1",
		Kind:          approval.KindAction,
		Action:        act,
		EffectClass:   contracts.EffectDeferrable,
		ActionDigest:  dig,
		SnapshotID:    "snap-race",
		PolicyVersion: "sha256:pv1",
	})
	if err != nil {
		t.Fatalf("CreatePending: %v", err)
	}

	const workers = 24
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		wins     int
		resolved int
		others   []error
	)
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			_, aErr := svc.Approve(ctx, pending.ID, approval.Approver{
				ID:   fmt.Sprintf("reviewer-%d", idx),
				Role: approval.RoleReviewer,
			}, dig, "concurrent check")
			mu.Lock()
			defer mu.Unlock()
			switch {
			case aErr == nil:
				wins++
			case errors.Is(aErr, approval.ErrAlreadyResolved):
				resolved++
			default:
				others = append(others, aErr)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if wins != 1 || resolved != workers-1 || len(others) != 0 {
		t.Fatalf("concurrent approve invariant violated: wins=%d resolved=%d others=%v", wins, resolved, others)
	}
	if badSeq, vErr := lg.Verify(ctx); vErr != nil {
		t.Fatalf("ledger Verify after concurrent approve: seq=%d err=%v", badSeq, vErr)
	}
}

func FuzzDigestBinding(f *testing.F) {
	f.Add("edit_file", "path", "src/app.go", "snap-1", "sha256:v1", "snap-2", "sha256:v2", "other")
	f.Add("open_pr", "title", "Fix bug", "snap-a", "sha256:p1", "snap-b", "sha256:p2", "Alt title")

	f.Fuzz(func(t *testing.T, tool, pKey, pVal, snapID, polVer, altSnap, altPol, altVal string) {
		if strings.TrimSpace(tool) == "" {
			tool = "edit_file"
		}
		if strings.TrimSpace(pKey) == "" || strings.Contains(pKey, "..") {
			pKey = "note"
		}
		// Avoid reserved/path-normalized keys colliding with fixture keys.
		if pKey == "seq" || pKey == "path" || pKey == "file_path" || pKey == "target_path" || pKey == "target" {
			pKey = "note"
		}
		act := action.Action{
			Tool:                  tool,
			Params:                map[string]any{pKey: pVal, "seq": float64(1)},
			Principal:             action.Principal{ID: "agent-1", Kind: "agent"},
			RunID:                 "run-fuzz",
			Provenance:            action.ProvenanceUserInstruction,
			CapabilitiesRequested: []string{"repo:write"},
			Timestamp:             "2026-12-11T00:00:00Z",
		}
		d1, err := approval.ComputeDigest(act, snapID, polVer)
		if err != nil {
			if !utf8.ValidString(tool) || !utf8.ValidString(pKey) || !utf8.ValidString(pVal) || !utf8.ValidString(snapID) || !utf8.ValidString(polVer) {
				return
			}
			t.Fatalf("ComputeDigest on valid UTF-8 inputs failed: %v", err)
		}
		if !strings.HasPrefix(d1, "sha256:") || len(d1) != 7+64 {
			t.Fatalf("invalid digest format: %q", d1)
		}

		d1Again, err := approval.ComputeDigest(act, snapID, polVer)
		if err != nil || d1Again != d1 {
			t.Fatalf("digest not deterministic: %q vs %q (err=%v)", d1, d1Again, err)
		}

		rec := approval.Record{
			ID:            "apr-fuzz",
			RunID:         act.RunID,
			Kind:          approval.KindAction,
			ActionDigest:  d1,
			SnapshotID:    snapID,
			PolicyVersion: polVer,
		}
		if err := approval.VerifyBinding(rec, act, snapID, polVer); err != nil {
			t.Fatalf("VerifyBinding unexpectedly failed on identical inputs: %v", err)
		}

		if altSnap != snapID {
			if err := approval.VerifyBinding(rec, act, altSnap, polVer); !errors.Is(err, approval.ErrNewRequestRequired) {
				t.Fatalf("expected ErrNewRequestRequired for snapshot change %q->%q, got %v", snapID, altSnap, err)
			}
		}
		if altPol != polVer {
			if err := approval.VerifyBinding(rec, act, snapID, altPol); !errors.Is(err, approval.ErrNewRequestRequired) {
				t.Fatalf("expected ErrNewRequestRequired for policy change %q->%q, got %v", polVer, altPol, err)
			}
		}
		if altVal != pVal {
			mutAct := act
			mutAct.Params = map[string]any{"seq": float64(1), pKey: altVal}
			if err := approval.VerifyBinding(rec, mutAct, snapID, polVer); !errors.Is(err, approval.ErrNewRequestRequired) {
				t.Fatalf("expected ErrNewRequestRequired for param change %q->%q, got %v", pVal, altVal, err)
			}
		}
	})
}
