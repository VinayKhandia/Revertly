package store_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/your-org/revertly/internal/store"
)

func TestSQLiteStoreRunPersistenceAcrossRestart(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "state.db")

	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite initial: %v", err)
	}

	preHash := "sha256:" + strings.Repeat("a", 64)
	postHash := "sha256:" + strings.Repeat("a", 64)

	run1 := store.RunRecord{
		ID:              "run-001",
		State:           "begun",
		SnapshotID:      "snap-001",
		WorkspacePath:   "/tmp/ws-001",
		PreRunStateHash: preHash,
		BudgetUsed: store.RunBudget{
			Actions:         0,
			ExternalEffects: 0,
		},
		CreatedAt: "2026-12-10T00:00:00Z",
		UpdatedAt: "2026-12-10T00:00:00Z",
	}
	if err := st.SaveRun(ctx, run1); err != nil {
		t.Fatalf("SaveRun run1: %v", err)
	}

	run2 := store.RunRecord{
		ID:              "run-002",
		State:           "executing",
		SnapshotID:      "snap-002",
		WorkspacePath:   "/tmp/ws-002",
		PreRunStateHash: "sha256:" + strings.Repeat("b", 64),
		BudgetUsed: store.RunBudget{
			Actions:         3,
			ExternalEffects: 1,
			CostUSD:         0.04,
			DurationMS:      1500,
		},
		CreatedAt: "2026-12-10T00:01:00Z",
		UpdatedAt: "2026-12-10T00:01:30Z",
	}
	if err := st.SaveRun(ctx, run2); err != nil {
		t.Fatalf("SaveRun run2: %v", err)
	}

	// Update run1 to terminal rolled_back state (upsert check).
	run1.State = "rolled_back"
	run1.PostRollbackStateHash = postHash
	run1.BudgetUsed.Actions = 5
	run1.BudgetUsed.DurationMS = 2200
	run1.UpdatedAt = "2026-12-10T00:02:00Z"
	if err := st.SaveRun(ctx, run1); err != nil {
		t.Fatalf("SaveRun update run1: %v", err)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close initial store: %v", err)
	}

	// Simulate process restart by opening a fresh SQLiteStore against the same path.
	reopened, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite reopened: %v", err)
	}
	defer func() {
		if cerr := reopened.Close(); cerr != nil {
			t.Errorf("close reopened: %v", cerr)
		}
	}()

	got1, ok, err := reopened.GetRun(ctx, "run-001")
	if err != nil {
		t.Fatalf("GetRun run-001: %v", err)
	}
	if !ok {
		t.Fatal("expected run-001 to exist after restart")
	}
	if got1 != run1 {
		t.Fatalf("reloaded run1 mismatch:\ngot:  %+v\nwant: %+v", got1, run1)
	}

	_, missingOk, err := reopened.GetRun(ctx, "does-not-exist")
	if err != nil {
		t.Fatalf("GetRun missing: %v", err)
	}
	if missingOk {
		t.Fatal("expected missing run lookup to return ok=false")
	}

	list, err := reopened.ListRuns(ctx)
	if err != nil {
		t.Fatalf("ListRuns: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 runs, got %d", len(list))
	}
	if list[0].ID != "run-001" || list[1].ID != "run-002" {
		t.Fatalf("unexpected run ordering: %+v", list)
	}
}

func TestSQLiteStoreSaveRunValidation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "state.db")

	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			t.Errorf("close: %v", cerr)
		}
	}()

	if err := st.SaveRun(ctx, store.RunRecord{State: "begun"}); err == nil {
		t.Fatal("expected error for empty run ID")
	}
	if err := st.SaveRun(ctx, store.RunRecord{ID: "run-1"}); err == nil {
		t.Fatal("expected error for empty run state")
	}
}

func TestSQLiteStoreOutboxCompensationAndForgePersistence(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "state.db")

	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}

	// Outbox records with monotonic seq, CAS executing transition, and restart reload.
	ob1 := store.OutboxRecord{
		ID:              "ob-1",
		RunID:           "run-store-1",
		ActionDigest:    "sha256:aaa",
		ContractName:    "git_push",
		ContractVersion: "1.0.0",
		ParamsJSON:      `{"remote":"origin","branch":"feat"}`,
		EffectClass:     "deferrable",
		Status:          "staged",
		IdempotencyKey:  "push-1",
		CreatedAt:       "2026-12-10T00:00:00Z",
		UpdatedAt:       "2026-12-10T00:00:00Z",
	}
	if err := st.SaveOutboxItem(ctx, ob1); err != nil {
		t.Fatalf("SaveOutboxItem ob1: %v", err)
	}
	ob2 := store.OutboxRecord{
		ID:              "ob-2",
		RunID:           "run-store-1",
		ActionDigest:    "sha256:bbb",
		ContractName:    "open_pr",
		ContractVersion: "1.0.0",
		ParamsJSON:      `{"title":"fix"}`,
		EffectClass:     "deferrable",
		Status:          "approved",
		IdempotencyKey:  "pr-1",
		CreatedAt:       "2026-12-10T00:00:01Z",
		UpdatedAt:       "2026-12-10T00:00:01Z",
	}
	if err := st.SaveOutboxItem(ctx, ob2); err != nil {
		t.Fatalf("SaveOutboxItem ob2: %v", err)
	}

	// CAS MarkOutboxExecuting should fail when ob1 is staged (not approved), succeed for ob2 once, then fail on retry.
	claimed, err := st.MarkOutboxExecuting(ctx, "ob-1", "approved", "2026-12-10T00:00:02Z")
	if err != nil || claimed {
		t.Fatalf("expected claimed=false for staged item, got claimed=%v err=%v", claimed, err)
	}
	claimed, err = st.MarkOutboxExecuting(ctx, "ob-2", "approved", "2026-12-10T00:00:02Z")
	if err != nil || !claimed {
		t.Fatalf("expected claimed=true for approved item, got claimed=%v err=%v", claimed, err)
	}
	claimedAgain, err := st.MarkOutboxExecuting(ctx, "ob-2", "approved", "2026-12-10T00:00:03Z")
	if err != nil || claimedAgain {
		t.Fatalf("expected second CAS claim to return false, got claimed=%v err=%v", claimedAgain, err)
	}

	// Compensations + Fake Forge PR.
	if err := st.SaveCompensation(ctx, store.CompensationRecord{
		ID:                 "comp-1",
		RunID:              "run-store-1",
		ActionName:         "post_comment",
		CompensationAction: "delete_comment",
		ForwardParamsJSON:  `{"issue":1}`,
		InverseParamsJSON:  `{"comment_id":"c1"}`,
		Status:             "recorded",
		CreatedAt:          "2026-12-10T00:00:00Z",
		UpdatedAt:          "2026-12-10T00:00:00Z",
	}); err != nil {
		t.Fatalf("SaveCompensation: %v", err)
	}

	if err := st.SavePullRequest(ctx, store.PullRequestRecord{
		ID:             "pr-101",
		RunID:          "run-store-1",
		IdempotencyKey: "pr-1",
		Repo:           "acme/app",
		Title:          "Fix bug",
		Body:           "Details",
		HeadBranch:     "revertly/run-store-1",
		BaseBranch:     "main",
		URL:            "https://fake-forge.local/acme/app/pull/101",
		State:          "open",
		CreatedAt:      "2026-12-10T00:00:05Z",
	}); err != nil {
		t.Fatalf("SavePullRequest: %v", err)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite reopen: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	items, err := reopened.ListOutboxItems(ctx, "run-store-1")
	if err != nil || len(items) != 2 {
		t.Fatalf("ListOutboxItems: len=%d err=%v", len(items), err)
	}
	if items[0].ID != "ob-1" || items[1].ID != "ob-2" || items[1].Status != "executing" || items[1].Attempts != 1 {
		t.Fatalf("unexpected outbox items after restart: %+v", items)
	}

	comps, err := reopened.ListCompensations(ctx, "run-store-1")
	if err != nil || len(comps) != 1 || comps[0].InverseParamsJSON != `{"comment_id":"c1"}` {
		t.Fatalf("unexpected compensations after restart: comps=%+v err=%v", comps, err)
	}

	pr, ok, err := reopened.GetPullRequestByKey(ctx, "pr-1")
	if err != nil || !ok || pr.Title != "Fix bug" {
		t.Fatalf("unexpected PR lookup after restart: pr=%+v ok=%v err=%v", pr, ok, err)
	}
	prs, err := reopened.ListPullRequests(ctx, "run-store-1")
	if err != nil || len(prs) != 1 {
		t.Fatalf("ListPullRequests: prs=%+v err=%v", prs, err)
	}

	// Egress allowlist rules persist across restart.
	if err := reopened.SaveEgressRule(ctx, store.EgressRuleRecord{
		ID:        "eg-1",
		RunID:     "run-store-1",
		Pattern:   "*.github.com",
		GrantedBy: "cli",
		CreatedAt: "2026-12-10T00:00:06Z",
	}); err != nil {
		t.Fatalf("SaveEgressRule: %v", err)
	}
	rules, err := reopened.ListEgressRules(ctx, "run-store-1")
	if err != nil || len(rules) != 1 || rules[0].Pattern != "*.github.com" {
		t.Fatalf("ListEgressRules: rules=%+v err=%v", rules, err)
	}

	// Cross-run outbox status scan finds executing items.
	if err := reopened.SaveOutboxItem(ctx, store.OutboxRecord{
		ID: "ob-3", RunID: "run-store-2", ActionDigest: "sha256:ccc", ContractName: "send_message",
		EffectClass: "deferrable", Status: "executing", IdempotencyKey: "msg-2",
		CreatedAt: "2026-12-10T00:00:07Z", UpdatedAt: "2026-12-10T00:00:07Z",
	}); err != nil {
		t.Fatalf("SaveOutboxItem ob3: %v", err)
	}
	executingItems, err := reopened.ListOutboxByStatus(ctx, "executing")
	if err != nil || len(executingItems) != 2 {
		t.Fatalf("ListOutboxByStatus(executing): len=%d err=%v items=%+v", len(executingItems), err, executingItems)
	}
}

func TestPhase3StoreExtensions(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "phase3-store.db")
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}

	// Approvals round-trip & CAS transition.
	aprRec := store.ApprovalRecord{
		ID:                 "apr-1",
		RunID:              "run-p3-1",
		Kind:               "action",
		ActionDigest:       "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		PreviewRef:         "/v1/approvals/apr-1/preview",
		Tool:               "open_pr",
		EffectClass:        "deferrable",
		Provenance:         "user_instruction",
		PrincipalID:        "dev-1",
		PrincipalKind:      "agent",
		ParamsRedactedJSON: `{"title":"fix"}`,
		PathsJSON:          `["src/app.go"]`,
		SnapshotID:         "snap-1",
		PolicyVersion:      "sha256:aaa",
		OutboxID:           "ob-1",
		Status:             "pending",
		ExpiresAt:          "2099-01-01T00:00:00Z",
		CreatedAt:          "2026-12-11T00:00:00Z",
		UpdatedAt:          "2026-12-11T00:00:00Z",
	}
	if err := st.SaveApproval(ctx, aprRec); err != nil {
		t.Fatalf("SaveApproval: %v", err)
	}
	casRec := aprRec
	casRec.Status = "approved"
	casRec.ApprovedBy = "alice"
	casRec.ApprovedRole = "owner"
	casRec.UpdatedAt = "2026-12-11T00:00:05Z"
	okCAS, err := st.CompareAndUpdateApproval(ctx, "apr-1", "pending", casRec)
	if err != nil || !okCAS {
		t.Fatalf("CompareAndUpdateApproval first win: ok=%v err=%v", okCAS, err)
	}
	okCAS2, err := st.CompareAndUpdateApproval(ctx, "apr-1", "pending", casRec)
	if err != nil || okCAS2 {
		t.Fatalf("CompareAndUpdateApproval replay must return false, got ok=%v err=%v", okCAS2, err)
	}

	// Grants round-trip & active filtering.
	if err := st.SaveGrant(ctx, store.GrantRecord{
		ID:             "gr-1",
		RunID:          "run-p3-1",
		ScopePathsJSON: `["src/**"]`,
		PlanID:         "plan-1",
		BudgetJSON:     `{"max_actions":25,"max_external_effects":2}`,
		Expiry:         "2099-01-01T00:00:00Z",
		PrincipalJSON:  `{"id":"dev-1","kind":"agent"}`,
		IssuedByJSON:   `{"id":"alice","kind":"human"}`,
		Active:         true,
		CreatedAt:      "2026-12-11T00:00:00Z",
	}); err != nil {
		t.Fatalf("SaveGrant active: %v", err)
	}
	if err := st.SaveGrant(ctx, store.GrantRecord{
		ID:             "gr-2",
		RunID:          "run-p3-1",
		ScopePathsJSON: `[".env"]`,
		PlanID:         "plan-1",
		BudgetJSON:     `{"max_actions":1,"max_external_effects":0}`,
		Expiry:         "2099-01-01T00:00:00Z",
		PrincipalJSON:  `{"id":"dev-1","kind":"agent"}`,
		IssuedByJSON:   `{"id":"alice","kind":"human"}`,
		Active:         false,
		RevokedBy:      "alice",
		RevokeReason:   "expired task",
		RevokedAt:      "2026-12-11T00:01:00Z",
		CreatedAt:      "2026-12-11T00:00:00Z",
	}); err != nil {
		t.Fatalf("SaveGrant inactive: %v", err)
	}

	// Agent events persisted with monotonic seq and replay filters.
	ev1, err := st.SaveAgentEvent(ctx, store.AgentEventRecord{
		Kind:          "agent_message",
		RunID:         "run-p3-1",
		TraceID:       "tr-1",
		FromAgentJSON: `{"id":"planner-1","role":"orchestrator"}`,
		ToAgentJSON:   `{"id":"dev-1","role":"developer"}`,
		PayloadJSON:   `{"text":"start fix"}`,
		Timestamp:     "2026-12-11T00:00:01Z",
	})
	if err != nil || ev1.Seq < 1 {
		t.Fatalf("SaveAgentEvent 1: ev=%+v err=%v", ev1, err)
	}
	ev2, err := st.SaveAgentEvent(ctx, store.AgentEventRecord{
		Kind:          "blackboard_write",
		RunID:         "run-p3-1",
		TraceID:       "tr-1",
		FromAgentJSON: `{"id":"researcher-1","role":"researcher"}`,
		PayloadJSON:   `{"key":"hypotheses","pointer":"bb://run-p3-1/v1","sha256":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}`,
		Timestamp:     "2026-12-11T00:00:02Z",
	})
	if err != nil || ev2.Seq <= ev1.Seq {
		t.Fatalf("SaveAgentEvent 2: ev=%+v err=%v", ev2, err)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	apr, ok, err := reopened.GetApproval(ctx, "apr-1")
	if err != nil || !ok || apr.Tool != "open_pr" {
		t.Fatalf("GetApproval: apr=%+v ok=%v err=%v", apr, ok, err)
	}
	aprs, err := reopened.ListApprovals(ctx, "approved", "run-p3-1")
	if err != nil || len(aprs) != 1 || aprs[0].Kind != "action" || aprs[0].ApprovedRole != "owner" {
		t.Fatalf("ListApprovals: aprs=%+v err=%v", aprs, err)
	}

	activeGrants, err := reopened.ListGrants(ctx, "run-p3-1", true)
	if err != nil || len(activeGrants) != 1 || activeGrants[0].ID != "gr-1" {
		t.Fatalf("ListGrants(activeOnly=true): grants=%+v err=%v", activeGrants, err)
	}

	replayed, err := reopened.ListAgentEvents(ctx, "run-p3-1", ev1.Seq, "", 10)
	if err != nil || len(replayed) != 1 || replayed[0].Kind != "blackboard_write" {
		t.Fatalf("ListAgentEvents(after_seq): events=%+v err=%v", replayed, err)
	}
	filtered, err := reopened.ListAgentEvents(ctx, "run-p3-1", 0, "agent_message", 10)
	if err != nil || len(filtered) != 1 || filtered[0].Seq != ev1.Seq {
		t.Fatalf("ListAgentEvents(kind): events=%+v err=%v", filtered, err)
	}
}
