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
