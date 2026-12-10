package outbox_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/outbox"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/store"
)

type spyRunner struct {
	mu        sync.Mutex
	execCalls []string
	checkFn   func(ctx context.Context, item outbox.Entry) (outbox.CheckResult, error)
	execFn    func(ctx context.Context, item outbox.Entry) (run.OutboxReceipt, error)
}

func (s *spyRunner) Execute(ctx context.Context, item outbox.Entry) (run.OutboxReceipt, error) {
	s.mu.Lock()
	s.execCalls = append(s.execCalls, item.ContractName+":"+item.ID)
	fn := s.execFn
	s.mu.Unlock()
	if fn != nil {
		return fn(ctx, item)
	}
	return run.OutboxReceipt{ItemID: item.ID, Status: "executed", Detail: "ok"}, nil
}

func (s *spyRunner) Check(ctx context.Context, item outbox.Entry) (outbox.CheckResult, error) {
	s.mu.Lock()
	fn := s.checkFn
	s.mu.Unlock()
	if fn != nil {
		return fn(ctx, item)
	}
	return outbox.CheckResult{}, nil
}

func (s *spyRunner) calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.execCalls)
}

func openOutboxDeps(t *testing.T, runner outbox.EffectRunner) (*store.SQLiteStore, *ledger.Store, *outbox.Store) {
	t.Helper()

	dir := t.TempDir()
	st, err := store.OpenSQLite(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	priv, err := ledger.LoadOrCreateKeyPair(filepath.Join(dir, "keys", "ed25519.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}
	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger.New: %v", err)
	}
	ob, err := outbox.New(st, lg, runner)
	if err != nil {
		t.Fatalf("outbox.New: %v", err)
	}
	return st, lg, ob
}

func TestOutboxStageDoesNotExecuteAndCommitReplaysInOrder(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	spy := &spyRunner{}
	st, lg, ob := openOutboxDeps(t, spy)

	// Stage 3 deferrable items.
	for _, spec := range []struct {
		id     string
		action string
		key    string
	}{
		{"ob-1", "git_push", "push-main"},
		{"ob-2", "open_pr", "pr-1"},
		{"ob-3", "send_message", "msg-1"},
	} {
		if err := ob.Stage(ctx, run.OutboxItem{
			ID:             spec.id,
			RunID:          "run-ob-1",
			ActionName:     spec.action,
			IdempotencyKey: spec.key,
			Params:         map[string]any{"target": spec.key},
		}); err != nil {
			t.Fatalf("Stage(%s): %v", spec.id, err)
		}
	}

	// Runner MUST NOT execute anything while staged!
	if got := spy.calls(); len(got) != 0 {
		t.Fatalf("expected 0 runner calls while staged, got %v", got)
	}

	// Commit without approval digest must fail closed.
	if _, err := ob.Flush(ctx, "run-ob-1", ""); err == nil {
		t.Fatal("expected Flush without approval digest to fail closed")
	}

	// Commit with approval digest replays in exact FIFO order.
	receipts, err := ob.Flush(ctx, "run-ob-1", "sha256:approved-1")
	if err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if len(receipts) != 3 {
		t.Fatalf("expected 3 receipts, got %d", len(receipts))
	}
	wantOrder := []string{"git_push:ob-1", "open_pr:ob-2", "send_message:ob-3"}
	if got := spy.calls(); !slices.Equal(got, wantOrder) {
		t.Fatalf("replay order mismatch: got %v, want %v", got, wantOrder)
	}

	// Verify persisted DB statuses and attempt counts.
	recs, err := st.ListOutboxItems(ctx, "run-ob-1")
	if err != nil || len(recs) != 3 {
		t.Fatalf("ListOutboxItems: len=%d err=%v", len(recs), err)
	}
	for _, rec := range recs {
		if rec.Status != string(outbox.StatusDone) || rec.Attempts != 1 {
			t.Fatalf("unexpected persisted entry after Flush: %+v", rec)
		}
	}

	// Re-flushing already done items MUST NOT double-execute!
	receipts2, err := ob.Flush(ctx, "run-ob-1", "sha256:approved-1")
	if err != nil {
		t.Fatalf("second idempotent Flush failed: %v", err)
	}
	if len(receipts2) != 3 {
		t.Fatalf("expected 3 cached receipts on second flush, got %d", len(receipts2))
	}
	if got := spy.calls(); !slices.Equal(got, wantOrder) {
		t.Fatalf("double execution detected on second Flush: got %v, want %v", got, wantOrder)
	}

	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
	}
}

func TestOutboxCrashBetweenExecutingAndDoneDoesNotDuplicate(t *testing.T) {
	t.Parallel()

	t.Run("stuck executing resolved via Check(key) without re-executing", func(t *testing.T) {
		t.Parallel()

		ctx := context.Background()
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "state.db")
		keyPath := filepath.Join(dir, "keys", "ed25519.key")

		priv, err := ledger.LoadOrCreateKeyPair(keyPath)
		if err != nil {
			t.Fatalf("LoadOrCreateKeyPair: %v", err)
		}

		// Process 1: stage, approve, claim executing, execute remote side effect, then crash before marking done.
		st1, err := store.OpenSQLite(dbPath)
		if err != nil {
			t.Fatalf("OpenSQLite 1: %v", err)
		}
		lg1, err := ledger.New(st1, ledger.WithSigningKey(priv))
		if err != nil {
			t.Fatalf("ledger 1: %v", err)
		}
		ob1, err := outbox.New(st1, lg1, &spyRunner{})
		if err != nil {
			t.Fatalf("outbox 1: %v", err)
		}
		if err := ob1.Stage(ctx, run.OutboxItem{
			ID:             "ob-crash-1",
			RunID:          "run-crash",
			ActionName:     "open_pr",
			IdempotencyKey: "pr-crash-key",
		}); err != nil {
			t.Fatalf("Stage: %v", err)
		}
		if err := ob1.Approve(ctx, "run-crash", "sha256:app"); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		claimed, err := st1.MarkOutboxExecuting(ctx, "ob-crash-1", "approved", "2026-12-10T00:00:00Z")
		if err != nil || !claimed {
			t.Fatalf("MarkOutboxExecuting: claimed=%v err=%v", claimed, err)
		}
		// Simulate crash before UpdateOutboxStatus(done) by closing DB immediately while row stays 'executing'.
		_ = st1.Close()

		// Process 2: reopen DB, Check(key) reports remote side effect ALREADY completed.
		st2, err := store.OpenSQLite(dbPath)
		if err != nil {
			t.Fatalf("OpenSQLite 2: %v", err)
		}
		defer func() { _ = st2.Close() }()
		lg2, err := ledger.New(st2, ledger.WithSigningKey(priv))
		if err != nil {
			t.Fatalf("ledger 2: %v", err)
		}
		spy2 := &spyRunner{
			checkFn: func(_ context.Context, item outbox.Entry) (outbox.CheckResult, error) {
				if item.IdempotencyKey == "pr-crash-key" {
					return outbox.CheckResult{
						Executed: true,
						Receipt:  run.OutboxReceipt{ItemID: item.ID, Status: "executed", Detail: "found-via-check"},
					}, nil
				}
				return outbox.CheckResult{}, nil
			},
		}
		ob2, err := outbox.New(st2, lg2, spy2)
		if err != nil {
			t.Fatalf("outbox 2: %v", err)
		}

		receipts, err := ob2.Flush(ctx, "run-crash", "sha256:app")
		if err != nil {
			t.Fatalf("Flush after crash recovery failed: %v", err)
		}
		if len(receipts) != 1 || receipts[0].Detail != "found-via-check" {
			t.Fatalf("unexpected recovery receipts: %+v", receipts)
		}
		if len(spy2.calls()) != 0 {
			t.Fatalf("MUST NOT double-execute on Process 2, got Execute calls: %v", spy2.calls())
		}
		rec, ok, err := st2.GetOutboxItem(ctx, "ob-crash-1")
		if err != nil || !ok || rec.Status != string(outbox.StatusDone) || rec.Attempts != 1 {
			t.Fatalf("expected reconciled done with attempts=1, got rec=%+v ok=%v err=%v", rec, ok, err)
		}
	})

	t.Run("stuck executing with unknown Check result marks needs_human", func(t *testing.T) {
		t.Parallel()

		ctx := context.Background()
		spy := &spyRunner{
			checkFn: func(_ context.Context, _ outbox.Entry) (outbox.CheckResult, error) {
				return outbox.CheckResult{Executed: false}, nil
			},
		}
		st, lg, ob := openOutboxDeps(t, spy)

		if err := ob.Stage(ctx, run.OutboxItem{
			ID:             "ob-stuck",
			RunID:          "run-stuck",
			ActionName:     "send_message",
			IdempotencyKey: "msg-stuck",
		}); err != nil {
			t.Fatalf("Stage: %v", err)
		}
		if err := ob.Approve(ctx, "run-stuck", "sha256:app"); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		if _, err := st.MarkOutboxExecuting(ctx, "ob-stuck", "approved", "2026-12-10T00:00:00Z"); err != nil {
			t.Fatalf("MarkOutboxExecuting: %v", err)
		}

		_, err := ob.Flush(ctx, "run-stuck", "sha256:app")
		if err == nil || !errors.Is(err, outbox.ErrNeedsHuman) {
			t.Fatalf("expected ErrNeedsHuman for unresolved executing entry, got %v", err)
		}
		if len(spy.calls()) != 0 {
			t.Fatalf("MUST NOT blindly re-execute stuck entry, got %v", spy.calls())
		}
		rec, _, _ := st.GetOutboxItem(ctx, "ob-stuck")
		if rec.Status != string(outbox.StatusNeedsHuman) {
			t.Fatalf("expected status needs_human, got %s", rec.Status)
		}
		if badSeq, verErr := lg.Verify(ctx); verErr != nil {
			t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
		}
	})
}

func TestOutboxRollbackDropsStaged(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	spy := &spyRunner{}
	st, lg, ob := openOutboxDeps(t, spy)

	if err := ob.Stage(ctx, run.OutboxItem{
		ID:             "ob-drop-1",
		RunID:          "run-drop",
		ActionName:     "open_pr",
		IdempotencyKey: "drop-key-1",
	}); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if err := ob.Drop(ctx, "run-drop"); err != nil {
		t.Fatalf("Drop: %v", err)
	}

	active, err := ob.List(ctx, "run-drop")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(active) != 0 {
		t.Fatalf("expected 0 active items after Drop, got %d", len(active))
	}

	recs, err := st.ListOutboxItems(ctx, "run-drop")
	if err != nil || len(recs) != 1 || recs[0].Status != string(outbox.StatusDropped) {
		t.Fatalf("expected DB status dropped preserved, got recs=%+v err=%v", recs, err)
	}

	receipts, err := ob.Flush(ctx, "run-drop", "sha256:app")
	if err != nil || len(receipts) != 0 || len(spy.calls()) != 0 {
		t.Fatalf("expected 0 executions after Drop, got receipts=%+v calls=%v err=%v", receipts, spy.calls(), err)
	}
	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
	}
}

func TestOutboxReconcileEntryResolvesDoneFailedNeedsHuman(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	spy := &spyRunner{
		checkFn: func(_ context.Context, item outbox.Entry) (outbox.CheckResult, error) {
			switch item.IdempotencyKey {
			case "k-done":
				return outbox.CheckResult{
					Executed: true,
					Receipt:  run.OutboxReceipt{ItemID: item.ID, Status: "executed", Detail: "ok"},
				}, nil
			case "k-failed":
				return outbox.CheckResult{
					Failed: true,
					Reason: "remote check confirmed permanent error",
				}, nil
			default:
				return outbox.CheckResult{Executed: false}, nil
			}
		},
	}
	st, lg, ob := openOutboxDeps(t, spy)

	for _, spec := range []struct {
		id  string
		key string
	}{
		{"rec-done", "k-done"},
		{"rec-failed", "k-failed"},
		{"rec-human", "k-human"},
	} {
		if err := st.SaveOutboxItem(ctx, store.OutboxRecord{
			ID:             spec.id,
			RunID:          "run-rec",
			ActionDigest:   "sha256:x",
			ContractName:   "open_pr",
			EffectClass:    "deferrable",
			Status:         string(outbox.StatusExecuting),
			IdempotencyKey: spec.key,
			Attempts:       1,
			CreatedAt:      "2026-12-10T00:00:00Z",
			UpdatedAt:      "2026-12-10T00:00:00Z",
		}); err != nil {
			t.Fatalf("SaveOutboxItem %s: %v", spec.id, err)
		}
	}

	recDone, _, _ := st.GetOutboxItem(ctx, "rec-done")
	statusDone, _, err := ob.ReconcileEntry(ctx, recDone)
	if err != nil || statusDone != outbox.StatusDone {
		t.Fatalf("expected StatusDone, got status=%s err=%v", statusDone, err)
	}

	recFailed, _, _ := st.GetOutboxItem(ctx, "rec-failed")
	statusFailed, _, err := ob.ReconcileEntry(ctx, recFailed)
	if err != nil || statusFailed != outbox.StatusFailed {
		t.Fatalf("expected StatusFailed, got status=%s err=%v", statusFailed, err)
	}

	recHuman, _, _ := st.GetOutboxItem(ctx, "rec-human")
	statusHuman, _, err := ob.ReconcileEntry(ctx, recHuman)
	if statusHuman != outbox.StatusNeedsHuman || !errors.Is(err, outbox.ErrNeedsHuman) {
		t.Fatalf("expected StatusNeedsHuman + ErrNeedsHuman, got status=%s err=%v", statusHuman, err)
	}

	for id, want := range map[string]string{
		"rec-done":   string(outbox.StatusDone),
		"rec-failed": string(outbox.StatusFailed),
		"rec-human":  string(outbox.StatusNeedsHuman),
	} {
		got, _, _ := st.GetOutboxItem(ctx, id)
		if got.Status != want {
			t.Fatalf("DB status for %s = %s, want %s", id, got.Status, want)
		}
	}

	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
	}
}
