package compensation_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/your-org/revertly/internal/compensation"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/store"
)

type spyCompRunner struct {
	mu       sync.Mutex
	executed []string
	failID   string
}

func (s *spyCompRunner) CompensateStep(_ context.Context, entry compensation.Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failID != "" && entry.ID == s.failID {
		return errors.New("remote delete failed: 500 internal error")
	}
	s.executed = append(s.executed, entry.ID+":"+entry.CompensationAction)
	return nil
}

func (s *spyCompRunner) order() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.executed)
}

func TestCompensationReverseOrderAcrossRestart(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	keyPath := filepath.Join(dir, "keys", "ed25519.key")

	priv, err := ledger.LoadOrCreateKeyPair(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}

	// Process 1: record 3 compensatable inverse steps.
	st1, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite 1: %v", err)
	}
	lg1, err := ledger.New(st1, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger 1: %v", err)
	}
	mgr1, err := compensation.New(st1, lg1, &spyCompRunner{})
	if err != nil {
		t.Fatalf("compensation.New 1: %v", err)
	}

	for _, s := range []struct {
		id     string
		action string
		inv    string
	}{
		{"c1", "post_comment", "delete_comment"},
		{"c2", "create_label", "remove_label"},
		{"c3", "post_comment", "delete_comment"},
	} {
		if err := mgr1.RecordEntry(ctx, compensation.Entry{
			ID:                 s.id,
			RunID:              "run-comp-1",
			ActionName:         s.action,
			CompensationAction: s.inv,
			InverseParams:      map[string]any{"target": s.id},
		}); err != nil {
			t.Fatalf("RecordEntry %s: %v", s.id, err)
		}
	}
	_ = st1.Close()

	// Process 2: reload on fresh DB handle and run Compensate in reverse LIFO order.
	st2, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite 2: %v", err)
	}
	defer func() { _ = st2.Close() }()
	lg2, err := ledger.New(st2, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger 2: %v", err)
	}
	runner2 := &spyCompRunner{}
	mgr2, err := compensation.New(st2, lg2, runner2)
	if err != nil {
		t.Fatalf("compensation.New 2: %v", err)
	}

	if err := mgr2.Compensate(ctx, "run-comp-1"); err != nil {
		t.Fatalf("Compensate: %v", err)
	}

	want := []string{"c3:delete_comment", "c2:remove_label", "c1:delete_comment"}
	if got := runner2.order(); !slices.Equal(got, want) {
		t.Fatalf("compensation LIFO order = %v, want %v", got, want)
	}

	recs, err := st2.ListCompensations(ctx, "run-comp-1")
	if err != nil || len(recs) != 3 {
		t.Fatalf("ListCompensations: len=%d err=%v", len(recs), err)
	}
	for _, r := range recs {
		if r.Status != compensation.StatusCompensated {
			t.Fatalf("expected status compensated, got %+v", r)
		}
	}
	if badSeq, verErr := lg2.Verify(ctx); verErr != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
	}
}

func TestCompensationFailureRecordedAndSurfacedNeverSwallowed(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.OpenSQLite(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = st.Close() }()
	priv, err := ledger.LoadOrCreateKeyPair(filepath.Join(dir, "keys", "ed25519.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}
	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger: %v", err)
	}

	runner := &spyCompRunner{failID: "c2"}
	mgr, err := compensation.New(st, lg, runner)
	if err != nil {
		t.Fatalf("compensation.New: %v", err)
	}

	for _, id := range []string{"c1", "c2", "c3"} {
		if err := mgr.RecordEntry(ctx, compensation.Entry{
			ID:                 id,
			RunID:              "run-comp-fail",
			ActionName:         "post_comment",
			CompensationAction: "delete_comment",
			InverseParams:      map[string]any{"comment_id": id},
		}); err != nil {
			t.Fatalf("RecordEntry %s: %v", id, err)
		}
	}

	compErr := mgr.Compensate(ctx, "run-comp-fail")
	if compErr == nil {
		t.Fatal("expected compensation failure to be surfaced, never swallowed")
	}
	if !strings.Contains(compErr.Error(), "c2") || !strings.Contains(compErr.Error(), "500 internal error") {
		t.Fatalf("expected failure details for c2 surfaced in error, got: %v", compErr)
	}

	// Both c3 and c1 should still execute cleanly around failed c2.
	wantSucceeded := []string{"c3:delete_comment", "c1:delete_comment"}
	if got := runner.order(); !slices.Equal(got, wantSucceeded) {
		t.Fatalf("expected remaining steps c3, c1 executed, got %v", got)
	}

	recs, err := st.ListCompensations(ctx, "run-comp-fail")
	if err != nil || len(recs) != 3 {
		t.Fatalf("ListCompensations: len=%d err=%v", len(recs), err)
	}
	if recs[0].Status != compensation.StatusCompensated ||
		recs[1].Status != compensation.StatusFailed ||
		!strings.Contains(recs[1].LastError, "500 internal error") ||
		recs[2].Status != compensation.StatusCompensated {
		t.Fatalf("unexpected persisted statuses on failure: %+v", recs)
	}
	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
	}
}
