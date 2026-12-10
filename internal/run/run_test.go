package run_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/schemas"
	"github.com/your-org/revertly/internal/store"
)

func openTestDeps(t *testing.T) (*store.SQLiteStore, *ledger.Store, *run.FakeExecutor, *run.MemoryOutbox, *run.MemoryCompensator, *run.Manager) {
	t.Helper()

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	keyPath := filepath.Join(dir, "signing.key")

	priv, err := ledger.LoadOrCreateKeyPair(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger.New: %v", err)
	}

	exec := run.NewFakeExecutor()
	outbox := run.NewMemoryOutbox()
	comp := run.NewMemoryCompensator()

	mgr, err := run.NewManager(st, lg, exec, outbox, comp)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return st, lg, exec, outbox, comp, mgr
}

func advanceToState(t *testing.T, ctx context.Context, mgr *run.Manager, outbox *run.MemoryOutbox, id string, target run.State) {
	t.Helper()

	_, err := mgr.Begin(ctx, run.BeginOptions{
		ID:            id,
		WorkspacePath: filepath.Join("/mem", id),
	})
	if err != nil {
		t.Fatalf("Begin(%s): %v", id, err)
	}
	if target == run.StateBegun {
		return
	}

	switch target {
	case run.StateRolledBack:
		if _, err := mgr.Rollback(ctx, id, "early rollback"); err != nil {
			t.Fatalf("Rollback(%s): %v", id, err)
		}
		return
	case run.StateRolledBackUnverified:
		if _, err := mgr.Transition(ctx, id, run.StateRolledBackUnverified, "early unverified"); err != nil {
			t.Fatalf("Transition unverified(%s): %v", id, err)
		}
		return
	case run.StateFailed:
		if _, err := mgr.Fail(ctx, id, "early failure"); err != nil {
			t.Fatalf("Fail(%s): %v", id, err)
		}
		return
	case run.StateNeedsReview:
		if _, err := mgr.StartExecuting(ctx, id, "start exec"); err != nil {
			t.Fatalf("StartExecuting(%s): %v", id, err)
		}
		if _, err := mgr.FlagNeedsReview(ctx, id, "crash detected"); err != nil {
			t.Fatalf("FlagNeedsReview(%s): %v", id, err)
		}
		return
	}

	if _, err := mgr.StartExecuting(ctx, id, "start executing"); err != nil {
		t.Fatalf("StartExecuting(%s): %v", id, err)
	}
	if target == run.StateExecuting {
		return
	}

	if _, err := mgr.AwaitApproval(ctx, id, "execution finished"); err != nil {
		t.Fatalf("AwaitApproval(%s): %v", id, err)
	}
	if target == run.StateAwaitingApproval {
		return
	}

	if target == run.StateCommitted {
		if err := outbox.Stage(ctx, run.OutboxItem{
			ID:         "item-1",
			RunID:      id,
			ActionName: "open_pr",
			Status:     "staged",
		}); err != nil {
			t.Fatalf("Stage: %v", err)
		}
		if _, _, err := mgr.Commit(ctx, id, run.CommitApproval{
			ApprovalDigest: "sha256:approved",
			ApprovedBy:     "human-reviewer",
		}); err != nil {
			t.Fatalf("Commit(%s): %v", id, err)
		}
		return
	}

	t.Fatalf("unsupported setup target state %q", target)
}

func TestExhaustiveStateTransitions(t *testing.T) {
	t.Parallel()

	allStates := []run.State{
		run.StateBegun,
		run.StateExecuting,
		run.StateAwaitingApproval,
		run.StateNeedsReview,
		run.StateCommitted,
		run.StateRolledBack,
		run.StateRolledBackUnverified,
		run.StateFailed,
	}

	allowed := map[run.State]map[run.State]bool{
		run.StateBegun: {
			run.StateExecuting:            true,
			run.StateNeedsReview:          true,
			run.StateRolledBack:           true,
			run.StateRolledBackUnverified: true,
			run.StateFailed:               true,
		},
		run.StateExecuting: {
			run.StateAwaitingApproval:     true,
			run.StateNeedsReview:          true,
			run.StateRolledBack:           true,
			run.StateRolledBackUnverified: true,
			run.StateFailed:               true,
		},
		run.StateAwaitingApproval: {
			run.StateCommitted:            true,
			run.StateNeedsReview:          true,
			run.StateRolledBack:           true,
			run.StateRolledBackUnverified: true,
			run.StateFailed:               true,
		},
		run.StateNeedsReview: {
			run.StateRolledBack:           true,
			run.StateRolledBackUnverified: true,
			run.StateFailed:               true,
		},
		run.StateCommitted:            {},
		run.StateRolledBack:           {},
		run.StateRolledBackUnverified: {},
		run.StateFailed:               {},
	}

	ctx := context.Background()

	for _, from := range allStates {
		for _, to := range allStates {
			wantAllowed := allowed[from][to]
			name := fmt.Sprintf("%s_to_%s", from, to)
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				if got := run.CanTransition(from, to); got != wantAllowed {
					t.Fatalf("CanTransition(%s, %s) = %v, want %v", from, to, got, wantAllowed)
				}

				_, lg, _, outbox, _, mgr := openTestDeps(t)
				runID := "run-" + name
				advanceToState(t, ctx, mgr, outbox, runID, from)

				beforeEntries, err := lg.List(ctx)
				if err != nil {
					t.Fatalf("List before: %v", err)
				}

				var transErr error
				switch to {
				case run.StateBegun:
					_, transErr = mgr.Transition(ctx, runID, run.StateBegun, "invalid reset")
				case run.StateExecuting:
					_, transErr = mgr.StartExecuting(ctx, runID, "transition")
				case run.StateAwaitingApproval:
					_, transErr = mgr.AwaitApproval(ctx, runID, "transition")
				case run.StateNeedsReview:
					_, transErr = mgr.FlagNeedsReview(ctx, runID, "transition")
				case run.StateCommitted:
					_, _, transErr = mgr.Commit(ctx, runID, run.CommitApproval{
						ApprovalDigest: "sha256:approved",
						ApprovedBy:     "human",
					})
				case run.StateRolledBack:
					_, transErr = mgr.Rollback(ctx, runID, "transition")
				case run.StateRolledBackUnverified:
					_, transErr = mgr.Transition(ctx, runID, run.StateRolledBackUnverified, "transition")
				case run.StateFailed:
					_, transErr = mgr.Fail(ctx, runID, "transition")
				}

				if wantAllowed {
					if transErr != nil {
						t.Fatalf("expected valid transition %s -> %s to succeed, got %v", from, to, transErr)
					}
					gotRun, getErr := mgr.Get(ctx, runID)
					if getErr != nil {
						t.Fatalf("Get: %v", getErr)
					}
					if gotRun.State != to {
						t.Fatalf("expected state %s, got %s", to, gotRun.State)
					}
					afterEntries, err := lg.List(ctx)
					if err != nil {
						t.Fatalf("List after: %v", err)
					}
					if len(afterEntries) != len(beforeEntries)+1 {
						t.Fatalf("expected 1 new ledger entry on transition %s -> %s, got delta %d",
							from, to, len(afterEntries)-len(beforeEntries))
					}
				} else {
					if transErr == nil {
						t.Fatalf("expected illegal transition %s -> %s to fail", from, to)
					}
					if !errors.Is(transErr, run.ErrIllegalTransition) {
						t.Fatalf("expected ErrIllegalTransition for %s -> %s, got %v", from, to, transErr)
					}
					gotRun, getErr := mgr.Get(ctx, runID)
					if getErr != nil {
						t.Fatalf("Get after illegal transition: %v", getErr)
					}
					if gotRun.State != from {
						t.Fatalf("state mutated on illegal transition: got %s, want %s", gotRun.State, from)
					}
					afterEntries, err := lg.List(ctx)
					if err != nil {
						t.Fatalf("List after illegal: %v", err)
					}
					if len(afterEntries) != len(beforeEntries) {
						t.Fatalf("ledger mutated on illegal transition: before=%d after=%d", len(beforeEntries), len(afterEntries))
					}
				}
			})
		}
	}

	if run.CanTransition(run.StateBegun, run.State("bogus")) {
		t.Fatal("unknown target state should never be allowed")
	}
	if run.CanTransition(run.State("bogus"), run.StateExecuting) {
		t.Fatal("unknown source state should never be allowed")
	}
}

func TestRunLifecycleCommitAndSchemaValidation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	_, lg, exec, outbox, comp, mgr := openTestDeps(t)

	r, err := mgr.Begin(ctx, run.BeginOptions{
		ID:            "run-commit-1",
		WorkspacePath: "/mem/ws-commit-1",
	})
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if r.State != run.StateBegun {
		t.Fatalf("expected begun, got %s", r.State)
	}
	validateRunAgainstSchema(t, r)

	r, err = mgr.StartExecuting(ctx, r.ID, "running agent")
	if err != nil {
		t.Fatalf("StartExecuting: %v", err)
	}

	ws := run.Workspace{RunID: r.ID, Path: r.WorkspacePath}
	res, err := exec.Exec(ctx, ws, run.Command{Argv: []string{"write", "main.go", "package main\n"}}, run.Limits{})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("FakeExecutor.Exec: res=%+v err=%v", res, err)
	}

	if err := outbox.Stage(ctx, run.OutboxItem{
		ID:             "out-1",
		RunID:          r.ID,
		ActionName:     "open_pr",
		IdempotencyKey: "pr-1",
		Status:         "staged",
	}); err != nil {
		t.Fatalf("outbox.Stage: %v", err)
	}
	if err := comp.Record(ctx, run.CompensationStep{
		ID:         "comp-1",
		RunID:      r.ID,
		ActionName: "post_comment",
	}); err != nil {
		t.Fatalf("comp.Record: %v", err)
	}

	r, err = mgr.AwaitApproval(ctx, r.ID, "ready for review")
	if err != nil {
		t.Fatalf("AwaitApproval: %v", err)
	}

	// Commit without approval digest must fail closed.
	if _, _, err := mgr.Commit(ctx, r.ID, run.CommitApproval{}); err == nil {
		t.Fatal("expected Commit without approval to fail closed")
	}

	r, receipts, err := mgr.Commit(ctx, r.ID, run.CommitApproval{
		ApprovalDigest: "sha256:1234",
		ApprovedBy:     "alice",
	})
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if r.State != run.StateCommitted {
		t.Fatalf("expected committed, got %s", r.State)
	}
	if len(receipts) != 1 || receipts[0].ItemID != "out-1" {
		t.Fatalf("unexpected outbox receipts: %+v", receipts)
	}
	validateRunAgainstSchema(t, r)

	if comp.CompensatedCount(r.ID) != 0 {
		t.Fatalf("expected no compensations to run on commit, got %d", comp.CompensatedCount(r.ID))
	}
	if !exec.IsDestroyed(r.ID) {
		t.Fatal("expected workspace to be destroyed on commit")
	}

	entries, err := lg.List(ctx)
	if err != nil {
		t.Fatalf("lg.List: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("expected 4 ledger entries (begin, executing, awaiting_approval, commit), got %d", len(entries))
	}
	if badSeq, err := lg.Verify(ctx); err != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, err)
	}
}

func TestRunRollbackRestoresHashAndCompensatesLIFO(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	_, lg, exec, outbox, comp, mgr := openTestDeps(t)

	r, err := mgr.Begin(ctx, run.BeginOptions{
		ID:            "run-rb-1",
		WorkspacePath: "/mem/ws-rb-1",
	})
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}

	r, err = mgr.StartExecuting(ctx, r.ID, "running actions")
	if err != nil {
		t.Fatalf("StartExecuting: %v", err)
	}

	ws := run.Workspace{RunID: r.ID, Path: r.WorkspacePath}
	if _, err := exec.Exec(ctx, ws, run.Command{Argv: []string{"write", "dirty.txt", "mutated"}}, run.Limits{}); err != nil {
		t.Fatalf("Exec mutate: %v", err)
	}
	dirtyHash, err := exec.StateHash(ctx, ws)
	if err != nil {
		t.Fatalf("StateHash dirty: %v", err)
	}
	if dirtyHash == r.PreRunStateHash {
		t.Fatal("expected workspace mutation to alter state hash")
	}

	if err := outbox.Stage(ctx, run.OutboxItem{ID: "out-rb", RunID: r.ID, ActionName: "git_push", Status: "staged"}); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if err := comp.Record(ctx, run.CompensationStep{ID: "c1", RunID: r.ID, ActionName: "comment_1"}); err != nil {
		t.Fatalf("Record c1: %v", err)
	}
	if err := comp.Record(ctx, run.CompensationStep{ID: "c2", RunID: r.ID, ActionName: "comment_2"}); err != nil {
		t.Fatalf("Record c2: %v", err)
	}

	r, err = mgr.Rollback(ctx, r.ID, "user rejected")
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if r.State != run.StateRolledBack {
		t.Fatalf("expected rolled_back, got %s", r.State)
	}
	if r.PostRollbackStateHash != r.PreRunStateHash {
		t.Fatalf("post_rollback_state_hash %s != pre_run_state_hash %s", r.PostRollbackStateHash, r.PreRunStateHash)
	}
	validateRunAgainstSchema(t, r)

	wantCompOrder := []string{"c2", "c1"}
	if gotOrder := comp.ExecutedOrder(r.ID); !slices.Equal(gotOrder, wantCompOrder) {
		t.Fatalf("expected LIFO compensation order %v, got %v", wantCompOrder, gotOrder)
	}

	remaining, err := outbox.List(ctx, r.ID)
	if err != nil {
		t.Fatalf("outbox.List: %v", err)
	}
	if len(remaining) != 0 {
		t.Fatalf("expected outbox dropped on rollback, got %d items", len(remaining))
	}
	if !exec.IsDestroyed(r.ID) {
		t.Fatal("expected workspace destroyed after rollback")
	}

	if badSeq, err := lg.Verify(ctx); err != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, err)
	}
}

func TestRunRollbackDetectsHashMismatchFailsClosed(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	_, lg, exec, _, _, mgr := openTestDeps(t)

	r, err := mgr.Begin(ctx, run.BeginOptions{
		ID:            "run-rb-mismatch",
		WorkspacePath: "/mem/ws-mismatch",
	})
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}

	exec.SetPostRestoreTamper(r.ID, "leftover.tmp", "stale-state")

	_, rbErr := mgr.Rollback(ctx, r.ID, "attempt rollback")
	if rbErr == nil {
		t.Fatal("expected rollback hash mismatch to error")
	}
	if !errors.Is(rbErr, run.ErrStateHashMismatch) {
		t.Fatalf("expected ErrStateHashMismatch, got %v", rbErr)
	}

	got, err := mgr.Get(ctx, r.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != run.StateRolledBackUnverified {
		t.Fatalf("expected state rolled_back_unverified on hash mismatch, got %s", got.State)
	}
	validateRunAgainstSchema(t, got)
	if got.PostRollbackStateHash == "" || got.PostRollbackStateHash == got.PreRunStateHash {
		t.Fatalf("expected differing PostRollbackStateHash recorded for diagnosis, got %q", got.PostRollbackStateHash)
	}

	if badSeq, err := lg.Verify(ctx); err != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, err)
	}
}

func TestRunPersistenceAcrossRestartAndLedgerPerTransition(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	keyPath := filepath.Join(dir, "signing.key")

	priv, err := ledger.LoadOrCreateKeyPair(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}

	// Process 1: begin -> executing -> awaiting_approval
	st1, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite 1: %v", err)
	}
	lg1, err := ledger.New(st1, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger.New 1: %v", err)
	}
	exec1 := run.NewFakeExecutor()
	outbox1 := run.NewMemoryOutbox()
	comp1 := run.NewMemoryCompensator()
	mgr1, err := run.NewManager(st1, lg1, exec1, outbox1, comp1)
	if err != nil {
		t.Fatalf("NewManager 1: %v", err)
	}

	r1, err := mgr1.Begin(ctx, run.BeginOptions{
		ID:            "run-restart-1",
		WorkspacePath: "/mem/ws-restart-1",
	})
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, err := mgr1.StartExecuting(ctx, r1.ID, "step 1"); err != nil {
		t.Fatalf("StartExecuting: %v", err)
	}
	if _, err := mgr1.AwaitApproval(ctx, r1.ID, "step 2"); err != nil {
		t.Fatalf("AwaitApproval: %v", err)
	}

	if err := st1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	// Process 2 (simulated restart): reopen SQLite & ledger, resume run to Commit
	st2, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite 2: %v", err)
	}
	lg2, err := ledger.New(st2, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger.New 2: %v", err)
	}
	exec2 := run.NewFakeExecutor()
	outbox2 := run.NewMemoryOutbox()
	comp2 := run.NewMemoryCompensator()
	mgr2, err := run.NewManager(st2, lg2, exec2, outbox2, comp2)
	if err != nil {
		t.Fatalf("NewManager 2: %v", err)
	}

	loaded, err := mgr2.Get(ctx, r1.ID)
	if err != nil {
		t.Fatalf("Get after restart: %v", err)
	}
	if loaded.State != run.StateAwaitingApproval {
		t.Fatalf("expected state awaiting_approval after restart, got %s", loaded.State)
	}
	if loaded.SnapshotID != r1.SnapshotID || loaded.PreRunStateHash != r1.PreRunStateHash {
		t.Fatalf("run metadata corrupted across restart: %+v vs %+v", loaded, r1)
	}

	committed, _, err := mgr2.Commit(ctx, r1.ID, run.CommitApproval{
		ApprovalDigest: "sha256:post-restart-ok",
		ApprovedBy:     "reviewer",
	})
	if err != nil {
		t.Fatalf("Commit after restart: %v", err)
	}
	if committed.State != run.StateCommitted {
		t.Fatalf("expected committed, got %s", committed.State)
	}
	if err := st2.Close(); err != nil {
		t.Fatalf("Close 2: %v", err)
	}

	// Process 3: inspect final persisted state and verify full hash chain
	st3, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite 3: %v", err)
	}
	defer func() { _ = st3.Close() }()
	lg3, err := ledger.New(st3, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger.New 3: %v", err)
	}
	mgr3, err := run.NewManager(st3, lg3, run.NewFakeExecutor(), run.NewMemoryOutbox(), run.NewMemoryCompensator())
	if err != nil {
		t.Fatalf("NewManager 3: %v", err)
	}
	finalRun, err := mgr3.Get(ctx, r1.ID)
	if err != nil {
		t.Fatalf("Get final: %v", err)
	}
	if finalRun.State != run.StateCommitted {
		t.Fatalf("expected persisted state committed, got %s", finalRun.State)
	}

	entries, err := lg3.List(ctx)
	if err != nil {
		t.Fatalf("lg3.List: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("expected 4 ledger entries across lifecycle (begin, executing, awaiting_approval, committed), got %d", len(entries))
	}
	wantDecisions := []string{"begun", "executing", "awaiting_approval", "committed"}
	for i, want := range wantDecisions {
		if entries[i].Decision != want {
			t.Fatalf("ledger entry %d decision = %q, want %q", i, entries[i].Decision, want)
		}
	}
	if badSeq, err := lg3.Verify(ctx); err != nil {
		t.Fatalf("ledger Verify across restart failed at seq %d: %v", badSeq, err)
	}
}

func TestConcurrentRunsUnderRace(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	_, lg, _, _, _, mgr := openTestDeps(t)

	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("concurrent-%02d", idx)
			if _, err := mgr.Begin(ctx, run.BeginOptions{
				ID:            id,
				WorkspacePath: filepath.Join("/mem", id),
			}); err != nil {
				errs <- err
				return
			}
			if _, err := mgr.StartExecuting(ctx, id, "work"); err != nil {
				errs <- err
				return
			}
			if _, err := mgr.Rollback(ctx, id, "done"); err != nil {
				errs <- err
				return
			}
		}(i)
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent run error: %v", err)
	}

	runs, err := mgr.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(runs) != workers {
		t.Fatalf("expected %d runs, got %d", workers, len(runs))
	}
	if badSeq, err := lg.Verify(ctx); err != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, err)
	}
}

func TestFaultInjectionHookAndManagerExec(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	_, _, _, _, _, mgr := openTestDeps(t)

	if _, err := mgr.Begin(ctx, run.BeginOptions{ID: "run-exec-fi", WorkspacePath: "/mem/run-exec-fi"}); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	// Exec must fail before StartExecuting.
	if _, err := mgr.Exec(ctx, "run-exec-fi", run.Command{Argv: []string{"echo", "hi"}}, run.Limits{}); err == nil {
		t.Fatal("expected Exec in begun state to fail")
	}

	if _, err := mgr.StartExecuting(ctx, "run-exec-fi", "running"); err != nil {
		t.Fatalf("StartExecuting: %v", err)
	}

	var seen []run.FaultPoint
	fiCtx := run.WithFaultInjector(ctx, func(_ context.Context, point run.FaultPoint, runID string) {
		if runID == "run-exec-fi" {
			seen = append(seen, point)
		}
	})
	if _, err := mgr.Exec(fiCtx, "run-exec-fi", run.Command{Argv: []string{"echo", "ok"}}, run.Limits{}); err != nil {
		t.Fatalf("Mgr.Exec failed: %v", err)
	}
	if !slices.Equal(seen, []run.FaultPoint{run.FaultAfterExec}) {
		t.Fatalf("expected FaultAfterExec recorded, got %v", seen)
	}

	got, err := mgr.Get(ctx, "run-exec-fi")
	if err != nil || got.BudgetUsed.Actions != 1 {
		t.Fatalf("expected budget_used.actions=1, got rec=%+v err=%v", got, err)
	}

	// FlagNeedsReview preserves review requirement and blocks Commit or StartExecuting.
	revRun, err := mgr.FlagNeedsReview(ctx, "run-exec-fi", "crash check")
	if err != nil || revRun.State != run.StateNeedsReview {
		t.Fatalf("FlagNeedsReview failed: run=%+v err=%v", revRun, err)
	}
	validateRunAgainstSchema(t, revRun)
	if _, err := mgr.StartExecuting(ctx, "run-exec-fi", "resume"); !errors.Is(err, run.ErrIllegalTransition) {
		t.Fatalf("needs_review MUST NOT allow silent resume to executing, got %v", err)
	}
}

func validateRunAgainstSchema(t *testing.T, r run.Run) {
	t.Helper()

	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("json.Marshal(Run): %v", err)
	}
	if err := schemas.Validate("run", raw); err != nil {
		t.Fatalf("schemas.Validate(run) failed for %s: %v", string(raw), err)
	}
}
