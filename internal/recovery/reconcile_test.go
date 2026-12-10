package recovery_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/outbox"
	"github.com/your-org/revertly/internal/recovery"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/store"
)

type fakeContainerRuntime struct {
	mu              sync.Mutex
	containers      []recovery.ContainerInfo
	stopped         []string
	removedNetworks []string
}

func (f *fakeContainerRuntime) ListRevertlyContainers(_ context.Context) ([]recovery.ContainerInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.containers), nil
}

func (f *fakeContainerRuntime) StopAndRemoveContainer(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped = append(f.stopped, id)
	f.containers = slices.DeleteFunc(f.containers, func(c recovery.ContainerInfo) bool {
		return c.ID == id
	})
	return nil
}

func (f *fakeContainerRuntime) RemoveRunNetworks(_ context.Context, runID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removedNetworks = append(f.removedNetworks, runID)
	return nil
}

type fakeEffectRunner struct {
	checkFn func(ctx context.Context, item outbox.Entry) (outbox.CheckResult, error)
}

func (f *fakeEffectRunner) Execute(_ context.Context, item outbox.Entry) (run.OutboxReceipt, error) {
	return run.OutboxReceipt{}, errors.New("Execute must not be called during reconciliation of " + item.ID)
}

func (f *fakeEffectRunner) Check(ctx context.Context, item outbox.Entry) (outbox.CheckResult, error) {
	if f.checkFn != nil {
		return f.checkFn(ctx, item)
	}
	return outbox.CheckResult{}, nil
}

func openReconcileDeps(t *testing.T, runner outbox.EffectRunner, rt recovery.ContainerRuntime) (string, *store.SQLiteStore, *ledger.Store, *outbox.Store) {
	t.Helper()

	stateDir := filepath.Join(t.TempDir(), "state")
	priv, err := ledger.LoadOrCreateKeyPair(filepath.Join(stateDir, "keys", "ed25519.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}
	st, err := store.OpenSQLite(filepath.Join(stateDir, "ledger.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger.New: %v", err)
	}
	ob, err := outbox.New(st, lg, runner)
	if err != nil {
		t.Fatalf("outbox.New: %v", err)
	}
	_ = rt
	return stateDir, st, lg, ob
}

func TestReconcileUnfinishedIntentsAppendsUnknownAfterCrashAndFlagsNeedsReview(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rt := &fakeContainerRuntime{}
	stateDir, st, lg, ob := openReconcileDeps(t, &fakeEffectRunner{}, rt)

	if err := st.SaveRun(ctx, store.RunRecord{
		ID:              "run-intent-crash",
		State:           string(run.StateBegun),
		SnapshotID:      "snap-1",
		WorkspacePath:   "/tmp/ws-1",
		PreRunStateHash: "sha256:" + strings.Repeat("a", 64),
		CreatedAt:       "2026-12-10T00:00:00Z",
		UpdatedAt:       "2026-12-10T00:00:00Z",
	}); err != nil {
		t.Fatalf("SaveRun: %v", err)
	}

	intentEntry, err := lg.AppendIntent(ctx, "Bash", "allow", "running tool", `{"run_id":"run-intent-crash","command":"pytest"}`)
	if err != nil {
		t.Fatalf("AppendIntent: %v", err)
	}

	deps := recovery.ReconcileDeps{
		Store:      st,
		Ledger:     lg,
		Outbox:     ob,
		Containers: rt,
		StateDir:   stateDir,
	}

	// Dry-run must detect findings without mutating DB or ledger.
	dryReport, err := recovery.Reconcile(ctx, deps, recovery.ReconcileOptions{Apply: false})
	if err != nil {
		t.Fatalf("dry-run Reconcile: %v", err)
	}
	if !dryReport.HasFindings() || len(dryReport.UnfinishedIntents) != 1 {
		t.Fatalf("expected 1 unfinished intent in dry-run, got %+v", dryReport)
	}
	recAfterDry, _, _ := st.GetRun(ctx, "run-intent-crash")
	if recAfterDry.State != string(run.StateBegun) {
		t.Fatalf("dry-run must not mutate run state, got %s", recAfterDry.State)
	}
	unfinishedBeforeApply, _ := lg.Unfinished(ctx)
	if len(unfinishedBeforeApply) != 1 {
		t.Fatalf("dry-run must not close unfinished intent, got %d", len(unfinishedBeforeApply))
	}

	// Apply appends "unknown_after_crash" recovery row and flags run needs_review.
	applyReport, err := recovery.Reconcile(ctx, deps, recovery.ReconcileOptions{Apply: true})
	if err != nil {
		t.Fatalf("apply Reconcile: %v", err)
	}
	if len(applyReport.UnfinishedIntents) != 1 || applyReport.UnfinishedIntents[0].Action != "unknown_after_crash" {
		t.Fatalf("expected unknown_after_crash intent finding, got %+v", applyReport.UnfinishedIntents)
	}

	recAfterApply, ok, err := st.GetRun(ctx, "run-intent-crash")
	if err != nil || !ok || recAfterApply.State != string(run.StateNeedsReview) {
		t.Fatalf("expected run state needs_review, got rec=%+v ok=%v err=%v", recAfterApply, ok, err)
	}

	unfinishedAfter, err := lg.Unfinished(ctx)
	if err != nil || len(unfinishedAfter) != 0 {
		t.Fatalf("expected 0 unfinished intents after apply, got %+v err=%v", unfinishedAfter, err)
	}

	entries, err := lg.List(ctx)
	if err != nil {
		t.Fatalf("lg.List: %v", err)
	}
	foundUnknownRecovery := false
	for _, e := range entries {
		if e.Kind == "recovery" && e.IntentSeq == intentEntry.Seq &&
			(e.Decision == "unknown_after_crash" || strings.Contains(e.Reason, "unknown_after_crash")) {
			foundUnknownRecovery = true
		}
	}
	if !foundUnknownRecovery {
		t.Fatalf("expected recovery entry unknown_after_crash linked to seq %d; entries=%+v", intentEntry.Seq, entries)
	}

	// Second apply is idempotent (no duplicate recovery rows or findings).
	secondReport, err := recovery.Reconcile(ctx, deps, recovery.ReconcileOptions{Apply: true})
	if err != nil {
		t.Fatalf("second Reconcile: %v", err)
	}
	if len(secondReport.UnfinishedIntents) != 0 {
		t.Fatalf("expected idempotent 0 unfinished intents on second reconcile, got %+v", secondReport.UnfinishedIntents)
	}

	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
	}
}

func TestReconcileStuckRunsExecutingVsAwaitingApproval(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rt := &fakeContainerRuntime{}
	stateDir, st, lg, ob := openReconcileDeps(t, &fakeEffectRunner{}, rt)

	baseHash := "sha256:" + strings.Repeat("b", 64)
	for _, rec := range []store.RunRecord{
		{ID: "run-exec-stuck", State: string(run.StateExecuting), SnapshotID: "s1", WorkspacePath: "/tmp/w1", PreRunStateHash: baseHash},
		{ID: "run-clean-wait", State: string(run.StateAwaitingApproval), SnapshotID: "s2", WorkspacePath: "/tmp/w2", PreRunStateHash: baseHash},
		{ID: "run-crash-wait", State: string(run.StateAwaitingApproval), SnapshotID: "s3", WorkspacePath: "/tmp/w3", PreRunStateHash: baseHash},
	} {
		if err := st.SaveRun(ctx, rec); err != nil {
			t.Fatalf("SaveRun(%s): %v", rec.ID, err)
		}
	}
	// Clean waiting run has staged outbox item; crashed waiting run has a dropped outbox item (mid-rollback crash).
	if err := st.SaveOutboxItem(ctx, store.OutboxRecord{
		ID: "ob-clean", RunID: "run-clean-wait", ActionDigest: "sha256:1", ContractName: "open_pr",
		EffectClass: "deferrable", Status: string(outbox.StatusStaged), IdempotencyKey: "k-clean",
		CreatedAt: "2026-12-10T00:00:00Z", UpdatedAt: "2026-12-10T00:00:00Z",
	}); err != nil {
		t.Fatalf("SaveOutboxItem clean: %v", err)
	}
	if err := st.SaveOutboxItem(ctx, store.OutboxRecord{
		ID: "ob-rb-crash", RunID: "run-crash-wait", ActionDigest: "sha256:2", ContractName: "open_pr",
		EffectClass: "deferrable", Status: string(outbox.StatusDropped), IdempotencyKey: "k-crash",
		CreatedAt: "2026-12-10T00:00:00Z", UpdatedAt: "2026-12-10T00:00:00Z",
	}); err != nil {
		t.Fatalf("SaveOutboxItem crash: %v", err)
	}

	rep, err := recovery.Reconcile(ctx, recovery.ReconcileDeps{
		Store:      st,
		Ledger:     lg,
		Outbox:     ob,
		Containers: rt,
		StateDir:   stateDir,
	}, recovery.ReconcileOptions{Apply: true})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(rep.StuckRuns) != 3 {
		t.Fatalf("expected 3 scanned stuck/pending runs (executing + awaiting_approval), got %+v", rep.StuckRuns)
	}

	execRec, _, _ := st.GetRun(ctx, "run-exec-stuck")
	if execRec.State != string(run.StateNeedsReview) {
		t.Fatalf("executing run must transition to needs_review, got %s", execRec.State)
	}
	crashWaitRec, _, _ := st.GetRun(ctx, "run-crash-wait")
	if crashWaitRec.State != string(run.StateNeedsReview) {
		t.Fatalf("awaiting_approval run with crash evidence must transition to needs_review, got %s", crashWaitRec.State)
	}
	cleanWaitRec, _, _ := st.GetRun(ctx, "run-clean-wait")
	if cleanWaitRec.State != string(run.StateAwaitingApproval) {
		t.Fatalf("clean awaiting_approval run should remain awaiting_approval, got %s", cleanWaitRec.State)
	}
	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("Verify: seq=%d err=%v", badSeq, verErr)
	}
}

func TestReconcileOrphanContainersStoppedAndRemoved(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rt := &fakeContainerRuntime{
		containers: []recovery.ContainerInfo{
			{ID: "ctr-1", Name: "revertly-run-x-1", RunID: "run-x", Status: "running"},
			{ID: "ctr-2", Name: "revertly-run-y-2", RunID: "run-y", Status: "exited"},
		},
	}
	stateDir, st, lg, ob := openReconcileDeps(t, &fakeEffectRunner{}, rt)

	deps := recovery.ReconcileDeps{
		Store:      st,
		Ledger:     lg,
		Outbox:     ob,
		Containers: rt,
		StateDir:   stateDir,
	}

	dryRep, err := recovery.Reconcile(ctx, deps, recovery.ReconcileOptions{Apply: false})
	if err != nil {
		t.Fatalf("dry-run Reconcile: %v", err)
	}
	if len(dryRep.OrphanContainers) != 2 || len(rt.stopped) != 0 {
		t.Fatalf("dry-run must report 2 containers without stopping them: rep=%+v stopped=%v", dryRep.OrphanContainers, rt.stopped)
	}

	applyRep, err := recovery.Reconcile(ctx, deps, recovery.ReconcileOptions{Apply: true})
	if err != nil {
		t.Fatalf("apply Reconcile: %v", err)
	}
	if len(applyRep.OrphanContainers) != 2 || len(rt.stopped) != 2 {
		t.Fatalf("expected 2 containers stopped and removed, got rep=%+v stopped=%v", applyRep.OrphanContainers, rt.stopped)
	}
	if len(rt.removedNetworks) != 2 {
		t.Fatalf("expected per-run networks cleaned, got %v", rt.removedNetworks)
	}
	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("Verify: seq=%d err=%v", badSeq, verErr)
	}
}

func TestReconcileStuckOutboxEffectsDoneFailedNeedsHuman(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	runner := &fakeEffectRunner{
		checkFn: func(_ context.Context, item outbox.Entry) (outbox.CheckResult, error) {
			switch item.IdempotencyKey {
			case "key-done":
				return outbox.CheckResult{
					Executed: true,
					Receipt:  run.OutboxReceipt{ItemID: item.ID, Status: "executed", Detail: "pr-already-created"},
				}, nil
			case "key-failed":
				return outbox.CheckResult{
					Failed: true,
					Reason: "remote rejected branch push",
				}, nil
			default:
				return outbox.CheckResult{Executed: false}, nil
			}
		},
	}

	rt := &fakeContainerRuntime{}
	stateDir, st, lg, ob := openReconcileDeps(t, runner, rt)

	if err := st.SaveRun(ctx, store.RunRecord{
		ID:              "run-mid-commit",
		State:           string(run.StateAwaitingApproval),
		SnapshotID:      "snap-commit",
		WorkspacePath:   "/tmp/ws-commit",
		PreRunStateHash: "sha256:" + strings.Repeat("c", 64),
	}); err != nil {
		t.Fatalf("SaveRun: %v", err)
	}

	for _, spec := range []struct {
		id  string
		key string
	}{
		{"ob-done", "key-done"},
		{"ob-failed", "key-failed"},
		{"ob-human", "key-unknown"},
	} {
		if err := st.SaveOutboxItem(ctx, store.OutboxRecord{
			ID:             spec.id,
			RunID:          "run-mid-commit",
			ActionDigest:   "sha256:d",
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

	rep, err := recovery.Reconcile(ctx, recovery.ReconcileDeps{
		Store:      st,
		Ledger:     lg,
		Outbox:     ob,
		Containers: rt,
		StateDir:   stateDir,
	}, recovery.ReconcileOptions{Apply: true})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(rep.StuckOutbox) != 3 {
		t.Fatalf("expected 3 stuck outbox findings, got %+v", rep.StuckOutbox)
	}

	wantStatuses := map[string]outbox.Status{
		"ob-done":   outbox.StatusDone,
		"ob-failed": outbox.StatusFailed,
		"ob-human":  outbox.StatusNeedsHuman,
	}
	for id, want := range wantStatuses {
		rec, ok, gErr := st.GetOutboxItem(ctx, id)
		if gErr != nil || !ok || rec.Status != string(want) {
			t.Fatalf("outbox %s status = %q (ok=%v err=%v), want %q", id, rec.Status, ok, gErr, want)
		}
	}

	runRec, _, _ := st.GetRun(ctx, "run-mid-commit")
	if runRec.State != string(run.StateNeedsReview) {
		t.Fatalf("mid-commit run must be flagged needs_review, got %s", runRec.State)
	}
	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("Verify: seq=%d err=%v", badSeq, verErr)
	}
}

func TestReconcileOrphanWorktreesListedAndPrunedOnlyWithPruneFlag(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rt := &fakeContainerRuntime{}
	stateDir, st, lg, ob := openReconcileDeps(t, &fakeEffectRunner{}, rt)

	// Init a temporary git repo to host one tracked worktree (with run record) and one orphan git worktree.
	repoDir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGit := func(args ...string) {
		t.Helper()
		// #nosec G204 -- test setup git commands on temp repo
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Revertly Test")
	runGit("config", "user.email", "test@revertly.local")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o600); err != nil {
		t.Fatalf("write README: %v", err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "init")

	trackedWork := filepath.Join(stateDir, "runs", "run-known", "work")
	orphanGitWork := filepath.Join(stateDir, "runs", "run-orphan-git", "work")
	orphanCopyDir := filepath.Join(stateDir, "runs", "run-orphan-copy", "work")

	runGit("worktree", "add", "-b", "revertly/run-known", trackedWork, "HEAD")
	runGit("worktree", "add", "-b", "revertly/run-orphan-git", orphanGitWork, "HEAD")
	if err := os.MkdirAll(orphanCopyDir, 0o750); err != nil {
		t.Fatalf("mkdir orphanCopyDir: %v", err)
	}
	// Write meta.json for orphan git worktree so reconcile finds its repo_root & branch cleanly.
	if err := os.WriteFile(filepath.Join(stateDir, "runs", "run-orphan-git", "meta.json"),
		[]byte(`{"run_id":"run-orphan-git","mode":"git_worktree","repo_root":`+strconv.Quote(repoDir)+`,"branch":"revertly/run-orphan-git","work_dir":`+strconv.Quote(orphanGitWork)+`}`),
		0o600); err != nil {
		t.Fatalf("write meta.json: %v", err)
	}

	// Only run-known exists in runs table.
	if err := st.SaveRun(ctx, store.RunRecord{
		ID:              "run-known",
		State:           string(run.StateBegun),
		SnapshotID:      "snap-known",
		WorkspacePath:   trackedWork,
		PreRunStateHash: "sha256:" + strings.Repeat("d", 64),
	}); err != nil {
		t.Fatalf("SaveRun run-known: %v", err)
	}

	deps := recovery.ReconcileDeps{
		Store:        st,
		Ledger:       lg,
		Outbox:       ob,
		Containers:   rt,
		StateDir:     stateDir,
		ScanRepoDirs: []string{repoDir},
	}

	// Apply WITHOUT --prune: both orphan worktrees are listed, NEITHER deleted.
	repList, err := recovery.Reconcile(ctx, deps, recovery.ReconcileOptions{Apply: true, Prune: false})
	if err != nil {
		t.Fatalf("Reconcile without prune: %v", err)
	}
	if len(repList.OrphanWorktrees) != 2 {
		t.Fatalf("expected 2 orphan worktrees listed, got %+v", repList.OrphanWorktrees)
	}
	for _, w := range repList.OrphanWorktrees {
		if w.Action != "listed" {
			t.Fatalf("expected action listed without --prune, got %+v", w)
		}
	}
	if _, err := os.Stat(orphanGitWork); err != nil {
		t.Fatalf("orphan git worktree must remain without --prune: %v", err)
	}
	if _, err := os.Stat(orphanCopyDir); err != nil {
		t.Fatalf("orphan copy dir must remain without --prune: %v", err)
	}

	// Apply WITH --prune: deletes only orphan worktrees, preserving run-known's worktree!
	repPrune, err := recovery.Reconcile(ctx, deps, recovery.ReconcileOptions{Apply: true, Prune: true})
	if err != nil {
		t.Fatalf("Reconcile with prune: %v", err)
	}
	if len(repPrune.OrphanWorktrees) != 2 {
		t.Fatalf("expected 2 pruned orphan worktrees, got %+v", repPrune.OrphanWorktrees)
	}
	for _, w := range repPrune.OrphanWorktrees {
		if w.Action != "pruned" {
			t.Fatalf("expected action pruned with --prune, got %+v", w)
		}
	}
	if _, err := os.Stat(filepath.Join(stateDir, "runs", "run-orphan-git")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected orphan git run dir removed, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "runs", "run-orphan-copy")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected orphan copy run dir removed, stat err=%v", err)
	}
	if _, err := os.Stat(trackedWork); err != nil {
		t.Fatalf("tracked run-known worktree MUST NOT be deleted by --prune: %v", err)
	}

	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("Verify: seq=%d err=%v", badSeq, verErr)
	}
}
