package executor_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/your-org/revertly/internal/compensation"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/executor"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/outbox"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/store"
)

func initLocalGitRepoWithBareRemote(t *testing.T, ctx context.Context) (workRepo, bareRemote string) {
	t.Helper()

	base := t.TempDir()
	bareRemote = filepath.Join(base, "remote.git")
	workRepo = filepath.Join(base, "work")

	runGit := func(dir string, args ...string) {
		t.Helper()
		// #nosec G204 -- test helper sets up local bare remote and clone without network
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	// #nosec G204 -- git init --bare on temp dir
	if out, err := exec.CommandContext(ctx, "git", "init", "--bare", bareRemote).CombinedOutput(); err != nil {
		t.Fatalf("git init --bare: %v\n%s", err, string(out))
	}
	if err := os.MkdirAll(workRepo, 0o750); err != nil {
		t.Fatalf("mkdir workRepo: %v", err)
	}
	runGit(workRepo, "init", "-b", "main")
	runGit(workRepo, "config", "user.name", "Revertly Test")
	runGit(workRepo, "config", "user.email", "test@revertly.local")
	if err := os.WriteFile(filepath.Join(workRepo, "README.md"), []byte("# demo\n"), 0o600); err != nil {
		t.Fatalf("write README: %v", err)
	}
	runGit(workRepo, "add", "README.md")
	runGit(workRepo, "commit", "-m", "initial")
	runGit(workRepo, "remote", "add", "origin", bareRemote)
	runGit(workRepo, "checkout", "-b", "revertly/run-demo")
	if err := os.WriteFile(filepath.Join(workRepo, "fix.txt"), []byte("fixed\n"), 0o600); err != nil {
		t.Fatalf("write fix: %v", err)
	}
	runGit(workRepo, "add", "fix.txt")
	runGit(workRepo, "commit", "-m", "agent fix")
	return workRepo, bareRemote
}

type recordingForge struct {
	inner        executor.ForgeProvider
	createCalls  int
	commentCalls int
	deleteCalls  int
}

func (r *recordingForge) CreatePR(ctx context.Context, in executor.PullRequestInput) (store.PullRequestRecord, error) {
	r.createCalls++
	return r.inner.CreatePR(ctx, in)
}

func (r *recordingForge) GetPRByKey(ctx context.Context, key string) (store.PullRequestRecord, bool, error) {
	return r.inner.GetPRByKey(ctx, key)
}

func (r *recordingForge) PostComment(ctx context.Context, in executor.CommentInput) (executor.CommentResult, error) {
	r.commentCalls++
	return r.inner.PostComment(ctx, in)
}

func (r *recordingForge) DeleteComment(ctx context.Context, commentID string) error {
	r.deleteCalls++
	return r.inner.DeleteComment(ctx, commentID)
}

func (r *recordingForge) GetComment(ctx context.Context, commentID string) (executor.CommentResult, bool, error) {
	return r.inner.GetComment(ctx, commentID)
}

func TestBrokerStagesDeferrableAndReplaysWithFakeForgeAndHostGitPush(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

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
		t.Fatalf("ledger: %v", err)
	}

	reg, err := contracts.LoadDir(filepath.Join("..", "..", "contracts"))
	if err != nil {
		t.Fatalf("contracts.LoadDir: %v", err)
	}

	forge := &recordingForge{inner: executor.NewFakeForgeProvider(st)}
	msg := executor.NewLogMessagingProvider()
	var replayLog []string
	runner := executor.NewDefaultRunner(forge, msg, &replayLog)

	ob, err := outbox.New(st, lg, runner)
	if err != nil {
		t.Fatalf("outbox.New: %v", err)
	}
	comp, err := compensation.New(st, lg, runner)
	if err != nil {
		t.Fatalf("compensation.New: %v", err)
	}

	broker, err := executor.NewBroker(reg, ob, comp, lg, runner)
	if err != nil {
		t.Fatalf("NewBroker: %v", err)
	}

	mgr, err := run.NewManager(st, lg, run.NewFakeExecutor(), ob, comp)
	if err != nil {
		t.Fatalf("run.NewManager: %v", err)
	}

	workRepo, bareRemote := initLocalGitRepoWithBareRemote(t, ctx)

	r, err := mgr.Begin(ctx, run.BeginOptions{ID: "run-demo", WorkspacePath: workRepo})
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, err := mgr.StartExecuting(ctx, r.ID, "agent actions"); err != nil {
		t.Fatalf("StartExecuting: %v", err)
	}

	// Stage deferrable actions: git_push, open_pr, send_message, plus deferrable-overridden post_comment.
	dPush, err := broker.Dispatch(ctx, executor.ActionRequest{
		RunID:          r.ID,
		ActionDigest:   "sha256:d1",
		ToolName:       "git_push",
		IdempotencyKey: "push-revertly-run-demo",
		Params: map[string]any{
			"repo_dir": workRepo,
			"remote":   "origin",
			"branch":   "revertly/run-demo",
		},
	})
	if err != nil || dPush.Status != "staged" || dPush.EffectClass != contracts.EffectDeferrable {
		t.Fatalf("expected git_push staged receipt, got %+v err=%v", dPush, err)
	}

	dPR, err := broker.Dispatch(ctx, executor.ActionRequest{
		RunID:          r.ID,
		ActionDigest:   "sha256:d2",
		ToolName:       "open_pr",
		IdempotencyKey: "pr-revertly-run-demo",
		Params: map[string]any{
			"repo":        "acme/revertly",
			"title":       "Fix transactional recovery bug",
			"body":        "Automated AgentVerse fix",
			"branch":      "revertly/run-demo",
			"base_branch": "main",
		},
	})
	if err != nil || dPR.Status != "staged" {
		t.Fatalf("expected open_pr staged receipt, got %+v err=%v", dPR, err)
	}

	dMsg, err := broker.Dispatch(ctx, executor.ActionRequest{
		RunID:          r.ID,
		ActionDigest:   "sha256:d3",
		ToolName:       "send_message",
		IdempotencyKey: "msg-revertly-run-demo",
		Params: map[string]any{
			"recipient": "#deployments",
			"text":      "PR ready for review",
		},
	})
	if err != nil || dMsg.Status != "staged" {
		t.Fatalf("expected send_message staged receipt, got %+v err=%v", dMsg, err)
	}

	// Assert BEFORE commit: zero PRs in Store, zero Forge CreatePR calls, zero messages, zero remote branches!
	if forge.createCalls != 0 {
		t.Fatalf("expected CreatePR calls == 0 before commit, got %d", forge.createCalls)
	}
	prsBefore, err := st.ListPullRequests(ctx, r.ID)
	if err != nil || len(prsBefore) != 0 {
		t.Fatalf("expected 0 PRs in Store before commit, got len=%d err=%v", len(prsBefore), err)
	}
	if len(msg.Messages()) != 0 {
		t.Fatalf("expected 0 messages sent before commit, got %+v", msg.Messages())
	}
	// #nosec G204 -- inspect bare remote refs
	remoteRefsBefore, _ := exec.CommandContext(ctx, "git", "-C", bareRemote, "show-ref").Output()
	if strings.Contains(string(remoteRefsBefore), "revertly/run-demo") {
		t.Fatalf("expected branch NOT pushed to remote before commit, got refs=%s", string(remoteRefsBefore))
	}

	// Transition to awaiting_approval then Commit!
	if _, err := mgr.AwaitApproval(ctx, r.ID, "ready"); err != nil {
		t.Fatalf("AwaitApproval: %v", err)
	}
	committed, receipts, err := mgr.Commit(ctx, r.ID, run.CommitApproval{
		ApprovalDigest: "sha256:human-ok",
		ApprovedBy:     "reviewer",
	})
	if err != nil || committed.State != run.StateCommitted {
		t.Fatalf("Commit: state=%s err=%v", committed.State, err)
	}
	if len(receipts) != 3 {
		t.Fatalf("expected 3 executed outbox receipts, got %d", len(receipts))
	}

	// Assert strict execution order: git_push -> open_pr -> send_message!
	wantOrder := []string{"git_push", "open_pr", "send_message"}
	if !slices.Equal(replayLog, wantOrder) {
		t.Fatalf("commit replay order = %v, want %v", replayLog, wantOrder)
	}

	// Remote bare repo MUST now have revertly/run-demo pushed via host git!
	// #nosec G204 -- verify remote ref exists after commit
	remoteRefsAfter, _ := exec.CommandContext(ctx, "git", "-C", bareRemote, "show-ref").Output()
	if !strings.Contains(string(remoteRefsAfter), "refs/heads/revertly/run-demo") {
		t.Fatalf("expected branch pushed to bare remote on commit, got refs=%s", string(remoteRefsAfter))
	}

	// Store FakeForge PR MUST now appear!
	prsAfter, err := st.ListPullRequests(ctx, r.ID)
	if err != nil || len(prsAfter) != 1 || prsAfter[0].Title != "Fix transactional recovery bug" {
		t.Fatalf("expected FakeForge PR recorded in Store at commit, got prs=%+v err=%v", prsAfter, err)
	}
	if forge.createCalls != 1 || len(msg.Messages()) != 1 {
		t.Fatalf("expected 1 CreatePR and 1 sent message, got create=%d msgs=%d", forge.createCalls, len(msg.Messages()))
	}
	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
	}
}

func TestBrokerCompensatableImmediateExecutionAndReverseRollback(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)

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
		t.Fatalf("ledger: %v", err)
	}

	reg, err := contracts.LoadDir(filepath.Join("..", "..", "contracts"))
	if err != nil {
		t.Fatalf("contracts.LoadDir: %v", err)
	}

	forge := &recordingForge{inner: executor.NewFakeForgeProvider(st)}
	msg := executor.NewLogMessagingProvider()
	runner := executor.NewDefaultRunner(forge, msg, nil)

	ob, err := outbox.New(st, lg, runner)
	if err != nil {
		t.Fatalf("outbox.New: %v", err)
	}
	comp, err := compensation.New(st, lg, runner)
	if err != nil {
		t.Fatalf("compensation.New: %v", err)
	}
	broker, err := executor.NewBroker(reg, ob, comp, lg, runner)
	if err != nil {
		t.Fatalf("NewBroker: %v", err)
	}
	mgr, err := run.NewManager(st, lg, run.NewFakeExecutor(), ob, comp)
	if err != nil {
		t.Fatalf("run.NewManager: %v", err)
	}

	r, err := mgr.Begin(ctx, run.BeginOptions{ID: "run-comp-broker", WorkspacePath: t.TempDir()})
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, err := mgr.StartExecuting(ctx, r.ID, "exec"); err != nil {
		t.Fatalf("StartExecuting: %v", err)
	}

	// post_comment has contracts/post_comment.yaml effect_class=compensatable -> runs NOW & registers delete_comment.
	res, err := broker.Dispatch(ctx, executor.ActionRequest{
		RunID:          r.ID,
		ActionDigest:   "sha256:c1",
		ToolName:       "post_comment",
		IdempotencyKey: "cmt-1",
		Params: map[string]any{
			"target_id": "issue-42",
			"body":      "Investigating failing check",
		},
	})
	if err != nil || res.Status != "executed" || res.EffectClass != contracts.EffectCompensatable || res.CompensationID == "" {
		t.Fatalf("expected immediate compensatable execution + compensation registration, got %+v err=%v", res, err)
	}
	if forge.commentCalls != 1 {
		t.Fatalf("expected PostComment executed immediately, got %d", forge.commentCalls)
	}

	// Unknown / irreversible contracts fail closed cleanly.
	if _, err := broker.Dispatch(ctx, executor.ActionRequest{
		RunID:        r.ID,
		ActionDigest: "sha256:bad",
		ToolName:     "git_push_force",
	}); err == nil {
		t.Fatal("expected irreversible git_push_force rejected by broker")
	}
	if _, err := broker.Dispatch(ctx, executor.ActionRequest{
		RunID:        r.ID,
		ActionDigest: "sha256:unk",
		ToolName:     "unknown_external_tool",
	}); err == nil {
		t.Fatal("expected unknown contract rejected (fail closed as irreversible) by broker")
	}

	// Rollback executes inverse delete_comment cleanly!
	rolled, err := mgr.Rollback(ctx, r.ID, "revert comment")
	if err != nil || rolled.State != run.StateRolledBack {
		t.Fatalf("Rollback: state=%s err=%v", rolled.State, err)
	}
	if forge.deleteCalls != 1 {
		t.Fatalf("expected inverse DeleteComment executed once during Rollback, got %d", forge.deleteCalls)
	}
	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
	}
}

func TestBrokerPostCommentDeferrableRunnerWhenStagedInOutbox(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)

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
		t.Fatalf("ledger: %v", err)
	}

	forge := &recordingForge{inner: executor.NewFakeForgeProvider(st)}
	runner := executor.NewDefaultRunner(forge, executor.NewLogMessagingProvider(), nil)
	ob, err := outbox.New(st, lg, runner)
	if err != nil {
		t.Fatalf("outbox.New: %v", err)
	}

	if err := ob.Stage(ctx, run.OutboxItem{
		ID:             "cmt-staged-1",
		RunID:          "run-cmt-defer",
		ActionName:     "post_comment",
		IdempotencyKey: "cmt-key-defer",
		Params:         map[string]any{"target_id": "pr-9", "body": "LGTM on commit"},
	}); err != nil {
		t.Fatalf("Stage post_comment: %v", err)
	}
	if forge.commentCalls != 0 {
		t.Fatalf("expected 0 PostComment calls before commit, got %d", forge.commentCalls)
	}

	receipts, err := ob.Flush(ctx, "run-cmt-defer", "sha256:app")
	if err != nil || len(receipts) != 1 || receipts[0].Status != "executed" {
		t.Fatalf("Flush post_comment: receipts=%+v err=%v", receipts, err)
	}
	if forge.commentCalls != 1 {
		t.Fatalf("expected 1 PostComment call after commit, got %d", forge.commentCalls)
	}
}
