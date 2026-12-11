package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/your-org/revertly/internal/compensation"
	"github.com/your-org/revertly/internal/executor"
	"github.com/your-org/revertly/internal/hook"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/outbox"
	"github.com/your-org/revertly/internal/recovery"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/store"
)

func TestReconcileCLIDryRunApplyAndPruneFlags(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	stateDir := filepath.Join(t.TempDir(), "state")

	st, err := store.OpenSQLite(filepath.Join(stateDir, "ledger.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	priv, err := ledger.LoadOrCreateKeyPair(filepath.Join(stateDir, "keys", "ed25519.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}
	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger.New: %v", err)
	}

	if err := st.SaveRun(ctx, store.RunRecord{
		ID:              "cli-rec-exec",
		State:           string(run.StateExecuting),
		SnapshotID:      "snap-1",
		WorkspacePath:   filepath.Join(stateDir, "runs", "cli-rec-exec", "work"),
		PreRunStateHash: "sha256:" + strings.Repeat("a", 64),
	}); err != nil {
		t.Fatalf("SaveRun: %v", err)
	}
	if _, err := lg.AppendIntent(ctx, "Bash", "allow", "exec", `{"run_id":"cli-rec-exec","command":"ls"}`); err != nil {
		t.Fatalf("AppendIntent: %v", err)
	}
	orphanWork := filepath.Join(stateDir, "runs", "orphan-cli-dir", "work")
	if err := os.MkdirAll(orphanWork, 0o750); err != nil {
		t.Fatalf("mkdir orphanWork: %v", err)
	}
	_ = st.Close()

	// Conflicting flags must fail closed.
	if _, _, err := execCLI(t, "reconcile", "--state-dir", stateDir, "--dry-run", "--apply"); err == nil {
		t.Fatal("expected conflicting --dry-run and --apply to fail")
	}
	if _, _, err := execCLI(t, "reconcile", "--state-dir", stateDir, "--prune"); err == nil {
		t.Fatal("expected --prune without --apply to fail closed")
	}

	// Dry-run reports findings without mutating DB or deleting orphan worktree.
	dryOut, _, err := execCLI(t, "reconcile", "--state-dir", stateDir, "--dry-run", "--json")
	if err != nil {
		t.Fatalf("reconcile --dry-run failed: %v", err)
	}
	var dryRep recovery.ReconcileReport
	if err := json.Unmarshal([]byte(dryOut), &dryRep); err != nil {
		t.Fatalf("decode dry-run report: %v\n%s", err, dryOut)
	}
	if dryRep.Mode != "dry-run" || len(dryRep.UnfinishedIntents) != 1 || len(dryRep.OrphanWorktrees) != 1 {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}

	// Apply WITHOUT --prune flags run needs_review & closes intent, but keeps orphan worktree listed only.
	applyOut, _, err := execCLI(t, "reconcile", "--state-dir", stateDir, "--apply", "--json")
	if err != nil {
		t.Fatalf("reconcile --apply failed: %v", err)
	}
	var applyRep recovery.ReconcileReport
	if err := json.Unmarshal([]byte(applyOut), &applyRep); err != nil {
		t.Fatalf("decode apply report: %v\n%s", err, applyOut)
	}
	if applyRep.Mode != "apply" || len(applyRep.OrphanWorktrees) != 1 || applyRep.OrphanWorktrees[0].Action != "listed" {
		t.Fatalf("unexpected apply report: %+v", applyRep)
	}
	if _, statErr := os.Stat(orphanWork); statErr != nil {
		t.Fatalf("orphan worktree must remain without --prune: %v", statErr)
	}

	// Apply WITH --prune deletes the orphan worktree.
	pruneOut, _, err := execCLI(t, "reconcile", "--state-dir", stateDir, "--apply", "--prune", "--json")
	if err != nil {
		t.Fatalf("reconcile --apply --prune failed: %v", err)
	}
	var pruneRep recovery.ReconcileReport
	if err := json.Unmarshal([]byte(pruneOut), &pruneRep); err != nil {
		t.Fatalf("decode prune report: %v", err)
	}
	if len(pruneRep.OrphanWorktrees) != 1 || pruneRep.OrphanWorktrees[0].Action != "pruned" {
		t.Fatalf("unexpected prune report: %+v", pruneRep)
	}
	if _, statErr := os.Stat(filepath.Join(stateDir, "runs", "orphan-cli-dir")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected orphan worktree pruned, got stat err=%v", statErr)
	}

	if _, _, err := execCLI(t, "verify", "--state-dir", stateDir); err != nil {
		t.Fatalf("revertly verify failed: %v", err)
	}
}

func TestDaemonStartupReconcileDevModeAppliesVsProdDryRunsWithWarning(t *testing.T) {
	t.Parallel()

	t.Run("prod config dry-runs at daemon startup and logs warning", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		stateDir := shortStateDir(t)
		seedCrashedIntentAndRun(t, stateDir, "run-prod-start")

		// Explicitly write prod config dev_mode: false (same behavior as missing config).
		if err := os.WriteFile(filepath.Join(stateDir, "config.yaml"), []byte("dev_mode: false\n"), 0o600); err != nil {
			t.Fatalf("write config.yaml: %v", err)
		}

		stderr := runDaemonBriefly(t, ctx, stateDir)
		if !strings.Contains(stderr, "WARNING") || !strings.Contains(stderr, "dry-run") {
			t.Fatalf("expected prod startup reconcile warning with dry-run, got stderr=%q", stderr)
		}

		st, _ := store.OpenSQLite(filepath.Join(stateDir, "ledger.db"))
		defer func() { _ = st.Close() }()
		rec, _, _ := st.GetRun(ctx, "run-prod-start")
		if rec.State != string(run.StateExecuting) {
			t.Fatalf("prod startup dry-run must NOT mutate run state, got %s", rec.State)
		}
	})

	t.Run("dev_mode true auto-applies reconcile at daemon startup", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		stateDir := shortStateDir(t)
		seedCrashedIntentAndRun(t, stateDir, "run-dev-start")

		if err := os.WriteFile(filepath.Join(stateDir, "config.yaml"), []byte("dev_mode: true\n"), 0o600); err != nil {
			t.Fatalf("write config.yaml: %v", err)
		}

		stderr := runDaemonBriefly(t, ctx, stateDir)
		if !strings.Contains(stderr, "apply") {
			t.Fatalf("expected dev startup reconcile apply message, got stderr=%q", stderr)
		}

		st, _ := store.OpenSQLite(filepath.Join(stateDir, "ledger.db"))
		defer func() { _ = st.Close() }()
		rec, _, _ := st.GetRun(ctx, "run-dev-start")
		if rec.State != string(run.StateNeedsReview) {
			t.Fatalf("dev startup reconcile must flag crashed run needs_review, got %s", rec.State)
		}
	})
}

func seedCrashedIntentAndRun(t *testing.T, stateDir, runID string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenSQLite(filepath.Join(stateDir, "ledger.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = st.Close() }()
	priv, err := ledger.LoadOrCreateKeyPair(filepath.Join(stateDir, "keys", "ed25519.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}
	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger.New: %v", err)
	}
	if err := st.SaveRun(ctx, store.RunRecord{
		ID:              runID,
		State:           string(run.StateExecuting),
		SnapshotID:      "snap-1",
		WorkspacePath:   t.TempDir(),
		PreRunStateHash: "sha256:" + strings.Repeat("e", 64),
	}); err != nil {
		t.Fatalf("SaveRun: %v", err)
	}
	if _, err := lg.AppendIntent(ctx, "Bash", "allow", "exec", `{"run_id":`+jsonQuote(runID)+`}`); err != nil {
		t.Fatalf("AppendIntent: %v", err)
	}
}

func shortStateDir(t *testing.T) string {
	t.Helper()
	// Keep Unix domain socket path well below macOS 104-byte sun_path limit.
	dir, err := os.MkdirTemp("", "rv-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func runDaemonBriefly(t *testing.T, parentCtx context.Context, stateDir string) string {
	t.Helper()

	dCtx, cancel := context.WithCancel(parentCtx)
	cmd := newRootCmd(buildInfo{version: "0.2.0-test", commit: "abc", date: "now"})
	var stdout, stderr syncBuffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"daemon", "--state-dir", stateDir})

	done := make(chan error, 1)
	go func() {
		done <- cmd.ExecuteContext(dCtx)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(stderr.String(), "revertly daemon listening on") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("daemon exited with unexpected error: %v\nstderr=%s", err, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for daemon shutdown")
	}
	return stderr.String()
}

func TestDaemonCrashRecoveryKillAtEveryPoint(t *testing.T) {
	cases := []struct {
		name       string
		faultPoint string
		subMode    string
	}{
		{name: "kill_after_intent", faultPoint: string(run.FaultAfterIntent)},
		{name: "kill_after_exec", faultPoint: string(run.FaultAfterExec)},
		{name: "kill_mid_commit_done", faultPoint: string(run.FaultMidCommit), subMode: "open_pr"},
		{name: "kill_mid_commit_needs_human", faultPoint: string(run.FaultMidCommit), subMode: "send_message"},
		{name: "kill_mid_rollback", faultPoint: string(run.FaultMidRollback)},
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			stateDir := shortStateDir(t)
			// Enable dev_mode so daemon restart auto-applies startup reconciliation.
			if err := os.WriteFile(filepath.Join(stateDir, "config.yaml"), []byte("dev_mode: true\n"), 0o600); err != nil {
				t.Fatalf("write config.yaml: %v", err)
			}

			wsDir := filepath.Join(t.TempDir(), "ws")
			if err := os.MkdirAll(wsDir, 0o750); err != nil {
				t.Fatalf("mkdir ws: %v", err)
			}
			if err := os.WriteFile(filepath.Join(wsDir, "app.txt"), []byte("v1\n"), 0o600); err != nil {
				t.Fatalf("write app.txt: %v", err)
			}

			runID := "run-" + tc.name
			// #nosec G204 -- invokes current compiled test binary for real SIGKILL subprocess test
			child := exec.CommandContext(ctx, exe, "-test.run=^TestDaemonFaultHelperProcess$")
			child.Env = append(os.Environ(),
				"REVERTLY_TEST_FAULT_HELPER=1",
				"REVERTLY_TEST_STATE_DIR="+stateDir,
				"REVERTLY_TEST_FAULT_POINT="+tc.faultPoint,
				"REVERTLY_TEST_RUN_ID="+runID,
				"REVERTLY_TEST_WS_DIR="+wsDir,
				"REVERTLY_TEST_SUBMODE="+tc.subMode,
			)
			var childOut syncBuffer
			child.Stdout = &childOut
			child.Stderr = &childOut

			if tc.faultPoint == string(run.FaultAfterIntent) {
				if err := child.Start(); err != nil {
					t.Fatalf("start child: %v", err)
				}
				sockPath := filepath.Join(stateDir, "hook.sock")
				deadline := time.Now().Add(8 * time.Second)
				sockReady := false
				for time.Now().Before(deadline) {
					if strings.Contains(childOut.String(), "revertly daemon listening on") {
						if _, statErr := os.Stat(sockPath); statErr == nil {
							sockReady = true
							break
						}
					}
					time.Sleep(15 * time.Millisecond)
				}
				if !sockReady {
					_ = child.Process.Kill()
					_ = child.Wait()
					t.Fatalf("helper daemon socket did not appear; child output=%s", childOut.String())
				}
				// Trigger an incoming action over Unix socket -> daemon logs intent -> SIGKILL inside FaultAfterIntent.
				evalResp, evalErr := hook.EvaluateOverUnix(ctx, sockPath, hook.EvaluateRequest{
					ToolName:  "Bash",
					ToolInput: json.RawMessage(`{"run_id":` + jsonQuote(runID) + `,"command":"ls -la"}`),
				})
				err = child.Wait()
				if evalErr == nil {
					t.Fatalf("expected EvaluateOverUnix to fail when daemon is SIGKILLed after intent, got response=%+v childOut=%s", evalResp, childOut.String())
				}
			} else {
				err = child.Run()
			}

			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				t.Fatalf("expected helper process killed by SIGKILL, got err=%v output=%s", err, childOut.String())
			}
			status, ok := exitErr.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
				t.Fatalf("expected SIGKILL termination, got status=%v (signaled=%v exitCode=%d) output=%s",
					status, ok && status.Signaled(), exitErr.ExitCode(), childOut.String())
			}

			// Restart daemon in dev_mode=true -> runs startup reconcile --apply before serving.
			daemonStderr := runDaemonBriefly(t, ctx, stateDir)
			if !strings.Contains(daemonStderr, "apply") {
				t.Fatalf("expected daemon startup reconcile apply log, got %q", daemonStderr)
			}

			// Run `revertly verify --state-dir` expecting a consistent hash chain and checkpoint signatures.
			verifyOut, verifyErrOut, err := execCLI(t, "verify", "--state-dir", stateDir)
			if err != nil {
				t.Fatalf("revertly verify after crash reconciliation failed: %v (out=%q err=%q)", err, verifyOut, verifyErrOut)
			}
			if !strings.Contains(verifyOut, "ledger verified OK") {
				t.Fatalf("unexpected verify output: %q", verifyOut)
			}

			// Reopen state & ledger to verify exact post-reconcile invariants per crash point.
			st, err := store.OpenSQLite(filepath.Join(stateDir, "ledger.db"))
			if err != nil {
				t.Fatalf("reopen store: %v", err)
			}
			defer func() { _ = st.Close() }()
			priv, err := ledger.LoadOrCreateKeyPair(filepath.Join(stateDir, "keys", "ed25519.key"))
			if err != nil {
				t.Fatalf("LoadOrCreateKeyPair: %v", err)
			}
			lg, err := ledger.New(st, ledger.WithSigningKey(priv))
			if err != nil {
				t.Fatalf("ledger.New: %v", err)
			}

			unfinished, err := lg.Unfinished(ctx)
			if err != nil || len(unfinished) != 0 {
				t.Fatalf("expected 0 unfinished intents after reconcile, got len=%d err=%v", len(unfinished), err)
			}

			entries, listErr := lg.List(ctx)
			rec, ok, err := st.GetRun(ctx, runID)
			if err != nil || !ok {
				t.Fatalf("GetRun(%s): ok=%v err=%v", runID, ok, err)
			}
			if rec.State != string(run.StateNeedsReview) {
				t.Fatalf("expected run %s flagged needs_review after crash %s, got %s (daemonStderr=%q childOut=%q entriesErr=%v entries=%+v)",
					runID, tc.name, rec.State, daemonStderr, childOut.String(), listErr, entries)
			}

			if listErr != nil {
				t.Fatalf("lg.List: %v", listErr)
			}

			switch tc.faultPoint {
			case string(run.FaultAfterIntent), string(run.FaultMidCommit), string(run.FaultMidRollback):
				hasUnknownAfterCrash := false
				for _, e := range entries {
					if e.Kind == "recovery" && (e.Decision == "unknown_after_crash" || strings.Contains(e.Reason, "unknown_after_crash")) {
						hasUnknownAfterCrash = true
						break
					}
				}
				if !hasUnknownAfterCrash {
					t.Fatalf("expected unknown_after_crash recovery entry for %s; entries=%+v", tc.name, entries)
				}
			}

			if tc.faultPoint == string(run.FaultMidCommit) {
				items, err := st.ListOutboxItems(ctx, runID)
				if err != nil || len(items) != 1 {
					t.Fatalf("ListOutboxItems: len=%d err=%v", len(items), err)
				}
				wantOutbox := string(outbox.StatusDone)
				if tc.subMode == "send_message" {
					wantOutbox = string(outbox.StatusNeedsHuman)
				}
				if items[0].Status != wantOutbox {
					t.Fatalf("expected outbox status %s after reconcile Check, got %s (last_err=%q)", wantOutbox, items[0].Status, items[0].LastError)
				}
				if tc.subMode == "open_pr" {
					prs, err := st.ListPullRequests(ctx, runID)
					if err != nil || len(prs) != 1 {
						t.Fatalf("expected exactly 1 FakeForge PR without duplication, got len=%d err=%v", len(prs), err)
					}
				}
			}
		})
	}
}

func TestDaemonFaultHelperProcess(t *testing.T) {
	if os.Getenv("REVERTLY_TEST_FAULT_HELPER") != "1" {
		return
	}

	ctx := context.Background()
	stateDir := os.Getenv("REVERTLY_TEST_STATE_DIR")
	faultPoint := run.FaultPoint(os.Getenv("REVERTLY_TEST_FAULT_POINT"))
	runID := os.Getenv("REVERTLY_TEST_RUN_ID")
	wsDir := os.Getenv("REVERTLY_TEST_WS_DIR")
	subMode := os.Getenv("REVERTLY_TEST_SUBMODE")

	ctx = run.WithFaultInjector(ctx, func(_ context.Context, pt run.FaultPoint, _ string) {
		if pt == faultPoint {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			select {} // Wait for kernel termination so execution never advances past the crash point.
		}
	})

	st, err := store.OpenSQLite(filepath.Join(stateDir, "ledger.db"))
	if err != nil {
		t.Fatalf("helper OpenSQLite: %v", err)
	}
	priv, err := ledger.LoadOrCreateKeyPair(filepath.Join(stateDir, "keys", "ed25519.key"))
	if err != nil {
		t.Fatalf("helper LoadOrCreateKeyPair: %v", err)
	}
	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("helper ledger.New: %v", err)
	}

	forge := executor.NewFakeForgeProvider(st)
	msg := executor.NewLogMessagingProvider()
	runner := executor.NewDefaultRunner(forge, msg, nil)
	ob, err := outbox.New(st, lg, runner)
	if err != nil {
		t.Fatalf("helper outbox.New: %v", err)
	}
	comp, err := compensation.New(st, lg, runner)
	if err != nil {
		t.Fatalf("helper compensation.New: %v", err)
	}
	fakeExec := run.NewFakeExecutor()
	mgr, err := run.NewManager(st, lg, fakeExec, ob, comp)
	if err != nil {
		t.Fatalf("helper run.NewManager: %v", err)
	}

	switch faultPoint {
	case run.FaultAfterIntent:
		if _, err := mgr.Begin(ctx, run.BeginOptions{ID: runID, WorkspacePath: wsDir}); err != nil {
			t.Fatalf("helper Begin: %v", err)
		}
		_ = st.Close()
		cmd := newRootCmd(buildInfo{version: "helper"})
		cmd.SetArgs([]string{"daemon", "--state-dir", stateDir})
		_ = cmd.ExecuteContext(ctx)

	case run.FaultAfterExec:
		if _, err := mgr.Begin(ctx, run.BeginOptions{ID: runID, WorkspacePath: wsDir}); err != nil {
			t.Fatalf("helper Begin: %v", err)
		}
		if _, err := mgr.StartExecuting(ctx, runID, "running command"); err != nil {
			t.Fatalf("helper StartExecuting: %v", err)
		}
		if _, err := mgr.Exec(ctx, runID, run.Command{Argv: []string{"echo", "ok"}}, run.Limits{}); err != nil {
			t.Fatalf("helper Exec: %v", err)
		}

	case run.FaultMidCommit:
		if _, err := mgr.Begin(ctx, run.BeginOptions{ID: runID, WorkspacePath: wsDir}); err != nil {
			t.Fatalf("helper Begin: %v", err)
		}
		if _, err := mgr.StartExecuting(ctx, runID, "staging effects"); err != nil {
			t.Fatalf("helper StartExecuting: %v", err)
		}
		actionName := "open_pr"
		params := map[string]any{"repo": "acme/revertly", "title": "Fix bug", "branch": "revertly/" + runID}
		if subMode == "send_message" {
			actionName = "send_message"
			params = map[string]any{"recipient": "#ops", "text": "hello"}
		}
		if err := ob.Stage(ctx, run.OutboxItem{
			ID:             "ob-sub-1",
			RunID:          runID,
			ActionName:     actionName,
			Params:         params,
			IdempotencyKey: "key-" + runID,
		}); err != nil {
			t.Fatalf("helper Stage: %v", err)
		}
		if _, err := mgr.AwaitApproval(ctx, runID, "ready to commit"); err != nil {
			t.Fatalf("helper AwaitApproval: %v", err)
		}
		_, _, _ = mgr.Commit(ctx, runID, run.CommitApproval{
			ApprovalDigest: "sha256:approved-sub",
			ApprovedBy:     "reviewer",
		})

	case run.FaultMidRollback:
		snapDir := filepath.Join(stateDir, "runs", runID, "snapshots", "snap-1")
		snap, sErr := recovery.Snapshot(ctx, run.Workspace{RunID: runID, Path: wsDir}, snapDir, recovery.StateOptions{})
		if sErr != nil {
			t.Fatalf("helper Snapshot: %v", sErr)
		}
		if err := st.SaveRun(ctx, store.RunRecord{
			ID:              runID,
			State:           string(run.StateAwaitingApproval),
			SnapshotID:      snap.ID,
			WorkspacePath:   wsDir,
			PreRunStateHash: snap.PreRunHash,
		}); err != nil {
			t.Fatalf("helper SaveRun: %v", err)
		}
		if err := ob.Stage(ctx, run.OutboxItem{
			ID:             "ob-rb-1",
			RunID:          runID,
			ActionName:     "open_pr",
			IdempotencyKey: "key-rb-" + runID,
		}); err != nil {
			t.Fatalf("helper Stage: %v", err)
		}
		// #nosec G703 -- test helper writes dirty workspace file inside temp directory
		_ = os.WriteFile(filepath.Join(wsDir, "app.txt"), []byte("dirty edit\n"), 0o600)
		_, _ = recovery.Rollback(ctx, recovery.RollbackDeps{
			Store:       st,
			Ledger:      lg,
			Outbox:      ob,
			Compensator: comp,
			SnapshotDir: snapDir,
		}, runID, "user aborted")
	}
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
