package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/your-org/revertly/internal/executor/docker"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/store"
)

func execCLI(t *testing.T, args ...string) (string, string, error) {
	t.Helper()

	cmd := newRootCmd(buildInfo{version: "0.2.0-test", commit: "abc", date: "now"})
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return stdout.String(), stderr.String(), err
}

func seedAwaitingApprovalRun(t *testing.T, stateDir, id string) {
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
	execImpl, err := docker.New(docker.Config{StateDir: stateDir})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}
	mgr, err := run.NewManager(st, lg, execImpl, run.NewMemoryOutbox(), run.NewMemoryCompensator())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if _, err := mgr.Begin(ctx, run.BeginOptions{ID: id, WorkspacePath: t.TempDir()}); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, err := mgr.StartExecuting(ctx, id, "test exec"); err != nil {
		t.Fatalf("StartExecuting: %v", err)
	}
	if _, err := mgr.AwaitApproval(ctx, id, "test awaiting approval"); err != nil {
		t.Fatalf("AwaitApproval: %v", err)
	}
}

func TestRunCLIBeginStatusAndRollback(t *testing.T) {
	t.Parallel()

	stateDir := filepath.Join(t.TempDir(), "state")
	repoDir := t.TempDir()

	out, _, err := execCLI(t, "run", "begin", "--state-dir", stateDir, "--repo-dir", repoDir, "--id", "cli-run-1", "--json")
	if err != nil {
		t.Fatalf("run begin failed: %v", err)
	}
	var begun run.Run
	if err := json.Unmarshal([]byte(out), &begun); err != nil {
		t.Fatalf("decode begun json: %v (output=%s)", err, out)
	}
	if begun.ID != "cli-run-1" || begun.State != run.StateBegun {
		t.Fatalf("unexpected begun run: %+v", begun)
	}

	statusOut, _, err := execCLI(t, "run", "status", "--state-dir", stateDir, "--id", "cli-run-1", "--json")
	if err != nil {
		t.Fatalf("run status failed: %v", err)
	}
	var got run.Run
	if err := json.Unmarshal([]byte(statusOut), &got); err != nil {
		t.Fatalf("decode status json: %v", err)
	}
	if got.ID != "cli-run-1" || got.State != run.StateBegun || got.PreRunStateHash == "" {
		t.Fatalf("unexpected status run: %+v", got)
	}

	rbOut, _, err := execCLI(t, "run", "rollback", "--state-dir", stateDir, "--id", "cli-run-1", "--reason", "manual abort", "--json")
	if err != nil {
		t.Fatalf("run rollback failed: %v", err)
	}
	var rolled run.Run
	if err := json.Unmarshal([]byte(rbOut), &rolled); err != nil {
		t.Fatalf("decode rollback json: %v", err)
	}
	if rolled.State != run.StateRolledBack {
		t.Fatalf("expected rolled_back, got %s", rolled.State)
	}
	if rolled.PostRollbackStateHash != rolled.PreRunStateHash {
		t.Fatalf("hash mismatch: post=%s pre=%s", rolled.PostRollbackStateHash, rolled.PreRunStateHash)
	}

	// Verify ledger integrity via revertly verify CLI.
	if _, _, err := execCLI(t, "verify", "--state-dir", stateDir); err != nil {
		t.Fatalf("revertly verify after CLI run lifecycle failed: %v", err)
	}
}

func TestRunCLICommitApprovalAndDevModeGating(t *testing.T) {
	t.Parallel()

	t.Run("requires approval without local-approve", func(t *testing.T) {
		t.Parallel()
		stateDir := filepath.Join(t.TempDir(), "state")
		seedAwaitingApprovalRun(t, stateDir, "run-no-approve")

		_, _, err := execCLI(t, "run", "commit", "--state-dir", stateDir, "--id", "run-no-approve")
		if err == nil {
			t.Fatal("expected commit without --local-approve to fail closed")
		}
		if !strings.Contains(err.Error(), "approval") {
			t.Fatalf("expected error explaining missing approval, got: %v", err)
		}
	})

	t.Run("rejects local-approve when config missing", func(t *testing.T) {
		t.Parallel()
		stateDir := filepath.Join(t.TempDir(), "state")
		seedAwaitingApprovalRun(t, stateDir, "run-missing-cfg")

		_, _, err := execCLI(t, "run", "commit", "--state-dir", stateDir, "--id", "run-missing-cfg", "--local-approve")
		if err == nil {
			t.Fatal("expected commit --local-approve to fail when config.yaml is missing")
		}
		if !strings.Contains(err.Error(), "dev_mode") {
			t.Fatalf("expected dev_mode error, got: %v", err)
		}
	})

	t.Run("rejects local-approve when dev_mode false", func(t *testing.T) {
		t.Parallel()
		stateDir := filepath.Join(t.TempDir(), "state")
		seedAwaitingApprovalRun(t, stateDir, "run-dev-false")
		if err := os.WriteFile(filepath.Join(stateDir, "config.yaml"), []byte("dev_mode: false\n"), 0o600); err != nil {
			t.Fatalf("write config.yaml: %v", err)
		}

		_, _, err := execCLI(t, "run", "commit", "--state-dir", stateDir, "--id", "run-dev-false", "--local-approve")
		if err == nil {
			t.Fatal("expected commit --local-approve to fail when dev_mode: false")
		}
		if !strings.Contains(err.Error(), "dev_mode") {
			t.Fatalf("expected dev_mode error, got: %v", err)
		}
	})

	t.Run("allows local-approve with loud warning when dev_mode true", func(t *testing.T) {
		t.Parallel()
		stateDir := filepath.Join(t.TempDir(), "state")
		seedAwaitingApprovalRun(t, stateDir, "run-dev-true")
		if err := os.WriteFile(filepath.Join(stateDir, "config.yaml"), []byte("dev_mode: true\n"), 0o600); err != nil {
			t.Fatalf("write config.yaml: %v", err)
		}

		out, stderr, err := execCLI(t, "run", "commit", "--state-dir", stateDir, "--id", "run-dev-true", "--local-approve", "--json")
		if err != nil {
			t.Fatalf("expected commit --local-approve to succeed when dev_mode: true, got %v (stderr=%s)", err, stderr)
		}
		if !strings.Contains(stderr, "WARNING") || !strings.Contains(stderr, "--local-approve") {
			t.Fatalf("expected loud warning on stderr mentioning WARNING and --local-approve, got: %q", stderr)
		}

		var committed run.Run
		if err := json.Unmarshal([]byte(out), &committed); err != nil {
			t.Fatalf("decode committed json: %v", err)
		}
		if committed.State != run.StateCommitted {
			t.Fatalf("expected state committed, got %s", committed.State)
		}
	})

	t.Run("rejects commit from non-awaiting state even in dev_mode", func(t *testing.T) {
		t.Parallel()
		stateDir := filepath.Join(t.TempDir(), "state")
		if _, _, err := execCLI(t, "run", "begin", "--state-dir", stateDir, "--repo-dir", t.TempDir(), "--id", "run-begun-only"); err != nil {
			t.Fatalf("begin: %v", err)
		}
		if err := os.WriteFile(filepath.Join(stateDir, "config.yaml"), []byte("dev_mode: true\n"), 0o600); err != nil {
			t.Fatalf("write config.yaml: %v", err)
		}

		_, _, err := execCLI(t, "run", "commit", "--state-dir", stateDir, "--id", "run-begun-only", "--local-approve")
		if err == nil {
			t.Fatal("expected illegal begun -> committed transition to fail even with --local-approve")
		}
		if !strings.Contains(err.Error(), "illegal") {
			t.Fatalf("expected illegal transition error, got: %v", err)
		}
	})
}

func TestRunCLIRollbackVerifiedOutputAndCorruptedMismatch(t *testing.T) {
	t.Parallel()

	t.Run("verified prints state hash match with positional id", func(t *testing.T) {
		t.Parallel()

		stateDir := filepath.Join(t.TempDir(), "state")
		repoDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("clean content\n"), 0o600); err != nil {
			t.Fatalf("write hello.txt: %v", err)
		}

		beginOut, _, err := execCLI(t, "run", "begin", "--state-dir", stateDir, "--repo-dir", repoDir, "--id", "cli-rb-ok", "--json")
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		var begun run.Run
		if err := json.Unmarshal([]byte(beginOut), &begun); err != nil {
			t.Fatalf("decode begun: %v", err)
		}

		// Mutate workspace copy directly.
		if err := os.WriteFile(filepath.Join(begun.WorkspacePath, "hello.txt"), []byte("dirty\n"), 0o600); err != nil {
			t.Fatalf("mutate: %v", err)
		}
		if err := os.WriteFile(filepath.Join(begun.WorkspacePath, "extra.txt"), []byte("noise\n"), 0o600); err != nil {
			t.Fatalf("write extra: %v", err)
		}

		rbOut, rbErrOut, err := execCLI(t, "run", "rollback", "--state-dir", stateDir, "cli-rb-ok")
		if err != nil {
			t.Fatalf("rollback positional failed: %v (stderr=%s)", err, rbErrOut)
		}
		wantPrefix := "verified: state hash matches " + begun.PreRunStateHash
		if !strings.Contains(rbOut, wantPrefix) {
			t.Fatalf("expected stdout %q, got %q", wantPrefix, rbOut)
		}
	})

	t.Run("corrupted backup marks rolled_back_unverified prints mismatches and exits non-zero", func(t *testing.T) {
		t.Parallel()

		stateDir := filepath.Join(t.TempDir(), "state")
		repoDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("clean content\n"), 0o600); err != nil {
			t.Fatalf("write hello.txt: %v", err)
		}

		beginOut, _, err := execCLI(t, "run", "begin", "--state-dir", stateDir, "--repo-dir", repoDir, "--id", "cli-rb-bad", "--json")
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		var begun run.Run
		if err := json.Unmarshal([]byte(beginOut), &begun); err != nil {
			t.Fatalf("decode begun: %v", err)
		}

		// Corrupt the backup file inside the host snapshot dir.
		backupFile := filepath.Join(stateDir, "runs", "cli-rb-bad", "snapshots", begun.SnapshotID, "backup", "hello.txt")
		if err := os.WriteFile(backupFile, []byte("corrupted backup bytes\n"), 0o600); err != nil {
			t.Fatalf("corrupt backup file %s: %v", backupFile, err)
		}

		_, rbStderr, rbErr := execCLI(t, "run", "rollback", "--state-dir", stateDir, "cli-rb-bad")
		if rbErr == nil {
			t.Fatal("expected rollback with corrupted backup to exit non-zero")
		}
		if !strings.Contains(rbStderr, "hello.txt") {
			t.Fatalf("expected mismatch list mentioning hello.txt on stderr, got %q", rbStderr)
		}

		statusOut, _, stErr := execCLI(t, "run", "status", "--state-dir", stateDir, "--id", "cli-rb-bad", "--json")
		if stErr != nil {
			t.Fatalf("status after unverified rollback: %v", stErr)
		}
		var got run.Run
		if err := json.Unmarshal([]byte(statusOut), &got); err != nil {
			t.Fatalf("decode status: %v", err)
		}
		if got.State != run.StateRolledBackUnverified {
			t.Fatalf("expected persisted rolled_back_unverified state, got %s", got.State)
		}

		logOut, _, logErr := execCLI(t, "log", "--state-dir", stateDir, "--json")
		if logErr != nil {
			t.Fatalf("log: %v", logErr)
		}
		if !strings.Contains(logOut, "hello.txt") || !strings.Contains(logOut, "rolled_back_unverified") {
			t.Fatalf("expected ledger log to contain path diff hello.txt and rolled_back_unverified, got %s", logOut)
		}
		if _, _, verErr := execCLI(t, "verify", "--state-dir", stateDir); verErr != nil {
			t.Fatalf("ledger verify failed: %v", verErr)
		}
	})
}

func TestRunCLIStageAwaitApprovalAndPRsList(t *testing.T) {
	t.Parallel()

	stateDir := filepath.Join(t.TempDir(), "state")
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "main.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatalf("write main.txt: %v", err)
	}

	if _, _, err := execCLI(t, "run", "begin", "--state-dir", stateDir, "--repo-dir", repoDir, "--id", "cli-stage-1"); err != nil {
		t.Fatalf("run begin: %v", err)
	}

	contractsDir := filepath.Join("..", "..", "contracts")
	if _, _, err := execCLI(t, "run", "stage",
		"--state-dir", stateDir,
		"--contracts", contractsDir,
		"--id", "cli-stage-1",
		"--tool", "open_pr",
		"--idempotency-key", "cli-pr-1",
		"--params-json", `{"repo":"acme/revertly","title":"CLI staged PR","branch":"revertly/run-cli-stage-1"}`,
		"--await-approval",
	); err != nil {
		t.Fatalf("run stage: %v", err)
	}

	// Before commit: 0 PRs exist in FakeForge.
	prsBeforeOut, _, err := execCLI(t, "run", "prs", "--state-dir", stateDir, "--id", "cli-stage-1", "--json")
	if err != nil {
		t.Fatalf("run prs before commit: %v", err)
	}
	var prsBefore []store.PullRequestRecord
	if err := json.Unmarshal([]byte(prsBeforeOut), &prsBefore); err != nil {
		t.Fatalf("decode prs before: %v", err)
	}
	if len(prsBefore) != 0 {
		t.Fatalf("expected 0 PRs before commit, got %+v", prsBefore)
	}

	if err := os.WriteFile(filepath.Join(stateDir, "config.yaml"), []byte("dev_mode: true\n"), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}
	if _, _, err := execCLI(t, "run", "commit", "--state-dir", stateDir, "--id", "cli-stage-1", "--local-approve"); err != nil {
		t.Fatalf("run commit: %v", err)
	}

	prsAfterOut, _, err := execCLI(t, "run", "prs", "--state-dir", stateDir, "--id", "cli-stage-1", "--json")
	if err != nil {
		t.Fatalf("run prs after commit: %v", err)
	}
	var prsAfter []store.PullRequestRecord
	if err := json.Unmarshal([]byte(prsAfterOut), &prsAfter); err != nil {
		t.Fatalf("decode prs after: %v", err)
	}
	if len(prsAfter) != 1 || prsAfter[0].Title != "CLI staged PR" {
		t.Fatalf("expected 1 PR in FakeForge after commit, got %+v", prsAfter)
	}
}
