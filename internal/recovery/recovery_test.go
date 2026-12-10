package recovery_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/quick"
	"time"

	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/recovery"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/store"
)

func initTestGitRepo(t *testing.T, ctx context.Context, withIgnored bool) (repoDir, branch, headSHA string) {
	t.Helper()

	repoDir = filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGit := func(args ...string) string {
		t.Helper()
		// #nosec G204 -- test helper runs git with fixed args on temp repo
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repoDir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init", "-b", "revertly/run-test")
	runGit("config", "user.name", "Revertly Test")
	runGit("config", "user.email", "test@revertly.local")

	writeFile(t, repoDir, "README.md", []byte("initial readme\n"), 0o600)
	writeFile(t, repoDir, "script.sh", []byte("#!/bin/sh\necho hi\n"), 0o750)
	writeFile(t, repoDir, "to_delete.txt", []byte("delete target\n"), 0o600)
	writeFile(t, repoDir, "to_rename.txt", []byte("rename target\n"), 0o600)
	writeFile(t, repoDir, "data.bin", []byte{0x00, 0x01, 0xff, 0xfe, 0x7f, 0x80}, 0o600)
	if err := os.MkdirAll(filepath.Join(repoDir, "empty_dir"), 0o750); err != nil {
		t.Fatalf("mkdir empty_dir: %v", err)
	}
	if err := os.Symlink("README.md", filepath.Join(repoDir, "link.md")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if withIgnored {
		writeFile(t, repoDir, ".gitignore", []byte("ignored_dir/\n"), 0o600)
	}

	runGit("add", "-A")
	runGit("commit", "-m", "seed")

	if withIgnored {
		// Pre-existing ignored artifacts MUST still be captured by StateHash and recovered.
		writeFile(t, repoDir, "ignored_dir/secret.bin", []byte{0xde, 0xad, 0xbe, 0xef, 0x00}, 0o600)
		if err := os.MkdirAll(filepath.Join(repoDir, "ignored_dir", "empty_ignored"), 0o750); err != nil {
			t.Fatalf("mkdir empty_ignored: %v", err)
		}
	}

	return repoDir, "revertly/run-test", runGit("rev-parse", "HEAD")
}

func writeFile(t *testing.T, root, rel string, data []byte, perm os.FileMode) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("mkdir parent %s: %v", rel, err)
	}
	if err := os.WriteFile(full, data, perm); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

func TestStateHashSensitivityAndRepoExcludes(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	repoDir, branch, headSHA := initTestGitRepo(t, ctx, true)
	opts := recovery.StateOptions{RunBranch: branch}

	baseHash, err := recovery.StateHash(ctx, repoDir, opts)
	if err != nil {
		t.Fatalf("StateHash baseline: %v", err)
	}
	if !strings.HasPrefix(baseHash, "sha256:") || len(baseHash) != 7+64 {
		t.Fatalf("unexpected hash format %q", baseHash)
	}

	checkChanged := func(name string, mutate func(), restore func()) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			mutate()
			mutHash, mErr := recovery.StateHash(ctx, repoDir, opts)
			if mErr != nil {
				t.Fatalf("StateHash mutated: %v", mErr)
			}
			if mutHash == baseHash {
				t.Fatalf("mutation %q did not change StateHash", name)
			}
			restore()
			restHash, rErr := recovery.StateHash(ctx, repoDir, opts)
			if rErr != nil {
				t.Fatalf("StateHash restored: %v", rErr)
			}
			if restHash != baseHash {
				t.Fatalf("restored hash %s != base %s after %q", restHash, baseHash, name)
			}
		})
	}

	// Note: subtests share repoDir so execute sequentially (no t.Parallel in checkChanged).
	checkChanged("edit file",
		func() { writeFile(t, repoDir, "README.md", []byte("edited\n"), 0o600) },
		func() { writeFile(t, repoDir, "README.md", []byte("initial readme\n"), 0o600) },
	)
	checkChanged("delete file",
		func() { _ = os.Remove(filepath.Join(repoDir, "to_delete.txt")) },
		func() { writeFile(t, repoDir, "to_delete.txt", []byte("delete target\n"), 0o600) },
	)
	checkChanged("new file",
		func() { writeFile(t, repoDir, "brand_new.txt", []byte("hi"), 0o600) },
		func() { _ = os.Remove(filepath.Join(repoDir, "brand_new.txt")) },
	)
	checkChanged("mode change",
		func() { _ = os.Chmod(filepath.Join(repoDir, "README.md"), 0o755) }, // #nosec G302 -- intentional executable mode test mutation
		func() { _ = os.Chmod(filepath.Join(repoDir, "README.md"), 0o600) },
	)
	checkChanged("symlink target change",
		func() {
			_ = os.Remove(filepath.Join(repoDir, "link.md"))
			_ = os.Symlink("other.md", filepath.Join(repoDir, "link.md"))
		},
		func() {
			_ = os.Remove(filepath.Join(repoDir, "link.md"))
			_ = os.Symlink("README.md", filepath.Join(repoDir, "link.md"))
		},
	)
	checkChanged("empty dir removal",
		func() { _ = os.Remove(filepath.Join(repoDir, "empty_dir")) },
		func() { _ = os.Mkdir(filepath.Join(repoDir, "empty_dir"), 0o750) },
	)
	checkChanged("rename file",
		func() { _ = os.Rename(filepath.Join(repoDir, "to_rename.txt"), filepath.Join(repoDir, "renamed.txt")) },
		func() { _ = os.Rename(filepath.Join(repoDir, "renamed.txt"), filepath.Join(repoDir, "to_rename.txt")) },
	)
	checkChanged("binary change",
		func() { writeFile(t, repoDir, "data.bin", []byte{0x00, 0x01, 0xff, 0x00, 0x7f, 0x80}, 0o600) },
		func() { writeFile(t, repoDir, "data.bin", []byte{0x00, 0x01, 0xff, 0xfe, 0x7f, 0x80}, 0o600) },
	)
	checkChanged("ignored file mutation included",
		func() { writeFile(t, repoDir, "ignored_dir/secret.bin", []byte{0x11, 0x22}, 0o600) },
		func() { writeFile(t, repoDir, "ignored_dir/secret.bin", []byte{0xde, 0xad, 0xbe, 0xef, 0x00}, 0o600) },
	)
	checkChanged("git branch ref and HEAD commit change",
		func() {
			writeFile(t, repoDir, "commit_only.txt", []byte("x"), 0o600)
			// #nosec G204 -- git test commit
			_ = exec.CommandContext(ctx, "git", "-C", repoDir, "add", "commit_only.txt").Run()
			// #nosec G204 -- git test commit
			_ = exec.CommandContext(ctx, "git", "-C", repoDir, "commit", "-m", "extra").Run()
		},
		func() {
			// #nosec G204 -- git test reset
			_ = exec.CommandContext(ctx, "git", "-C", repoDir, "reset", "--hard", headSHA).Run()
		},
	)

	// Explicit per-repo exclude list (.revertly/recovery.yaml): ignored path on exclude list does NOT alter hash.
	t.Run("explicit per-repo exclude list skips excluded paths", func(t *testing.T) {
		writeFile(t, repoDir, ".revertly/recovery.yaml", []byte("excludes:\n  - cache/\n  - '*.tmp'\n"), 0o600)
		h1, err := recovery.StateHash(ctx, repoDir, opts)
		if err != nil {
			t.Fatalf("StateHash with recovery.yaml: %v", err)
		}
		writeFile(t, repoDir, "cache/item.bin", []byte("ignored-cache"), 0o600)
		writeFile(t, repoDir, "scratch.tmp", []byte("temp"), 0o600)
		h2, err := recovery.StateHash(ctx, repoDir, opts)
		if err != nil {
			t.Fatalf("StateHash after excluded writes: %v", err)
		}
		if h1 != h2 {
			t.Fatalf("expected excluded paths not to change StateHash: %s != %s", h1, h2)
		}
	})
}

func TestSnapshotAndRollbackRestoresAllTypesGitAndNonGit(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)

	for _, useGit := range []bool{true, false} {
		modeName := "nongit"
		if useGit {
			modeName = "git"
		}
		t.Run(modeName, func(t *testing.T) {
			t.Parallel()

			var wsDir, branch string
			if useGit {
				wsDir, branch, _ = initTestGitRepo(t, ctx, true)
			} else {
				wsDir = filepath.Join(t.TempDir(), "plain")
				writeFile(t, wsDir, "README.md", []byte("initial readme\n"), 0o600)
				writeFile(t, wsDir, "script.sh", []byte("#!/bin/sh\necho hi\n"), 0o750)
				writeFile(t, wsDir, "to_delete.txt", []byte("delete target\n"), 0o600)
				writeFile(t, wsDir, "to_rename.txt", []byte("rename target\n"), 0o600)
				writeFile(t, wsDir, "data.bin", []byte{0x00, 0x01, 0xff, 0xfe}, 0o600)
				writeFile(t, wsDir, "ignored_dir/secret.bin", []byte{0xde, 0xad, 0xbe, 0xef}, 0o600)
				if err := os.MkdirAll(filepath.Join(wsDir, "empty_dir"), 0o750); err != nil {
					t.Fatalf("mkdir empty_dir: %v", err)
				}
				if err := os.Symlink("README.md", filepath.Join(wsDir, "link.md")); err != nil {
					t.Fatalf("symlink: %v", err)
				}
			}

			stateDir := t.TempDir()
			snapDir := filepath.Join(stateDir, "runs", "r1", "snapshot")
			ws := run.Workspace{RunID: "r1", Path: wsDir}
			opts := recovery.StateOptions{RunBranch: branch}

			snap, err := recovery.Snapshot(ctx, ws, snapDir, opts)
			if err != nil {
				t.Fatalf("Snapshot: %v", err)
			}

			// Mutate everything: edit, delete, add, chmod, symlink, empty dir, rename, binary, ignored dir, git commit.
			writeFile(t, wsDir, "README.md", []byte("corrupted\n"), 0o600)
			_ = os.Remove(filepath.Join(wsDir, "to_delete.txt"))
			writeFile(t, wsDir, "extra/new.txt", []byte("new"), 0o600)
			_ = os.Chmod(filepath.Join(wsDir, "script.sh"), 0o644) // #nosec G302 -- intentional mode test mutation
			_ = os.Remove(filepath.Join(wsDir, "link.md"))
			_ = os.Symlink("broken", filepath.Join(wsDir, "link.md"))
			_ = os.Remove(filepath.Join(wsDir, "empty_dir"))
			_ = os.MkdirAll(filepath.Join(wsDir, "new_empty"), 0o500) // read-only dirty dir
			_ = os.Rename(filepath.Join(wsDir, "to_rename.txt"), filepath.Join(wsDir, "moved.txt"))
			writeFile(t, wsDir, "data.bin", []byte{0x99, 0x00}, 0o600)
			writeFile(t, wsDir, "ignored_dir/secret.bin", []byte{0x01}, 0o600)
			writeFile(t, wsDir, "ignored_dir/added.bin", []byte{0x02}, 0o600)

			if useGit {
				// #nosec G204 -- simulate agent commit inside run branch
				_ = exec.CommandContext(ctx, "git", "-C", wsDir, "add", "README.md").Run()
				// #nosec G204 -- simulate agent commit inside run branch
				_ = exec.CommandContext(ctx, "git", "-C", wsDir, "commit", "-m", "agent commit").Run()
			}

			st, lg, outbox, comp := setupPersistence(t, stateDir)
			defer func() { _ = st.Close() }()

			if err := st.SaveRun(ctx, store.RunRecord{
				ID:              "r1",
				State:           string(run.StateExecuting),
				SnapshotID:      snap.ID,
				WorkspacePath:   wsDir,
				PreRunStateHash: snap.PreRunHash,
			}); err != nil {
				t.Fatalf("SaveRun: %v", err)
			}
			_ = outbox.Stage(ctx, run.OutboxItem{ID: "ob1", RunID: "r1", ActionName: "open_pr", Status: "staged"})
			_ = comp.Record(ctx, run.CompensationStep{ID: "c1", RunID: "r1", ActionName: "undo_1"})
			_ = comp.Record(ctx, run.CompensationStep{ID: "c2", RunID: "r1", ActionName: "undo_2"})

			report, err := recovery.Rollback(ctx, recovery.RollbackDeps{
				Store:       st,
				Ledger:      lg,
				Outbox:      outbox,
				Compensator: comp,
				SnapshotDir: snapDir,
			}, "r1", "rollback test")
			if err != nil {
				t.Fatalf("Rollback failed: %v", err)
			}
			if !report.Verified || report.PostRollbackHash != report.PreRunHash {
				t.Fatalf("expected verified hash equality, got %+v", report)
			}
			if report.Run.State != run.StateRolledBack {
				t.Fatalf("expected state rolled_back, got %s", report.Run.State)
			}
			if !slices.Equal(comp.ExecutedOrder("r1"), []string{"c2", "c1"}) {
				t.Fatalf("expected LIFO compensation order [c2 c1], got %v", comp.ExecutedOrder("r1"))
			}
			items, _ := outbox.List(ctx, "r1")
			if len(items) != 0 {
				t.Fatalf("expected outbox dropped, got %d items", len(items))
			}
			if badSeq, verErr := lg.Verify(ctx); verErr != nil {
				t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
			}
		})
	}
}

func TestRollbackNegativeCorruptedBackupDetectedAndLogged(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	wsDir := filepath.Join(t.TempDir(), "ws")
	writeFile(t, wsDir, "important.txt", []byte("original clean content\n"), 0o600)
	writeFile(t, wsDir, "untouched.txt", []byte("stay clean\n"), 0o600)

	stateDir := t.TempDir()
	snapDir := filepath.Join(stateDir, "runs", "corrupt-1", "snapshot")
	ws := run.Workspace{RunID: "corrupt-1", Path: wsDir}

	snap, err := recovery.Snapshot(ctx, ws, snapDir, recovery.StateOptions{})
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}

	// Mutate workspace AND corrupt backup file on disk!
	writeFile(t, wsDir, "important.txt", []byte("dirty workspace\n"), 0o600)
	writeFile(t, snap.BackupDir, "important.txt", []byte("CORRUPTED BACKUP BYTES\n"), 0o600)

	st, lg, outbox, comp := setupPersistence(t, stateDir)
	defer func() { _ = st.Close() }()

	if err := st.SaveRun(ctx, store.RunRecord{
		ID:              "corrupt-1",
		State:           string(run.StateExecuting),
		SnapshotID:      snap.ID,
		WorkspacePath:   wsDir,
		PreRunStateHash: snap.PreRunHash,
	}); err != nil {
		t.Fatalf("SaveRun: %v", err)
	}

	report, rbErr := recovery.Rollback(ctx, recovery.RollbackDeps{
		Store:       st,
		Ledger:      lg,
		Outbox:      outbox,
		Compensator: comp,
		SnapshotDir: snapDir,
	}, "corrupt-1", "corrupted backup test")
	if rbErr == nil {
		t.Fatal("expected Rollback with corrupted backup to return error")
	}
	if !errors.Is(rbErr, run.ErrStateHashMismatch) {
		t.Fatalf("expected ErrStateHashMismatch, got %v", rbErr)
	}
	if report.Verified {
		t.Fatal("Verified must be false when backup is corrupted")
	}
	if report.Run.State != run.StateRolledBackUnverified {
		t.Fatalf("expected state rolled_back_unverified, got %s", report.Run.State)
	}
	if len(report.Diffs) == 0 || report.Diffs[0].Path != "important.txt" {
		t.Fatalf("expected path diff for important.txt, got %+v", report.Diffs)
	}

	// Confirm persisted state and ledger entry containing path diff.
	rec, ok, err := st.GetRun(ctx, "corrupt-1")
	if err != nil || !ok || rec.State != string(run.StateRolledBackUnverified) {
		t.Fatalf("expected persisted rolled_back_unverified run, got rec=%+v ok=%v err=%v", rec, ok, err)
	}

	entries, err := lg.List(ctx)
	if err != nil {
		t.Fatalf("lg.List: %v", err)
	}
	last := entries[len(entries)-1]
	if last.Decision != string(run.StateRolledBackUnverified) || !strings.Contains(last.PayloadRedacted, "important.txt") {
		t.Fatalf("expected ledger row recording rolled_back_unverified and path diff 'important.txt', got %+v", last)
	}
	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
	}
}

func TestRollbackProperty500Iterations(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 500-iteration property test in -short mode")
	}
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	t.Cleanup(cancel)

	var iter int
	prop := func(seed int64) bool {
		iter++
		rng := rand.New(rand.NewSource(seed)) // #nosec G404 -- deterministic PRNG seeded by testing/quick for property tests
		useGit := iter%10 == 1                // exercise 50 git worktree/repo iterations + 450 fast dir iterations across 500 runs

		var wsDir, branch string
		if useGit {
			wsDir, branch, _ = initTestGitRepo(t, ctx, true)
		} else {
			wsDir = filepath.Join(t.TempDir(), "ws")
			writeFile(t, wsDir, "a.txt", []byte("alpha\n"), 0o600)
			writeFile(t, wsDir, "bin.dat", []byte{0x00, 0xff, 0x10}, 0o600)
			writeFile(t, wsDir, "ignored_dir/cache.dat", []byte{0x01, 0x02}, 0o600)
			if err := os.MkdirAll(filepath.Join(wsDir, "empty"), 0o750); err != nil {
				t.Logf("mkdir empty: %v", err)
				return false
			}
			if err := os.Symlink("a.txt", filepath.Join(wsDir, "sym")); err != nil {
				t.Logf("symlink: %v", err)
				return false
			}
		}

		snapDir := filepath.Join(t.TempDir(), "snap")
		opts := recovery.StateOptions{RunBranch: branch}
		snap, err := recovery.Snapshot(ctx, run.Workspace{RunID: fmt.Sprintf("prop-%d", iter), Path: wsDir}, snapDir, opts)
		if err != nil {
			t.Logf("iter %d Snapshot error: %v", iter, err)
			return false
		}

		// Execute random sequence of 1..50 file operations.
		opsCount := 1 + rng.Intn(50)
		applyRandomFileOps(rng, ctx, wsDir, useGit, opsCount)

		if err := recovery.RestoreSnapshot(ctx, snap); err != nil {
			t.Logf("iter %d RestoreSnapshot error: %v", iter, err)
			return false
		}

		postManifest, err := recovery.ComputeManifest(ctx, wsDir, opts)
		if err != nil {
			t.Logf("iter %d post ComputeManifest error: %v", iter, err)
			return false
		}
		if postManifest.Hash != snap.PreRunHash {
			diffs := recovery.DiffManifests(snap.PreManifest, postManifest)
			b, _ := json.Marshal(diffs)
			t.Logf("iter %d mismatch (git=%v): pre=%s post=%s diffs=%s", iter, useGit, snap.PreRunHash, postManifest.Hash, string(b))
			return false
		}
		return true
	}

	if err := quick.Check(prop, &quick.Config{MaxCount: 500}); err != nil {
		t.Fatalf("property test failed after %d iterations: %v", iter, err)
	}
}

func applyRandomFileOps(rng *rand.Rand, ctx context.Context, root string, isGit bool, count int) {
	names := []string{
		"a.txt", "b.txt", "sub/c.txt", "bin.dat", "ignored_dir/cache.dat",
		"ignored_dir/new.bin", "README.md", "script.sh", "to_delete.txt",
	}
	modes := []os.FileMode{0o400, 0o600, 0o644, 0o755}

	for step := range count {
		targetRel := names[rng.Intn(len(names))]
		full := filepath.Join(root, filepath.FromSlash(targetRel))
		switch rng.Intn(8) {
		case 0, 1: // write/edit text or binary file
			_ = os.MkdirAll(filepath.Dir(full), 0o750)
			if fi, err := os.Lstat(full); err == nil && (fi.Mode()&os.ModeSymlink != 0 || fi.IsDir()) {
				_ = os.RemoveAll(full)
			}
			_ = os.Chmod(full, 0o600)
			buf := make([]byte, rng.Intn(128))
			for i := range buf {
				buf[i] = byte(rng.Intn(256) & 0xff)
			}
			_ = os.WriteFile(full, buf, modes[rng.Intn(len(modes))])
		case 2: // delete path
			_ = os.RemoveAll(full)
		case 3: // chmod existing regular file
			if fi, err := os.Lstat(full); err == nil && fi.Mode().IsRegular() {
				_ = os.Chmod(full, modes[rng.Intn(len(modes))])
			}
		case 4: // rename path
			dstRel := fmt.Sprintf("renamed_%d.tmp", step)
			if _, err := os.Lstat(full); err == nil {
				_ = os.Rename(full, filepath.Join(root, dstRel))
			}
		case 5: // create/retarget symlink
			symPath := filepath.Join(root, fmt.Sprintf("sym_%d", step%3))
			_ = os.RemoveAll(symPath)
			_ = os.Symlink(targetRel, symPath)
		case 6: // create empty dir (sometimes read-only)
			dirPath := filepath.Join(root, fmt.Sprintf("rand_dir_%d", step%4))
			_ = os.MkdirAll(dirPath, 0o750)
			if rng.Intn(4) == 0 {
				// #nosec G302 -- intentional read-only directory permission property test
				_ = os.Chmod(dirPath, 0o500)
			}
		case 7: // git commit mutation on git repo
			if isGit {
				// #nosec G204 -- random git commit in property test
				_ = exec.CommandContext(ctx, "git", "-C", root, "add", "-A").Run()
				// #nosec G204 -- random git commit in property test
				_ = exec.CommandContext(ctx, "git", "-C", root, "commit", "-m", fmt.Sprintf("op-%d", step)).Run()
			}
		}
	}
}

func setupPersistence(t *testing.T, stateDir string) (*store.SQLiteStore, *ledger.Store, *run.MemoryOutbox, *run.MemoryCompensator) {
	t.Helper()

	st, err := store.OpenSQLite(filepath.Join(stateDir, "ledger.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	priv, err := ledger.LoadOrCreateKeyPair(filepath.Join(stateDir, "keys", "ed25519.key"))
	if err != nil {
		_ = st.Close()
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}
	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		_ = st.Close()
		t.Fatalf("ledger.New: %v", err)
	}
	return st, lg, run.NewMemoryOutbox(), run.NewMemoryCompensator()
}

var _ = bytes.Equal
