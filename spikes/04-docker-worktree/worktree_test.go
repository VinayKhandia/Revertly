package dockerworktree

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestComputeStateHash_PermissionsSymlinksEmptyDirsAnd100MBFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	// Seed tracked-like layout: regular file, read-only file, symlink, empty dir, 100MB file.
	regPath := filepath.Join(dir, "hello.txt")
	if err := os.WriteFile(regPath, []byte("hello world\n"), 0o600); err != nil {
		t.Fatalf("write hello.txt: %v", err)
	}
	execPath := filepath.Join(dir, "run.sh")
	if err := os.WriteFile(execPath, []byte("#!/bin/sh\necho ok\n"), 0o600); err != nil {
		t.Fatalf("write run.sh: %v", err)
	}
	linkPath := filepath.Join(dir, "link.txt")
	if err := os.Symlink("hello.txt", linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	emptyDir := filepath.Join(dir, "empty_dir")
	if err := os.Mkdir(emptyDir, 0o750); err != nil {
		t.Fatalf("mkdir empty_dir: %v", err)
	}
	rootFS, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("open root dir: %v", err)
	}
	f, err := rootFS.Create("blob.bin")
	if err != nil {
		_ = rootFS.Close()
		t.Fatalf("create 100MB file: %v", err)
	}
	if truncErr := f.Truncate(100 * 1024 * 1024); truncErr != nil {
		_ = f.Close()
		_ = rootFS.Close()
		t.Fatalf("truncate 100MB file: %v", truncErr)
	}
	if closeErr := f.Close(); closeErr != nil {
		_ = rootFS.Close()
		t.Fatalf("close 100MB file: %v", closeErr)
	}
	_ = rootFS.Close()

	h1, err := ComputeStateHash(dir)
	if err != nil {
		t.Fatalf("ComputeStateHash initial: %v", err)
	}
	h1Again, err := ComputeStateHash(dir)
	if err != nil {
		t.Fatalf("ComputeStateHash repeat: %v", err)
	}
	if h1 != h1Again {
		t.Fatalf("non-deterministic hash: %s != %s", h1, h1Again)
	}

	// 1. Permission change must change hash, and restoring permission must restore hash.
	if err := os.Chmod(execPath, 0o400); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	hPerm, err := ComputeStateHash(dir)
	if err != nil {
		t.Fatalf("ComputeStateHash after chmod: %v", err)
	}
	if hPerm == h1 {
		t.Fatal("expected permission change to alter state hash")
	}
	if err := os.Chmod(execPath, 0o600); err != nil {
		t.Fatalf("restore chmod: %v", err)
	}

	// 2. Symlink target change must change hash.
	if err := os.Remove(linkPath); err != nil {
		t.Fatalf("remove symlink: %v", err)
	}
	if err := os.Symlink("other.txt", linkPath); err != nil {
		t.Fatalf("re-symlink: %v", err)
	}
	hLink, err := ComputeStateHash(dir)
	if err != nil {
		t.Fatalf("ComputeStateHash after symlink change: %v", err)
	}
	if hLink == h1 {
		t.Fatal("expected symlink target change to alter state hash")
	}
	if err := os.Remove(linkPath); err != nil {
		t.Fatalf("remove temp symlink: %v", err)
	}
	if err := os.Symlink("hello.txt", linkPath); err != nil {
		t.Fatalf("restore symlink: %v", err)
	}

	// 3. Empty dir removal must change hash.
	if err := os.Remove(emptyDir); err != nil {
		t.Fatalf("remove empty dir: %v", err)
	}
	hNoDir, err := ComputeStateHash(dir)
	if err != nil {
		t.Fatalf("ComputeStateHash without empty_dir: %v", err)
	}
	if hNoDir == h1 {
		t.Fatal("expected empty directory removal to alter state hash")
	}
	if err := os.Mkdir(emptyDir, 0o750); err != nil {
		t.Fatalf("restore empty dir: %v", err)
	}

	hRestored, err := ComputeStateHash(dir)
	if err != nil {
		t.Fatalf("ComputeStateHash restored: %v", err)
	}
	if hRestored != h1 {
		t.Fatalf("restored hash %s != initial hash %s", hRestored, h1)
	}
}

func TestWorktreeLocalRollbackRestoresHash(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	repoDir, wtDir, baseSHA := initTempRepoAndWorktree(t, ctx)

	preHash, err := ComputeStateHash(wtDir)
	if err != nil {
		t.Fatalf("ComputeStateHash pre-run: %v", err)
	}

	// Mutate tracked, create untracked, delete tracked.
	if err := os.WriteFile(filepath.Join(wtDir, "tracked.txt"), []byte("mutated\n"), 0o600); err != nil {
		t.Fatalf("mutate tracked: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wtDir, "untracked.txt"), []byte("junk\n"), 0o600); err != nil {
		t.Fatalf("write untracked: %v", err)
	}
	if err := os.Remove(filepath.Join(wtDir, "delete_me.txt")); err != nil {
		t.Fatalf("delete tracked: %v", err)
	}

	midHash, err := ComputeStateHash(wtDir)
	if err != nil {
		t.Fatalf("ComputeStateHash mid-run: %v", err)
	}
	if midHash == preHash {
		t.Fatal("expected worktree mutations to alter state hash")
	}

	if err := RollbackWorktree(ctx, wtDir, baseSHA); err != nil {
		t.Fatalf("RollbackWorktree failed: %v", err)
	}

	postHash, err := ComputeStateHash(wtDir)
	if err != nil {
		t.Fatalf("ComputeStateHash post-rollback: %v", err)
	}
	if postHash != preHash {
		t.Fatalf("post-rollback hash %s != pre-run hash %s (repo=%s)", postHash, preHash, repoDir)
	}
}

func TestDockerWorktreeSnapshotAndRollback(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if !DockerAvailable(ctx) {
		t.Skip("docker daemon unavailable; skipping Docker container test")
	}

	_, wtDir, baseSHA := initTempRepoAndWorktree(t, ctx)

	preHash, err := ComputeStateHash(wtDir)
	if err != nil {
		t.Fatalf("ComputeStateHash pre-run: %v", err)
	}

	script := "echo mutated > /workspace/tracked.txt && " +
		"echo untracked > /workspace/untracked.txt && " +
		"rm -f /workspace/delete_me.txt && " +
		"echo outside > /tmp/outside_mount.txt"
	if err := RunInSandboxContainer(ctx, "alpine:3.20", wtDir, script); err != nil {
		t.Fatalf("RunInSandboxContainer failed: %v", err)
	}

	midHash, err := ComputeStateHash(wtDir)
	if err != nil {
		t.Fatalf("ComputeStateHash mid-run: %v", err)
	}
	if midHash == preHash {
		t.Fatal("expected container mutations to alter worktree state hash")
	}

	if err := RollbackWorktree(ctx, wtDir, baseSHA); err != nil {
		t.Fatalf("RollbackWorktree failed: %v", err)
	}

	postHash, err := ComputeStateHash(wtDir)
	if err != nil {
		t.Fatalf("ComputeStateHash post-rollback: %v", err)
	}
	if postHash != preHash {
		t.Fatalf("post-rollback hash %s != pre-run hash %s", postHash, preHash)
	}
}

func initTempRepoAndWorktree(t *testing.T, ctx context.Context) (repoDir, wtDir, baseSHA string) {
	t.Helper()

	base := t.TempDir()
	repoDir = filepath.Join(base, "repo")
	wtDir = filepath.Join(base, "wt")

	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGit := func(dir string, args ...string) string {
		t.Helper()
		// #nosec G204 -- test helper executes git with fixed arguments on temp dirs
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return string(out)
	}

	runGit(repoDir, "init", "-b", "main")
	runGit(repoDir, "config", "user.name", "Revertly Test")
	runGit(repoDir, "config", "user.email", "test@revertly.local")

	if err := os.WriteFile(filepath.Join(repoDir, "tracked.txt"), []byte("initial\n"), 0o600); err != nil {
		t.Fatalf("write tracked.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "delete_me.txt"), []byte("delete me\n"), 0o600); err != nil {
		t.Fatalf("write delete_me.txt: %v", err)
	}
	runGit(repoDir, "add", ".")
	runGit(repoDir, "commit", "-m", "init")

	shaOut := runGit(repoDir, "rev-parse", "HEAD")
	baseSHA = shaOut[:len(shaOut)-1]
	runGit(repoDir, "worktree", "add", "--detach", wtDir, baseSHA)
	return repoDir, wtDir, baseSHA
}
