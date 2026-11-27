// Package dockerworktree implements a throwaway Spike 04 prototype for
// deterministic workspace hashing, git worktree rollback, and Docker container execution.
package dockerworktree

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
)

type treeEntry struct {
	rel  string
	mode fs.FileMode
	size int64
}

// ComputeStateHash computes a deterministic SHA-256 hash over a workspace directory,
// capturing relative paths, file modes, symlink targets, empty directories, and file contents.
// It skips the .git metadata entry so worktree pointer files do not perturb workspace state.
func ComputeStateHash(root string) (string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve root: %w", err)
	}

	var entries []treeEntry
	err = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, relErr := filepath.Rel(absRoot, p)
		if relErr != nil {
			return relErr
		}
		if rel == "." {
			return nil
		}
		if rel == ".git" {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return infoErr
		}
		entries = append(entries, treeEntry{
			rel:  filepath.ToSlash(rel),
			mode: info.Mode(),
			size: info.Size(),
		})
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("walk workspace: %w", err)
	}

	slices.SortFunc(entries, func(a, b treeEntry) int {
		return cmp.Compare(a.rel, b.rel)
	})

	rootFS, err := os.OpenRoot(absRoot)
	if err != nil {
		return "", fmt.Errorf("open workspace root: %w", err)
	}
	defer func() { _ = rootFS.Close() }()

	h := sha256.New()
	for _, entry := range entries {
		if err := hashEntry(h, absRoot, rootFS, entry); err != nil {
			return "", err
		}
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func hashEntry(h hash.Hash, absRoot string, rootFS *os.Root, entry treeEntry) error {
	permStr := strconv.FormatUint(uint64(entry.mode.Perm()), 8)
	switch {
	case entry.mode.IsDir():
		_, _ = fmt.Fprintf(h, "D\x00%s\x00%s\n", entry.rel, permStr)
	case entry.mode&fs.ModeSymlink != 0:
		target, err := os.Readlink(filepath.Join(absRoot, filepath.FromSlash(entry.rel)))
		if err != nil {
			return fmt.Errorf("readlink %s: %w", entry.rel, err)
		}
		_, _ = fmt.Fprintf(h, "L\x00%s\x00%s\x00%s\n", entry.rel, permStr, target)
	case entry.mode.IsRegular():
		_, _ = fmt.Fprintf(h, "F\x00%s\x00%s\x00%d\x00", entry.rel, permStr, entry.size)
		f, err := rootFS.Open(filepath.FromSlash(entry.rel))
		if err != nil {
			return fmt.Errorf("open %s: %w", entry.rel, err)
		}
		_, copyErr := io.Copy(h, f)
		closeErr := f.Close()
		if copyErr != nil {
			return fmt.Errorf("hash %s: %w", entry.rel, copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close %s: %w", entry.rel, closeErr)
		}
		_, _ = h.Write([]byte{'\n'})
	default:
		_, _ = fmt.Fprintf(h, "O\x00%s\x00%s\n", entry.rel, permStr)
	}
	return nil
}

// DockerAvailable reports whether the docker CLI is present and its daemon responds.
func DockerAvailable(ctx context.Context) bool {
	if _, err := exec.LookPath("docker"); err != nil {
		return false
	}
	cmd := exec.CommandContext(ctx, "docker", "info", "--format", "{{.ServerVersion}}")
	return cmd.Run() == nil
}

// RunInSandboxContainer executes a shell script inside a network-disabled container
// with CPU/memory caps and the worktree bind-mounted at /workspace.
func RunInSandboxContainer(ctx context.Context, image, worktreeDir, script string) error {
	absWT, err := filepath.Abs(worktreeDir)
	if err != nil {
		return fmt.Errorf("resolve worktree path: %w", err)
	}
	args := []string{
		"run", "--rm",
		"--network=none",
		"--cpus=1",
		"--memory=256m",
		"--pids-limit=128",
		"-v", absWT + ":/workspace",
		"-w", "/workspace",
		image,
		"sh", "-c", script,
	}
	// #nosec G204 -- executes docker CLI directly with fixed argument array
	cmd := exec.CommandContext(ctx, "docker", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker run failed: %w\n%s", err, string(out))
	}
	return nil
}

// RollbackWorktree resets tracked files to baseSHA and removes all untracked files and directories.
func RollbackWorktree(ctx context.Context, worktreeDir, baseSHA string) error {
	absWT, err := filepath.Abs(worktreeDir)
	if err != nil {
		return fmt.Errorf("resolve worktree path: %w", err)
	}
	// #nosec G204 -- invokes git with fixed arguments on the target worktree
	resetCmd := exec.CommandContext(ctx, "git", "-C", absWT, "reset", "--hard", baseSHA)
	if out, err := resetCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git reset --hard failed: %w\n%s", err, string(out))
	}
	// #nosec G204 -- invokes git clean with fixed arguments on the target worktree
	cleanCmd := exec.CommandContext(ctx, "git", "-C", absWT, "clean", "-fdx")
	if out, err := cleanCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git clean -fdx failed: %w\n%s", err, string(out))
	}
	return nil
}
