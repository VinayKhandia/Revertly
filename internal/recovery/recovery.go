// Package recovery implements deterministic workspace state hashing, snapshot backups,
// reverse-order compensations, verified rollback, and mismatch path diffing.
package recovery

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/store"
)

// EntryKind classifies a workspace entry captured in a Manifest.
type EntryKind string

const (
	// EntryDir represents a directory (including empty directories).
	EntryDir EntryKind = "dir"
	// EntryFile represents a regular file.
	EntryFile EntryKind = "file"
	// EntrySymlink represents a symbolic link (hashed by link target string).
	EntrySymlink EntryKind = "symlink"
	// EntryOther represents any other filesystem node type.
	EntryOther EntryKind = "other"
)

// StateOptions configures workspace hashing and manifest collection.
type StateOptions struct {
	RunBranch string
	Excludes  []string
	GitBin    string
}

// EntryDigest records deterministic attributes of a single workspace entry.
type EntryDigest struct {
	Kind        EntryKind `json:"kind"`
	Mode        uint32    `json:"mode"`
	Size        int64     `json:"size,omitempty"`
	ContentHash string    `json:"content_hash,omitempty"`
	LinkTarget  string    `json:"link_target,omitempty"`
}

// Manifest captures the complete deterministic snapshot of workspace entries and git references.
type Manifest struct {
	Hash    string                 `json:"hash"`
	Entries map[string]EntryDigest `json:"entries"`
	GitRefs map[string]string      `json:"git_refs"`
}

// SnapshotRecord persists pre-run hash, git ref metadata, exclude patterns, and non-git backup location.
type SnapshotRecord struct {
	ID            string   `json:"id"`
	RunID         string   `json:"run_id"`
	WorkspacePath string   `json:"workspace_path"`
	BackupDir     string   `json:"backup_dir"`
	IsGit         bool     `json:"is_git"`
	HeadRef       string   `json:"head_ref,omitempty"`
	HeadSHA       string   `json:"head_sha,omitempty"`
	RunBranch     string   `json:"run_branch,omitempty"`
	BranchSHA     string   `json:"branch_sha,omitempty"`
	Excludes      []string `json:"excludes,omitempty"`
	DeletedPaths  []string `json:"deleted_paths,omitempty"`
	PreRunHash    string   `json:"pre_run_hash"`
	PreManifest   Manifest `json:"pre_manifest"`
	CreatedAt     string   `json:"created_at"`
}

// Ledger records recovery verification and tamper-evident path diff entries.
type Ledger interface {
	AppendEvent(ctx context.Context, kind, toolName, decision, reason, rawPayload string) (ledger.Entry, error)
}

// RollbackDeps provides persistence, outbox, compensator, and snapshot dependencies for Rollback.
type RollbackDeps struct {
	Store       store.Store
	Ledger      Ledger
	Executor    run.Executor
	Outbox      run.Outbox
	Compensator run.Compensator
	SnapshotDir string
	GitBin      string
}

// RollbackReport describes the verified or unverified result of a run rollback.
type RollbackReport struct {
	Run              run.Run
	Verified         bool
	PreRunHash       string
	PostRollbackHash string
	Diffs            []run.PathDiff
}

type repoRecoveryConfig struct {
	Excludes []string `yaml:"excludes"`
}

// LoadRepoExcludes reads explicit per-repo exclude patterns from .revertly/recovery.yaml inside workspaceDir.
// Dangerous catch-all patterns or patterns attempting to hide .revertly config files are rejected.
func LoadRepoExcludes(workspaceDir string) ([]string, error) {
	data, err := fs.ReadFile(os.DirFS(workspaceDir), filepath.Join(".revertly", "recovery.yaml"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read .revertly/recovery.yaml: %w", err)
	}
	var cfg repoRecoveryConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse .revertly/recovery.yaml: %w", err)
	}
	return sanitizeExcludes(cfg.Excludes)
}

func sanitizeExcludes(raw []string) ([]string, error) {
	var out []string
	seen := make(map[string]bool, len(raw))
	for _, pat := range raw {
		clean := strings.TrimSpace(filepath.ToSlash(pat))
		if clean == "" {
			continue
		}
		trimmed := strings.TrimSuffix(clean, "/")
		if trimmed == "" || trimmed == "." || trimmed == "*" || trimmed == "**" || strings.Contains(trimmed, "..") || strings.HasPrefix(trimmed, "/") {
			return nil, fmt.Errorf("invalid recovery exclude pattern %q", pat)
		}
		if trimmed == ".revertly" || strings.HasPrefix(trimmed, ".revertly/") {
			return nil, fmt.Errorf("cannot exclude protected .revertly path %q", pat)
		}
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	slices.Sort(out)
	return out, nil
}

func mergeExcludes(workspaceDir string, extra []string) ([]string, error) {
	repoEx, err := LoadRepoExcludes(workspaceDir)
	if err != nil {
		return nil, err
	}
	cleanExtra, err := sanitizeExcludes(extra)
	if err != nil {
		return nil, err
	}
	return sanitizeExcludes(append(repoEx, cleanExtra...))
}

// StateHash computes a deterministic SHA-256 hash over tracked, untracked, and .gitignored files,
// modes, symlink targets, empty directories, and git HEAD + run branch references.
func StateHash(ctx context.Context, workspaceDir string, opts StateOptions) (string, error) {
	m, err := ComputeManifest(ctx, workspaceDir, opts)
	if err != nil {
		return "", err
	}
	return m.Hash, nil
}

// ComputeManifest captures per-path digests and git ref states along with the overall canonical SHA-256 hash.
func ComputeManifest(ctx context.Context, workspaceDir string, opts StateOptions) (Manifest, error) {
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	absRoot, err := filepath.Abs(workspaceDir)
	if err != nil {
		return Manifest{}, fmt.Errorf("resolve workspace path: %w", err)
	}
	excludes, err := mergeExcludes(absRoot, opts.Excludes)
	if err != nil {
		return Manifest{}, err
	}

	rootFS, err := os.OpenRoot(absRoot)
	if err != nil {
		return Manifest{}, fmt.Errorf("open workspace root: %w", err)
	}
	defer func() { _ = rootFS.Close() }()

	entries := make(map[string]EntryDigest)
	var keys []string

	err = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		rel, relErr := filepath.Rel(absRoot, p)
		if relErr != nil {
			return relErr
		}
		if rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == ".git" || isExcluded(relSlash, excludes) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return infoErr
		}
		ed := EntryDigest{
			Mode: uint32(info.Mode().Perm()),
		}
		switch {
		case info.IsDir():
			ed.Kind = EntryDir
		case info.Mode()&fs.ModeSymlink != 0:
			ed.Kind = EntrySymlink
			target, lErr := rootFS.Readlink(rel)
			if lErr != nil {
				return fmt.Errorf("readlink %s: %w", relSlash, lErr)
			}
			ed.LinkTarget = target
		case info.Mode().IsRegular():
			ed.Kind = EntryFile
			ed.Size = info.Size()
			sum, hErr := hashRegularFile(rootFS, rel)
			if hErr != nil {
				return fmt.Errorf("hash %s: %w", relSlash, hErr)
			}
			ed.ContentHash = sum
		default:
			ed.Kind = EntryOther
		}
		entries[relSlash] = ed
		keys = append(keys, relSlash)
		return nil
	})
	if err != nil {
		return Manifest{}, fmt.Errorf("walk workspace: %w", err)
	}

	slices.Sort(keys)

	gitBin := strings.TrimSpace(opts.GitBin)
	if gitBin == "" {
		gitBin = "git"
	}
	gitRefs := probeGitRefs(ctx, gitBin, absRoot, opts.RunBranch)

	refKeys := make([]string, 0, len(gitRefs))
	for k := range gitRefs {
		refKeys = append(refKeys, k)
	}
	slices.Sort(refKeys)

	h := sha256.New()
	for _, k := range keys {
		writeManifestEntryHash(h, k, entries[k])
	}
	for _, rk := range refKeys {
		_, _ = fmt.Fprintf(h, "G\x00%s\x00%s\n", rk, gitRefs[rk])
	}

	return Manifest{
		Hash:    "sha256:" + hex.EncodeToString(h.Sum(nil)),
		Entries: entries,
		GitRefs: gitRefs,
	}, nil
}

func writeManifestEntryHash(h hash.Hash, rel string, ed EntryDigest) {
	permStr := strconv.FormatUint(uint64(ed.Mode), 8)
	switch ed.Kind {
	case EntryDir:
		_, _ = fmt.Fprintf(h, "D\x00%s\x00%s\n", rel, permStr)
	case EntrySymlink:
		_, _ = fmt.Fprintf(h, "L\x00%s\x00%s\x00%s\n", rel, permStr, ed.LinkTarget)
	case EntryFile:
		_, _ = fmt.Fprintf(h, "F\x00%s\x00%s\x00%d\x00%s\n", rel, permStr, ed.Size, ed.ContentHash)
	default:
		_, _ = fmt.Fprintf(h, "O\x00%s\x00%s\n", rel, permStr)
	}
}

func hashRegularFile(rootFS *os.Root, rel string) (string, error) {
	f, err := rootFS.Open(rel)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, copyErr := io.Copy(h, f)
	closeErr := f.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func probeGitRefs(ctx context.Context, gitBin, wsDir, runBranch string) map[string]string {
	if !isGitWorktree(ctx, gitBin, wsDir) {
		return map[string]string{"_repo": "none"}
	}
	refs := make(map[string]string)

	headSym := "DETACHED"
	// #nosec G204 -- reads symbolic-ref HEAD via fixed git args
	if out, err := exec.CommandContext(ctx, gitBin, "-C", wsDir, "symbolic-ref", "-q", "HEAD").Output(); err == nil {
		headSym = strings.TrimSpace(string(out))
	}
	headOID := "UNBORN"
	// #nosec G204 -- resolves HEAD commit OID via fixed git args
	if out, err := exec.CommandContext(ctx, gitBin, "-C", wsDir, "rev-parse", "--verify", "HEAD").Output(); err == nil {
		headOID = strings.TrimSpace(string(out))
	}
	refs["HEAD"] = headSym + "@" + headOID

	branch := strings.TrimSpace(runBranch)
	if branch == "" && strings.HasPrefix(headSym, "refs/heads/") {
		branch = strings.TrimPrefix(headSym, "refs/heads/")
	}
	if branch != "" {
		refName := "refs/heads/" + strings.TrimPrefix(branch, "refs/heads/")
		branchOID := "MISSING"
		// #nosec G204 -- resolves specific run branch OID via fixed git args
		if out, err := exec.CommandContext(ctx, gitBin, "-C", wsDir, "rev-parse", "--verify", refName).Output(); err == nil {
			branchOID = strings.TrimSpace(string(out))
		}
		refs[refName] = branchOID
	}
	return refs
}

// DiffManifests returns a sorted slice of per-path and git-ref discrepancies between pre and post manifests.
func DiffManifests(pre, post Manifest) []run.PathDiff {
	seen := make(map[string]bool, len(pre.Entries)+len(post.Entries))
	paths := make([]string, 0, len(pre.Entries)+len(post.Entries))
	for k := range pre.Entries {
		seen[k] = true
		paths = append(paths, k)
	}
	for k := range post.Entries {
		if !seen[k] {
			seen[k] = true
			paths = append(paths, k)
		}
	}
	slices.Sort(paths)

	var diffs []run.PathDiff
	for _, p := range paths {
		preE, inPre := pre.Entries[p]
		postE, inPost := post.Entries[p]
		switch {
		case !inPre && inPost:
			diffs = append(diffs, run.PathDiff{Path: p, Reason: "added", Post: summarizeEntry(postE)})
		case inPre && !inPost:
			diffs = append(diffs, run.PathDiff{Path: p, Reason: "removed", Pre: summarizeEntry(preE)})
		case preE.Kind != postE.Kind:
			diffs = append(diffs, run.PathDiff{Path: p, Reason: "type_changed", Pre: string(preE.Kind), Post: string(postE.Kind)})
		case preE.Kind == EntryFile && (preE.ContentHash != postE.ContentHash || preE.Size != postE.Size):
			diffs = append(diffs, run.PathDiff{Path: p, Reason: "content_changed", Pre: preE.ContentHash, Post: postE.ContentHash})
		case preE.Kind == EntrySymlink && preE.LinkTarget != postE.LinkTarget:
			diffs = append(diffs, run.PathDiff{Path: p, Reason: "symlink_changed", Pre: preE.LinkTarget, Post: postE.LinkTarget})
		case preE.Mode != postE.Mode:
			diffs = append(diffs, run.PathDiff{
				Path:   p,
				Reason: "mode_changed",
				Pre:    strconv.FormatUint(uint64(preE.Mode), 8),
				Post:   strconv.FormatUint(uint64(postE.Mode), 8),
			})
		}
	}

	refSeen := make(map[string]bool, len(pre.GitRefs)+len(post.GitRefs))
	var refKeys []string
	for k := range pre.GitRefs {
		refSeen[k] = true
		refKeys = append(refKeys, k)
	}
	for k := range post.GitRefs {
		if !refSeen[k] {
			refSeen[k] = true
			refKeys = append(refKeys, k)
		}
	}
	slices.Sort(refKeys)
	for _, rk := range refKeys {
		if pre.GitRefs[rk] != post.GitRefs[rk] {
			diffs = append(diffs, run.PathDiff{
				Path:   "git:" + rk,
				Reason: "git_ref_changed",
				Pre:    pre.GitRefs[rk],
				Post:   post.GitRefs[rk],
			})
		}
	}
	return diffs
}

func summarizeEntry(ed EntryDigest) string {
	switch ed.Kind {
	case EntryFile:
		return fmt.Sprintf("file(%o,%s)", ed.Mode, ed.ContentHash)
	case EntrySymlink:
		return fmt.Sprintf("symlink(%o->%s)", ed.Mode, ed.LinkTarget)
	case EntryDir:
		return fmt.Sprintf("dir(%o)", ed.Mode)
	default:
		return fmt.Sprintf("%s(%o)", ed.Kind, ed.Mode)
	}
}

// Snapshot records the pre-run hash, git refs, and host-side backup for non-git, dirty, ignored,
// and empty-directory workspace state into snapshotDir.
func Snapshot(ctx context.Context, ws run.Workspace, snapshotDir string, opts StateOptions) (SnapshotRecord, error) {
	if err := ctx.Err(); err != nil {
		return SnapshotRecord{}, err
	}
	absWS, err := filepath.Abs(ws.Path)
	if err != nil {
		return SnapshotRecord{}, fmt.Errorf("resolve workspace path: %w", err)
	}
	excludes, err := mergeExcludes(absWS, opts.Excludes)
	if err != nil {
		return SnapshotRecord{}, err
	}
	manifest, err := ComputeManifest(ctx, absWS, StateOptions{
		RunBranch: opts.RunBranch,
		Excludes:  excludes,
		GitBin:    opts.GitBin,
	})
	if err != nil {
		return SnapshotRecord{}, err
	}

	cleanSnapDir := filepath.Clean(snapshotDir)
	backupDir := filepath.Join(cleanSnapDir, "backup")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return SnapshotRecord{}, fmt.Errorf("create backup dir: %w", err)
	}

	gitBin := strings.TrimSpace(opts.GitBin)
	if gitBin == "" {
		gitBin = "git"
	}

	snap := SnapshotRecord{
		ID:            filepath.Base(cleanSnapDir),
		RunID:         ws.RunID,
		WorkspacePath: absWS,
		BackupDir:     backupDir,
		Excludes:      excludes,
		PreRunHash:    manifest.Hash,
		PreManifest:   manifest,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339Nano),
	}

	if isGitWorktree(ctx, gitBin, absWS) {
		snap.IsGit = true
		headSym := "DETACHED"
		// #nosec G204 -- reads symbolic-ref HEAD via fixed git args
		if out, symErr := exec.CommandContext(ctx, gitBin, "-C", absWS, "symbolic-ref", "-q", "HEAD").Output(); symErr == nil {
			headSym = strings.TrimSpace(string(out))
		}
		headOID := "UNBORN"
		// #nosec G204 -- resolves HEAD commit OID via fixed git args
		if out, oidErr := exec.CommandContext(ctx, gitBin, "-C", absWS, "rev-parse", "--verify", "HEAD").Output(); oidErr == nil {
			headOID = strings.TrimSpace(string(out))
		}
		snap.HeadRef = headSym
		snap.HeadSHA = headOID

		branch := strings.TrimSpace(opts.RunBranch)
		if branch == "" && strings.HasPrefix(headSym, "refs/heads/") {
			branch = strings.TrimPrefix(headSym, "refs/heads/")
		}
		if branch != "" {
			snap.RunBranch = strings.TrimPrefix(branch, "refs/heads/")
			snap.BranchSHA = "MISSING"
			// #nosec G204 -- resolves branch OID via fixed git args
			if out, bErr := exec.CommandContext(ctx, gitBin, "-C", absWS, "rev-parse", "--verify", "refs/heads/"+snap.RunBranch).Output(); bErr == nil {
				snap.BranchSHA = strings.TrimSpace(string(out))
			}
		}

		if err := backupGitNonCommittedState(ctx, gitBin, &snap); err != nil {
			return SnapshotRecord{}, err
		}
	} else {
		if err := CopyTree(absWS, backupDir, false, excludes); err != nil {
			return SnapshotRecord{}, fmt.Errorf("backup non-git workspace: %w", err)
		}
	}

	if err := saveSnapshotRecord(cleanSnapDir, snap); err != nil {
		return SnapshotRecord{}, err
	}
	return snap, nil
}

func backupGitNonCommittedState(ctx context.Context, gitBin string, snap *SnapshotRecord) error {
	tracked := make(map[string]bool)
	if snap.HeadSHA != "" && snap.HeadSHA != "UNBORN" {
		// #nosec G204 -- lists HEAD tree paths via fixed git args
		lsOut, err := exec.CommandContext(ctx, gitBin, "-C", snap.WorkspacePath, "ls-tree", "-r", "--name-only", "-z", "HEAD").Output()
		if err != nil {
			return fmt.Errorf("git ls-tree HEAD: %w", err)
		}
		for _, part := range bytes.Split(lsOut, []byte{0}) {
			rel := filepath.ToSlash(string(part))
			if rel != "" {
				tracked[rel] = true
			}
		}
	}

	dirty := make(map[string]bool)
	// #nosec G204 -- inspects dirty tracked files via fixed git args
	stOut, err := exec.CommandContext(ctx, gitBin, "-C", snap.WorkspacePath, "status", "--porcelain=v1", "-z", "-uno").Output()
	if err == nil {
		fields := bytes.Split(stOut, []byte{0})
		for i := 0; i < len(fields); i++ {
			entry := string(fields[i])
			if len(entry) < 4 {
				continue
			}
			rel := filepath.ToSlash(entry[3:])
			if rel != "" {
				dirty[rel] = true
			}
			// Renames/copies emit an extra path record in -z output.
			if entry[0] == 'R' || entry[0] == 'C' {
				i++
			}
		}
	}

	// Tracked files that existed in HEAD but were deleted from working tree before Snapshot.
	for rel := range tracked {
		if isExcluded(rel, snap.Excludes) {
			continue
		}
		if _, ok := snap.PreManifest.Entries[rel]; !ok {
			snap.DeletedPaths = append(snap.DeletedPaths, rel)
		}
	}
	slices.Sort(snap.DeletedPaths)

	// Identify entries needing host-side backup:
	// - Any file or symlink not in HEAD (untracked or .gitignored) or marked dirty by git status
	// - Any directory present in PreManifest (so empty directories and exact directory modes survive git clean)
	toCopy := make(map[string]EntryDigest)
	for rel, ed := range snap.PreManifest.Entries {
		if ed.Kind == EntryDir {
			toCopy[rel] = ed
			continue
		}
		if !tracked[rel] || dirty[rel] {
			toCopy[rel] = ed
		}
	}

	return copySelectedEntries(snap.WorkspacePath, snap.BackupDir, toCopy)
}

func copySelectedEntries(srcRoot, dstRoot string, selected map[string]EntryDigest) error {
	if len(selected) == 0 {
		return nil
	}
	keys := make([]string, 0, len(selected))
	for k := range selected {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	srcRootFS, err := os.OpenRoot(srcRoot)
	if err != nil {
		return fmt.Errorf("open source root: %w", err)
	}
	defer func() { _ = srcRootFS.Close() }()

	for _, rel := range keys {
		ed := selected[rel]
		dstPath := filepath.Join(dstRoot, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o750); err != nil {
			return err
		}
		switch ed.Kind {
		case EntryDir:
			if err := os.MkdirAll(dstPath, 0o750); err != nil {
				return err
			}
		case EntrySymlink:
			if err := os.RemoveAll(dstPath); err != nil {
				return err
			}
			if err := os.Symlink(ed.LinkTarget, dstPath); err != nil {
				return err
			}
		case EntryFile:
			if err := copySingleFileRooted(srcRootFS, dstRoot, rel, fs.FileMode(ed.Mode)); err != nil {
				return err
			}
		}
	}
	return nil
}

// LoadSnapshot reads SnapshotRecord metadata persisted under snapshotDir.
func LoadSnapshot(snapshotDir string) (SnapshotRecord, error) {
	data, err := fs.ReadFile(os.DirFS(snapshotDir), "snapshot.json")
	if err != nil {
		return SnapshotRecord{}, fmt.Errorf("read snapshot metadata: %w", err)
	}
	var snap SnapshotRecord
	if err := json.Unmarshal(data, &snap); err != nil {
		return SnapshotRecord{}, fmt.Errorf("decode snapshot metadata: %w", err)
	}
	return snap, nil
}

func saveSnapshotRecord(snapshotDir string, snap SnapshotRecord) error {
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal snapshot metadata: %w", err)
	}
	rootFS, err := os.OpenRoot(snapshotDir)
	if err != nil {
		return fmt.Errorf("open snapshot dir: %w", err)
	}
	defer func() { _ = rootFS.Close() }()
	f, err := rootFS.OpenFile("snapshot.json", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create snapshot.json: %w", err)
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		return fmt.Errorf("write snapshot.json: %w", writeErr)
	}
	return closeErr
}

// RestoreSnapshot reverts snap.WorkspacePath (and git refs when IsGit) back to the captured snapshot state.
func RestoreSnapshot(ctx context.Context, snap SnapshotRecord) error {
	return RestoreSnapshotWithGit(ctx, snap, "git")
}

// RestoreSnapshotWithGit reverts snap.WorkspacePath using the specified git binary name/path.
func RestoreSnapshotWithGit(ctx context.Context, snap SnapshotRecord, gitBin string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(snap.WorkspacePath) == "" {
		return errors.New("snapshot workspace path is required")
	}
	if strings.TrimSpace(gitBin) == "" {
		gitBin = "git"
	}

	if err := relaxDirModes(snap.WorkspacePath, snap.Excludes); err != nil {
		return fmt.Errorf("relax directory permissions: %w", err)
	}

	if snap.IsGit && isGitWorktree(ctx, gitBin, snap.WorkspacePath) {
		if err := restoreGitState(ctx, gitBin, snap); err != nil {
			return err
		}
		for _, delRel := range snap.DeletedPaths {
			_ = os.RemoveAll(filepath.Join(snap.WorkspacePath, filepath.FromSlash(delRel)))
		}
	} else {
		if err := clearNonExcludedContents(snap.WorkspacePath, snap.Excludes); err != nil {
			return fmt.Errorf("clear workspace before restore: %w", err)
		}
	}

	if snap.BackupDir != "" {
		if _, err := os.Stat(snap.BackupDir); err == nil {
			if err := CopyTree(snap.BackupDir, snap.WorkspacePath, false, snap.Excludes); err != nil {
				return fmt.Errorf("restore backup tree: %w", err)
			}
		}
	}

	return restoreExactModesBottomUp(snap.WorkspacePath, snap.PreManifest)
}

func restoreGitState(ctx context.Context, gitBin string, snap SnapshotRecord) error {
	if snap.HeadSHA != "" && snap.HeadSHA != "UNBORN" {
		if strings.HasPrefix(snap.HeadRef, "refs/heads/") {
			branch := strings.TrimPrefix(snap.HeadRef, "refs/heads/")
			// #nosec G204 -- restores attached branch to pre-run SHA
			coCmd := exec.CommandContext(ctx, gitBin, "-C", snap.WorkspacePath, "checkout", "-f", "-B", branch, snap.HeadSHA)
			if out, err := coCmd.CombinedOutput(); err != nil {
				return fmt.Errorf("git checkout -f -B %s failed: %w\n%s", branch, err, strings.TrimSpace(string(out)))
			}
		} else {
			// #nosec G204 -- restores detached HEAD to pre-run SHA
			coCmd := exec.CommandContext(ctx, gitBin, "-C", snap.WorkspacePath, "checkout", "-f", "--detach", snap.HeadSHA)
			if out, err := coCmd.CombinedOutput(); err != nil {
				return fmt.Errorf("git checkout --detach failed: %w\n%s", err, strings.TrimSpace(string(out)))
			}
		}
		if snap.RunBranch != "" && snap.BranchSHA != "" && snap.BranchSHA != "UNBORN" && snap.BranchSHA != "MISSING" {
			// #nosec G204 -- restores exact run branch ref SHA
			refCmd := exec.CommandContext(ctx, gitBin, "-C", snap.WorkspacePath, "update-ref", "refs/heads/"+snap.RunBranch, snap.BranchSHA)
			if out, err := refCmd.CombinedOutput(); err != nil {
				return fmt.Errorf("git update-ref failed: %w\n%s", err, strings.TrimSpace(string(out)))
			}
		}
		// #nosec G204 -- resets tracked files to pre-run HEAD SHA
		resetCmd := exec.CommandContext(ctx, gitBin, "-C", snap.WorkspacePath, "reset", "--hard", snap.HeadSHA)
		if out, err := resetCmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git reset --hard failed: %w\n%s", err, strings.TrimSpace(string(out)))
		}
	}

	cleanArgs := []string{"-C", snap.WorkspacePath, "clean", "-fdx"}
	for _, ex := range snap.Excludes {
		cleanArgs = append(cleanArgs, "-e", ex)
	}
	// #nosec G204 -- removes untracked and gitignored workspace mutations while keeping explicit excludes
	cleanCmd := exec.CommandContext(ctx, gitBin, cleanArgs...)
	if out, err := cleanCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git clean -fdx failed: %w\n%s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func restoreExactModesBottomUp(wsPath string, pre Manifest) error {
	var dirs []string
	for rel, ed := range pre.Entries {
		full := filepath.Join(wsPath, filepath.FromSlash(rel))
		switch ed.Kind {
		case EntryFile:
			if info, err := os.Lstat(full); err == nil && info.Mode().IsRegular() {
				if uint32(info.Mode().Perm()) != ed.Mode {
					if err := os.Chmod(full, fs.FileMode(ed.Mode)); err != nil {
						return fmt.Errorf("restore file mode %s: %w", rel, err)
					}
				}
			}
		case EntryDir:
			dirs = append(dirs, rel)
		}
	}
	// Apply directory permissions deepest-first so read-only parent dirs don't block children.
	slices.SortFunc(dirs, func(a, b string) int {
		da := strings.Count(a, "/")
		db := strings.Count(b, "/")
		if da != db {
			return cmp.Compare(db, da)
		}
		return cmp.Compare(b, a)
	})
	for _, rel := range dirs {
		full := filepath.Join(wsPath, filepath.FromSlash(rel))
		ed := pre.Entries[rel]
		if info, err := os.Lstat(full); err == nil && info.IsDir() {
			if uint32(info.Mode().Perm()) != ed.Mode {
				if err := os.Chmod(full, fs.FileMode(ed.Mode)); err != nil {
					return fmt.Errorf("restore dir mode %s: %w", rel, err)
				}
			}
		}
	}
	return nil
}

type rollbackIntentLedger interface {
	AppendIntent(ctx context.Context, toolName, decision, reason, rawPayload string) (ledger.Entry, error)
	AppendResult(ctx context.Context, intentSeq int64, outcome, rawPayload string) (ledger.Entry, error)
}

// Rollback orchestrates reverse-order compensations, outbox drop, workspace restoration, post-rollback
// StateHash verification, store persistence, and ledger audit logging. On hash inequality, it marks the
// run `rolled_back_unverified`, records path diffs to the ledger, and returns run.ErrStateHashMismatch.
func Rollback(ctx context.Context, deps RollbackDeps, runID, reason string) (RollbackReport, error) {
	if deps.Store == nil || deps.Ledger == nil {
		return RollbackReport{}, errors.New("store and ledger are required for rollback")
	}
	if deps.Outbox == nil {
		deps.Outbox = run.NewMemoryOutbox()
	}
	if deps.Compensator == nil {
		deps.Compensator = run.NewMemoryCompensator()
	}

	rec, ok, err := deps.Store.GetRun(ctx, runID)
	if err != nil {
		return RollbackReport{}, fmt.Errorf("load run %s: %w", runID, err)
	}
	if !ok {
		return RollbackReport{}, fmt.Errorf("%w: %s", run.ErrRunNotFound, runID)
	}
	cur := run.Run{
		ID:                    rec.ID,
		State:                 run.State(rec.State),
		SnapshotID:            rec.SnapshotID,
		WorkspacePath:         rec.WorkspacePath,
		PreRunStateHash:       rec.PreRunStateHash,
		PostRollbackStateHash: rec.PostRollbackStateHash,
		BudgetUsed: run.Budget{
			Actions:         rec.BudgetUsed.Actions,
			ExternalEffects: rec.BudgetUsed.ExternalEffects,
			CostUSD:         rec.BudgetUsed.CostUSD,
			DurationMS:      rec.BudgetUsed.DurationMS,
		},
		CreatedAt: rec.CreatedAt,
		UpdatedAt: rec.UpdatedAt,
	}
	if !run.CanTransition(cur.State, run.StateRolledBack) {
		return RollbackReport{}, fmt.Errorf("%w: %s -> %s", run.ErrIllegalTransition, cur.State, run.StateRolledBack)
	}

	snap, err := LoadSnapshot(deps.SnapshotDir)
	if err != nil {
		return RollbackReport{}, err
	}

	var rollbackIntentSeq int64
	if il, ok := deps.Ledger.(rollbackIntentLedger); ok {
		intentPayload := fmt.Sprintf(`{"run_id":%q,"snapshot_id":%q}`, cur.ID, cur.SnapshotID)
		if intentEntry, iErr := il.AppendIntent(ctx, "run.rollback", "pending", reason, intentPayload); iErr == nil {
			rollbackIntentSeq = intentEntry.Seq
		}
	}
	closeIntent := func(outcome, detail string) {
		if rollbackIntentSeq <= 0 {
			return
		}
		if il, ok := deps.Ledger.(rollbackIntentLedger); ok {
			_, _ = il.AppendResult(ctx, rollbackIntentSeq, outcome, fmt.Sprintf(`{"run_id":%q,"detail":%q}`, cur.ID, detail))
		}
	}

	failRun := func(cause error) (RollbackReport, error) {
		closeIntent("failed", cause.Error())
		prev := cur.State
		cur.State = run.StateFailed
		cur.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
		_ = persistRollback(ctx, deps, cur, prev, nil, cause.Error())
		if deps.Executor != nil {
			_ = deps.Executor.Destroy(ctx, run.Workspace{RunID: cur.ID, Path: cur.WorkspacePath})
		}
		return RollbackReport{Run: cur, Verified: false, PreRunHash: cur.PreRunStateHash}, cause
	}

	if err := deps.Compensator.Compensate(ctx, runID); err != nil {
		return failRun(fmt.Errorf("compensation failed: %w", err))
	}
	if err := deps.Outbox.Drop(ctx, runID); err != nil {
		return failRun(fmt.Errorf("outbox drop failed: %w", err))
	}
	run.InjectTestFault(ctx, run.FaultMidRollback, runID)
	if err := RestoreSnapshotWithGit(ctx, snap, deps.GitBin); err != nil {
		return failRun(fmt.Errorf("restore snapshot failed: %w", err))
	}

	postManifest, err := ComputeManifest(ctx, cur.WorkspacePath, StateOptions{
		RunBranch: snap.RunBranch,
		Excludes:  snap.Excludes,
		GitBin:    deps.GitBin,
	})
	if err != nil {
		return failRun(fmt.Errorf("recompute state hash failed: %w", err))
	}
	cur.PostRollbackStateHash = postManifest.Hash
	cur.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)

	if postManifest.Hash != cur.PreRunStateHash {
		diffs := DiffManifests(snap.PreManifest, postManifest)
		prev := cur.State
		cur.State = run.StateRolledBackUnverified
		closeIntent(string(cur.State), postManifest.Hash)
		rbErr := &run.RollbackError{
			PreHash:  cur.PreRunStateHash,
			PostHash: postManifest.Hash,
			Diffs:    diffs,
			Err:      fmt.Errorf("%w: pre=%s post=%s (%d path diffs)", run.ErrStateHashMismatch, cur.PreRunStateHash, postManifest.Hash, len(diffs)),
		}
		if pErr := persistRollback(ctx, deps, cur, prev, diffs, rbErr.Error()); pErr != nil {
			return RollbackReport{Run: cur}, fmt.Errorf("%w (persist failed: %w)", rbErr, pErr)
		}
		if deps.Executor != nil {
			_ = deps.Executor.Destroy(ctx, run.Workspace{RunID: cur.ID, Path: cur.WorkspacePath})
		}
		return RollbackReport{
			Run:              cur,
			Verified:         false,
			PreRunHash:       cur.PreRunStateHash,
			PostRollbackHash: postManifest.Hash,
			Diffs:            diffs,
		}, rbErr
	}

	prev := cur.State
	cur.State = run.StateRolledBack
	if reason == "" {
		reason = "verified rollback"
	}
	closeIntent(string(cur.State), postManifest.Hash)
	if pErr := persistRollback(ctx, deps, cur, prev, nil, reason); pErr != nil {
		return RollbackReport{}, pErr
	}
	if deps.Executor != nil {
		_ = deps.Executor.Destroy(ctx, run.Workspace{RunID: cur.ID, Path: cur.WorkspacePath})
	}
	return RollbackReport{
		Run:              cur,
		Verified:         true,
		PreRunHash:       cur.PreRunStateHash,
		PostRollbackHash: postManifest.Hash,
	}, nil
}

type rollbackLedgerPayload struct {
	RunID                 string         `json:"run_id"`
	FromState             run.State      `json:"from_state"`
	ToState               run.State      `json:"to_state"`
	SnapshotID            string         `json:"snapshot_id"`
	WorkspacePath         string         `json:"workspace_path"`
	PreRunStateHash       string         `json:"pre_run_state_hash"`
	PostRollbackStateHash string         `json:"post_rollback_state_hash,omitempty"`
	Diffs                 []run.PathDiff `json:"diffs,omitempty"`
	Reason                string         `json:"reason"`
}

func persistRollback(ctx context.Context, deps RollbackDeps, r run.Run, prev run.State, diffs []run.PathDiff, reason string) error {
	if err := deps.Store.SaveRun(ctx, store.RunRecord{
		ID:                    r.ID,
		State:                 string(r.State),
		SnapshotID:            r.SnapshotID,
		WorkspacePath:         r.WorkspacePath,
		PreRunStateHash:       r.PreRunStateHash,
		PostRollbackStateHash: r.PostRollbackStateHash,
		BudgetUsed: store.RunBudget{
			Actions:         r.BudgetUsed.Actions,
			ExternalEffects: r.BudgetUsed.ExternalEffects,
			CostUSD:         r.BudgetUsed.CostUSD,
			DurationMS:      r.BudgetUsed.DurationMS,
		},
		CreatedAt: r.CreatedAt,
		UpdatedAt: r.UpdatedAt,
	}); err != nil {
		return fmt.Errorf("persist run %s: %w", r.ID, err)
	}
	payloadBytes, err := json.Marshal(rollbackLedgerPayload{
		RunID:                 r.ID,
		FromState:             prev,
		ToState:               r.State,
		SnapshotID:            r.SnapshotID,
		WorkspacePath:         r.WorkspacePath,
		PreRunStateHash:       r.PreRunStateHash,
		PostRollbackStateHash: r.PostRollbackStateHash,
		Diffs:                 diffs,
		Reason:                reason,
	})
	if err != nil {
		return fmt.Errorf("marshal rollback ledger payload: %w", err)
	}
	if _, err := deps.Ledger.AppendEvent(ctx, "recovery", "run.rollback", string(r.State), reason, string(payloadBytes)); err != nil {
		return fmt.Errorf("append recovery ledger event: %w", err)
	}
	return nil
}

// CopyTree mirrors srcRoot into dstRoot using root-scoped file operations, preserving directories,
// symlinks, and file permissions while skipping .git (unless includeGit) and any exclude pattern.
func CopyTree(srcRoot, dstRoot string, includeGit bool, excludes []string) error {
	srcRootFS, err := os.OpenRoot(srcRoot)
	if err != nil {
		return fmt.Errorf("open source root: %w", err)
	}
	defer func() { _ = srcRootFS.Close() }()

	dstRootFS, err := os.OpenRoot(dstRoot)
	if err != nil {
		return fmt.Errorf("open dest root: %w", err)
	}
	defer func() { _ = dstRootFS.Close() }()

	return filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcRoot, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if (!includeGit && relSlash == ".git") || isExcluded(relSlash, excludes) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode()
		switch {
		case mode.IsDir():
			if mkErr := dstRootFS.Mkdir(rel, mode.Perm()|0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				return mkErr
			}
			return nil
		case mode&fs.ModeSymlink != 0:
			target, err := srcRootFS.Readlink(rel)
			if err != nil {
				return err
			}
			_ = dstRootFS.Remove(rel)
			return dstRootFS.Symlink(target, rel)
		case mode.IsRegular():
			return copySingleFileRooted(srcRootFS, dstRoot, rel, mode.Perm())
		default:
			return nil
		}
	})
}

func copySingleFileRooted(srcRootFS *os.Root, dstRoot, rel string, perm fs.FileMode) error {
	dstRootFS, err := os.OpenRoot(dstRoot)
	if err != nil {
		return err
	}
	defer func() { _ = dstRootFS.Close() }()

	_ = dstRootFS.Remove(rel)
	sf, err := srcRootFS.Open(filepath.FromSlash(rel))
	if err != nil {
		return err
	}
	df, err := dstRootFS.OpenFile(filepath.FromSlash(rel), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		_ = sf.Close()
		return err
	}
	_, copyErr := io.Copy(df, sf)
	closeSrc := sf.Close()
	closeDst := df.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeSrc != nil {
		return closeSrc
	}
	return closeDst
}

func clearNonExcludedContents(dir string, excludes []string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if isExcluded(filepath.ToSlash(name), excludes) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

func relaxDirModes(dir string, excludes []string) error {
	var dirs []struct {
		rel  string
		perm fs.FileMode
	}
	if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil || rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == ".git" || isExcluded(relSlash, excludes) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if info, err := d.Info(); err == nil && info.Mode().Perm()&0o700 != 0o700 {
				dirs = append(dirs, struct {
					rel  string
					perm fs.FileMode
				}{rel: rel, perm: info.Mode().Perm()})
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if len(dirs) == 0 {
		return nil
	}
	rootFS, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = rootFS.Close() }()
	for _, d := range dirs {
		_ = rootFS.Chmod(d.rel, d.perm|0o700)
	}
	return nil
}

func isGitWorktree(ctx context.Context, gitBin, dir string) bool {
	// #nosec G204 -- invokes git rev-parse with fixed args
	out, err := exec.CommandContext(ctx, gitBin, "-C", dir, "rev-parse", "--is-inside-work-tree").Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

// WorkspaceDiff inspects workspaceDir with git status/diff when it is a local git working tree.
// For non-git or in-memory workspace descriptors it returns an empty diff cleanly without error.
func WorkspaceDiff(ctx context.Context, workspaceDir string) (string, []string, error) {
	if strings.TrimSpace(workspaceDir) == "" {
		return "", []string{}, nil
	}
	info, err := os.Stat(workspaceDir)
	if err != nil || !info.IsDir() {
		return "", []string{}, nil
	}
	if !isGitWorktree(ctx, "git", workspaceDir) {
		return "", []string{}, nil
	}

	// #nosec G204 -- invokes git status with fixed args
	statusOut, err := exec.CommandContext(ctx, "git", "-C", workspaceDir, "status", "--porcelain=v1").Output()
	if err != nil {
		return "", nil, fmt.Errorf("git status: %w", err)
	}
	changed := make([]string, 0)
	for _, line := range strings.Split(strings.TrimRight(string(statusOut), "\r\n"), "\n") {
		if len(line) < 4 {
			continue
		}
		p := strings.TrimSpace(line[3:])
		if idx := strings.Index(p, " -> "); idx != -1 {
			p = p[idx+4:]
		}
		if p != "" {
			changed = append(changed, filepath.ToSlash(p))
		}
	}

	// #nosec G204 -- invokes git diff with fixed args
	diffOut, err := exec.CommandContext(ctx, "git", "-C", workspaceDir, "diff", "--no-ext-diff", "HEAD").Output()
	if err != nil {
		// Unborn HEAD fallback (git init with no commits yet).
		// #nosec G204 -- invokes git diff with fixed args
		diffOut, _ = exec.CommandContext(ctx, "git", "-C", workspaceDir, "diff", "--no-ext-diff").Output()
	}
	return string(diffOut), changed, nil
}

func isExcluded(relSlash string, excludes []string) bool {
	for _, raw := range excludes {
		pat := strings.TrimSuffix(strings.TrimSpace(filepath.ToSlash(raw)), "/")
		if pat == "" {
			continue
		}
		if relSlash == pat || strings.HasPrefix(relSlash, pat+"/") {
			return true
		}
		if ok, _ := path.Match(pat, relSlash); ok {
			return true
		}
		if !strings.Contains(pat, "/") {
			if ok, _ := path.Match(pat, path.Base(relSlash)); ok {
				return true
			}
		}
	}
	return false
}
