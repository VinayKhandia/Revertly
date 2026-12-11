package preview

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/recovery"
)

// DefaultMaxDiffBytes caps unified diff output to keep approval previews bounded.
const DefaultMaxDiffBytes = 64 * 1024

const (
	maxLCSCells = 4_000_000
	diffContext = 3
)

func computeWorkspaceFileDiff(ctx context.Context, snapDir, wsPath string, maxBytes int, redactor ledger.Redactor) (FileDiff, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxDiffBytes
	}
	if redactor == nil {
		redactor = ledger.DefaultRedactor{}
	}

	out := FileDiff{
		ChangedFiles: []string{},
		BinaryFiles:  []string{},
	}

	trimmedWS := strings.TrimSpace(wsPath)
	if trimmedWS == "" {
		return out, nil
	}
	wsInfo, wsErr := os.Stat(trimmedWS)
	if wsErr != nil || !wsInfo.IsDir() {
		return out, nil
	}

	var diffBuilder strings.Builder
	trimmedSnap := strings.TrimSpace(snapDir)

	if trimmedSnap != "" {
		if snapInfo, sErr := os.Stat(trimmedSnap); sErr == nil && snapInfo.IsDir() {
			// Check whether snapDir is a recovery snapshot directory containing snapshot.json.
			snapRec, loadErr := recovery.LoadSnapshot(trimmedSnap)
			if loadErr == nil {
				if !snapRec.IsGit && snapRec.BackupDir != "" {
					if err := diffDirectories(snapRec.BackupDir, trimmedWS, snapRec.Excludes, &diffBuilder, &out); err != nil {
						return FileDiff{}, err
					}
					return finalizeFileDiff(diffBuilder.String(), maxBytes, redactor, out), nil
				}
				// Git snapshot: compare against WorkspaceDiff + untracked files.
				if err := appendGitWorkspaceDiff(ctx, trimmedWS, &diffBuilder, &out); err != nil {
					return FileDiff{}, err
				}
				return finalizeFileDiff(diffBuilder.String(), maxBytes, redactor, out), nil
			}
			// Direct pre-snapshot baseline directory.
			if err := diffDirectories(trimmedSnap, trimmedWS, nil, &diffBuilder, &out); err != nil {
				return FileDiff{}, err
			}
			return finalizeFileDiff(diffBuilder.String(), maxBytes, redactor, out), nil
		}
	}

	if err := appendGitWorkspaceDiff(ctx, trimmedWS, &diffBuilder, &out); err != nil {
		return FileDiff{}, err
	}
	return finalizeFileDiff(diffBuilder.String(), maxBytes, redactor, out), nil
}

func appendGitWorkspaceDiff(ctx context.Context, wsPath string, diffBuilder *strings.Builder, out *FileDiff) error {
	gitDiff, changedFiles, err := recovery.WorkspaceDiff(ctx, wsPath)
	if err != nil {
		return err
	}
	seenFiles := make(map[string]bool, len(changedFiles))
	for _, f := range changedFiles {
		seenFiles[f] = true
		out.ChangedFiles = append(out.ChangedFiles, f)
	}
	slices.Sort(out.ChangedFiles)

	diffBuilder.WriteString(gitDiff)

	// Record binary files detected in git diff output.
	for _, line := range strings.Split(gitDiff, "\n") {
		if strings.HasPrefix(line, "Binary files ") {
			for _, f := range out.ChangedFiles {
				if strings.Contains(line, f) && !slices.Contains(out.BinaryFiles, f) {
					out.BinaryFiles = append(out.BinaryFiles, f)
				}
			}
		}
	}

	// Include untracked files omitted from `git diff HEAD`.
	for _, rel := range out.ChangedFiles {
		if strings.Contains(gitDiff, "diff --git a/"+rel+" ") {
			continue
		}
		if !seenFiles[rel] {
			continue
		}
		absFile := filepath.Join(wsPath, filepath.FromSlash(rel))
		info, lErr := os.Lstat(absFile)
		if lErr != nil || !info.Mode().IsRegular() {
			continue
		}
		data, rErr := readRegularFileBounded(absFile, 1<<20)
		if rErr != nil {
			continue
		}
		if diffBuilder.Len() > 0 && !strings.HasSuffix(diffBuilder.String(), "\n") {
			diffBuilder.WriteByte('\n')
		}
		diffText, isBin := formatUnifiedFileDiff(rel, nil, data, false, true)
		diffBuilder.WriteString(diffText)
		if isBin && !slices.Contains(out.BinaryFiles, rel) {
			out.BinaryFiles = append(out.BinaryFiles, rel)
		}
	}
	slices.Sort(out.BinaryFiles)
	return nil
}

func diffDirectories(preDir, postDir string, excludes []string, diffBuilder *strings.Builder, out *FileDiff) error {
	preFiles, err := collectTreeFiles(preDir, excludes)
	if err != nil {
		return fmt.Errorf("walk snapshot dir %s: %w", preDir, err)
	}
	postFiles, err := collectTreeFiles(postDir, excludes)
	if err != nil {
		return fmt.Errorf("walk workspace dir %s: %w", postDir, err)
	}

	allPathsSet := make(map[string]bool, len(preFiles)+len(postFiles))
	for p := range preFiles {
		allPathsSet[p] = true
	}
	for p := range postFiles {
		allPathsSet[p] = true
	}
	paths := make([]string, 0, len(allPathsSet))
	for p := range allPathsSet {
		paths = append(paths, p)
	}
	slices.Sort(paths)

	for _, rel := range paths {
		preAbs, inPre := preFiles[rel]
		postAbs, inPost := postFiles[rel]
		var preData, postData []byte
		if inPre {
			preData, err = readRegularFileBounded(preAbs, 1<<20)
			if err != nil {
				return err
			}
		}
		if inPost {
			postData, err = readRegularFileBounded(postAbs, 1<<20)
			if err != nil {
				return err
			}
		}
		if inPre && inPost && bytes.Equal(preData, postData) {
			continue
		}
		out.ChangedFiles = append(out.ChangedFiles, rel)
		diffText, isBin := formatUnifiedFileDiff(rel, preData, postData, inPre, inPost)
		diffBuilder.WriteString(diffText)
		if isBin {
			out.BinaryFiles = append(out.BinaryFiles, rel)
		}
	}
	slices.Sort(out.ChangedFiles)
	slices.Sort(out.BinaryFiles)
	return nil
}

func collectTreeFiles(rootDir string, excludes []string) (map[string]string, error) {
	files := make(map[string]string)
	cleanRoot := filepath.Clean(rootDir)
	err := filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == cleanRoot {
			return nil
		}
		rel, rErr := filepath.Rel(cleanRoot, p)
		if rErr != nil {
			return rErr
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == ".git" || strings.HasPrefix(relSlash, ".git/") || isExcludedPath(relSlash, excludes) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			// Represent symlink target deterministically without following out of root.
			if target, lErr := os.Readlink(p); lErr == nil {
				_ = target
			}
			files[relSlash] = p
			return nil
		}
		if d.Type().IsRegular() {
			files[relSlash] = p
		}
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		return files, nil
	}
	return files, err
}

func readRegularFileBounded(absPath string, limit int64) ([]byte, error) {
	clean := filepath.Clean(absPath)
	info, err := os.Lstat(clean)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, lErr := os.Readlink(clean)
		if lErr != nil {
			return nil, lErr
		}
		return []byte("symlink -> " + target + "\n"), nil
	}
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile(filepath.Base(clean))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return data[:limit], nil
	}
	return data, nil
}

func isExcludedPath(relSlash string, excludes []string) bool {
	for _, pat := range excludes {
		p := strings.TrimSuffix(strings.TrimSpace(filepath.ToSlash(pat)), "/")
		if p == "" {
			continue
		}
		if relSlash == p || strings.HasPrefix(relSlash, p+"/") {
			return true
		}
	}
	return false
}

func formatUnifiedFileDiff(relPath string, pre, post []byte, inPre, inPost bool) (string, bool) {
	oldLabel := "a/" + relPath
	newLabel := "b/" + relPath
	if !inPre {
		oldLabel = "/dev/null"
	}
	if !inPost {
		newLabel = "/dev/null"
	}

	if isBinaryData(pre) || isBinaryData(post) {
		return fmt.Sprintf("diff --git a/%s b/%s\nBinary files %s and %s differ\n", relPath, relPath, oldLabel, newLabel), true
	}

	oldLines := splitLines(string(pre))
	newLines := splitLines(string(post))
	hunks := buildUnifiedHunks(oldLines, newLines)
	if len(hunks) == 0 {
		return "", false
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "diff --git a/%s b/%s\n", relPath, relPath)
	fmt.Fprintf(&sb, "--- %s\n", oldLabel)
	fmt.Fprintf(&sb, "+++ %s\n", newLabel)
	for _, h := range hunks {
		sb.WriteString(h)
	}
	return sb.String(), false
}

func isBinaryData(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	sample := b
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	if bytes.IndexByte(sample, 0) != -1 {
		return true
	}
	// Strip up to 3 trailing partial-rune bytes when sampling.
	for trim := 0; trim < 4 && len(sample) > trim; trim++ {
		if utf8.Valid(sample[:len(sample)-trim]) {
			return false
		}
	}
	return true
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	norm := strings.ReplaceAll(s, "\r\n", "\n")
	norm = strings.TrimSuffix(norm, "\n")
	if norm == "" {
		return []string{""}
	}
	return strings.Split(norm, "\n")
}

type diffOp struct {
	kind byte // ' ', '-', '+'
	line string
}

func buildUnifiedHunks(a, b []string) []string {
	ops := diffLineOps(a, b)
	hasChange := false
	for _, op := range ops {
		if op.kind != ' ' {
			hasChange = true
			break
		}
	}
	if !hasChange {
		return nil
	}

	type opIdx struct {
		op   diffOp
		oldN int
		newN int
	}
	indexed := make([]opIdx, len(ops))
	oldLine, newLine := 1, 1
	for i, op := range ops {
		indexed[i] = opIdx{op: op, oldN: oldLine, newN: newLine}
		switch op.kind {
		case ' ':
			oldLine++
			newLine++
		case '-':
			oldLine++
		case '+':
			newLine++
		}
	}

	var ranges [][2]int
	for i, item := range indexed {
		if item.op.kind == ' ' {
			continue
		}
		start := max(0, i-diffContext)
		end := min(len(indexed)-1, i+diffContext)
		if len(ranges) > 0 && start <= ranges[len(ranges)-1][1]+1 {
			ranges[len(ranges)-1][1] = max(ranges[len(ranges)-1][1], end)
		} else {
			ranges = append(ranges, [2]int{start, end})
		}
	}

	hunks := make([]string, 0, len(ranges))
	for _, r := range ranges {
		oldStart := indexed[r[0]].oldN
		newStart := indexed[r[0]].newN
		oldCount, newCount := 0, 0
		var body strings.Builder
		for k := r[0]; k <= r[1]; k++ {
			op := indexed[k].op
			switch op.kind {
			case ' ':
				oldCount++
				newCount++
			case '-':
				oldCount++
			case '+':
				newCount++
			}
			body.WriteByte(op.kind)
			body.WriteString(op.line)
			body.WriteByte('\n')
		}
		if oldCount == 0 {
			oldStart = max(0, oldStart-1)
		}
		if newCount == 0 {
			newStart = max(0, newStart-1)
		}
		hunks = append(hunks, fmt.Sprintf("@@ -%d,%d +%d,%d @@\n%s", oldStart, oldCount, newStart, newCount, body.String()))
	}
	return hunks
}

func diffLineOps(a, b []string) []diffOp {
	n, m := len(a), len(b)
	if int64(n)*int64(m) > maxLCSCells {
		ops := make([]diffOp, 0, n+m)
		for _, line := range a {
			ops = append(ops, diffOp{kind: '-', line: line})
		}
		for _, line := range b {
			ops = append(ops, diffOp{kind: '+', line: line})
		}
		return ops
	}

	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			switch {
			case a[i] == b[j]:
				dp[i][j] = dp[i+1][j+1] + 1
			case dp[i+1][j] >= dp[i][j+1]:
				dp[i][j] = dp[i+1][j]
			default:
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	var ops []diffOp
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i] == b[j]:
			ops = append(ops, diffOp{kind: ' ', line: a[i]})
			i++
			j++
		case dp[i+1][j] >= dp[i][j+1]:
			ops = append(ops, diffOp{kind: '-', line: a[i]})
			i++
		default:
			ops = append(ops, diffOp{kind: '+', line: b[j]})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, diffOp{kind: '-', line: a[i]})
	}
	for ; j < m; j++ {
		ops = append(ops, diffOp{kind: '+', line: b[j]})
	}
	return ops
}

func finalizeFileDiff(rawDiff string, maxBytes int, redactor ledger.Redactor, base FileDiff) FileDiff {
	redacted := redactor.Redact(rawDiff)
	base.TotalBytes = len(redacted)
	if len(redacted) <= maxBytes {
		base.UnifiedDiff = redacted
		return base
	}

	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(redacted[cut]) {
		cut--
	}
	if nl := strings.LastIndexByte(redacted[:cut], '\n'); nl >= maxBytes/2 {
		cut = nl + 1
	}
	kept := redacted[:cut]
	omitted := len(redacted) - len(kept)
	note := fmt.Sprintf("[TRUNCATED: %d bytes omitted; showing %d of %d bytes]", omitted, len(kept), len(redacted))

	base.Truncated = true
	base.TruncationNote = note
	if strings.HasSuffix(kept, "\n") || kept == "" {
		base.UnifiedDiff = kept + "... " + note + "\n"
	} else {
		base.UnifiedDiff = kept + "\n... " + note + "\n"
	}
	return base
}
