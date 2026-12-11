package executor_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Documented import allowlist for os/exec and net/http across non-test Go files.
// Only the execution broker and explicitly permitted sandbox/recovery/spike packages
// may execute host processes or perform HTTP I/O.
var allowedExecPackages = map[string]string{
	"internal/executor":         "execution broker for host external effects (git push)",
	"internal/executor/docker":  "sandbox workspace container and git worktree isolation",
	"internal/recovery":         "verified git worktree rollback and state hash ref inspection",
	"spikes/04-docker-worktree": "Phase 0 throwaway spike prototype",
}

var allowedHTTPPackages = map[string]string{
	"internal/api":      "daemon control-plane HTTP and SSE server handlers (server-only, no outbound client calls)",
	"internal/egress":   "daemon-owned forward/CONNECT HTTP egress proxy with allowlist and SSRF checks",
	"internal/executor": "execution broker remote provider adapters (when implemented)",
}

func TestImportBoundaryOnlyAllowlistedPackagesUseExecOrHTTP(t *testing.T) {
	t.Parallel()

	repoRoot := filepath.Clean(filepath.Join("..", ".."))
	fset := token.NewFileSet()

	err := filepath.WalkDir(repoRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := filepath.Base(p)
			if base == ".git" || base == "bin" || base == "vendor" || base == "node_modules" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}

		relDir, err := filepath.Rel(repoRoot, filepath.Dir(p))
		if err != nil {
			return err
		}
		pkgRel := filepath.ToSlash(relDir)

		fileAST, err := parser.ParseFile(fset, p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range fileAST.Imports {
			importPath, unqErr := strconv.Unquote(imp.Path.Value)
			if unqErr != nil {
				return unqErr
			}
			switch importPath {
			case "os/exec":
				if _, ok := allowedExecPackages[pkgRel]; !ok {
					t.Errorf("disallowed os/exec import in %s (%s): real host commands are restricted to allowlisted broker/sandbox/recovery packages",
						pkgRel, filepath.Base(p))
				}
			case "net/http":
				if _, ok := allowedHTTPPackages[pkgRel]; !ok {
					t.Errorf("disallowed net/http import in %s (%s): outbound HTTP effects are restricted to the execution broker allowlist",
						pkgRel, filepath.Base(p))
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk Go sources for import boundary audit: %v", err)
	}
}
