package preview_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/your-org/revertly/internal/approval"
	"github.com/your-org/revertly/internal/preview"
	"github.com/your-org/revertly/internal/store"
)

func TestBuildPreviewGitDiffRedactionAndOutbox(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "preview.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := st.SaveOutboxItem(ctx, store.OutboxRecord{
		ID:             "ob-prev-1",
		RunID:          "run-prev-1",
		Seq:            1,
		ActionDigest:   "sha256:0000000000000000000000000000000000000000000000000000000000000001",
		ContractName:   "open_pr",
		ParamsJSON:     `{"title":"Fix auth"}`,
		EffectClass:    "deferrable",
		Status:         "staged",
		IdempotencyKey: "pr-prev-1",
		CreatedAt:      "2026-12-11T00:00:00Z",
		UpdatedAt:      "2026-12-11T00:00:00Z",
	}); err != nil {
		t.Fatalf("SaveOutboxItem: %v", err)
	}

	ws := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		// #nosec G204 -- invokes git on isolated temporary directory for test fixture setup
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", ws}, args...)...)
		out, gErr := cmd.CombinedOutput()
		if gErr != nil {
			t.Fatalf("git %v: %v (%s)", args, gErr, out)
		}
	}
	runGit("init")
	runGit("config", "user.email", "test@revertly.local")
	runGit("config", "user.name", "Revertly Test")
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write init file: %v", err)
	}
	runGit("add", "app.go")
	runGit("commit", "-m", "init")

	// Simulate an in-run modification + untracked file with secret that MUST be redacted in preview.
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nconst key = \"AKIAIOSFODNN7EXAMPLE\"\n"), 0o600); err != nil {
		t.Fatalf("modify file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "new.txt"), []byte("added\n"), 0o600); err != nil {
		t.Fatalf("write untracked: %v", err)
	}

	apr := approval.Record{
		ID:            "apr-prev-1",
		RunID:         "run-prev-1",
		ActionDigest:  "sha256:0000000000000000000000000000000000000000000000000000000000000001",
		Tool:          "open_pr",
		EffectClass:   "deferrable",
		Provenance:    "user_instruction",
		PrincipalID:   "dev-1",
		PrincipalKind: "agent",
		SnapshotID:    "snap-prev-1",
		PolicyVersion: "sha256:pv1",
		Status:        approval.StatusPending,
		ExpiresAt:     "2099-01-01T00:00:00Z",
		CreatedAt:     "2026-12-11T00:00:00Z",
		UpdatedAt:     "2026-12-11T00:00:00Z",
	}

	prev, err := preview.Build(ctx, st, apr, ws)
	if err != nil {
		t.Fatalf("preview.Build: %v", err)
	}
	if len(prev.StagedEffects) != 1 || prev.StagedEffects[0].ID != "ob-prev-1" {
		t.Fatalf("expected 1 staged effect, got %+v", prev.StagedEffects)
	}
	if len(prev.ChangedFiles) < 2 {
		t.Fatalf("expected at least 2 changed files (app.go, new.txt), got %+v", prev.ChangedFiles)
	}
	if strings.Contains(prev.WorkspaceDiff, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal("secret leaked unredacted in workspace diff preview")
	}
	if !strings.Contains(prev.WorkspaceDiff, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in workspace diff, got:\n%s", prev.WorkspaceDiff)
	}

	// Non-git/in-memory workspace falls back cleanly.
	memPrev, err := preview.Build(ctx, st, apr, "memory://nonexistent")
	if err != nil {
		t.Fatalf("preview.Build memory fallback: %v", err)
	}
	if len(memPrev.ChangedFiles) != 0 || memPrev.WorkspaceDiff != "" {
		t.Fatalf("expected empty workspace diff for in-memory path, got %+v", memPrev)
	}
}
