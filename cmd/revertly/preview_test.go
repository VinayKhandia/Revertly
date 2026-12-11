package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/your-org/revertly/internal/action"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/preview"
	"github.com/your-org/revertly/internal/recovery"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/store"
)

func TestPreviewCLIRunAndActionSeq(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	stateDir := filepath.Join(t.TempDir(), ".revertly")
	repoDir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	if _, stderr, err := execCLI(t, "init", "--state-dir", stateDir, "--repo-dir", repoDir); err != nil {
		t.Fatalf("init: %v (stderr=%s)", err, stderr)
	}

	// Create baseline workspace and snapshot under stateDir/runs/<id>/snapshots/<snapID>.
	wsDir := filepath.Join(stateDir, "runs", "run-cli-prev", "work")
	if err := os.MkdirAll(wsDir, 0o750); err != nil {
		t.Fatalf("mkdir wsDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "app.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatalf("write initial app.go: %v", err)
	}

	snapDir := filepath.Join(stateDir, "runs", "run-cli-prev", "snapshots", "snap-cli-1")
	snapRec, err := recovery.Snapshot(ctx, run.Workspace{RunID: "run-cli-prev", Path: wsDir}, snapDir, recovery.StateOptions{})
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}

	// Mutate workspace with a text diff (including a secret that must be redacted), a binary file, and open store.
	if err := os.WriteFile(filepath.Join(wsDir, "app.go"),
		[]byte("package main\n// token: ghp_1234567890abcdefghij\nfunc main() { println(\"hi\") }\n"), 0o600); err != nil {
		t.Fatalf("modify app.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "img.bin"), []byte{0x00, 0x01, 0x02, 'X'}, 0o600); err != nil {
		t.Fatalf("write img.bin: %v", err)
	}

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
		ID:              "run-cli-prev",
		State:           string(run.StateAwaitingApproval),
		SnapshotID:      snapRec.ID,
		WorkspacePath:   wsDir,
		PreRunStateHash: snapRec.PreRunHash,
		PrincipalID:     "coder-1",
		BudgetUsed:      store.RunBudget{Actions: 2, ExternalEffects: 1, CostUSD: 0.15},
		CreatedAt:       "2026-12-11T00:00:00Z",
		UpdatedAt:       "2026-12-11T00:02:00Z",
	}); err != nil {
		t.Fatalf("SaveRun: %v", err)
	}

	// Ledger action entry to preview via --action <seq>.
	cmdPayload := `{"run_id":"run-cli-prev","tool":"run_command","command":"git push --force origin main","policy_ver":"sha256:pv-cli","provenance":"user_instruction","timestamp":"2026-12-11T00:01:00Z"}`
	actEntry, err := lg.AppendIntent(ctx, "run_command", "ask", "force push needs confirmation", cmdPayload)
	if err != nil {
		t.Fatalf("AppendIntent: %v", err)
	}
	_, _ = lg.AppendResult(ctx, actEntry.Seq, "ask", "awaiting approval")

	testEntry, err := lg.AppendIntent(ctx, "run_tests", "allow", "tests allowed",
		`{"run_id":"run-cli-prev","tool":"run_tests","command":"go test ./...","decision":"allow"}`)
	if err != nil {
		t.Fatalf("AppendIntent tests: %v", err)
	}
	_, _ = lg.AppendResult(ctx, testEntry.Seq, "allow", "passed")

	if err := st.SaveOutboxItem(ctx, store.OutboxRecord{
		ID:             "ob-cli-1",
		RunID:          "run-cli-prev",
		Seq:            1,
		ActionDigest:   "sha256:" + strings.Repeat("d", 64),
		ContractName:   "open_pr",
		ParamsJSON:     `{"repo":"org/revertly","branch":"fix/cli","base":"main","title":"CLI preview"}`,
		EffectClass:    "deferrable",
		Status:         "staged",
		IdempotencyKey: "fix/cli",
		CreatedAt:      "2026-12-11T00:01:30Z",
		UpdatedAt:      "2026-12-11T00:01:30Z",
	}); err != nil {
		t.Fatalf("SaveOutboxItem: %v", err)
	}

	contractsDir := filepath.Join("..", "..", "contracts")

	// 1. Run-level preview: `revertly preview <run>`
	outRun, errOut, err := execCLI(t, "preview", "run-cli-prev", "--state-dir", stateDir, "--contracts", contractsDir)
	if err != nil {
		t.Fatalf("revertly preview run-cli-prev: %v (stderr=%s)", err, errOut)
	}
	for _, want := range []string{
		"Effect Class:",
		"Action Digest:",
		"What Will Happen:",
		"app.go",
		"Binary files /dev/null and b/img.bin differ",
		"open_pr",
		"fix/cli",
		"go test ./...",
		"[REDACTED]",
	} {
		if !strings.Contains(outRun, want) {
			t.Fatalf("preview output missing %q:\n%s", want, outRun)
		}
	}
	if strings.Contains(outRun, "ghp_1234567890abcdefghij") {
		t.Fatalf("raw secret leaked in CLI preview output:\n%s", outRun)
	}

	// 2. Action-specific preview: `revertly preview <run> --action <seq> --json`
	outJSON, errOut, err := execCLI(t, "preview", "run-cli-prev", "--action", "1", "--state-dir", stateDir, "--contracts", contractsDir, "--json")
	if err != nil {
		t.Fatalf("revertly preview --action 1 --json: %v (stderr=%s)", err, errOut)
	}
	var gotPreview preview.Preview
	if err := json.Unmarshal([]byte(outJSON), &gotPreview); err != nil {
		t.Fatalf("unmarshal preview JSON: %v\nraw=%s", err, outJSON)
	}
	if gotPreview.Tool != "run_command" || gotPreview.EffectClass != contracts.EffectReversible {
		t.Fatalf("unexpected tool/effect class: tool=%q class=%q", gotPreview.Tool, gotPreview.EffectClass)
	}
	if !strings.Contains(strings.Join(gotPreview.CommandDryRun.DangerousFlags, ","), "--force") {
		t.Fatalf("expected --force dangerous flag in dry-run summary, got %v", gotPreview.CommandDryRun.DangerousFlags)
	}

	wantDigestHex, err := action.Digest(action.Action{
		Tool:                  "run_command",
		Params:                map[string]any{"command": "git push --force origin main"},
		Principal:             action.Principal{ID: "coder-1", Kind: "agent"},
		RunID:                 "run-cli-prev",
		Provenance:            action.ProvenanceUserInstruction,
		CapabilitiesRequested: []string{},
		Timestamp:             "2026-12-11T00:01:00Z",
		WorkspaceRoot:         wsDir,
	}, snapRec.ID, "sha256:pv-cli")
	if err != nil {
		t.Fatalf("action.Digest: %v", err)
	}
	if gotPreview.ActionDigest != "sha256:"+wantDigestHex {
		t.Fatalf("CLI JSON preview ActionDigest = %q, want %q", gotPreview.ActionDigest, "sha256:"+wantDigestHex)
	}

	// 3. Unknown run or out-of-range --action seq fails cleanly.
	if _, _, err := execCLI(t, "preview", "no-such-run", "--state-dir", stateDir); err == nil {
		t.Fatal("expected error for unknown run")
	}
	if _, _, err := execCLI(t, "preview", "run-cli-prev", "--action", "999", "--state-dir", stateDir); err == nil {
		t.Fatal("expected error for unknown action seq")
	}
}
