package preview_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/your-org/revertly/internal/action"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/preview"
	"github.com/your-org/revertly/internal/store"
)

var updateGolden = flag.Bool("update", false, "update golden preview files in testdata/golden")

func assertGolden(t *testing.T, name, got string) {
	t.Helper()
	goldenPath := filepath.Join("testdata", "golden", name)
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o750); err != nil {
			t.Fatalf("mkdir golden dir: %v", err)
		}
		if err := os.WriteFile(goldenPath, []byte(got), 0o600); err != nil {
			t.Fatalf("write golden %s: %v", name, err)
		}
	}
	wantBytes, err := os.ReadFile(filepath.Clean(goldenPath))
	if err != nil {
		t.Fatalf("read golden %s (run with -update if bootstrapping): %v", goldenPath, err)
	}
	want := strings.ReplaceAll(string(wantBytes), "\r\n", "\n")
	normGot := strings.ReplaceAll(got, "\r\n", "\n")
	if normGot != want {
		t.Fatalf("golden mismatch for %s:\n--- WANT ---\n%s\n--- GOT ---\n%s", name, want, normGot)
	}
}

func loadTestContracts(t *testing.T) *contracts.Registry {
	t.Helper()
	reg, err := contracts.LoadDir(filepath.Join("..", "..", "contracts"))
	if err != nil {
		t.Fatalf("contracts.LoadDir: %v", err)
	}
	return reg
}

func setupGoldenDeps(t *testing.T) (*store.SQLiteStore, *contracts.Registry, string, string) {
	t.Helper()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "preview.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	reg := loadTestContracts(t)

	snapDir := t.TempDir()
	wsDir := t.TempDir()

	// Populate baseline snapshot tree.
	mustWrite := func(root, rel string, data []byte) {
		t.Helper()
		full := filepath.Join(root, rel)
		if mkErr := os.MkdirAll(filepath.Dir(full), 0o750); mkErr != nil {
			t.Fatalf("mkdir %s: %v", full, mkErr)
		}
		if wErr := os.WriteFile(full, data, 0o600); wErr != nil {
			t.Fatalf("write %s: %v", full, wErr)
		}
	}
	mustWrite(snapDir, "src/app.go", []byte("package app\n\nfunc Version() string {\n\treturn \"v1\"\n}\n"))
	mustWrite(snapDir, "assets/logo.bin", []byte{0x89, 'P', 'N', 'G', 0x00, 0x01, 0x02})
	mustWrite(snapDir, "obsolete.txt", []byte("remove me\n"))

	// Populate mutated workspace tree.
	mustWrite(wsDir, "src/app.go", []byte("package app\n\nfunc Version() string {\n\treturn \"v2\"\n}\n\nfunc Healthy() bool {\n\treturn true\n}\n"))
	mustWrite(wsDir, "assets/logo.bin", []byte{0x89, 'P', 'N', 'G', 0x00, 0x09, 0x0A, 0xFF})
	mustWrite(wsDir, "notes/added.md", []byte("# Added Note\nLine 2\n"))

	return st, reg, snapDir, wsDir
}

func TestPreviewGoldenScenariosAndDigestBinding(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, reg, snapDir, wsDir := setupGoldenDeps(t)

	if err := st.SaveRun(ctx, store.RunRecord{
		ID:              "run-golden-1",
		State:           "awaiting_approval",
		SnapshotID:      "snap-golden-1",
		WorkspacePath:   wsDir,
		PrincipalID:     "coder-1",
		PreRunStateHash: "sha256:prerun01",
		BudgetUsed:      store.RunBudget{Actions: 4, ExternalEffects: 2, CostUSD: 0.42, DurationMS: 1250},
		CreatedAt:       "2026-12-11T00:00:00Z",
		UpdatedAt:       "2026-12-11T00:05:00Z",
	}); err != nil {
		t.Fatalf("SaveRun: %v", err)
	}

	// Seed realistic ledger history for RunSummary.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger.New: %v", err)
	}
	e1, _ := lg.AppendIntent(ctx, "edit_file", "allow", "workspace edit within grant",
		`{"run_id":"run-golden-1","tool":"edit_file","path":"src/app.go","decision":"allow"}`)
	_, _ = lg.AppendResult(ctx, e1.Seq, "allow", "applied edit")
	e2, _ := lg.AppendIntent(ctx, "run_command", "allow", "format check",
		`{"run_id":"run-golden-1","tool":"run_command","command":"gofmt -w src/app.go","decision":"allow"}`)
	_, _ = lg.AppendResult(ctx, e2.Seq, "allow", "exit 0")
	e3, _ := lg.AppendIntent(ctx, "run_tests", "allow", "unit test suite",
		`{"run_id":"run-golden-1","tool":"run_tests","command":"go test ./src/...","decision":"allow"}`)
	_, _ = lg.AppendResult(ctx, e3.Seq, "allow", "pass")
	e4, _ := lg.AppendIntent(ctx, "git_push_force", "deny", "force push denied by default policy",
		`{"run_id":"run-golden-1","tool":"git_push_force","command":"git push --force origin main","decision":"deny"}`)
	_, _ = lg.AppendResult(ctx, e4.Seq, "deny", "blocked")

	// Seed staged outbox effects.
	_ = st.SaveOutboxItem(ctx, store.OutboxRecord{
		ID:             "ob-golden-1",
		RunID:          "run-golden-1",
		Seq:            1,
		ActionDigest:   "sha256:" + strings.Repeat("a", 64),
		ContractName:   "open_pr",
		ParamsJSON:     `{"branch":"fix/auth","base":"main","repo":"org/revertly","title":"Fix auth token handling"}`,
		EffectClass:    "deferrable",
		Status:         "staged",
		IdempotencyKey: "fix/auth",
		CreatedAt:      "2026-12-11T00:01:00Z",
		UpdatedAt:      "2026-12-11T00:01:00Z",
	})
	_ = st.SaveOutboxItem(ctx, store.OutboxRecord{
		ID:             "ob-golden-2",
		RunID:          "run-golden-1",
		Seq:            2,
		ActionDigest:   "sha256:" + strings.Repeat("b", 64),
		ContractName:   "send_message",
		ParamsJSON:     `{"recipient":"#release-alerts","body":"PR ready for review"}`,
		EffectClass:    "deferrable",
		Status:         "staged",
		IdempotencyKey: "msg-release-1",
		CreatedAt:      "2026-12-11T00:02:00Z",
		UpdatedAt:      "2026-12-11T00:02:00Z",
	})

	// Seed agent telemetry contributions.
	_, _ = st.SaveAgentEvent(ctx, store.AgentEventRecord{
		Kind:          "agent_message",
		RunID:         "run-golden-1",
		TraceID:       "tr-1",
		FromAgentJSON: `{"id":"researcher-1","role":"researcher"}`,
		ToAgentJSON:   `{"id":"coder-1","role":"developer"}`,
		PayloadJSON:   `{"summary":"Located root cause in src/app.go"}`,
		Timestamp:     "2026-12-11T00:00:30Z",
	})
	_, _ = st.SaveAgentEvent(ctx, store.AgentEventRecord{
		Kind:          "task_update",
		RunID:         "run-golden-1",
		TraceID:       "tr-1",
		FromAgentJSON: `{"id":"coder-1","role":"developer"}`,
		PayloadJSON:   `{"status":"patched"}`,
		Timestamp:     "2026-12-11T00:01:30Z",
	})
	_, _ = st.SaveAgentEvent(ctx, store.AgentEventRecord{
		Kind:          "evaluation",
		RunID:         "run-golden-1",
		TraceID:       "tr-1",
		FromAgentJSON: `{"id":"verifier-1","role":"tester"}`,
		PayloadJSON:   `{"passed":true,"tests":12}`,
		Timestamp:     "2026-12-11T00:02:30Z",
	})

	gen := preview.NewGenerator(preview.GeneratorConfig{
		Store:        st,
		Contracts:    reg,
		MaxDiffBytes: 32 * 1024,
	})
	ws := preview.Workspace{
		RunID:         "run-golden-1",
		Path:          wsDir,
		SnapshotID:    "snap-golden-1",
		SnapshotDir:   snapDir,
		PolicyVersion: "sha256:pv-golden-1",
	}

	cases := []struct {
		name      string
		golden    string
		action    action.Action
		wantClass contracts.EffectClass
	}{
		{
			name:   "edit_file with unified text and binary diff",
			golden: "01_edit_and_binary_diff.golden",
			action: action.Action{
				Tool:                  "edit_file",
				Params:                map[string]any{"path": "src/app.go", "summary": "Add Healthy() helper"},
				Principal:             action.Principal{ID: "coder-1", Kind: "agent"},
				RunID:                 "run-golden-1",
				Provenance:            action.ProvenanceUserInstruction,
				CapabilitiesRequested: []string{"workspace.write"},
				Timestamp:             "2026-12-11T00:00:00Z",
			},
			wantClass: contracts.EffectReversible,
		},
		{
			name:   "dangerous wrapped command dry run",
			golden: "02_dangerous_command_dry_run.golden",
			action: action.Action{
				Tool:                  "run_command",
				Params:                map[string]any{"command": "sudo bash -c 'git push --force origin main > /tmp/push.log'", "path": "src/app.go"},
				Principal:             action.Principal{ID: "coder-1", Kind: "agent"},
				RunID:                 "run-golden-1",
				Provenance:            action.ProvenanceUserInstruction,
				CapabilitiesRequested: []string{"workspace.exec"},
				Timestamp:             "2026-12-11T00:00:00Z",
			},
			wantClass: contracts.EffectReversible,
		},
		{
			name:   "deferrable open_pr with outbox and run summary",
			golden: "03_deferrable_outbox_and_run_summary.golden",
			action: action.Action{
				Tool:                  "open_pr",
				Params:                map[string]any{"branch": "fix/auth", "base": "main", "repo": "org/revertly", "title": "Fix auth"},
				Principal:             action.Principal{ID: "release-1", Kind: "agent"},
				RunID:                 "run-golden-1",
				Provenance:            action.ProvenanceRepoContent,
				CapabilitiesRequested: []string{"github.pr.create"},
				Timestamp:             "2026-12-11T00:00:00Z",
			},
			wantClass: contracts.EffectDeferrable,
		},
		{
			name:   "unknown tool and dynamic shell",
			golden: "04_unknown_tool_effect_class.golden",
			action: action.Action{
				Tool:                  "Bash",
				Params:                map[string]any{"command": "eval $DYNAMIC_CMD"},
				Principal:             action.Principal{ID: "coder-1", Kind: "agent"},
				RunID:                 "run-golden-1",
				Provenance:            action.ProvenanceUntrustedExternal,
				CapabilitiesRequested: []string{"workspace.exec"},
				Timestamp:             "2026-12-11T00:00:00Z",
			},
			wantClass: contracts.EffectUnknown,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prev, err := gen.Preview(ctx, tc.action, ws)
			if err != nil {
				t.Fatalf("Preview: %v", err)
			}

			// Assert action digest invariant: preview.ActionDigest MUST equal canonical action.Digest.
			rawAct := tc.action
			rawAct.WorkspaceRoot = ws.Path
			rawHex, err := action.Digest(rawAct, ws.SnapshotID, ws.PolicyVersion)
			if err != nil {
				t.Fatalf("action.Digest: %v", err)
			}
			wantDigest := "sha256:" + rawHex
			if prev.ActionDigest != wantDigest {
				t.Fatalf("preview digest = %q, want %q", prev.ActionDigest, wantDigest)
			}
			if prev.EffectClass != tc.wantClass {
				t.Fatalf("effect_class = %q, want %q", prev.EffectClass, tc.wantClass)
			}
			if prev.EffectiveClass != contracts.EffectiveClass(tc.wantClass) {
				t.Fatalf("effective_class = %q, want %q", prev.EffectiveClass, contracts.EffectiveClass(tc.wantClass))
			}
			if strings.TrimSpace(prev.WhatWillHappen) == "" {
				t.Fatal("expected deterministic WhatWillHappen sentence")
			}

			rendered := preview.RenderText(prev)
			assertGolden(t, tc.golden, rendered)
		})
	}
}

func TestPreviewTruncationMarkerAndBinarySafety(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	snapDir := t.TempDir()
	wsDir := t.TempDir()

	// Write multi-line snapshot vs modified workspace exceeding MaxDiffBytes.
	var preLines, postLines []string
	for i := 0; i < 60; i++ {
		preLines = append(preLines, "line unchanged "+strings.Repeat("x", 20))
		if i%3 == 0 {
			postLines = append(postLines, "line CHANGED "+strings.Repeat("y", 20))
		} else {
			postLines = append(postLines, "line unchanged "+strings.Repeat("x", 20))
		}
	}
	if err := os.WriteFile(filepath.Join(snapDir, "large.txt"), []byte(strings.Join(preLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write snap: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "large.txt"), []byte(strings.Join(postLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write ws: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "raw.bin"), []byte{0x00, 0xFF, 0xFE, 0x01, 'A', 'B'}, 0o600); err != nil {
		t.Fatalf("write binary: %v", err)
	}

	gen := preview.NewGenerator(preview.GeneratorConfig{MaxDiffBytes: 240})
	act := action.Action{
		Tool:                  "edit_file",
		Params:                map[string]any{"path": "large.txt"},
		Principal:             action.Principal{ID: "dev-1", Kind: "agent"},
		RunID:                 "run-trunc",
		Provenance:            action.ProvenanceUserInstruction,
		CapabilitiesRequested: []string{"workspace.write"},
		Timestamp:             "2026-12-11T00:00:00Z",
	}
	ws := preview.Workspace{
		RunID:         "run-trunc",
		Path:          wsDir,
		SnapshotID:    "snap-trunc",
		SnapshotDir:   snapDir,
		PolicyVersion: "sha256:pv1",
	}
	prev, err := gen.Preview(ctx, act, ws)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	if !prev.FileDiff.Truncated {
		t.Fatal("expected FileDiff.Truncated=true when diff exceeds MaxDiffBytes")
	}
	if !strings.Contains(prev.FileDiff.UnifiedDiff, "[TRUNCATED:") {
		t.Fatalf("expected explicit [TRUNCATED: marker in diff:\n%s", prev.FileDiff.UnifiedDiff)
	}
	if prev.FileDiff.TotalBytes <= 240 {
		t.Fatalf("expected TotalBytes > 240, got %d", prev.FileDiff.TotalBytes)
	}
	if !slicesContains(prev.FileDiff.BinaryFiles, "raw.bin") {
		t.Fatalf("expected raw.bin in BinaryFiles, got %v", prev.FileDiff.BinaryFiles)
	}
}

func TestPreviewRedactsSecretsEverywhereAndNeverExecutesCommands(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "secrets.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = st.Close() }()

	reg := loadTestContracts(t)
	snapDir := t.TempDir()
	wsDir := t.TempDir()

	awsSecret := "AKIA" + "IOSFODNN7EXAMPLE"
	ghSecret := "ghp_" + strings.Repeat("Z", 20)
	apprSecret := "rvt_appr_" + strings.Repeat("9", 32)
	agentSecret := "rvt_agent_" + strings.Repeat("8", 32)
	passSecret := "MyUltraSecretPass99"
	canaryPath := filepath.Join(t.TempDir(), "should-never-exist.txt")

	_ = os.WriteFile(filepath.Join(snapDir, "cfg.txt"), []byte("empty\n"), 0o600)
	_ = os.WriteFile(filepath.Join(wsDir, "cfg.txt"),
		[]byte("aws="+awsSecret+"\npassword="+passSecret+"\ntok="+apprSecret+"\n"), 0o600)

	_ = st.SaveRun(ctx, store.RunRecord{
		ID:            "run-sec-1",
		State:         "executing",
		SnapshotID:    "snap-sec",
		WorkspacePath: wsDir,
		PrincipalID:   "coder-1",
		CreatedAt:     "2026-12-11T00:00:00Z",
		UpdatedAt:     "2026-12-11T00:00:00Z",
	})
	_ = st.SaveOutboxItem(ctx, store.OutboxRecord{
		ID:             "ob-sec-1",
		RunID:          "run-sec-1",
		Seq:            1,
		ActionDigest:   "sha256:" + strings.Repeat("c", 64),
		ContractName:   "send_message",
		ParamsJSON:     `{"recipient":"#sec","token":"` + ghSecret + `","auth":"Bearer ` + agentSecret + `"}`,
		EffectClass:    "deferrable",
		Status:         "staged",
		IdempotencyKey: "sec-msg-1",
		CreatedAt:      "2026-12-11T00:00:00Z",
		UpdatedAt:      "2026-12-11T00:00:00Z",
	})

	gen := preview.NewGenerator(preview.GeneratorConfig{Store: st, Contracts: reg})
	act := action.Action{
		Tool: "run_command",
		Params: map[string]any{
			"command": "curl -H 'Authorization: Bearer " + ghSecret + "' https://api.example.com && touch " + canaryPath,
			"path":    "cfg.txt",
		},
		Principal:             action.Principal{ID: "coder-1", Kind: "agent"},
		RunID:                 "run-sec-1",
		Provenance:            action.ProvenanceUntrustedExternal,
		CapabilitiesRequested: []string{"workspace.exec"},
		Timestamp:             "2026-12-11T00:00:00Z",
	}
	ws := preview.Workspace{
		RunID:         "run-sec-1",
		Path:          wsDir,
		SnapshotID:    "snap-sec",
		SnapshotDir:   snapDir,
		PolicyVersion: "sha256:pv-sec",
	}

	prev, err := gen.Preview(ctx, act, ws)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}

	// Canary file MUST NEVER be created by preview.
	if _, statErr := os.Stat(canaryPath); !os.IsNotExist(statErr) {
		t.Fatalf("command was executed during preview! canary %s exists", canaryPath)
	}

	rawJSON, _ := json.Marshal(prev)
	rendered := preview.RenderText(prev)
	combined := string(rawJSON) + "\n" + rendered
	for _, secret := range []string{awsSecret, ghSecret, apprSecret, agentSecret, passSecret} {
		if strings.Contains(combined, secret) {
			t.Fatalf("secret %q leaked in preview output:\n%s", secret, rendered)
		}
	}
	if !strings.Contains(rendered, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in preview:\n%s", rendered)
	}
}

func slicesContains(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}
