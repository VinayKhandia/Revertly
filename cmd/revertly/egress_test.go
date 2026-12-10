package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/store"
)

func TestEgressCLIAllowCommandAndLedger(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	stateDir := filepath.Join(t.TempDir(), "state")

	out, _, err := execCLI(t, "egress", "allow", "api.github.com", "--run", "run-eg-cli", "--state-dir", stateDir)
	if err != nil {
		t.Fatalf("egress allow exact failed: %v", err)
	}
	if !strings.Contains(out, "api.github.com") || !strings.Contains(out, "run-eg-cli") {
		t.Fatalf("unexpected CLI output: %q", out)
	}

	if _, _, err := execCLI(t, "egress", "allow", "*.googleapis.com", "--run", "run-eg-cli", "--state-dir", stateDir); err != nil {
		t.Fatalf("egress allow wildcard failed: %v", err)
	}

	// Verify persisted allowlist rules in SQLite store and hash-chained ledger entries.
	st, err := store.OpenSQLite(filepath.Join(stateDir, "ledger.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = st.Close() }()

	rules, err := st.ListEgressRules(ctx, "run-eg-cli")
	if err != nil || len(rules) != 2 {
		t.Fatalf("ListEgressRules: len=%d err=%v rules=%+v", len(rules), err, rules)
	}
	if rules[0].Pattern != "api.github.com" || rules[1].Pattern != "*.googleapis.com" {
		t.Fatalf("unexpected persisted egress rules: %+v", rules)
	}

	priv, err := ledger.LoadOrCreateKeyPair(filepath.Join(stateDir, "keys", "ed25519.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}
	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger.New: %v", err)
	}
	entries, err := lg.List(ctx)
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 egress decision entries in ledger, got len=%d err=%v", len(entries), err)
	}
	for _, e := range entries {
		if e.Kind != "egress" || e.Decision != "allow" {
			t.Fatalf("unexpected egress ledger entry: %+v", e)
		}
	}
	if _, _, err := execCLI(t, "verify", "--state-dir", stateDir); err != nil {
		t.Fatalf("revertly verify failed: %v", err)
	}

	// Reject dangerous or missing-run arguments fail-closed.
	for _, badArgs := range [][]string{
		{"egress", "allow", "169.254.169.254", "--run", "run-eg-cli", "--state-dir", stateDir},
		{"egress", "allow", "*.com", "--run", "run-eg-cli", "--state-dir", stateDir},
		{"egress", "allow", "*", "--run", "run-eg-cli", "--state-dir", stateDir},
		{"egress", "allow", "api.github.com", "--state-dir", stateDir},
	} {
		if _, _, err := execCLI(t, badArgs...); err == nil {
			t.Fatalf("expected egress allow %v to fail closed", badArgs)
		}
	}
}
