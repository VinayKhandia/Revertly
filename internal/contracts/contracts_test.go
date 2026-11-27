package contracts_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/your-org/revertly/internal/contracts"
)

func TestEffectiveClass(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   contracts.EffectClass
		want contracts.EffectClass
	}{
		{contracts.EffectReversible, contracts.EffectReversible},
		{contracts.EffectDeferrable, contracts.EffectDeferrable},
		{contracts.EffectCompensatable, contracts.EffectCompensatable},
		{contracts.EffectIrreversible, contracts.EffectIrreversible},
		{contracts.EffectUnknown, contracts.EffectIrreversible},
		{contracts.EffectClass(""), contracts.EffectIrreversible},
		{contracts.EffectClass("bogus"), contracts.EffectIrreversible},
	}

	for _, tc := range tests {
		if got := contracts.EffectiveClass(tc.in); got != tc.want {
			t.Errorf("EffectiveClass(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestLoadBaseContracts(t *testing.T) {
	t.Parallel()

	reg, err := contracts.LoadDir(filepath.Join("..", "..", "contracts"))
	if err != nil {
		t.Fatalf("LoadDir(contracts) failed: %v", err)
	}

	expected := []string{
		"read_file", "edit_file", "run_command", "run_tests",
		"git_commit", "git_branch_create", "git_diff", "git_push",
		"git_push_force", "open_pr", "delete_path", "send_message",
		"post_comment", "web_fetch", "mcp_call",
	}
	for _, name := range expected {
		c, ok := reg.Latest(name)
		if !ok {
			t.Fatalf("missing base contract %q", name)
		}
		if c.Name != name {
			t.Errorf("contract name = %q, want %q", c.Name, name)
		}
	}

	// Unknown tool returns synthetic contract with effect_class=unknown -> EffectiveClass=irreversible
	unk, ok := reg.Latest("nonexistent_tool")
	if ok {
		t.Fatal("expected ok=false for unknown tool")
	}
	if unk.EffectClass != contracts.EffectUnknown {
		t.Errorf("synthetic unknown EffectClass = %q, want unknown", unk.EffectClass)
	}
	if eff := contracts.EffectiveClass(unk.EffectClass); eff != contracts.EffectIrreversible {
		t.Errorf("EffectiveClass(unknown) = %q, want irreversible", eff)
	}
}

func TestRegistryValidationErrors(t *testing.T) {
	t.Parallel()

	validYAML := `name: sample_tool
version: 1.0.0
inputs_schema:
  type: object
effect_class: reversible
preview:
  method: diff
undo:
  method: restore_snapshot
required_capabilities:
  - workspace.write
`

	tests := []struct {
		name  string
		files map[string]string
	}{
		{
			name: "malformed YAML",
			files: map[string]string{
				"bad.yaml": "name: [unclosed",
			},
		},
		{
			name: "schema violation missing required field",
			files: map[string]string{
				"missing.yaml": "name: x\nversion: 1.0.0\n",
			},
		},
		{
			name: "reversible without undo method",
			files: map[string]string{
				"noundo.yaml": `name: bad_rev
version: 1.0.0
inputs_schema:
  type: object
effect_class: reversible
preview:
  method: diff
undo:
  method: none
required_capabilities: []
`,
			},
		},
		{
			name: "duplicate name and version",
			files: map[string]string{
				"a.yaml": validYAML,
				"b.yaml": validYAML,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for fname, content := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, fname), []byte(content), 0o600); err != nil {
					t.Fatalf("write %s: %v", fname, err)
				}
			}
			if _, err := contracts.LoadDir(dir); err == nil {
				t.Fatalf("expected LoadDir to fail for %s, got nil", tc.name)
			}
		})
	}
}

func TestVersionLookup(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	v1 := `name: my_tool
version: 1.0.0
inputs_schema:
  type: object
effect_class: reversible
preview:
  method: diff
undo:
  method: restore_snapshot
required_capabilities: []
`
	v2 := `name: my_tool
version: 1.2.0
inputs_schema:
  type: object
effect_class: deferrable
preview:
  method: summary
undo:
  method: drop_outbox
required_capabilities: []
`
	if err := os.WriteFile(filepath.Join(dir, "v1.yaml"), []byte(v1), 0o600); err != nil {
		t.Fatalf("write v1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "v2.yaml"), []byte(v2), 0o600); err != nil {
		t.Fatalf("write v2: %v", err)
	}

	reg, err := contracts.LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}

	c1, ok := reg.Get("my_tool", "1.0.0")
	if !ok || c1.EffectClass != contracts.EffectReversible {
		t.Fatalf("Get(1.0.0) = %+v, ok=%v", c1, ok)
	}
	latest, ok := reg.Latest("my_tool")
	if !ok || latest.Version != "1.2.0" {
		t.Fatalf("Latest() = %+v, ok=%v", latest, ok)
	}
	if _, ok := reg.Get("my_tool", "9.9.9"); ok {
		t.Fatal("expected ok=false for missing version")
	}
}
