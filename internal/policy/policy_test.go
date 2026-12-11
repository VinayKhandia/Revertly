package policy_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/your-org/revertly/internal/action"
	"github.com/your-org/revertly/internal/cmdparse"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/policy"
)

func TestEvaluateCommand(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		tool         string
		input        json.RawMessage
		wantDecision policy.Decision
	}{
		{"allows safe bash", "Bash", json.RawMessage(`{"command":"git status"}`), policy.DecisionAllow},
		{"allows quoted force push in echo", "Bash", json.RawMessage(`{"command":"echo \"git push --force\""}`), policy.DecisionAllow},
		{"allows non-bash tool", "Read", json.RawMessage(`{"file_path":"README.md"}`), policy.DecisionAllow},
		{"denies plain force push", "Bash", json.RawMessage(`{"command":"git push --force"}`), policy.DecisionDeny},
		{"denies wrapped force push", "Bash", json.RawMessage(`{"command":"sudo bash -c 'git push -f origin main'"}`), policy.DecisionDeny},
		{"denies force-with-lease", "Bash", json.RawMessage(`{"command":"git push --force-with-lease"}`), policy.DecisionDeny},
		{"denies dynamic command", "Bash", json.RawMessage(`{"command":"$CMD push --force"}`), policy.DecisionDeny},
		{"denies eval", "Bash", json.RawMessage(`{"command":"eval 'git status'"}`), policy.DecisionDeny},
		{"denies empty tool", "", json.RawMessage(`{}`), policy.DecisionDeny},
		{"denies malformed bash input", "Bash", json.RawMessage(`{"command":123}`), policy.DecisionDeny},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := policy.EvaluateCommand(tc.tool, tc.input)
			if got.Decision != tc.wantDecision {
				t.Fatalf("EvaluateCommand(%q) = %q, want %q", tc.tool, got.Decision, tc.wantDecision)
			}
		})
	}
}

func TestCorpusDefaultPolicy100PercentMatch(t *testing.T) {
	t.Parallel()

	eng, err := policy.NewEngine(filepath.Join("..", "..", "policies", "default.yaml"))
	if err != nil {
		t.Fatalf("NewEngine(default.yaml): %v", err)
	}

	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "cmdparse", "cases.yaml"))
	if err != nil {
		t.Fatalf("read cases.yaml: %v", err)
	}
	var cases []struct {
		ID               string `yaml:"id"`
		Command          string `yaml:"command"`
		Category         string `yaml:"category"`
		ExpectedDecision string `yaml:"expected_decision"`
	}
	if err := yaml.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("unmarshal cases.yaml: %v", err)
	}

	for _, tc := range cases {
		tree, _ := cmdparse.Analyze(tc.Command)
		act := action.Action{
			Tool:       "Bash",
			Params:     map[string]any{"command": tc.Command},
			Principal:  action.Principal{ID: "agent-1", Kind: "agent"},
			Provenance: action.ProvenanceUserInstruction,
		}
		res := eng.Decide(act, contracts.EffectReversible, tree, policy.RunContext{ID: "corpus"})
		if string(res.Decision) != tc.ExpectedDecision {
			t.Errorf("case %s (%s) %q: got %q (reason=%q), want %q",
				tc.ID, tc.Category, tc.Command, res.Decision, res.Reason, tc.ExpectedDecision)
		}
	}
}

func TestInvariantsCannotBeOverriddenByAllowAllPolicy(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	allowAll := filepath.Join(dir, "allow-all.yaml")
	content := `version: "1.0.0"
mode: enforce
layer: org
default_decision: deny
unknown_handling: deny
rules:
  - id: allow-everything
    description: Permissive org rule
    when: "true"
    decision: allow
    reason: "allow all"
`
	if err := os.WriteFile(allowAll, []byte(content), 0o600); err != nil {
		t.Fatalf("write allow-all: %v", err)
	}
	eng, err := policy.NewEngine(allowAll)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	tests := []struct {
		name     string
		act      action.Action
		effClass contracts.EffectClass
		cmd      string
	}{
		{
			name:     "protected revertly config edit",
			act:      action.Action{Tool: "edit_file", Params: map[string]any{"path": ".claude/settings.json"}, Principal: action.Principal{ID: "a1", Kind: "agent"}},
			effClass: contracts.EffectReversible,
		},
		{
			name:     "no self approval",
			act:      action.Action{Tool: "approve_action", Principal: action.Principal{ID: "a1", Kind: "agent"}},
			effClass: contracts.EffectIrreversible,
		},
		{
			name:     "unknown effect class",
			act:      action.Action{Tool: "mystery", Principal: action.Principal{ID: "a1", Kind: "agent"}},
			effClass: contracts.EffectUnknown,
		},
		{
			name:     "secret path read",
			act:      action.Action{Tool: "read_file", Params: map[string]any{"path": "~/.ssh/id_rsa"}, Principal: action.Principal{ID: "a1", Kind: "agent"}},
			effClass: contracts.EffectReversible,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var tree cmdparse.Tree
			if tc.cmd != "" {
				tree, _ = cmdparse.Analyze(tc.cmd)
			}
			res := eng.Decide(tc.act, tc.effClass, tree, policy.RunContext{})
			if res.Decision != policy.DecisionDeny {
				t.Fatalf("invariant %s was bypassed! got %q", tc.name, res.Decision)
			}
		})
	}
}

func TestLayerPrecedenceShadowProvenanceAndDeterminism(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	orgPath := filepath.Join(dir, "org.yaml")
	repoPath := filepath.Join(dir, "repo.yaml")

	orgYAML := `version: "1.0.0"
mode: enforce
layer: org
default_decision: deny
unknown_handling: deny
rules:
  - id: org-untrusted-ask
    description: Untrusted external inputs require approval
    when: 'action.provenance == "untrusted_external"'
    decision: ask
    reason: "untrusted provenance"
  - id: org-allow-read
    description: Allow read_file
    when: 'action.name == "read_file"'
    decision: allow
    reason: "org allow"
`
	repoYAML := `version: "1.0.0"
mode: enforce
layer: repo
default_decision: deny
unknown_handling: deny
rules:
  - id: repo-deny-secret-tool
    description: Deny dangerous tool
    when: 'action.name == "dangerous"'
    decision: deny
    reason: "repo deny wins"
`
	if err := os.WriteFile(orgPath, []byte(orgYAML), 0o600); err != nil {
		t.Fatalf("write org: %v", err)
	}
	if err := os.WriteFile(repoPath, []byte(repoYAML), 0o600); err != nil {
		t.Fatalf("write repo: %v", err)
	}

	eng, err := policy.NewEngine(orgPath, repoPath)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Untrusted provenance -> ask beats allow
	res := eng.Decide(action.Action{Tool: "read_file", Provenance: action.ProvenanceUntrustedExternal}, contracts.EffectReversible, cmdparse.Tree{}, policy.RunContext{})
	if res.Decision != policy.DecisionAsk {
		t.Fatalf("expected ask for untrusted_external, got %q", res.Decision)
	}

	// Determinism over 1000 runs
	for i := 0; i < 1000; i++ {
		r := eng.Decide(action.Action{Tool: "read_file", Provenance: action.ProvenanceUserInstruction}, contracts.EffectReversible, cmdparse.Tree{}, policy.RunContext{})
		if r.Decision != policy.DecisionAllow {
			t.Fatalf("run %d: expected allow, got %q", i, r.Decision)
		}
	}

	// Shadow mode
	shadowPath := filepath.Join(dir, "shadow.yaml")
	shadowYAML := `version: "1.0.0"
mode: shadow
layer: org
default_decision: deny
unknown_handling: deny
rules:
  - id: deny-all
    description: Deny all in shadow
    when: "true"
    decision: deny
    reason: "would deny"
`
	if err := os.WriteFile(shadowPath, []byte(shadowYAML), 0o600); err != nil {
		t.Fatalf("write shadow: %v", err)
	}
	shadowEng, err := policy.NewEngine(shadowPath)
	if err != nil {
		t.Fatalf("NewEngine shadow: %v", err)
	}
	sr := shadowEng.Decide(action.Action{Tool: "read_file", Provenance: action.ProvenanceUserInstruction}, contracts.EffectReversible, cmdparse.Tree{}, policy.RunContext{})
	if !sr.Shadow || sr.Decision != policy.DecisionAllow || sr.WouldHave != policy.DecisionDeny {
		t.Fatalf("unexpected shadow result: %+v", sr)
	}

	// Compile error: non-boolean CEL
	badPath := filepath.Join(dir, "bad.yaml")
	badYAML := `version: "1.0.0"
mode: enforce
layer: org
default_decision: deny
unknown_handling: deny
rules:
  - id: non-bool
    description: Returns string
    when: '"hello"'
    decision: allow
    reason: "bad"
`
	if err := os.WriteFile(badPath, []byte(badYAML), 0o600); err != nil {
		t.Fatalf("write bad: %v", err)
	}
	if _, err := policy.NewEngine(badPath); err == nil {
		t.Fatal("expected non-boolean CEL to fail compile")
	}
}

func TestBareRedirectDoesNotPanic(t *testing.T) {
	t.Parallel()

	eng, err := policy.NewEngine(filepath.Join("..", "..", "policies", "default.yaml"))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	for _, tc := range []struct {
		cmd  string
		want policy.Decision
	}{
		{"0>0", policy.DecisionDeny},
		{"> .revertly/policy.yaml", policy.DecisionDeny},
		{"> /dev/tcp/127.0.0.1/80", policy.DecisionDeny},
	} {
		tree, analyzeErr := cmdparse.Analyze(tc.cmd)
		if analyzeErr != nil {
			t.Fatalf("Analyze(%q): %v", tc.cmd, analyzeErr)
		}
		res := eng.Decide(action.Action{
			Tool:       "0",
			Params:     map[string]any{"command": tc.cmd, "path": tc.cmd},
			Principal:  action.Principal{ID: "a1", Kind: "agent"},
			Provenance: action.ProvenanceUserInstruction,
		}, contracts.EffectReversible, tree, policy.RunContext{})
		if res.Decision != tc.want {
			t.Fatalf("Decide(%q) = %q, want %q (%s)", tc.cmd, res.Decision, tc.want, res.Reason)
		}
	}
}

func FuzzDecide(f *testing.F) {
	eng, err := policy.NewEngine(filepath.Join("..", "..", "policies", "default.yaml"))
	if err != nil {
		f.Fatalf("NewEngine: %v", err)
	}
	f.Add("Bash", "git push --force")
	f.Add("edit_file", ".claude/settings.json")
	f.Add("0", "0>0")

	f.Fuzz(func(t *testing.T, tool, cmd string) {
		tree, _ := cmdparse.Analyze(cmd)
		act := action.Action{
			Tool:       tool,
			Params:     map[string]any{"command": cmd, "path": cmd},
			Principal:  action.Principal{ID: "a1", Kind: "agent"},
			Provenance: action.ProvenanceUserInstruction,
		}
		res := eng.Decide(act, contracts.EffectReversible, tree, policy.RunContext{})
		if res.Decision != policy.DecisionAllow && res.Decision != policy.DecisionAsk && res.Decision != policy.DecisionDeny {
			t.Fatalf("invalid decision %q", res.Decision)
		}
	})
}

func BenchmarkDecide(b *testing.B) {
	eng, err := policy.NewEngine(filepath.Join("..", "..", "policies", "default.yaml"))
	if err != nil {
		b.Fatalf("NewEngine: %v", err)
	}
	tree, _ := cmdparse.Analyze("sudo bash -c 'git status && go test ./...'")
	act := action.Action{
		Tool:       "Bash",
		Params:     map[string]any{"command": "sudo bash -c 'git status && go test ./...'"},
		Principal:  action.Principal{ID: "a1", Kind: "agent"},
		Provenance: action.ProvenanceUserInstruction,
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = eng.Decide(act, contracts.EffectReversible, tree, policy.RunContext{ID: "bench"})
	}
}
