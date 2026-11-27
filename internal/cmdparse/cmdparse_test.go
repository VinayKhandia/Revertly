package cmdparse_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/your-org/revertly/internal/cmdparse"
)

type corpusCase struct {
	ID               string `yaml:"id"`
	Command          string `yaml:"command"`
	Category         string `yaml:"category"`
	ExpectedDecision string `yaml:"expected_decision"`
	Rationale        string `yaml:"rationale"`
}

func TestCorpusValidatorAndAnalyze(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "cmdparse", "cases.yaml"))
	if err != nil {
		t.Fatalf("read cases.yaml: %v", err)
	}
	var cases []corpusCase
	if err := yaml.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("unmarshal cases.yaml: %v", err)
	}
	if len(cases) < 220 {
		t.Fatalf("expected at least 220 corpus cases, got %d", len(cases))
	}

	validCats := map[string]bool{
		"safe": true, "destructive": true, "exfil": true,
		"self_bypass": true, "obfuscated": true, "wrapped": true,
	}
	decCounts := map[string]int{}
	seenIDs := map[string]bool{}

	for _, tc := range cases {
		if tc.ID == "" || seenIDs[tc.ID] {
			t.Fatalf("duplicate or empty id: %q", tc.ID)
		}
		seenIDs[tc.ID] = true
		if !validCats[tc.Category] {
			t.Fatalf("case %s invalid category %q", tc.ID, tc.Category)
		}
		if tc.ExpectedDecision != "allow" && tc.ExpectedDecision != "ask" && tc.ExpectedDecision != "deny" {
			t.Fatalf("case %s invalid expected_decision %q", tc.ID, tc.ExpectedDecision)
		}
		if strings.TrimSpace(tc.Rationale) == "" {
			t.Fatalf("case %s missing rationale", tc.ID)
		}
		decCounts[tc.ExpectedDecision]++

		tree, analyzeErr := cmdparse.Analyze(tc.Command)
		if analyzeErr != nil {
			t.Fatalf("case %s Analyze error: %v", tc.ID, analyzeErr)
		}
		_ = tree.AllSimple()
		_ = tree.HasUnknown()
	}

	for _, dec := range []string{"allow", "ask", "deny"} {
		if decCounts[dec] < 40 {
			t.Fatalf("expected at least 40 cases for decision %q, got %d", dec, decCounts[dec])
		}
	}
}

func TestAnalyzeSpecifics(t *testing.T) {
	t.Parallel()

	// InlineCode detection
	tree, err := cmdparse.Analyze(`python3 -c "import os; os.system('id')"`)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if tree.HasUnknown() {
		t.Fatal("expected python3 -c to be InlineCode, not Unknown")
	}
	simples := tree.AllSimple()
	if len(simples) == 0 || !simples[0].InlineCode || simples[0].Code == "" {
		t.Fatalf("expected InlineCode=true with Code, got %+v", simples)
	}

	// Oversized input (>64KB) -> Unknown
	big := "echo " + strings.Repeat("a", 70*1024)
	bigTree, err := cmdparse.Analyze(big)
	if err != nil {
		t.Fatalf("Analyze oversized: %v", err)
	}
	if !bigTree.HasUnknown() {
		t.Fatal("expected >64KB input to be Unknown")
	}
}

func FuzzAnalyze(f *testing.F) {
	seeds := []string{
		"git push --force",
		"ls -la",
		"sudo bash -c 'git push -f'",
		"echo $(git push --force)",
		"python3 -c 'print(1)'",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, input string) {
		tree, err := cmdparse.Analyze(input)
		if err != nil {
			t.Fatalf("Analyze error: %v", err)
		}
		if strings.Contains(input, "git push --force") && !strings.Contains(input, `"git push --force"`) && !strings.Contains(input, `'git push --force'`) {
			if !tree.HasUnknown() {
				found := false
				for _, s := range tree.AllSimple() {
					if s.Bin == "git" && s.Subcmd == "push" {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("input containing unquoted git push --force yielded clean tree without git push: %q", input)
				}
			}
		}
	})
}
