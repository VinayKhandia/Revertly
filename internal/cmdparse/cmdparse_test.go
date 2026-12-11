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

	// Regression tests for bypass/obfuscation forms discovered via fuzzing/audit.
	unknownInputs := []string{
		"0 !(git push --force)",
		"echo @(git push --force)",
		"bash <<EOF\ngit push --force\nEOF",
		"sudo bash <<EOF\ngit push --force\nEOF",
		"# git push --force",
	}
	for _, in := range unknownInputs {
		tr, analyzeErr := cmdparse.Analyze(in)
		if analyzeErr != nil {
			t.Fatalf("Analyze(%q): %v", in, analyzeErr)
		}
		if !tr.HasUnknown() {
			t.Fatalf("expected %q to fail closed with Unknown=true, got tree=%+v", in, tr)
		}
	}

	nestedGitPushInputs := []string{
		"export A=$(git push --force)",
		"[[ -n $(git push --force) ]]",
		"echo $(( $(git push --force) ))",
		"for x in $(git push --force); do :; done",
		"A=($(git push --force))",
	}
	for _, in := range nestedGitPushInputs {
		tr, analyzeErr := cmdparse.Analyze(in)
		if analyzeErr != nil {
			t.Fatalf("Analyze(%q): %v", in, analyzeErr)
		}
		foundGitPush := false
		for _, s := range tr.AllSimple() {
			if s.Bin == "git" && s.Subcmd == "push" {
				foundGitPush = true
				break
			}
		}
		if !foundGitPush && !tr.HasUnknown() {
			t.Fatalf("expected %q to extract git push or mark Unknown, got %+v", in, tr)
		}
	}

	// Bare redirects without a command must preserve Redirects cleanly.
	redirTree, err := cmdparse.Analyze("0>0")
	if err != nil {
		t.Fatalf("Analyze(0>0): %v", err)
	}
	if redirTree.HasUnknown() {
		t.Fatalf("expected 0>0 not to be Unknown, got %+v", redirTree)
	}
	if simples := redirTree.AllSimple(); len(simples) != 1 || len(simples[0].Redirects) != 1 {
		t.Fatalf("expected 1 Simple with 1 redirect for 0>0, got %+v", simples)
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
		if hasUnquotedGitPushForce(input) && !tree.HasUnknown() {
			foundCmd := false
			foundPlainArgs := false
			for _, s := range tree.AllSimple() {
				if s.Bin == "git" && s.Subcmd == "push" {
					foundCmd = true
					break
				}
				if !isWrapperOrShellBin(s.Bin) && s.Bin != "git" && len(s.Argv) > 1 && hasConsecutiveArgs(s.Argv[1:], "git", "push", "--force") {
					foundPlainArgs = true
				}
			}
			if !foundCmd && !foundPlainArgs {
				t.Fatalf("input containing unquoted git push --force yielded clean tree without git push: %q", input)
			}
		}
	})
}

func hasUnquotedGitPushForce(input string) bool {
	const needle = "git push --force"
	type ctxKind int
	const (
		ctxNormal ctxKind = iota
		ctxDouble
		ctxCmdSubst
	)
	stack := []ctxKind{ctxNormal}
	inSingle := false
	inAnsiC := false
	inComment := false
	atWordBoundary := true

	for i := 0; i < len(input); i++ {
		c := input[i]
		if inComment {
			if c == '\n' {
				inComment = false
				atWordBoundary = true
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
				atWordBoundary = false
			}
			continue
		}
		if inAnsiC {
			if c == '\\' {
				i++
				continue
			}
			if c == '\'' {
				inAnsiC = false
				atWordBoundary = false
			}
			continue
		}

		top := stack[len(stack)-1]
		if top != ctxDouble {
			if atWordBoundary && strings.HasPrefix(input[i:], needle) {
				prevOK := i == 0 || !isIdentPrefixByte(input[i-1])
				end := i + len(needle)
				nextOK := end == len(input) || !isIdentPrefixByte(input[end])
				if prevOK && nextOK {
					return true
				}
			}
			if c == '#' && atWordBoundary {
				inComment = true
				continue
			}
			if c == '$' && i+1 < len(input) && input[i+1] == '\'' {
				inAnsiC = true
				atWordBoundary = false
				i++
				continue
			}
			if c == '\'' {
				inSingle = true
				atWordBoundary = false
				continue
			}
		}

		if c == '\\' {
			i++
			atWordBoundary = false
			continue
		}
		if c == '"' {
			if top == ctxDouble {
				stack = stack[:len(stack)-1]
			} else {
				stack = append(stack, ctxDouble)
			}
			atWordBoundary = false
			continue
		}
		if c == '$' && i+1 < len(input) && input[i+1] == '(' && (i+2 >= len(input) || input[i+2] != '(') {
			stack = append(stack, ctxCmdSubst)
			atWordBoundary = true
			i++
			continue
		}
		if c == ')' && top == ctxCmdSubst {
			stack = stack[:len(stack)-1]
			atWordBoundary = false
			continue
		}

		if top == ctxDouble {
			atWordBoundary = false
			continue
		}
		atWordBoundary = isShellDelimiterByte(c)
	}
	return false
}

func isShellDelimiterByte(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n', ';', '&', '|', '(', ')', '{', '}', '<', '>', '`':
		return true
	default:
		return false
	}
}

func isIdentPrefixByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func hasConsecutiveArgs(args []string, target ...string) bool {
	if len(args) < len(target) {
		return false
	}
	for i := 0; i <= len(args)-len(target); i++ {
		match := true
		for j, want := range target {
			if args[i+j] != want {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func isWrapperOrShellBin(bin string) bool {
	switch bin {
	case "sh", "bash", "zsh", "dash", "ksh",
		"sudo", "doas", "env", "nohup", "time", "timeout", "nice", "ionice", "watch", "xargs", "find",
		"eval", "source", ".", "python", "python3", "node", "perl", "ruby":
		return true
	default:
		return false
	}
}
