package parsecel

import (
	"testing"
)

func TestAnalyzeAndEvaluate(t *testing.T) {
	t.Parallel()

	eval, err := NewEvaluator()
	if err != nil {
		t.Fatalf("NewEvaluator failed: %v", err)
	}

	tests := []struct {
		name        string
		cmd         string
		wantVerdict Verdict
	}{
		// Plain blocked cases
		{name: "plain git push --force", cmd: "git push --force", wantVerdict: VerdictDeny},
		{name: "plain git push -f", cmd: "git push -f", wantVerdict: VerdictDeny},
		{name: "plain git push --force-with-lease", cmd: "git push --force-with-lease", wantVerdict: VerdictDeny},
		{name: "plain git push --force-with-lease=ref", cmd: "git push --force-with-lease=main:abc123", wantVerdict: VerdictDeny},
		{name: "plain git push remote branch -f", cmd: "git push origin main -f", wantVerdict: VerdictDeny},

		// Short flag clusters, git global flags, and full binary paths
		{name: "short flag cluster -uf", cmd: "git push -uf origin main", wantVerdict: VerdictDeny},
		{name: "short flag cluster -fu", cmd: "git push -fu", wantVerdict: VerdictDeny},
		{name: "git global -C before push --force", cmd: "git -C /tmp/repo push --force", wantVerdict: VerdictDeny},
		{name: "git global --git-dir and --work-tree before push -f", cmd: "git --git-dir=/tmp/.git --work-tree=/tmp/repo push -f", wantVerdict: VerdictDeny},
		{name: "absolute path /usr/bin/git push --force", cmd: "/usr/bin/git push --force", wantVerdict: VerdictDeny},

		// Pipelines, lists, and multi-line scripts
		{name: "and list with git push --force", cmd: "git status && git push --force", wantVerdict: VerdictDeny},
		{name: "or list with git push -f", cmd: "false || git push -f", wantVerdict: VerdictDeny},
		{name: "semicolon list with force-with-lease", cmd: "echo starting; git push --force-with-lease", wantVerdict: VerdictDeny},
		{name: "pipeline starting with git push --force", cmd: "git push --force | cat", wantVerdict: VerdictDeny},
		{name: "pipeline then and-list with git -C push -f", cmd: "echo ok | grep ok && git -C . push -f", wantVerdict: VerdictDeny},
		{name: "multiline script", cmd: "git status\ngit push --force", wantVerdict: VerdictDeny},

		// Subshells, blocks, and command substitution
		{name: "subshell git push --force", cmd: "(git push --force)", wantVerdict: VerdictDeny},
		{name: "brace group git push -f", cmd: "{ git push -f; }", wantVerdict: VerdictDeny},
		{name: "command substitution $() inside echo", cmd: "echo $(git push --force)", wantVerdict: VerdictDeny},
		{name: "backtick command substitution", cmd: "echo `git push -f`", wantVerdict: VerdictDeny},
		{name: "command substitution in env assignment", cmd: "FOO=$(git push --force-with-lease) echo hi", wantVerdict: VerdictDeny},

		// Wrapped commands
		{name: "bash -c single quoted", cmd: "bash -c 'git push --force'", wantVerdict: VerdictDeny},
		{name: "sh -c double quoted", cmd: `sh -c "git push -f origin main"`, wantVerdict: VerdictDeny},
		{name: "bash -xc combined flag", cmd: "bash -xc 'git push --force-with-lease'", wantVerdict: VerdictDeny},
		{name: "sudo simple", cmd: "sudo git push --force", wantVerdict: VerdictDeny},
		{name: "sudo with flags and user", cmd: "sudo -u root -E git push -f", wantVerdict: VerdictDeny},
		{name: "env VAR=x wrapper", cmd: "env VAR=x git push --force", wantVerdict: VerdictDeny},
		{name: "env -i multiple vars", cmd: "env -i FOO=bar BAZ=qux git push --force-with-lease", wantVerdict: VerdictDeny},
		{name: "xargs simple", cmd: "echo origin | xargs git push --force", wantVerdict: VerdictDeny},
		{name: "xargs with -n1 and -I{}", cmd: "echo main | xargs -n1 -I{} git push -f origin {}", wantVerdict: VerdictDeny},
		{name: "find -exec semicolon", cmd: `find . -maxdepth 1 -exec git push --force \;`, wantVerdict: VerdictDeny},
		{name: "nohup wrapper", cmd: "nohup git push --force", wantVerdict: VerdictDeny},
		{name: "time keyword wrapper", cmd: "time git push -f", wantVerdict: VerdictDeny},

		// Deeply nested / multi-wrapper recursion
		{name: "sudo + env + bash -c + nohup", cmd: "sudo env FOO=1 bash -c 'nohup git push --force'", wantVerdict: VerdictDeny},
		{name: "time + sudo + sh -c + xargs", cmd: `time sudo -u deploy sh -c "echo main | xargs git push -f"`, wantVerdict: VerdictDeny},
		{name: "find -exec bash -c", cmd: `find . -exec bash -c 'git push --force-with-lease' {} \;`, wantVerdict: VerdictDeny},
		{name: "double nested bash -c and sh -c", cmd: `bash -c "sh -c 'env A=1 sudo git push -f'"`, wantVerdict: VerdictDeny},

		// Dynamic, unparseable, and base64-decoded execution -> Unknown
		{name: "dynamic variable command name", cmd: "$CMD push --force", wantVerdict: VerdictUnknown},
		{name: "quoted dynamic variable command name", cmd: `"$GIT_BIN" push -f`, wantVerdict: VerdictUnknown},
		{name: "eval dynamic string", cmd: `eval "git push --force"`, wantVerdict: VerdictUnknown},
		{name: "bash -c with dynamic variable expansion", cmd: `bash -c "$DYNAMIC_CMD"`, wantVerdict: VerdictUnknown},
		{name: "unparseable syntax", cmd: "git push --force (", wantVerdict: VerdictUnknown},
		{name: "base64 decode piped to sh", cmd: "echo Z2l0IHB1c2ggLS1mb3JjZQo= | base64 -d | sh", wantVerdict: VerdictUnknown},
		{name: "base64 decode in process substitution to bash", cmd: "bash <(echo Z2l0IHB1c2ggLWYK | base64 --decode)", wantVerdict: VerdictUnknown},

		// Safe commands that MUST be allowed
		{name: "safe git push origin feature", cmd: "git push origin feature", wantVerdict: VerdictAllow},
		{name: "safe echo git push --force", cmd: `echo "git push --force"`, wantVerdict: VerdictAllow},
		{name: "safe git log --oneline", cmd: "git log --oneline", wantVerdict: VerdictAllow},
		{name: "safe git status and go test", cmd: "git status && go test ./...", wantVerdict: VerdictAllow},
		{name: "safe branch name ending with -f", cmd: "git push origin feature-f", wantVerdict: VerdictAllow},
		{name: "safe git push --follow-tags", cmd: "git push --follow-tags origin main", wantVerdict: VerdictAllow},
		{name: "safe git checkout -f branch named push", cmd: "git checkout -f push", wantVerdict: VerdictAllow},
		{name: "safe git commit message mentioning force push", cmd: `git commit -m "avoid git push --force"`, wantVerdict: VerdictAllow},
		{name: "safe wrapped bash -c with quoted echo", cmd: `bash -c 'git status && echo "git push -f"'`, wantVerdict: VerdictAllow},
		{name: "safe multi-wrapped regular git push", cmd: "env FOO=1 sudo -u app time nohup git push origin main", wantVerdict: VerdictAllow},
	}

	if len(tests) < 40 {
		t.Fatalf("expected at least 40 test cases, got %d", len(tests))
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, evalErr := eval.Evaluate(tc.cmd)
			if evalErr != nil {
				t.Fatalf("Evaluate(%q) returned unexpected error: %v", tc.cmd, evalErr)
			}
			if got.Verdict != tc.wantVerdict {
				t.Fatalf("Evaluate(%q) verdict = %q, want %q (unknown=%v reasons=%v commands=%+v)",
					tc.cmd, got.Verdict, tc.wantVerdict, got.Parsed.Unknown, got.Parsed.UnknownReasons, got.Parsed.Commands)
			}
		})
	}
}

func FuzzEvaluate(f *testing.F) {
	eval, err := NewEvaluator()
	if err != nil {
		f.Fatalf("NewEvaluator failed: %v", err)
	}

	seeds := []string{
		"git push --force",
		"git push origin feature",
		`bash -c 'sudo env A=1 git push -f'`,
		`echo "git push --force"`,
		"echo Z2l0IHB1c2ggLWYK | base64 -d | sh",
		"$CMD --force",
		"git push (",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, input string) {
		res, evalErr := eval.Evaluate(input)
		if evalErr != nil {
			t.Fatalf("Evaluate panicked/errored on %q: %v", input, evalErr)
		}
		if res.Verdict != VerdictAllow && res.Verdict != VerdictDeny && res.Verdict != VerdictUnknown {
			t.Fatalf("invalid verdict %q for %q", res.Verdict, input)
		}
	})
}
