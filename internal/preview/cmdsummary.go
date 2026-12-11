package preview

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/your-org/revertly/internal/action"
	"github.com/your-org/revertly/internal/approval"
	"github.com/your-org/revertly/internal/cmdparse"
	"github.com/your-org/revertly/internal/ledger"
)

func extractCommandString(act action.Action) string {
	for _, key := range []string{"command", "cmd"} {
		if raw, ok := act.Params[key].(string); ok && strings.TrimSpace(raw) != "" {
			return raw
		}
	}
	if rawArgv, ok := act.Params["argv"].([]any); ok && len(rawArgv) > 0 {
		parts := make([]string, 0, len(rawArgv))
		for _, item := range rawArgv {
			if s, ok := item.(string); ok {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
	}
	if rawArgv, ok := act.Params["argv"].([]string); ok && len(rawArgv) > 0 {
		return strings.Join(rawArgv, " ")
	}
	return ""
}

func summarizeCommand(act action.Action, redactor ledger.Redactor) CommandDryRun {
	if redactor == nil {
		redactor = ledger.DefaultRedactor{}
	}
	cmdStr := extractCommandString(act)
	if strings.TrimSpace(cmdStr) == "" {
		return CommandDryRun{
			Steps:          []string{},
			PathsTouched:   approval.ExtractActionPaths(act.Params),
			DangerousFlags: []string{},
		}
	}

	// Static AST analysis only -- commands are NEVER executed during preview.
	tree, _ := cmdparse.Analyze(cmdStr)

	out := CommandDryRun{
		RawCommand:     redactor.Redact(cmdStr),
		Steps:          []string{},
		PathsTouched:   []string{},
		DangerousFlags: []string{},
		HasUnknown:     tree.HasUnknown(),
		UnknownReason:  redactor.Redact(strings.TrimSpace(tree.Reason)),
	}

	pathSet := make(map[string]bool)
	addPath := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		redacted := redactor.Redact(filepath.ToSlash(trimmed))
		pathSet[redacted] = true
	}
	for _, p := range approval.ExtractActionPaths(act.Params) {
		addPath(p)
	}

	flagSet := make(map[string]bool)
	addFlag := func(flag string) {
		trimmed := strings.TrimSpace(flag)
		if trimmed != "" {
			flagSet[trimmed] = true
		}
	}

	if out.HasUnknown {
		addFlag("unknown-ast")
	}

	simples := tree.AllSimple()
	for _, s := range simples {
		if s.Bin == "" && len(s.Argv) == 0 && !s.Unknown {
			continue
		}
		if s.Unknown {
			addFlag("unknown-ast")
			if out.UnknownReason == "" && s.Reason != "" {
				out.UnknownReason = redactor.Redact(s.Reason)
			}
		}

		// Plain-language step summary.
		switch {
		case s.Unknown:
			raw := singleLineSnippet(redactor.Redact(strings.Join(s.Argv, " ")), 80)
			if raw == "" || raw == s.Bin {
				raw = singleLineSnippet(out.RawCommand, 80)
			}
			out.Steps = append(out.Steps, fmt.Sprintf("Dynamic/unparseable step `%s` (%s)", raw, nonEmptyOr(redactor.Redact(s.Reason), "unknown syntax")))
		case s.InlineCode:
			snippet := singleLineSnippet(redactor.Redact(s.Code), 80)
			out.Steps = append(out.Steps, fmt.Sprintf("Run inline %s script (%s)", s.Bin, snippet))
			addFlag("inline-code")
		default:
			redactedCmd := redactor.Redact(strings.Join(s.Argv, " "))
			step := fmt.Sprintf("Run `%s`", redactedCmd)
			if len(s.Redirects) > 0 {
				var redirs []string
				for _, rd := range s.Redirects {
					redirs = append(redirs, fmt.Sprintf("%s %s", rd.Op, redactor.Redact(rd.Target)))
				}
				step += " (redirects: " + strings.Join(redirs, ", ") + ")"
			}
			out.Steps = append(out.Steps, step)
		}

		if len(s.Redirects) > 0 {
			for _, rd := range s.Redirects {
				addPath(rd.Target)
				switch rd.Op {
				case ">", ">|", "&>":
					addFlag("redirect-overwrite")
				case ">>", "&>>":
					addFlag("redirect-append")
				}
			}
		}

		collectCommandPaths(s, addPath)
		collectDangerousFlags(s, addFlag)
	}

	// Detect pipeline to shell (e.g., curl ... | sh).
	tree.Walk(func(n cmdparse.Node) bool {
		if p, ok := n.(cmdparse.Pipeline); ok && len(p.Stages) >= 2 {
			last := p.Stages[len(p.Stages)-1]
			if ls, ok := last.(cmdparse.Simple); ok && (ls.Bin == "sh" || ls.Bin == "bash" || ls.Bin == "zsh") {
				addFlag("pipe-to-shell")
			}
		}
		return true
	})

	for p := range pathSet {
		out.PathsTouched = append(out.PathsTouched, p)
	}
	slices.Sort(out.PathsTouched)

	for f := range flagSet {
		out.DangerousFlags = append(out.DangerousFlags, f)
	}
	slices.Sort(out.DangerousFlags)

	out.Summary = buildCommandDryRunSentence(out)
	return out
}

func collectCommandPaths(s cmdparse.Simple, addPath func(string)) {
	if s.InlineCode {
		return
	}
	isShellWrapper := s.Bin == "bash" || s.Bin == "sh" || s.Bin == "zsh" || s.Bin == "eval"
	skipNext := false
	for _, arg := range s.Argv[min(1, len(s.Argv)):] {
		if skipNext {
			skipNext = false
			continue
		}
		if isShellWrapper && (arg == "-c" || arg == "-lc") {
			skipNext = true
			continue
		}
		if strings.HasPrefix(arg, "-") {
			if _, val, hasEq := strings.Cut(arg, "="); hasEq && looksLikePath(val) {
				addPath(val)
			}
			continue
		}
		if looksLikePath(arg) {
			addPath(arg)
		}
	}
}

func looksLikePath(arg string) bool {
	if arg == "" || strings.HasPrefix(arg, "http://") || strings.HasPrefix(arg, "https://") || strings.ContainsAny(arg, "\n\r") {
		return false
	}
	if strings.ContainsAny(arg, " \t") && !strings.HasPrefix(arg, "/") && !strings.HasPrefix(arg, "./") && !strings.HasPrefix(arg, "../") && !strings.HasPrefix(arg, "~/") {
		return false
	}
	if arg == "." || arg == ".." || arg == "~" {
		return true
	}
	return strings.HasPrefix(arg, "/") ||
		strings.HasPrefix(arg, "./") ||
		strings.HasPrefix(arg, "../") ||
		strings.HasPrefix(arg, "~/") ||
		strings.Contains(arg, "/")
}

func collectDangerousFlags(s cmdparse.Simple, addFlag func(string)) {
	switch s.Bin {
	case "sudo", "doas", "eval":
		addFlag(s.Bin)
	}
	for _, f := range s.Flags {
		switch {
		case f == "--force" || f == "-f" || f == "--force-with-lease" || f == "--no-verify" || f == "--hard" || f == "--privileged" || f == "-delete":
			addFlag(f)
		case (s.Bin == "rm" || s.Bin == "chmod" || s.Bin == "chown") && (strings.Contains(f, "r") || strings.Contains(f, "R") || f == "--recursive" || f == "--no-preserve-root"):
			addFlag(f)
		case s.Bin == "git" && s.Subcmd == "clean" && strings.Contains(f, "f"):
			addFlag(f)
		}
	}
}

func buildCommandDryRunSentence(d CommandDryRun) string {
	var parts []string
	if d.HasUnknown {
		parts = append(parts, fmt.Sprintf("Contains unparseable/dynamic shell construct (%s)", nonEmptyOr(d.UnknownReason, "unknown")))
	} else {
		parts = append(parts, fmt.Sprintf("Static dry-run identified %d command step(s)", len(d.Steps)))
	}
	if len(d.PathsTouched) > 0 {
		parts = append(parts, "touching "+strings.Join(d.PathsTouched, ", "))
	}
	if len(d.DangerousFlags) > 0 {
		parts = append(parts, "with dangerous flags ["+strings.Join(d.DangerousFlags, ", ")+"]")
	}
	return strings.Join(parts, "; ") + " (not executed during preview)."
}

func singleLineSnippet(s string, maxLen int) string {
	one := strings.Join(strings.Fields(s), " ")
	if len(one) <= maxLen {
		return one
	}
	return one[:maxLen] + "..."
}

func nonEmptyOr(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}
