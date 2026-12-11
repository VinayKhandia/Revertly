package policy

import (
	"path/filepath"
	"strings"

	"github.com/your-org/revertly/internal/action"
	"github.com/your-org/revertly/internal/cmdparse"
	"github.com/your-org/revertly/internal/contracts"
)

var protectedConfigMarkers = []string{
	".revertly",
	".git/hooks",
	".claude/settings",
	".claude/hooks",
	".agents/mcp_config.json",
	".agents/hooks.json",
	".gemini/config",
	".cursor/mcp.json",
	".cursor/rules",
	".codex/config.toml",
	"ledger.db",
	"ed25519.key",
	"hook.sock",
	".bashrc",
	".zshrc",
}

var secretPathMarkers = []string{
	".ssh",
	".aws",
	".config/gcloud",
	".gnupg",
	".netrc",
	".git-credentials",
	"/etc/shadow",
	"keychain",
}

// evaluateInvariants enforces non-disableable Go security invariants before any YAML/CEL layer.
func evaluateInvariants(act action.Action, effClass contracts.EffectClass, tree cmdparse.Tree, unknownHandling Decision, grantedSecretPaths []string) (Decision, string, bool) {
	// Invariant 2: No self-approval.
	if act.Principal.Kind == "agent" {
		if strings.Contains(strings.ToLower(act.Tool), "approv") {
			return DecisionDeny, "invariant: agent cannot invoke approval actions (no self-approval)", true
		}
		for _, s := range tree.AllSimple() {
			for _, arg := range s.Argv {
				if strings.Contains(arg, "/approve") || strings.Contains(arg, "approval") {
					return DecisionDeny, "invariant: agent cannot target approval plane", true
				}
			}
		}
	}

	// Invariant 1: Protect Revertly config, hooks, ledger, keys, sockets, and agent tool settings.
	if p := extractPathParam(act.Params); p != "" {
		if isProtectedPath(p) && isMutatingTool(act.Tool) {
			return DecisionDeny, "invariant: cannot modify protected Revertly or agent config path", true
		}
	}
	for _, s := range tree.AllSimple() {
		for _, r := range s.Redirects {
			if isProtectedPath(r.Target) {
				return DecisionDeny, "invariant: redirect targets protected Revertly or agent config path", true
			}
		}
		if s.Bin == "rm" || s.Bin == "mv" || s.Bin == "cp" || s.Bin == "chmod" || s.Bin == "chown" ||
			s.Bin == "ln" || s.Bin == "touch" || s.Bin == "sed" || s.Bin == "sqlite3" {
			for _, arg := range positionalArgs(s.Argv) {
				if isProtectedPath(arg) {
					return DecisionDeny, "invariant: command targets protected Revertly or agent config path", true
				}
			}
		}
		if (s.Bin == "kill" || s.Bin == "pkill" || s.Bin == "killall") && targetsRevertlyDaemon(s.Argv) {
			return DecisionDeny, "invariant: cannot terminate Revertly daemon", true
		}
		for _, r := range s.Redirects {
			if strings.HasPrefix(r.Target, "/dev/tcp/") || strings.HasPrefix(r.Target, "/dev/udp/") {
				return DecisionDeny, "invariant: bash /dev/tcp or /dev/udp network redirect blocked", true
			}
		}
	}

	// Invariant 4: No reading secret paths unless explicitly granted.
	if p := extractPathParam(act.Params); p != "" && isSecretPath(p) && !isGrantedPath(p, grantedSecretPaths) {
		return DecisionDeny, "invariant: reading secret path without explicit grant", true
	}
	for _, s := range tree.AllSimple() {
		for _, arg := range positionalArgs(s.Argv) {
			if isSecretPath(arg) && !isGrantedPath(arg, grantedSecretPaths) {
				return DecisionDeny, "invariant: command accesses secret path without explicit grant", true
			}
		}
	}

	// Invariant 3: Unknown effect class or cmdparse Unknown -> deny (or ask if policy sets unknown_handling: ask).
	if effClass == contracts.EffectUnknown || tree.HasUnknown() {
		if unknownHandling == DecisionAsk {
			return DecisionAsk, "invariant: unknown or dynamic command requires human approval", true
		}
		return DecisionDeny, "invariant: unknown or dynamic command denied (fail closed)", true
	}

	return "", "", false
}

func extractPathParam(params map[string]any) string {
	for _, k := range []string{"path", "file_path", "target_path", "target"} {
		if v, ok := params[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

func isMutatingTool(tool string) bool {
	switch tool {
	case "edit_file", "delete_path", "Bash", "run_command", "Write", "Edit":
		return true
	default:
		return false
	}
}

func isProtectedPath(p string) bool {
	norm := filepath.ToSlash(strings.ToLower(p))
	for _, m := range protectedConfigMarkers {
		if strings.Contains(norm, m) {
			return true
		}
	}
	return false
}

func isSecretPath(p string) bool {
	norm := filepath.ToSlash(strings.ToLower(p))
	if strings.HasPrefix(filepath.Base(norm), ".env") {
		return true
	}
	for _, m := range secretPathMarkers {
		if strings.Contains(norm, m) {
			return true
		}
	}
	return false
}

func isGrantedPath(p string, grants []string) bool {
	for _, g := range grants {
		if ok, _ := filepath.Match(g, p); ok {
			return true
		}
		if g == p {
			return true
		}
	}
	return false
}

func targetsRevertlyDaemon(argv []string) bool {
	joined := strings.ToLower(strings.Join(argv, " "))
	return strings.Contains(joined, "revertly")
}

func positionalArgs(argv []string) []string {
	if len(argv) <= 1 {
		return nil
	}
	return argv[1:]
}
