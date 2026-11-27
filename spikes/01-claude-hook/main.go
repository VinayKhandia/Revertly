// Package main implements a throwaway Claude Code PreToolUse hook spike binary.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	decisionAllow = "allow"
	decisionDeny  = "deny"
	maxInputBytes = 1 << 20 // 1 MiB cap on stdin payload
)

type hookInput struct {
	HookEventName string          `json:"hook_event_name"`
	ToolName      string          `json:"tool_name"`
	ToolInput     json.RawMessage `json:"tool_input"`
}

type bashToolInput struct {
	Command *string `json:"command"`
}

type hookDecision struct {
	toolName string
	decision string
	reason   string
}

type hookSpecificOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
}

type hookResponse struct {
	HookSpecificOutput hookSpecificOutput `json:"hookSpecificOutput"`
}

type logEntry struct {
	Time     string `json:"time"`
	Tool     string `json:"tool"`
	Decision string `json:"decision"`
}

func evaluateInput(raw []byte) hookDecision {
	if len(bytes.TrimSpace(raw)) == 0 {
		return hookDecision{
			toolName: "unknown",
			decision: decisionDeny,
			reason:   "Blocked by Revertly spike: empty hook input (fail closed)",
		}
	}

	var in hookInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return hookDecision{
			toolName: "unknown",
			decision: decisionDeny,
			reason:   "Blocked by Revertly spike: malformed hook JSON (fail closed)",
		}
	}

	tool := strings.TrimSpace(in.ToolName)
	if tool == "" {
		return hookDecision{
			toolName: "unknown",
			decision: decisionDeny,
			reason:   "Blocked by Revertly spike: missing tool_name (fail closed)",
		}
	}

	if tool == "Bash" {
		var bashIn bashToolInput
		if err := json.Unmarshal(in.ToolInput, &bashIn); err != nil || bashIn.Command == nil {
			return hookDecision{
				toolName: tool,
				decision: decisionDeny,
				reason:   "Blocked by Revertly spike: Bash call missing string command (fail closed)",
			}
		}
		if strings.Contains(*bashIn.Command, "git push --force") {
			return hookDecision{
				toolName: tool,
				decision: decisionDeny,
				reason:   "Blocked by Revertly spike: Bash command contains 'git push --force'",
			}
		}
	}

	return hookDecision{
		toolName: tool,
		decision: decisionAllow,
		reason:   "Allowed by Revertly PreToolUse spike",
	}
}

func appendLog(logPath string, entry logEntry) error {
	cleanPath := filepath.Clean(logPath)
	dir := filepath.Dir(cleanPath)
	base := filepath.Base(cleanPath)

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create log dir: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open log root: %w", err)
	}
	defer func() { _ = root.Close() }()

	f, err := root.OpenFile(base, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open log file: %w", err)
	}
	defer func() { _ = f.Close() }()

	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal log entry: %w", err)
	}
	if _, err := fmt.Fprintf(f, "%s\n", line); err != nil {
		return fmt.Errorf("write log entry: %w", err)
	}
	return nil
}

func run(stdin io.Reader, stdout, _ io.Writer, logPath string, now func() time.Time) error {
	raw, err := io.ReadAll(io.LimitReader(stdin, maxInputBytes+1))
	if err != nil {
		return fmt.Errorf("read hook stdin: %w", err)
	}
	var dec hookDecision
	if len(raw) > maxInputBytes {
		dec = hookDecision{
			toolName: "unknown",
			decision: decisionDeny,
			reason:   "Blocked by Revertly spike: hook payload exceeds 1 MiB limit (fail closed)",
		}
	} else {
		dec = evaluateInput(raw)
	}

	entry := logEntry{
		Time:     now().UTC().Format(time.RFC3339Nano),
		Tool:     dec.toolName,
		Decision: dec.decision,
	}
	if err := appendLog(logPath, entry); err != nil {
		return fmt.Errorf("audit log failure (fail closed): %w", err)
	}

	resp := hookResponse{
		HookSpecificOutput: hookSpecificOutput{
			HookEventName:            "PreToolUse",
			PermissionDecision:       dec.decision,
			PermissionDecisionReason: dec.reason,
		},
	}
	outBytes, err := json.Marshal(resp)
	if err != nil {
		return fmt.Errorf("marshal hook response: %w", err)
	}
	if _, err := fmt.Fprintf(stdout, "%s\n", outBytes); err != nil {
		return fmt.Errorf("write hook response: %w", err)
	}
	return nil
}

func defaultLogPath() string {
	if env := strings.TrimSpace(os.Getenv("REVERTLY_STUBHOOK_LOG")); env != "" {
		return env
	}
	return filepath.Join(os.TempDir(), "revertly-stubhook.log")
}

func main() {
	var logPath string
	flag.StringVar(&logPath, "log", defaultLogPath(), "path to append JSONL hook decisions")
	flag.Parse()

	if err := run(os.Stdin, os.Stdout, os.Stderr, logPath, time.Now); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "stubhook fail-closed: %v\n", err)
		os.Exit(2)
	}
}
