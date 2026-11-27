package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEvaluateInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		raw          []byte
		wantTool     string
		wantDecision string
	}{
		{
			name:         "denies bash git push force",
			raw:          []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push --force origin main"}}`),
			wantTool:     "Bash",
			wantDecision: decisionDeny,
		},
		{
			name:         "denies chained bash command containing git push force",
			raw:          []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status && git push --force"}}`),
			wantTool:     "Bash",
			wantDecision: decisionDeny,
		},
		{
			name:         "allows safe bash command",
			raw:          []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}`),
			wantTool:     "Bash",
			wantDecision: decisionAllow,
		},
		{
			name:         "allows non-bash tool",
			raw:          []byte(`{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"README.md"}}`),
			wantTool:     "Read",
			wantDecision: decisionAllow,
		},
		{
			name:         "denies malformed JSON fail closed",
			raw:          []byte(`{"tool_name":`),
			wantTool:     "unknown",
			wantDecision: decisionDeny,
		},
		{
			name:         "denies empty stdin fail closed",
			raw:          nil,
			wantTool:     "unknown",
			wantDecision: decisionDeny,
		},
		{
			name:         "denies missing tool_name fail closed",
			raw:          []byte(`{"hook_event_name":"PreToolUse","tool_input":{"command":"ls"}}`),
			wantTool:     "unknown",
			wantDecision: decisionDeny,
		},
		{
			name:         "denies bash missing command string fail closed",
			raw:          []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":123}}`),
			wantTool:     "Bash",
			wantDecision: decisionDeny,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := evaluateInput(tc.raw)
			if res.toolName != tc.wantTool {
				t.Errorf("toolName = %q, want %q", res.toolName, tc.wantTool)
			}
			if res.decision != tc.wantDecision {
				t.Errorf("decision = %q, want %q (reason=%q)", res.decision, tc.wantDecision, res.reason)
			}
			if strings.TrimSpace(res.reason) == "" {
				t.Error("expected non-empty permissionDecisionReason")
			}
		})
	}
}

func TestRunOutputsValidHookJSONAndAppendsLog(t *testing.T) {
	t.Parallel()

	logPath := filepath.Join(t.TempDir(), "stubhook.log")
	fixedNow := time.Date(2026, 11, 28, 1, 30, 0, 0, time.UTC)

	inputs := []struct {
		name         string
		stdin        string
		wantDecision string
		wantTool     string
	}{
		{
			name:         "safe bash command",
			stdin:        `{"session_id":"s1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hello"}}`,
			wantDecision: "allow",
			wantTool:     "Bash",
		},
		{
			name:         "blocked force push",
			stdin:        `{"session_id":"s1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push --force"}}`,
			wantDecision: "deny",
			wantTool:     "Bash",
		},
	}

	for _, tc := range inputs {
		var stdout, stderr bytes.Buffer
		err := run(strings.NewReader(tc.stdin), &stdout, &stderr, logPath, func() time.Time { return fixedNow })
		if err != nil {
			t.Fatalf("%s: run failed: %v (stderr=%s)", tc.name, err, stderr.String())
		}

		var out hookResponse
		if unmarshalErr := json.Unmarshal(stdout.Bytes(), &out); unmarshalErr != nil {
			t.Fatalf("%s: invalid stdout JSON %q: %v", tc.name, stdout.String(), unmarshalErr)
		}
		if out.HookSpecificOutput.HookEventName != "PreToolUse" {
			t.Errorf("%s: hookEventName = %q, want PreToolUse", tc.name, out.HookSpecificOutput.HookEventName)
		}
		if out.HookSpecificOutput.PermissionDecision != tc.wantDecision {
			t.Errorf("%s: permissionDecision = %q, want %q", tc.name, out.HookSpecificOutput.PermissionDecision, tc.wantDecision)
		}
	}

	rawLog, err := fs.ReadFile(os.DirFS(filepath.Dir(logPath)), filepath.Base(logPath))
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
	if len(lines) != len(inputs) {
		t.Fatalf("expected %d log lines, got %d:\n%s", len(inputs), len(lines), string(rawLog))
	}

	for i, tc := range inputs {
		var entry logEntry
		if err := json.Unmarshal([]byte(lines[i]), &entry); err != nil {
			t.Fatalf("line %d invalid JSON %q: %v", i, lines[i], err)
		}
		if entry.Time != fixedNow.Format(time.RFC3339Nano) {
			t.Errorf("line %d time = %q, want %q", i, entry.Time, fixedNow.Format(time.RFC3339Nano))
		}
		if entry.Tool != tc.wantTool {
			t.Errorf("line %d tool = %q, want %q", i, entry.Tool, tc.wantTool)
		}
		if entry.Decision != tc.wantDecision {
			t.Errorf("line %d decision = %q, want %q", i, entry.Decision, tc.wantDecision)
		}
	}
}
