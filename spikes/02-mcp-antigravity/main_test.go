package main

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestMain(m *testing.M) {
	if os.Getenv("REVERTLY_STUBMCP_TEST_SERVER") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

func TestStubMCPStdioRoundTrip(t *testing.T) {
	t.Parallel()

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}

	logDir := t.TempDir()
	logPath := filepath.Join(logDir, "stubmcp.log")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// #nosec G204 -- executes the current test binary itself with explicit flags to run stubmcp over stdio
	cmd := exec.CommandContext(ctx, exePath, "--log", logPath)
	cmd.Env = append(os.Environ(), "REVERTLY_STUBMCP_TEST_SERVER=1")

	client := mcp.NewClient(&mcp.Implementation{
		Name:    "revertly-spike-test-client",
		Version: "0.1.0",
	}, nil)

	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("connect stdio MCP session: %v", err)
	}
	defer func() { _ = session.Close() }()

	toolsRes, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools failed: %v", err)
	}

	var toolNames []string
	for _, tool := range toolsRes.Tools {
		toolNames = append(toolNames, tool.Name)
	}
	slices.Sort(toolNames)
	wantTools := []string{"echo", "fake_delete"}
	if !slices.Equal(toolNames, wantTools) {
		t.Fatalf("ListTools() = %v, want %v", toolNames, wantTools)
	}

	tests := []struct {
		name     string
		tool     string
		args     map[string]any
		wantText string
	}{
		{
			name:     "echo returns input message",
			tool:     "echo",
			args:     map[string]any{"message": "hello revertly"},
			wantText: "hello revertly",
		},
		{
			name:     "fake_delete returns dry message without deleting",
			tool:     "fake_delete",
			args:     map[string]any{"target": "important.txt"},
			wantText: "would delete important.txt",
		},
	}

	for _, tc := range tests {
		res, callErr := session.CallTool(ctx, &mcp.CallToolParams{
			Name:      tc.tool,
			Arguments: tc.args,
		})
		if callErr != nil {
			t.Fatalf("%s: CallTool(%s) failed: %v", tc.name, tc.tool, callErr)
		}
		if res.IsError {
			t.Fatalf("%s: CallTool(%s) returned IsError=true", tc.name, tc.tool)
		}
		if len(res.Content) == 0 {
			t.Fatalf("%s: CallTool(%s) returned empty Content", tc.name, tc.tool)
		}
		textContent, ok := res.Content[0].(*mcp.TextContent)
		if !ok {
			t.Fatalf("%s: expected *mcp.TextContent, got %T", tc.name, res.Content[0])
		}
		if !strings.Contains(textContent.Text, tc.wantText) {
			t.Errorf("%s: text = %q, want substring %q", tc.name, textContent.Text, tc.wantText)
		}
	}

	if err := session.Close(); err != nil {
		t.Fatalf("close session: %v", err)
	}

	rawLog, err := fs.ReadFile(os.DirFS(logDir), "stubmcp.log")
	if err != nil {
		t.Fatalf("read stubmcp log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
	if len(lines) != len(tests) {
		t.Fatalf("expected %d logged tools/call entries, got %d:\n%s", len(tests), len(lines), string(rawLog))
	}
	for i, tc := range tests {
		var entry callLogEntry
		if err := json.Unmarshal([]byte(lines[i]), &entry); err != nil {
			t.Fatalf("log line %d invalid JSON %q: %v", i, lines[i], err)
		}
		if entry.Method != "tools/call" {
			t.Errorf("log line %d method = %q, want tools/call", i, entry.Method)
		}
		if entry.Tool != tc.tool {
			t.Errorf("log line %d tool = %q, want %q", i, entry.Tool, tc.tool)
		}
		if strings.TrimSpace(entry.Time) == "" {
			t.Errorf("log line %d expected non-empty timestamp", i)
		}
	}
}
