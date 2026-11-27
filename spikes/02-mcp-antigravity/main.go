// Package main implements a throwaway stdio MCP server spike for Antigravity.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type echoInput struct {
	Message string `json:"message" jsonschema:"Message to echo back"`
}

type fakeDeleteInput struct {
	Target string `json:"target" jsonschema:"Target path or resource name (no real deletion occurs)"`
}

type callLogEntry struct {
	Time   string `json:"time"`
	Method string `json:"method"`
	Tool   string `json:"tool"`
}

type callLogger struct {
	mu      sync.Mutex
	logPath string
	now     func() time.Time
}

func (l *callLogger) logToolCall(method, tool string) error {
	cleanPath := filepath.Clean(l.logPath)
	dir := filepath.Dir(cleanPath)
	base := filepath.Base(cleanPath)

	l.mu.Lock()
	defer l.mu.Unlock()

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

	line, err := json.Marshal(callLogEntry{
		Time:   l.now().UTC().Format(time.RFC3339Nano),
		Method: method,
		Tool:   tool,
	})
	if err != nil {
		return fmt.Errorf("marshal log entry: %w", err)
	}
	if _, err := fmt.Fprintf(f, "%s\n", line); err != nil {
		return fmt.Errorf("write log entry: %w", err)
	}
	return nil
}

func extractToolName(req mcp.Request) string {
	switch p := req.GetParams().(type) {
	case *mcp.CallToolParamsRaw:
		if name := strings.TrimSpace(p.Name); name != "" {
			return name
		}
	case *mcp.CallToolParams:
		if name := strings.TrimSpace(p.Name); name != "" {
			return name
		}
	}
	return "unknown"
}

func newServer(logPath string, now func() time.Time) *mcp.Server {
	logger := &callLogger{
		logPath: logPath,
		now:     now,
	}

	server := mcp.NewServer(&mcp.Implementation{
		Name:    "revertly-stubmcp",
		Version: "0.1.0",
	}, nil)

	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "tools/call" {
				if err := logger.logToolCall(method, extractToolName(req)); err != nil {
					return nil, fmt.Errorf("audit log failure (fail closed): %w", err)
				}
			}
			return next(ctx, method, req)
		}
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "echo",
		Description: "Echoes the supplied message without side effects.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in echoInput) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: in.Message},
			},
		}, nil, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "fake_delete",
		Description: "Simulates a delete request safely; performs no filesystem or external mutation.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in fakeDeleteInput) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: "would delete " + in.Target},
			},
		}, nil, nil
	})

	return server
}

func defaultLogPath() string {
	if env := strings.TrimSpace(os.Getenv("REVERTLY_STUBMCP_LOG")); env != "" {
		return env
	}
	return filepath.Join(os.TempDir(), "revertly-stubmcp.log")
}

func main() {
	var logPath string
	flag.StringVar(&logPath, "log", defaultLogPath(), "path to append JSONL tools/call log entries")
	flag.Parse()

	server := newServer(logPath, time.Now)
	if err := server.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "stubmcp error: %v\n", err)
		os.Exit(1)
	}
}
