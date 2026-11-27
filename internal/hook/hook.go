package hook

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxPayloadBytes = 1 << 20 // 1 MiB cap on IPC and stdin payloads
	ipcTimeout      = 3 * time.Second
)

// EvaluateRequest is sent by a hook client to the Revertly daemon over Unix socket.
type EvaluateRequest struct {
	ToolName  string          `json:"tool_name"`
	ToolInput json.RawMessage `json:"tool_input"`
}

// EvaluateResponse is returned by the Revertly daemon to the hook client.
type EvaluateResponse struct {
	Decision  string `json:"decision"`
	Reason    string `json:"reason"`
	EntrySeq  int64  `json:"entry_seq,omitempty"`
	EntryHash string `json:"entry_hash,omitempty"`
}

// Handler evaluates an incoming hook request inside the daemon.
type Handler func(ctx context.Context, req EvaluateRequest) (EvaluateResponse, error)

type claudeHookInput struct {
	ToolName  string          `json:"tool_name"`
	ToolInput json.RawMessage `json:"tool_input"`
}

type claudeHookSpecificOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
}

type claudeHookResponse struct {
	HookSpecificOutput claudeHookSpecificOutput `json:"hookSpecificOutput"`
}

// ServeUnix listens on a 0600 Unix domain socket at socketPath until ctx is canceled.
// If ready is non-nil, it is closed once the listener is bound.
func ServeUnix(ctx context.Context, socketPath string, handler Handler, ready chan<- struct{}) error {
	cleanPath := filepath.Clean(socketPath)
	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o700); err != nil {
		return fmt.Errorf("create socket dir: %w", err)
	}
	if err := os.Remove(cleanPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale socket: %w", err)
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", cleanPath)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", cleanPath, err)
	}
	if err := os.Chmod(cleanPath, 0o600); err != nil {
		_ = ln.Close()
		return fmt.Errorf("chmod socket %s: %w", cleanPath, err)
	}
	if ready != nil {
		close(ready)
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			if ctx.Err() != nil {
				_ = os.Remove(cleanPath)
				return nil
			}
			return fmt.Errorf("accept unix connection: %w", acceptErr)
		}
		go handleConn(ctx, conn, handler)
	}
}

func handleConn(ctx context.Context, conn net.Conn, handler Handler) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(ipcTimeout))

	raw, err := io.ReadAll(io.LimitReader(bufio.NewReader(conn), maxPayloadBytes))
	if err != nil {
		writeResponse(conn, EvaluateResponse{Decision: "deny", Reason: "read request error (fail closed)"})
		return
	}

	var req EvaluateRequest
	if err := json.Unmarshal(bytes.TrimSpace(raw), &req); err != nil {
		writeResponse(conn, EvaluateResponse{Decision: "deny", Reason: "malformed request JSON (fail closed)"})
		return
	}

	resp, err := handler(ctx, req)
	if err != nil || (resp.Decision != "allow" && resp.Decision != "deny") {
		writeResponse(conn, EvaluateResponse{Decision: "deny", Reason: "policy handler error (fail closed)"})
		return
	}
	writeResponse(conn, resp)
}

func writeResponse(w io.Writer, resp EvaluateResponse) {
	data, err := json.Marshal(resp)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "%s\n", data)
}

// EvaluateOverUnix sends an EvaluateRequest to the daemon over socketPath.
func EvaluateOverUnix(ctx context.Context, socketPath string, req EvaluateRequest) (EvaluateResponse, error) {
	callCtx, cancel := context.WithTimeout(ctx, ipcTimeout)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(callCtx, "unix", filepath.Clean(socketPath))
	if err != nil {
		return EvaluateResponse{}, fmt.Errorf("dial daemon %s: %w", socketPath, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(ipcTimeout))

	payload, err := json.Marshal(req)
	if err != nil {
		return EvaluateResponse{}, fmt.Errorf("marshal request: %w", err)
	}
	if _, err := conn.Write(append(payload, '\n')); err != nil {
		return EvaluateResponse{}, fmt.Errorf("write request: %w", err)
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}

	rawResp, err := io.ReadAll(io.LimitReader(conn, maxPayloadBytes))
	if err != nil {
		return EvaluateResponse{}, fmt.Errorf("read response: %w", err)
	}
	var resp EvaluateResponse
	if err := json.Unmarshal(bytes.TrimSpace(rawResp), &resp); err != nil {
		return EvaluateResponse{}, fmt.Errorf("decode response: %w", err)
	}
	return resp, nil
}

// FormatClaudeCodePreToolUse encodes a decision in the Claude Code hookSpecificOutput JSON format.
func FormatClaudeCodePreToolUse(decision, reason string) ([]byte, error) {
	if decision != "allow" && decision != "deny" {
		decision = "deny"
	}
	resp := claudeHookResponse{
		HookSpecificOutput: claudeHookSpecificOutput{
			HookEventName:            "PreToolUse",
			PermissionDecision:       decision,
			PermissionDecisionReason: reason,
		},
	}
	return json.Marshal(resp)
}

// EvaluateClaudeCode parses Claude Code PreToolUse JSON, queries the daemon over socketPath,
// and returns the Claude Code hookSpecificOutput JSON. It always fails closed (deny) on errors.
func EvaluateClaudeCode(ctx context.Context, socketPath string, stdinJSON []byte) ([]byte, error) {
	if len(bytes.TrimSpace(stdinJSON)) == 0 {
		return FormatClaudeCodePreToolUse("deny", "empty hook stdin (fail closed)")
	}
	var in claudeHookInput
	if err := json.Unmarshal(stdinJSON, &in); err != nil || strings.TrimSpace(in.ToolName) == "" {
		return FormatClaudeCodePreToolUse("deny", "malformed hook stdin JSON (fail closed)")
	}

	resp, err := EvaluateOverUnix(ctx, socketPath, EvaluateRequest(in))
	if err != nil {
		return FormatClaudeCodePreToolUse("deny", "revertly daemon unreachable (fail closed)")
	}
	if resp.Decision != "allow" && resp.Decision != "deny" {
		return FormatClaudeCodePreToolUse("deny", "invalid daemon decision (fail closed)")
	}
	return FormatClaudeCodePreToolUse(resp.Decision, resp.Reason)
}
