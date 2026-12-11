package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/your-org/revertly/internal/auth"
)

func TestRootCommandSubcommands(t *testing.T) {
	t.Parallel()

	cmd := newRootCmd(buildInfo{
		version: "0.1.0-dev",
		commit:  "none",
		date:    "unknown",
	})

	subcommands := cmd.Commands()
	names := make([]string, 0, len(subcommands))
	for _, sub := range subcommands {
		names = append(names, sub.Name())
	}
	slices.Sort(names)

	want := []string{"daemon", "decide", "egress", "hook", "init", "log", "policy", "preview", "reconcile", "run", "token", "verify", "version"}
	if !slices.Equal(names, want) {
		t.Fatalf("expected subcommands %v, got %v", want, names)
	}
}

func TestVersionCommand(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		info        buildInfo
		args        []string
		wantErr     bool
		wantContain []string
	}{
		{
			name: "prints default version string",
			info: buildInfo{
				version: "0.1.0-dev",
				commit:  "none",
				date:    "unknown",
			},
			args:        []string{"version"},
			wantErr:     false,
			wantContain: []string{"revertly", "0.1.0-dev", "none", "unknown"},
		},
		{
			name: "prints injected build metadata",
			info: buildInfo{
				version: "v0.2.0",
				commit:  "abc1234",
				date:    "2026-11-28T00:00:00Z",
			},
			args:        []string{"version"},
			wantErr:     false,
			wantContain: []string{"revertly", "v0.2.0", "abc1234", "2026-11-28T00:00:00Z"},
		},
		{
			name: "falls back cleanly when fields are empty",
			info: buildInfo{},
			args: []string{"version"},
			wantContain: []string{
				"revertly",
				"dev",
			},
		},
		{
			name:    "rejects positional args to version",
			info:    buildInfo{version: "0.1.0-dev"},
			args:    []string{"version", "extra"},
			wantErr: true,
		},
		{
			name:    "rejects unknown subcommand",
			info:    buildInfo{version: "0.1.0-dev"},
			args:    []string{"unknown"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer
			cmd := newRootCmd(tc.info)
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)
			cmd.SetArgs(tc.args)

			err := cmd.Execute()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for args %v, got nil (stdout=%q)", tc.args, stdout.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for args %v: %v (stderr=%q)", tc.args, err, stderr.String())
			}

			out := strings.TrimSpace(stdout.String())
			if out == "" {
				t.Fatal("expected non-empty version output")
			}
			for _, substr := range tc.wantContain {
				if !strings.Contains(out, substr) {
					t.Errorf("version output %q missing expected substring %q", out, substr)
				}
			}
		})
	}
}

func TestInitAndTokenRotateNeverLogSecretAndMaintain0600(t *testing.T) {
	t.Parallel()

	stateDir := filepath.Join(t.TempDir(), ".revertly")
	repoDir := t.TempDir()

	var stdout, stderr bytes.Buffer
	initCmd := newRootCmd(buildInfo{version: "test"})
	initCmd.SetOut(&stdout)
	initCmd.SetErr(&stderr)
	initCmd.SetArgs([]string{"init", "--state-dir", stateDir, "--repo-dir", repoDir})
	if err := initCmd.Execute(); err != nil {
		t.Fatalf("revertly init: %v", err)
	}

	tokPath := auth.ApprovalTokenPath(stateDir)
	tok1, err := auth.LoadApprovalToken(stateDir)
	if err != nil {
		t.Fatalf("LoadApprovalToken after init: %v", err)
	}
	info1, err := os.Stat(tokPath)
	if err != nil || info1.Mode().Perm() != 0o600 {
		t.Fatalf("approval.token mode = %v (err=%v), want 0600", info1, err)
	}
	if strings.Contains(stdout.String(), tok1) || strings.Contains(stderr.String(), tok1) {
		t.Fatal("revertly init leaked raw approval token to stdout/stderr")
	}
	if !strings.Contains(stdout.String(), tokPath) {
		t.Fatalf("expected init output to reference %q, got %q", tokPath, stdout.String())
	}

	// Rotate token and verify secret changes, mode stays 0600, and raw secrets are never printed.
	stdout.Reset()
	stderr.Reset()
	rotCmd := newRootCmd(buildInfo{version: "test"})
	rotCmd.SetOut(&stdout)
	rotCmd.SetErr(&stderr)
	rotCmd.SetArgs([]string{"token", "rotate", "--state-dir", stateDir})
	if err := rotCmd.Execute(); err != nil {
		t.Fatalf("revertly token rotate: %v", err)
	}

	tok2, err := auth.LoadApprovalToken(stateDir)
	if err != nil {
		t.Fatalf("LoadApprovalToken after rotate: %v", err)
	}
	if tok2 == tok1 || !strings.HasPrefix(tok2, auth.ApprovalTokenPrefix) {
		t.Fatal("expected token rotation to produce a fresh rvt_appr_ token")
	}
	info2, err := os.Stat(tokPath)
	if err != nil || info2.Mode().Perm() != 0o600 {
		t.Fatalf("rotated approval.token mode = %v (err=%v), want 0600", info2, err)
	}
	if strings.Contains(stdout.String(), tok1) || strings.Contains(stdout.String(), tok2) ||
		strings.Contains(stderr.String(), tok1) || strings.Contains(stderr.String(), tok2) {
		t.Fatal("revertly token rotate leaked raw token value to stdout/stderr")
	}
	if !strings.Contains(stdout.String(), auth.TokenFingerprint(tok2)) {
		t.Fatalf("expected safe fingerprint %s in rotate output %q", auth.TokenFingerprint(tok2), stdout.String())
	}
}

func TestDaemonRefusesNonLoopbackApprovalAddrAndServesLoopback(t *testing.T) {
	t.Parallel()

	stateDir, err := os.MkdirTemp("/tmp", "rvt-cli-tb-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })

	// 1. Non-loopback approval-addr must fail closed.
	badCmd := newRootCmd(buildInfo{version: "test"})
	badCmd.SetArgs([]string{"daemon", "--state-dir", stateDir, "--approval-addr", "0.0.0.0:18080"})
	err = badCmd.Execute()
	if err == nil || !errors.Is(err, auth.ErrNonLoopbackAddress) {
		t.Fatalf("expected ErrNonLoopbackAddress for 0.0.0.0, got %v", err)
	}

	// 2. Pick a free loopback port cleanly, start daemon with --approval-addr and --agent-sock, and probe plane isolation.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick loopback port: %v", err)
	}
	apprAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	agentSockDir, err := os.MkdirTemp("/tmp", "rvt-cli-agsock-*")
	if err != nil {
		t.Fatalf("MkdirTemp agentSockDir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(agentSockDir) })
	agentSock := filepath.Join(agentSockDir, "agent.sock")

	dCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr syncBuffer
	dCmd := newRootCmd(buildInfo{version: "test"})
	dCmd.SetOut(&stdout)
	dCmd.SetErr(&stderr)
	dCmd.SetArgs([]string{
		"daemon",
		"--state-dir", stateDir,
		"--approval-addr", apprAddr,
		"--agent-sock", agentSock,
	})

	done := make(chan error, 1)
	go func() {
		done <- dCmd.ExecuteContext(dCtx)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(stderr.String(), "approval plane listening on") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(stderr.String(), "approval plane listening on") {
		cancel()
		t.Fatalf("timed out waiting for daemon approval listener; stderr=%s errCh?", stderr.String())
	}

	apprTok, err := auth.LoadApprovalToken(stateDir)
	if err != nil {
		cancel()
		t.Fatalf("LoadApprovalToken: %v", err)
	}
	if strings.Contains(stderr.String(), apprTok) || strings.Contains(stdout.String(), apprTok) {
		cancel()
		t.Fatal("daemon logged raw approval token to stdout/stderr")
	}

	// Untrusted Origin against running daemon loopback Approval Plane fails (403); valid token succeeds (200).
	client := &http.Client{Timeout: 3 * time.Second}
	reqEvil, _ := http.NewRequestWithContext(dCtx, http.MethodGet, "http://"+apprAddr+"/v1/approvals", nil)
	reqEvil.Header.Set("Authorization", "Bearer "+apprTok)
	reqEvil.Header.Set("Origin", "https://evil.example")
	respEvil, err := client.Do(reqEvil)
	if err != nil {
		cancel()
		t.Fatalf("GET evil origin: %v", err)
	}
	_ = respEvil.Body.Close()
	if respEvil.StatusCode != http.StatusForbidden {
		cancel()
		t.Fatalf("expected 403 for evil Origin against daemon, got %d", respEvil.StatusCode)
	}

	reqOK, _ := http.NewRequestWithContext(dCtx, http.MethodGet, "http://"+apprAddr+"/v1/approvals", nil)
	reqOK.Header.Set("Authorization", "Bearer "+apprTok)
	respOK, err := client.Do(reqOK)
	if err != nil {
		cancel()
		t.Fatalf("GET /v1/approvals with valid loopback approval token: %v", err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("expected 200 OK with valid approval token, got %d", respOK.StatusCode)
	}

	cancel()
	select {
	case runErr := <-done:
		if runErr != nil && !errors.Is(runErr, context.Canceled) {
			t.Fatalf("daemon exited with unexpected error: %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for daemon shutdown")
	}
}
