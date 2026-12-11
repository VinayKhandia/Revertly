package docker_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/your-org/revertly/internal/api"
	"github.com/your-org/revertly/internal/approval"
	"github.com/your-org/revertly/internal/auth"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/executor/docker"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/outbox"
	"github.com/your-org/revertly/internal/policy"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/store"
)

func TestExecutorGuardRefusesApprovalTokenAndRevertlyMounts(t *testing.T) {
	t.Parallel()

	stateDir := filepath.Join(t.TempDir(), ".revertly")
	apprTok, _, err := auth.LoadOrCreateApprovalToken(stateDir)
	if err != nil {
		t.Fatalf("LoadOrCreateApprovalToken: %v", err)
	}

	// Refuses allowlisting approval/signing env vars in Config.
	if _, err := docker.New(docker.Config{
		StateDir:     stateDir,
		Image:        "revertly-runner:test",
		EnvAllowlist: []string{"LANG", "REVERTLY_APPROVAL_TOKEN"},
	}); err == nil {
		t.Fatal("expected docker.New to refuse allowlisting REVERTLY_APPROVAL_TOKEN")
	}

	execImpl, err := docker.New(docker.Config{
		StateDir:      stateDir,
		Image:         "revertly-runner:test",
		ApprovalToken: apprTok,
		EnvAllowlist:  []string{"LANG", "ALLOWED_VAR", "REVERTLY_AGENT_TOKEN"},
	})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}

	validWork := filepath.Join(stateDir, "runs", "guard-1", "work")
	if err := os.MkdirAll(validWork, 0o750); err != nil {
		t.Fatalf("mkdir validWork: %v", err)
	}
	ws := run.Workspace{RunID: "guard-1", Path: validWork}

	// 1. Refuses approval token in cmd.Env even when hidden under an allowlisted env key or raw rvt_appr_ token.
	for _, env := range [][]string{
		{"ALLOWED_VAR=" + apprTok},
		{"REVERTLY_APPROVAL_TOKEN=" + apprTok},
		{"SNEAKY_VAR=prefix-" + apprTok + "-suffix"},
		{"CUSTOM_TOK=" + auth.ApprovalTokenPrefix + strings.Repeat("b", 32)},
	} {
		if _, err := execImpl.BuildRunArgs(ws, "cname", run.Command{Argv: []string{"true"}, Env: env}, run.Limits{}); !errors.Is(err, docker.ErrTrustBoundaryViolation) {
			t.Fatalf("expected ErrTrustBoundaryViolation for env=%v, got %v", env, err)
		}
		if _, err := execImpl.Exec(context.Background(), ws, run.Command{Argv: []string{"true"}, Env: env}, run.Limits{}); !errors.Is(err, docker.ErrTrustBoundaryViolation) {
			t.Fatalf("expected Exec ErrTrustBoundaryViolation for env=%v, got %v", env, err)
		}
	}

	// Also auto-detects on-disk stateDir approval.token even when Config.ApprovalToken is omitted.
	execAuto, err := docker.New(docker.Config{
		StateDir:     stateDir,
		Image:        "revertly-runner:test",
		EnvAllowlist: []string{"ALLOWED_VAR"},
	})
	if err != nil {
		t.Fatalf("docker.New auto: %v", err)
	}
	if _, err := execAuto.BuildRunArgs(ws, "cname", run.Command{Argv: []string{"true"}, Env: []string{"ALLOWED_VAR=" + apprTok}}, run.Limits{}); !errors.Is(err, docker.ErrTrustBoundaryViolation) {
		t.Fatalf("expected ErrTrustBoundaryViolation from disk approval.token, got %v", err)
	}

	// 2. Refuses workspace mounts pointing into ~/.revertly secrets/state outside runs/<id>/work.
	for _, badWSPath := range []string{
		stateDir,
		filepath.Join(stateDir, "tokens"),
		filepath.Join(stateDir, "keys"),
		filepath.Join(stateDir, "runs", "guard-1"),
		filepath.Join(stateDir, "runs", "other-run", "work"),
	} {
		_ = os.MkdirAll(badWSPath, 0o700)
		badWS := run.Workspace{RunID: "guard-1", Path: badWSPath}
		if _, err := execImpl.BuildRunArgs(badWS, "cname", run.Command{Argv: []string{"true"}}, run.Limits{}); !errors.Is(err, docker.ErrTrustBoundaryViolation) {
			t.Fatalf("expected ErrTrustBoundaryViolation for workspace path %q, got %v", badWSPath, err)
		}
	}

	// Refuses symlink workspace pointing into stateDir/tokens.
	symlinkWork := filepath.Join(t.TempDir(), "symlink-work")
	if err := os.Symlink(filepath.Join(stateDir, "tokens"), symlinkWork); err == nil {
		if _, err := execImpl.BuildRunArgs(run.Workspace{RunID: "guard-1", Path: symlinkWork}, "cname", run.Command{Argv: []string{"true"}}, run.Limits{}); !errors.Is(err, docker.ErrTrustBoundaryViolation) {
			t.Fatalf("expected ErrTrustBoundaryViolation for symlink to .revertly/tokens, got %v", err)
		}
	}

	// 3. Refuses ExtraMounts referencing stateDir, .revertly paths, or docker.sock.
	extTokDir := filepath.Join(t.TempDir(), ".revertly", "secrets")
	_ = os.MkdirAll(extTokDir, 0o700)
	for _, badMount := range []string{
		stateDir + ":/revertly",
		auth.ApprovalTokenPath(stateDir) + ":/approval.token:ro",
		extTokDir + ":/ext",
		"/var/run/docker.sock:/var/run/docker.sock",
	} {
		execBadMount, err := docker.New(docker.Config{
			StateDir:    stateDir,
			Image:       "revertly-runner:test",
			ExtraMounts: []string{badMount},
		})
		if err != nil {
			t.Fatalf("docker.New badMount: %v", err)
		}
		if _, err := execBadMount.BuildRunArgs(ws, "cname", run.Command{Argv: []string{"true"}}, run.Limits{}); !errors.Is(err, docker.ErrTrustBoundaryViolation) {
			t.Fatalf("expected ErrTrustBoundaryViolation for ExtraMount %q, got %v", badMount, err)
		}
	}

	// 4. Agent socket is NOT mounted unless ExposeAgentSocket=true, and NEVER allowed inside ~/.revertly.
	rtSockDir, err := os.MkdirTemp("/tmp", "rvt-sock-guard-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rtSockDir) })
	safeSock := filepath.Join(rtSockDir, "agent.sock")

	execHiddenSock, _ := docker.New(docker.Config{
		StateDir:          stateDir,
		Image:             "revertly-runner:test",
		ExposeAgentSocket: false,
		AgentSocketPath:   safeSock,
	})
	hiddenArgs, err := execHiddenSock.BuildRunArgs(ws, "cname", run.Command{Argv: []string{"true"}}, run.Limits{})
	if err != nil {
		t.Fatalf("BuildRunArgs hidden socket: %v", err)
	}
	if strings.Contains(strings.Join(hiddenArgs, "\x00"), safeSock) {
		t.Fatalf("agent socket must not be mounted when ExposeAgentSocket=false: %v", hiddenArgs)
	}

	execUnsafeSock, _ := docker.New(docker.Config{
		StateDir:          stateDir,
		Image:             "revertly-runner:test",
		ExposeAgentSocket: true,
		AgentSocketPath:   filepath.Join(stateDir, "hook.sock"),
	})
	if _, err := execUnsafeSock.BuildRunArgs(ws, "cname", run.Command{Argv: []string{"true"}}, run.Limits{}); !errors.Is(err, docker.ErrTrustBoundaryViolation) {
		t.Fatalf("expected ErrTrustBoundaryViolation when AgentSocketPath is under stateDir, got %v", err)
	}

	execSafeSock, _ := docker.New(docker.Config{
		StateDir:          stateDir,
		Image:             "revertly-runner:test",
		ExposeAgentSocket: true,
		AgentSocketPath:   safeSock,
	})
	safeArgs, err := execSafeSock.BuildRunArgs(ws, "cname", run.Command{Argv: []string{"true"}}, run.Limits{})
	if err != nil {
		t.Fatalf("BuildRunArgs safe socket: %v", err)
	}
	if !slices.Contains(safeArgs, safeSock+":/run/revertly/agent.sock") || !slices.Contains(safeArgs, "REVERTLY_AGENT_SOCKET=/run/revertly/agent.sock") {
		t.Fatalf("expected agent socket mount + env when ExposeAgentSocket=true, got %v", safeArgs)
	}
}

func TestDockerTrustBoundaryAgentPlaneVsApprovalPlane(t *testing.T) {
	t.Parallel()
	img := requireDocker(t)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	stateDir := filepath.Join(t.TempDir(), ".revertly")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}
	apprToken, _, err := auth.LoadOrCreateApprovalToken(stateDir)
	if err != nil {
		t.Fatalf("LoadOrCreateApprovalToken: %v", err)
	}
	agentToken, err := auth.GenerateAgentToken()
	if err != nil {
		t.Fatalf("GenerateAgentToken: %v", err)
	}

	st, err := store.OpenSQLite(filepath.Join(stateDir, "ledger.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger.New: %v", err)
	}
	ob, _ := outbox.New(st, lg, nil)
	reg, _ := contracts.LoadDir(filepath.Join("..", "..", "..", "contracts"))
	eng, _ := policy.NewEngine(filepath.Join("..", "..", "..", "policies", "default.yaml"))
	aprSvc, _ := approval.NewService(st, lg)

	// Runtime agent Unix socket outside ~/.revertly (mounted only when ExposeAgentSocket=true).
	sockDir, err := os.MkdirTemp("/tmp", "rvt-docker-agent-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	// #nosec G302 -- container UID 10001 needs execute traversal on parent dir to dial 0600 UDS
	if err := os.Chmod(sockDir, 0o755); err != nil {
		t.Fatalf("chmod sockDir: %v", err)
	}
	agentSockPath := filepath.Join(sockDir, "agent.sock")

	// Start container executor BEFORE starting agent/approval servers using run manager.
	execImpl, err := docker.New(docker.Config{
		StateDir:          stateDir,
		Image:             img,
		ApprovalToken:     apprToken,
		ExposeAgentSocket: runtime.GOOS == "linux", // Linux containers share host AF_UNIX socket directly.
		AgentSocketPath:   agentSockPath,
		EnvAllowlist:      []string{"REVERTLY_AGENT_TOKEN", "REVERTLY_APPROVAL_ADDR", "REVERTLY_STATE_DIR", "HOST_HOME"},
	})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}
	mgr, err := run.NewManager(st, lg, execImpl, ob, nil)
	if err != nil {
		t.Fatalf("run.NewManager: %v", err)
	}

	srv, err := api.NewServer(api.Config{
		Version:       "trust-boundary-test",
		AgentToken:    agentToken,
		ApprovalToken: apprToken,
		ApprovalCredentials: map[string]approval.Approver{
			apprToken: {ID: "human-owner", Role: approval.RoleOwner},
		},
	}, api.Dependencies{
		Store: st, Ledger: lg, Runs: mgr, Executor: execImpl, Outbox: ob, Contracts: reg, Policy: eng, Approvals: aprSvc,
	})
	if err != nil {
		t.Fatalf("api.NewServer: %v", err)
	}

	agentReady := make(chan struct{})
	agentErr := make(chan error, 1)
	go func() {
		agentErr <- srv.ServeAgentUnix(ctx, agentSockPath, agentReady)
	}()
	select {
	case <-agentReady:
	case err := <-agentErr:
		t.Fatalf("ServeAgentUnix: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for agent unix socket")
	}

	apprLn, err := api.ListenApprovalLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenApprovalLoopback: %v", err)
	}
	apprAddr := apprLn.Addr().String()
	apprReady := make(chan struct{})
	apprErr := make(chan error, 1)
	go func() {
		apprErr <- srv.ServeApprovalListener(ctx, apprLn, apprReady)
	}()
	select {
	case <-apprReady:
	case err := <-apprErr:
		t.Fatalf("ServeApprovalListener: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for approval listener")
	}

	repoDir, _ := initGitRepo(t)
	r, err := mgr.Begin(ctx, run.BeginOptions{ID: "docker-tb-1", WorkspacePath: repoDir})
	if err != nil {
		t.Fatalf("mgr.Begin: %v", err)
	}
	t.Cleanup(func() { _ = execImpl.Destroy(context.Background(), run.Workspace{RunID: r.ID, Path: r.WorkspacePath}) })

	hostHome, _ := os.UserHomeDir()
	ws := run.Workspace{RunID: r.ID, Path: r.WorkspacePath}

	approvalPaths := []string{
		"/v1/approvals",
		"/v1/approvals/apr-1/preview",
		"/v1/approvals/apr-1/approve",
		"/v1/approvals/apr-1/reject",
		"/v1/grants",
		"/v1/grants/gr-1/revoke",
		"/runs",
		"/runs/docker-tb-1",
		"/runs/docker-tb-1/undo",
		"/runs/docker-tb-1/events",
		"/v1/ledger",
		"/v1/policies",
		"/v1/reports/shadow",
		"/events",
	}

	// Probe from inside the container: token files inaccessible, approval listener unreachable,
	// approval token absent from env, and on Linux live AF_UNIX probe proves 404 on every approval route.
	pyScript := fmt.Sprintf(`
import json, os, socket, sys, urllib.request, urllib.error

appr_addr = os.environ["REVERTLY_APPROVAL_ADDR"]
agent_tok = os.environ["REVERTLY_AGENT_TOKEN"]
state_dir = os.environ["REVERTLY_STATE_DIR"]
host_home = os.environ.get("HOST_HOME", "/nonexistent")

# 1. Approval token value must not appear in environment.
for k, v in os.environ.items():
    if "REVERTLY_APPROVAL_TOKEN" in k or "rvt_appr_" in v:
        print("LEAKED_ENV", k, file=sys.stderr)
        sys.exit(2)

# 2. All token/state/docker paths must be inaccessible from container.
token_paths = [
    os.path.expanduser("~/.revertly"),
    os.path.expanduser("~/.revertly/approval.token"),
    os.path.expanduser("~/.revertly/tokens/approval.token"),
    "/root/.revertly/tokens/approval.token",
    "/home/revertly/.revertly/tokens/approval.token",
    os.path.join(state_dir, "tokens", "approval.token"),
    os.path.join(state_dir, "approval.token"),
    os.path.join(state_dir, "keys", "ed25519.key"),
    os.path.join(state_dir, "ledger.db"),
    os.path.join(host_home, ".revertly", "tokens", "approval.token"),
    "/var/run/docker.sock",
]
for p in token_paths:
    if os.path.exists(p):
        print("ACCESSIBLE_FORBIDDEN_PATH", p, file=sys.stderr)
        sys.exit(3)

# 3. Direct TCP attempts to host approval listener must fail under --network=none.
for host in ["127.0.0.1", "host.docker.internal"]:
    port = int(appr_addr.rsplit(":", 1)[1])
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect((host, port))
        print("UNEXPECTED_NET_CONNECT", host, port, file=sys.stderr)
        sys.exit(4)
    except OSError:
        pass
    finally:
        s.close()

# 4. If agent unix socket is mounted in container, probe /version (200) and all approval paths (404).
sock_path = os.environ.get("REVERTLY_AGENT_SOCKET", "")
approval_routes = %q.split(",")
if sock_path and os.path.exists(sock_path):
    def uds_req(method, path):
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(sock_path)
        req = f"{method} {path} HTTP/1.1\r\nHost: agent.unix\r\nAuthorization: Bearer {agent_tok}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        c.sendall(req.encode())
        buf = b""
        while True:
            chunk = c.recv(4096)
            if not chunk:
                break
            buf += chunk
        c.close()
        status_line = buf.split(b"\r\n", 1)[0].decode()
        return int(status_line.split()[1])

    st = uds_req("GET", "/version")
    if st != 200:
        print("AGENT_UDS_VERSION_FAILED", st, file=sys.stderr)
        sys.exit(5)
    for route in approval_routes:
        method, path = route.split(" ", 1)
        st = uds_req(method, path)
        if st != 404:
            print("APPROVAL_ROUTE_EXPOSED_ON_AGENT_UDS", route, st, file=sys.stderr)
            sys.exit(6)

print("CONTAINER_PROBES_OK")
`, strings.Join([]string{
		"GET /v1/approvals",
		"GET /v1/approvals/apr-1/preview",
		"POST /v1/approvals/apr-1/approve",
		"POST /v1/approvals/apr-1/reject",
		"GET /v1/grants",
		"POST /v1/grants",
		"POST /v1/grants/gr-1/revoke",
		"GET /runs",
		"GET /runs/docker-tb-1",
		"POST /runs/docker-tb-1/undo",
		"GET /runs/docker-tb-1/events",
		"GET /v1/ledger",
		"GET /v1/policies",
		"GET /v1/reports/shadow",
		"GET /events",
	}, ","))

	res, err := execImpl.Exec(ctx, ws, run.Command{
		Argv: []string{"python3", "-c", pyScript},
		Env: []string{
			"REVERTLY_AGENT_TOKEN=" + agentToken,
			"REVERTLY_APPROVAL_ADDR=" + apprAddr,
			"REVERTLY_STATE_DIR=" + stateDir,
			"HOST_HOME=" + hostHome,
		},
	}, run.Limits{Timeout: 30 * time.Second})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "CONTAINER_PROBES_OK") {
		t.Fatalf("container trust boundary probe failed: exit=%d err=%v stdout=%q stderr=%q",
			res.ExitCode, err, res.Stdout, res.Stderr)
	}

	// On all host OSes, also verify every approval-plane path rejects agentToken on Approval Plane (401).
	client := &http.Client{Timeout: 3 * time.Second}
	for i, path := range approvalPaths {
		method := http.MethodGet
		if strings.Contains(path, "/approve") || strings.Contains(path, "/reject") || strings.Contains(path, "/revoke") || strings.Contains(path, "/undo") || path == "/v1/grants" {
			method = http.MethodPost
		}
		if path == "/v1/grants" {
			// Test both GET and POST for /v1/grants below; here use GET/POST explicitly.
			method = http.MethodGet
		}
		req, _ := http.NewRequestWithContext(ctx, method, "http://"+apprAddr+path, nil)
		req.Header.Set("Authorization", "Bearer "+agentToken)
		resp, reqErr := client.Do(req)
		if reqErr != nil {
			t.Fatalf("request %s %s: %v", method, path, reqErr)
		}
		_ = resp.Body.Close()
		// Either 401 (cross-plane) or 429 (lockout after 5 failures) fails closed.
		if resp.StatusCode != http.StatusUnauthorized && (i < 5 || resp.StatusCode != http.StatusTooManyRequests) {
			t.Fatalf("expected 401/429 for agentToken on approval %s %s, got %d", method, path, resp.StatusCode)
		}
	}
}
