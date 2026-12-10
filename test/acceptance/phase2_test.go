package acceptance_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/your-org/revertly/internal/compensation"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/egress"
	"github.com/your-org/revertly/internal/executor"
	"github.com/your-org/revertly/internal/executor/docker"
	"github.com/your-org/revertly/internal/hook"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/outbox"
	"github.com/your-org/revertly/internal/recovery"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/store"
)

func testImage() string {
	if img := strings.TrimSpace(os.Getenv("REVERTLY_DOCKER_IMAGE")); img != "" {
		return img
	}
	return docker.DefaultImage
}

func requireDocker(t *testing.T) string {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if !docker.Available(ctx) {
		t.Skip("docker daemon unavailable; skipping Docker acceptance test")
	}
	img := testImage()
	if !docker.ImageExists(ctx, img) {
		t.Skipf("runner image %q not present locally; run `make test-docker` to build and verify container acceptance tests", img)
	}
	return img
}

func initTempGitRepo(t *testing.T) string {
	t.Helper()

	ctx := context.Background()
	repoDir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGit := func(args ...string) {
		t.Helper()
		// #nosec G204 -- test setup initializes temp git repository with fixed args
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Revertly Acceptance")
	runGit("config", "user.email", "acceptance@revertly.local")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# revertly\n"), 0o600); err != nil {
		t.Fatalf("write README: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "app.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".gitignore"), []byte("ignored/\n"), 0o600); err != nil {
		t.Fatalf("write .gitignore: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "empty"), 0o750); err != nil {
		t.Fatalf("mkdir empty: %v", err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "initial")
	return repoDir
}

func openKernelDeps(t *testing.T, stateDir string, execImpl run.Executor) (*store.SQLiteStore, *ledger.Store, *executor.FakeForgeProvider, *outbox.Store, *compensation.Manager, *run.Manager) {
	t.Helper()

	priv, err := ledger.LoadOrCreateKeyPair(filepath.Join(stateDir, "keys", "ed25519.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}
	st, err := store.OpenSQLite(filepath.Join(stateDir, "ledger.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger.New: %v", err)
	}
	forge := executor.NewFakeForgeProvider(st)
	msg := executor.NewLogMessagingProvider()
	runner := executor.NewDefaultRunner(forge, msg, nil)
	ob, err := outbox.New(st, lg, runner)
	if err != nil {
		t.Fatalf("outbox.New: %v", err)
	}
	comp, err := compensation.New(st, lg, runner)
	if err != nil {
		t.Fatalf("compensation.New: %v", err)
	}
	if execImpl == nil {
		var dErr error
		execImpl, dErr = docker.New(docker.Config{StateDir: stateDir})
		if dErr != nil {
			t.Fatalf("docker.New: %v", dErr)
		}
	}
	mgr, err := run.NewManager(st, lg, execImpl, ob, comp)
	if err != nil {
		t.Fatalf("run.NewManager: %v", err)
	}
	return st, lg, forge, ob, comp, mgr
}

func TestAcceptanceRandomSequenceAndRollbackGivesIdenticalHash(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	stateDir := t.TempDir()
	repoDir := initTempGitRepo(t)
	_, lg, _, _, _, mgr := openKernelDeps(t, stateDir, nil)

	r, err := mgr.Begin(ctx, run.BeginOptions{ID: "acc-rand-1", WorkspacePath: repoDir})
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, err := mgr.StartExecuting(ctx, r.ID, "random file mutations"); err != nil {
		t.Fatalf("StartExecuting: %v", err)
	}

	// Deterministic pseudo-random sequence of file edits, creates, deletes, symlinks, empty dirs, modes, and ignored files.
	rng := rand.New(rand.NewSource(20261210)) // #nosec G404 -- deterministic seed for reproducible acceptance test
	for i := range 35 {
		name := fmt.Sprintf("f-%d.txt", rng.Intn(7))
		switch rng.Intn(6) {
		case 0:
			// #nosec G703 -- writes bounded inside run worktree
			_ = os.WriteFile(filepath.Join(r.WorkspacePath, name), []byte(fmt.Sprintf("edit-%d\n", i)), 0o600)
		case 1:
			// #nosec G703 -- writes bounded binary inside run worktree
			_ = os.WriteFile(filepath.Join(r.WorkspacePath, "bin.dat"), []byte{byte(i), 0x00, 0xff}, 0o600)
		case 2:
			_ = os.Remove(filepath.Join(r.WorkspacePath, name))
		case 3:
			_ = os.MkdirAll(filepath.Join(r.WorkspacePath, "ignored"), 0o750)
			// #nosec G703 -- writes gitignored cache artifact inside run worktree
			_ = os.WriteFile(filepath.Join(r.WorkspacePath, "ignored", "cache.tmp"), []byte("dirty\n"), 0o600)
		case 4:
			_ = os.MkdirAll(filepath.Join(r.WorkspacePath, fmt.Sprintf("dir-%d", rng.Intn(3))), 0o750)
		case 5:
			// #nosec G302 -- test exercises rollback restoration of permission bit mutations
			_ = os.Chmod(filepath.Join(r.WorkspacePath, "app.go"), 0o755)
		}
	}
	// Also mutate tracked README & create a symlink to exercise git + symlink restoration.
	if err := os.WriteFile(filepath.Join(r.WorkspacePath, "README.md"), []byte("corrupted\n"), 0o600); err != nil {
		t.Fatalf("mutate README: %v", err)
	}
	_ = os.Symlink("app.go", filepath.Join(r.WorkspacePath, "link-app"))

	rolled, err := mgr.Rollback(ctx, r.ID, "verified random mutation rollback")
	if err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}
	if rolled.State != run.StateRolledBack {
		t.Fatalf("expected state rolled_back, got %s", rolled.State)
	}
	if rolled.PostRollbackStateHash != rolled.PreRunStateHash {
		t.Fatalf("post-rollback hash mismatch: pre=%s post=%s", rolled.PreRunStateHash, rolled.PostRollbackStateHash)
	}
	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
	}

	t.Run("inside_docker_container", func(t *testing.T) {
		img := requireDocker(t)

		dStateDir := t.TempDir()
		dRepo := initTempGitRepo(t)
		dExec, err := docker.New(docker.Config{StateDir: dStateDir, Image: img})
		if err != nil {
			t.Fatalf("docker.New: %v", err)
		}
		_, dLg, _, _, _, dMgr := openKernelDeps(t, dStateDir, dExec)

		dr, err := dMgr.Begin(ctx, run.BeginOptions{ID: "acc-rand-docker", WorkspacePath: dRepo})
		if err != nil {
			t.Fatalf("docker Begin: %v", err)
		}
		if _, err := dMgr.StartExecuting(ctx, dr.ID, "docker random mutations"); err != nil {
			t.Fatalf("docker StartExecuting: %v", err)
		}
		res, execErr := dMgr.Exec(ctx, dr.ID, run.Command{
			Argv: []string{"sh", "-c", "echo mut >> /work/README.md && echo new > /work/created.txt && mkdir -p /work/empty2 && rm -f /work/app.go"},
		}, run.Limits{Timeout: 30 * time.Second})
		if execErr != nil || res.ExitCode != 0 {
			t.Fatalf("container mutation Exec failed: exit=%d err=%v stderr=%s", res.ExitCode, execErr, res.Stderr)
		}

		dRolled, err := dMgr.Rollback(ctx, dr.ID, "rollback container edits")
		if err != nil {
			t.Fatalf("docker Rollback failed: %v", err)
		}
		if dRolled.PostRollbackStateHash != dRolled.PreRunStateHash {
			t.Fatalf("container post-rollback hash mismatch: pre=%s post=%s", dRolled.PreRunStateHash, dRolled.PostRollbackStateHash)
		}
		if badSeq, verErr := dLg.Verify(ctx); verErr != nil {
			t.Fatalf("docker ledger Verify failed at seq %d: %v", badSeq, verErr)
		}
	})
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestAcceptanceKillDaemonMidActionThenRestartReconciles(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Keep Unix domain socket path well below macOS 104-byte limit.
	stateDir, err := os.MkdirTemp("", "rvacc-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })

	repoDir := initTempGitRepo(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	const runID = "acc-kill-mid-action"
	// #nosec G204 -- invokes current compiled test binary for real SIGKILL subprocess crash test
	child := exec.CommandContext(ctx, exe, "-test.run=^TestAcceptanceDaemonFaultHelper$")
	child.Env = append(os.Environ(),
		"REVERTLY_ACCEPTANCE_HELPER=1",
		"REVERTLY_ACCEPTANCE_STATE_DIR="+stateDir,
		"REVERTLY_ACCEPTANCE_REPO_DIR="+repoDir,
		"REVERTLY_ACCEPTANCE_RUN_ID="+runID,
	)
	var childOut syncBuf
	child.Stdout = &childOut
	child.Stderr = &childOut

	if err := child.Start(); err != nil {
		t.Fatalf("start daemon subprocess: %v", err)
	}

	sockPath := filepath.Join(stateDir, "hook.sock")
	deadline := time.Now().Add(8 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		if strings.Contains(childOut.String(), "ACCEPTANCE_DAEMON_READY") {
			if _, statErr := os.Stat(sockPath); statErr == nil {
				ready = true
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !ready {
		_ = child.Process.Kill()
		_ = child.Wait()
		t.Fatalf("helper daemon socket did not become ready; output=%s", childOut.String())
	}

	// Send hook action carrying runID -> daemon appends intent then kills itself via SIGKILL mid-action.
	_, _ = hook.EvaluateOverUnix(ctx, sockPath, hook.EvaluateRequest{
		ToolName:  "Bash",
		ToolInput: json.RawMessage(fmt.Sprintf(`{"run_id":%q,"command":"git status"}`, runID)),
	})
	waitErr := child.Wait()
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		t.Fatalf("expected SIGKILL exit error from crashed daemon, got %v (output=%s)", waitErr, childOut.String())
	}
	if st, ok := exitErr.Sys().(syscall.WaitStatus); ok && !st.Signaled() && exitErr.ExitCode() == 0 {
		t.Fatalf("expected abnormal signal termination, got status=%v", st)
	}

	// Simulate daemon restart running startup reconciliation (`--apply`).
	st, lg, _, ob, _, _ := openKernelDeps(t, stateDir, nil)
	rep, recErr := recovery.Reconcile(ctx, recovery.ReconcileDeps{
		Store:    st,
		Ledger:   lg,
		Outbox:   ob,
		StateDir: stateDir,
	}, recovery.ReconcileOptions{Apply: true})
	if recErr != nil {
		t.Fatalf("Reconcile after restart failed: %v", recErr)
	}
	if len(rep.UnfinishedIntents) != 1 || rep.UnfinishedIntents[0].Action != "unknown_after_crash" {
		t.Fatalf("expected 1 unfinished intent resolved unknown_after_crash, got %+v", rep.UnfinishedIntents)
	}

	unfinished, err := lg.Unfinished(ctx)
	if err != nil || len(unfinished) != 0 {
		t.Fatalf("expected 0 unfinished intents after reconcile, got %+v err=%v", unfinished, err)
	}
	runRec, ok, err := st.GetRun(ctx, runID)
	if err != nil || !ok || runRec.State != string(run.StateNeedsReview) {
		t.Fatalf("expected run flagged needs_review after crash reconcile, got rec=%+v ok=%v err=%v", runRec, ok, err)
	}
	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("ledger Verify after restart reconcile failed at seq %d: %v", badSeq, verErr)
	}
}

func TestAcceptanceDaemonFaultHelper(t *testing.T) {
	if os.Getenv("REVERTLY_ACCEPTANCE_HELPER") != "1" {
		return
	}

	ctx := context.Background()
	stateDir := os.Getenv("REVERTLY_ACCEPTANCE_STATE_DIR")
	repoDir := os.Getenv("REVERTLY_ACCEPTANCE_REPO_DIR")
	runID := os.Getenv("REVERTLY_ACCEPTANCE_RUN_ID")

	ctx = run.WithFaultInjector(ctx, func(_ context.Context, pt run.FaultPoint, _ string) {
		if pt == run.FaultAfterIntent {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		}
	})

	_, lg, _, _, _, mgr := openKernelDeps(t, stateDir, nil)
	if _, err := mgr.Begin(ctx, run.BeginOptions{ID: runID, WorkspacePath: repoDir}); err != nil {
		t.Fatalf("helper Begin: %v", err)
	}

	sockPath := filepath.Join(stateDir, "hook.sock")
	readyCh := make(chan struct{})
	go func() {
		<-readyCh
		fmt.Println("ACCEPTANCE_DAEMON_READY")
	}()

	_ = hook.ServeUnix(ctx, sockPath, func(callCtx context.Context, req hook.EvaluateRequest) (hook.EvaluateResponse, error) {
		entry, err := lg.AppendIntent(callCtx, req.ToolName, "allow", "running tool", string(req.ToolInput))
		if err != nil {
			return hook.EvaluateResponse{Decision: "deny", Reason: "ledger error"}, nil
		}
		run.InjectTestFault(callCtx, run.FaultAfterIntent, runID)
		_, _ = lg.AppendResult(callCtx, entry.Seq, "allow", string(req.ToolInput))
		return hook.EvaluateResponse{Decision: "allow", Reason: "ok", EntrySeq: entry.Seq}, nil
	}, readyCh)
}

type fakePublicResolver struct{}

func (fakePublicResolver) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
}

func TestAcceptanceNonAllowlistedNetworkCallFailsAndIsLogged(t *testing.T) {
	t.Parallel()

	t.Run("proxy_blocks_non_allowlisted_and_logs_without_external_network", func(t *testing.T) {
		t.Parallel()

		ctx := context.Background()
		stateDir := t.TempDir()
		_, lg, _, _, _, _ := openKernelDeps(t, stateDir, nil)

		var targetHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			targetHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		srvURL, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatalf("parse srv URL: %v", err)
		}

		proxy, err := egress.NewProxy(egress.Config{
			RunID:     "acc-eg-1",
			Allowlist: []string{"allowed.example"},
			Ledger:    lg,
			Resolver:  fakePublicResolver{},
			DialContext: func(dCtx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(dCtx, network, srvURL.Host)
			},
		})
		if err != nil {
			t.Fatalf("NewProxy: %v", err)
		}
		addr, shutdown, err := proxy.Start("127.0.0.1:0")
		if err != nil {
			t.Fatalf("proxy.Start: %v", err)
		}
		defer func() { _ = shutdown(context.Background()) }()

		proxyURL, _ := url.Parse("http://" + addr)
		client := &http.Client{
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
			Timeout:   5 * time.Second,
		}
		resp, err := client.Get("http://blocked.invalid/exfil")
		if err != nil {
			t.Fatalf("HTTP request via proxy errored: %v", err)
		}
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for non-allowlisted domain, got %d", resp.StatusCode)
		}
		if targetHits.Load() != 0 {
			t.Fatalf("blocked request must never reach target, got hits=%d", targetHits.Load())
		}

		entries, err := lg.List(ctx)
		if err != nil {
			t.Fatalf("lg.List: %v", err)
		}
		foundDenied := false
		for _, e := range entries {
			if e.Kind == "egress" && e.Decision == "deny" && strings.Contains(e.PayloadRedacted, "blocked.invalid") {
				foundDenied = true
			}
		}
		if !foundDenied {
			t.Fatalf("expected denied egress ledger entry for blocked.invalid; entries=%+v", entries)
		}
		if badSeq, verErr := lg.Verify(ctx); verErr != nil {
			t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
		}
	})

	t.Run("docker_container_curl_non_allowlisted_fails_and_logs", func(t *testing.T) {
		img := requireDocker(t)

		ctx := context.Background()
		stateDir := t.TempDir()
		repoDir := initTempGitRepo(t)
		_, lg, _, _, _, _ := openKernelDeps(t, stateDir, nil)

		proxy, err := egress.NewProxy(egress.Config{
			RunID:     "acc-docker-eg",
			Allowlist: []string{"allowed.example"},
			Ledger:    lg,
		})
		if err != nil {
			t.Fatalf("NewProxy: %v", err)
		}
		listenAddr, shutdown, err := proxy.Start("0.0.0.0:0")
		if err != nil {
			t.Fatalf("proxy.Start: %v", err)
		}
		defer func() { _ = shutdown(context.Background()) }()
		_, port, _ := net.SplitHostPort(listenAddr)

		execImpl, err := docker.New(docker.Config{
			StateDir:        stateDir,
			Image:           img,
			EgressAllowlist: []string{"allowed.example"},
			EgressProxyURL:  "http://host.docker.internal:" + port,
		})
		if err != nil {
			t.Fatalf("docker.New: %v", err)
		}

		ws, err := execImpl.Prepare(ctx, run.Run{ID: "acc-docker-eg", WorkspacePath: repoDir})
		if err != nil {
			t.Fatalf("Prepare: %v", err)
		}
		defer func() { _ = execImpl.Destroy(ctx, ws) }()

		res, _ := execImpl.Exec(ctx, ws, run.Command{
			Argv: []string{"curl", "-fsS", "--max-time", "5", "http://nonallowlisted.invalid/secret"},
		}, run.Limits{Timeout: 15 * time.Second})
		if res.ExitCode == 0 {
			t.Fatalf("expected curl to non-allowlisted domain to fail, stdout=%q stderr=%q", res.Stdout, res.Stderr)
		}

		entries, err := lg.List(ctx)
		if err != nil {
			t.Fatalf("lg.List: %v", err)
		}
		logged := false
		for _, e := range entries {
			if e.Kind == "egress" && e.Decision == "deny" && strings.Contains(e.PayloadRedacted, "nonallowlisted.invalid") {
				logged = true
			}
		}
		if !logged {
			t.Fatalf("expected container egress deny entry logged in ledger; entries=%+v", entries)
		}
	})
}

func TestAcceptanceStagedPRDoesNotExistUntilCommit(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	stateDir := t.TempDir()
	repoDir := initTempGitRepo(t)
	st, lg, forge, ob, comp, mgr := openKernelDeps(t, stateDir, nil)

	reg, err := contracts.LoadDir(filepath.Join("..", "..", "contracts"))
	if err != nil {
		t.Fatalf("contracts.LoadDir: %v", err)
	}
	runner := executor.NewDefaultRunner(forge, executor.NewLogMessagingProvider(), nil)
	broker, err := executor.NewBroker(reg, ob, comp, lg, runner)
	if err != nil {
		t.Fatalf("NewBroker: %v", err)
	}

	r, err := mgr.Begin(ctx, run.BeginOptions{ID: "acc-staged-pr", WorkspacePath: repoDir})
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, err := mgr.StartExecuting(ctx, r.ID, "staging pull request"); err != nil {
		t.Fatalf("StartExecuting: %v", err)
	}

	dispatchRes, err := broker.Dispatch(ctx, executor.ActionRequest{
		RunID:          r.ID,
		ActionDigest:   "sha256:pr1",
		ToolName:       "open_pr",
		IdempotencyKey: "pr-acc-key-1",
		Params: map[string]any{
			"repo":        "acme/revertly",
			"title":       "Fix transactional recovery",
			"body":        "Staged until approval",
			"branch":      "revertly/run-acc-staged-pr",
			"base_branch": "main",
		},
	})
	if err != nil {
		t.Fatalf("Broker.Dispatch(open_pr): %v", err)
	}
	if dispatchRes.Status != "staged" {
		t.Fatalf("expected staged receipt, got %+v", dispatchRes)
	}

	// Assert BEFORE commit: FakeForge has 0 PRs.
	if prs, err := st.ListPullRequests(ctx, r.ID); err != nil || len(prs) != 0 {
		t.Fatalf("staged PR MUST NOT exist in FakeForge before commit, got len=%d err=%v", len(prs), err)
	}
	if _, ok, err := forge.GetPRByKey(ctx, "pr-acc-key-1"); err != nil || ok {
		t.Fatalf("GetPRByKey before commit must be false, got ok=%v err=%v", ok, err)
	}

	if _, err := mgr.AwaitApproval(ctx, r.ID, "ready for human commit"); err != nil {
		t.Fatalf("AwaitApproval: %v", err)
	}
	committed, receipts, err := mgr.Commit(ctx, r.ID, run.CommitApproval{
		ApprovalDigest: "sha256:approved-pr-1",
		ApprovedBy:     "reviewer",
	})
	if err != nil || committed.State != run.StateCommitted || len(receipts) != 1 {
		t.Fatalf("Commit failed: run=%+v receipts=%+v err=%v", committed, receipts, err)
	}

	// Assert AFTER commit: staged PR now exists in FakeForge.
	prsAfter, err := st.ListPullRequests(ctx, r.ID)
	if err != nil || len(prsAfter) != 1 {
		t.Fatalf("expected 1 PR in FakeForge after commit, got len=%d err=%v", len(prsAfter), err)
	}
	if prsAfter[0].Title != "Fix transactional recovery" || prsAfter[0].State != "open" {
		t.Fatalf("unexpected committed FakeForge PR: %+v", prsAfter[0])
	}
	if badSeq, verErr := lg.Verify(ctx); verErr != nil {
		t.Fatalf("ledger Verify failed at seq %d: %v", badSeq, verErr)
	}
}
