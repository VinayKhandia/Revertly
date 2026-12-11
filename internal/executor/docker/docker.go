// Package docker implements run.Executor using isolated git worktrees and hardened Docker containers.
package docker

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/your-org/revertly/internal/auth"
	"github.com/your-org/revertly/internal/recovery"
	"github.com/your-org/revertly/internal/run"
)

const (
	// DefaultImage is the container image built from docker/runner.Dockerfile.
	DefaultImage = "revertly-runner:latest"
	// ModeGitWorktree indicates isolated checkout via `git worktree` on branch `revertly/run-<id>`.
	ModeGitWorktree = "git_worktree"
	// ModeCopy indicates host-side copy fallback for non-git directories (weaker recovery guarantees).
	ModeCopy = "copy"

	defaultTimeout        = 60 * time.Second
	defaultMemoryBytes    = int64(512 * 1024 * 1024)
	defaultCPUMillicores  = int64(1000)
	defaultPIDsLimit      = int64(128)
	defaultTmpfsSizeMB    = 64
	defaultMaxOutputBytes = 1 << 20 // 1 MiB per stream
)

var (
	// ErrTrustBoundaryViolation indicates an executor guard rejected a container launch because
	// approval credentials or protected ~/.revertly state paths would cross into the container.
	ErrTrustBoundaryViolation = errors.New("executor trust boundary violation")

	_ run.Executor     = (*Executor)(nil)
	_ run.DiffExecutor = (*Executor)(nil)
)

// Config configures the Docker + git worktree Executor.
type Config struct {
	StateDir          string
	Image             string
	EnvAllowlist      []string
	ApprovalToken     string
	ForbiddenTokens   []string
	ExposeAgentSocket bool
	AgentSocketPath   string
	ExtraMounts       []string
	DefaultLimits     run.Limits
	PIDsLimit         int64
	TmpfsSizeMB       int
	MaxOutputBytes    int
	DockerBin         string
	GitBin            string
	EgressAllowlist   []string
	EgressProxyURL    string
	EgressNetwork     string
}

// RunMeta captures host-side workspace isolation metadata outside the mounted /work tree.
type RunMeta struct {
	RunID       string `json:"run_id"`
	Mode        string `json:"mode"`
	RepoRoot    string `json:"repo_root,omitempty"`
	Branch      string `json:"branch,omitempty"`
	BaseSHA     string `json:"base_sha,omitempty"`
	WorkDir     string `json:"work_dir"`
	NetworkName string `json:"network_name,omitempty"`
}

// Executor implements run.Executor using git worktrees (or copies for non-git dirs) and hardened Docker containers.
type Executor struct {
	cfg          Config
	envAllowlist map[string]bool
	mu           sync.Mutex
	snapCounter  int64
}

// New constructs a Docker Executor applying secure fail-closed defaults.
func New(cfg Config) (*Executor, error) {
	if strings.TrimSpace(cfg.StateDir) == "" {
		cfg.StateDir = defaultStateDir()
	}
	absState, err := filepath.Abs(cfg.StateDir)
	if err != nil {
		return nil, fmt.Errorf("resolve state dir: %w", err)
	}
	cfg.StateDir = absState

	if strings.TrimSpace(cfg.Image) == "" {
		if envImg := strings.TrimSpace(os.Getenv("REVERTLY_DOCKER_IMAGE")); envImg != "" {
			cfg.Image = envImg
		} else {
			cfg.Image = DefaultImage
		}
	}
	if strings.TrimSpace(cfg.DockerBin) == "" {
		cfg.DockerBin = "docker"
	}
	if strings.TrimSpace(cfg.GitBin) == "" {
		cfg.GitBin = "git"
	}
	if cfg.DefaultLimits.Timeout <= 0 {
		cfg.DefaultLimits.Timeout = defaultTimeout
	}
	if cfg.DefaultLimits.MemoryBytes <= 0 {
		cfg.DefaultLimits.MemoryBytes = defaultMemoryBytes
	}
	if cfg.DefaultLimits.CPUMillicores <= 0 {
		cfg.DefaultLimits.CPUMillicores = defaultCPUMillicores
	}
	if cfg.PIDsLimit <= 0 {
		cfg.PIDsLimit = defaultPIDsLimit
	}
	if cfg.TmpfsSizeMB <= 0 {
		cfg.TmpfsSizeMB = defaultTmpfsSizeMB
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = defaultMaxOutputBytes
	}

	allowlist := make(map[string]bool, len(cfg.EnvAllowlist)+4)
	for _, key := range cfg.EnvAllowlist {
		k := strings.TrimSpace(key)
		if k == "" {
			continue
		}
		if isForbiddenEnvKey(k) {
			return nil, fmt.Errorf("%w: env allowlist cannot include %q", ErrTrustBoundaryViolation, k)
		}
		allowlist[k] = true
	}
	if len(allowlist) == 0 {
		for _, k := range []string{"LANG", "LC_ALL", "TERM", "NO_COLOR"} {
			allowlist[k] = true
		}
	}

	return &Executor{
		cfg:          cfg,
		envAllowlist: allowlist,
	}, nil
}

// Available reports whether the docker CLI is present and its daemon responds.
func Available(ctx context.Context) bool {
	if _, err := exec.LookPath("docker"); err != nil {
		return false
	}
	cmd := exec.CommandContext(ctx, "docker", "info", "--format", "{{.ServerVersion}}")
	return cmd.Run() == nil
}

// ImageExists reports whether image is already cached locally in Docker without pulling from network.
func ImageExists(ctx context.Context, image string) bool {
	if strings.TrimSpace(image) == "" {
		return false
	}
	// #nosec G204 -- invokes docker CLI directly with fixed arguments
	cmd := exec.CommandContext(ctx, "docker", "image", "inspect", image)
	return cmd.Run() == nil
}

// Prepare creates ~/.revertly/runs/<id>/work using a dedicated git worktree on branch revertly/run-<id>
// from HEAD, or copies non-git directories (with weaker host-copy recovery guarantees).
func (e *Executor) Prepare(ctx context.Context, r run.Run) (run.Workspace, error) {
	if !isSafeID(r.ID) {
		return run.Workspace{}, fmt.Errorf("invalid run id %q", r.ID)
	}
	src := strings.TrimSpace(r.WorkspacePath)
	if src == "" {
		return run.Workspace{}, errors.New("workspace source path is required")
	}
	absSrc, err := filepath.Abs(src)
	if err != nil {
		return run.Workspace{}, fmt.Errorf("resolve source path: %w", err)
	}
	info, err := os.Stat(absSrc)
	if err != nil {
		return run.Workspace{}, fmt.Errorf("stat source path %s: %w", absSrc, err)
	}
	if !info.IsDir() {
		return run.Workspace{}, fmt.Errorf("source path %s is not a directory", absSrc)
	}

	runDir := e.runDir(r.ID)
	if _, statErr := os.Stat(runDir); statErr == nil {
		return run.Workspace{}, fmt.Errorf("run directory already exists: %s", runDir)
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return run.Workspace{}, fmt.Errorf("create run dir: %w", err)
	}

	workDir := filepath.Join(runDir, "work")
	cleanup := func() {
		_ = os.RemoveAll(runDir)
	}

	meta := RunMeta{
		RunID:   r.ID,
		WorkDir: workDir,
	}

	if repoRoot, baseSHA, ok := e.detectGitRepo(ctx, absSrc); ok {
		branch := "revertly/run-" + r.ID
		// #nosec G204 -- executes git CLI directly with validated arguments
		wtCmd := exec.CommandContext(ctx, e.cfg.GitBin, "-C", repoRoot, "worktree", "add", "-b", branch, workDir, "HEAD")
		if out, err := wtCmd.CombinedOutput(); err != nil {
			cleanup()
			return run.Workspace{}, fmt.Errorf("git worktree add failed: %w\n%s", err, strings.TrimSpace(string(out)))
		}
		meta.Mode = ModeGitWorktree
		meta.RepoRoot = repoRoot
		meta.Branch = branch
		meta.BaseSHA = baseSHA
	} else {
		// Non-git fallback: copy tree into run workspace (weaker recovery without git history/isolation).
		if err := os.MkdirAll(workDir, 0o750); err != nil {
			cleanup()
			return run.Workspace{}, fmt.Errorf("create copy workspace dir: %w", err)
		}
		if err := recovery.CopyTree(absSrc, workDir, false, nil); err != nil {
			cleanup()
			return run.Workspace{}, fmt.Errorf("copy non-git workspace: %w", err)
		}
		meta.Mode = ModeCopy
	}

	if len(e.cfg.EgressAllowlist) > 0 {
		netName := strings.TrimSpace(e.cfg.EgressNetwork)
		if netName == "" && Available(ctx) {
			candidate, nErr := e.ensureEgressNetwork(ctx, r.ID)
			if nErr != nil {
				_ = e.cleanupMeta(ctx, meta)
				cleanup()
				return run.Workspace{}, nErr
			}
			netName = candidate
		}
		meta.NetworkName = netName
	}

	if err := e.saveMeta(runDir, meta); err != nil {
		_ = e.removeRunNetworks(ctx, r.ID)
		_ = e.cleanupMeta(ctx, meta)
		cleanup()
		return run.Workspace{}, err
	}

	return run.Workspace{
		RunID: r.ID,
		Path:  workDir,
		ID:    "docker-" + r.ID,
	}, nil
}

// Metadata returns the persisted host-side workspace isolation metadata for runID.
func (e *Executor) Metadata(_ context.Context, runID string) (RunMeta, error) {
	if !isSafeID(runID) {
		return RunMeta{}, fmt.Errorf("invalid run id %q", runID)
	}
	return e.loadMeta(runID)
}

// Snapshot captures an immutable checkpoint and host-side backup of ws using internal/recovery.
func (e *Executor) Snapshot(ctx context.Context, ws run.Workspace) (run.SnapshotID, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !isSafeID(ws.RunID) {
		return "", fmt.Errorf("invalid run id %q", ws.RunID)
	}
	meta, err := e.loadMeta(ws.RunID)
	if err != nil {
		return "", err
	}

	e.mu.Lock()
	e.snapCounter++
	seq := e.snapCounter
	e.mu.Unlock()

	snapID := fmt.Sprintf("snap-%d-%d", time.Now().UTC().UnixNano(), seq)
	snapDir := filepath.Join(e.runDir(ws.RunID), "snapshots", snapID)
	if _, err := recovery.Snapshot(ctx, run.Workspace{RunID: ws.RunID, Path: meta.WorkDir}, snapDir, recovery.StateOptions{
		RunBranch: meta.Branch,
		GitBin:    e.cfg.GitBin,
	}); err != nil {
		_ = os.RemoveAll(snapDir)
		return "", err
	}
	return run.SnapshotID(snapID), nil
}

// Restore rolls ws back to the captured snapshot id using internal/recovery.
func (e *Executor) Restore(ctx context.Context, ws run.Workspace, id run.SnapshotID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	snapID := strings.TrimSpace(string(id))
	if snapID == "" {
		return errors.New("snapshot id is required")
	}
	if !isSafeID(ws.RunID) {
		return fmt.Errorf("invalid run id %q", ws.RunID)
	}
	if !isSafeID(snapID) {
		return fmt.Errorf("invalid snapshot id %q", snapID)
	}
	snapDir := filepath.Join(e.runDir(ws.RunID), "snapshots", snapID)
	snap, err := recovery.LoadSnapshot(snapDir)
	if err != nil {
		return fmt.Errorf("load snapshot %s: %w", snapID, err)
	}
	return recovery.RestoreSnapshotWithGit(ctx, snap, e.cfg.GitBin)
}

// DiffSnapshot computes structured path and git-ref diffs between snapshot id and current ws state.
func (e *Executor) DiffSnapshot(ctx context.Context, ws run.Workspace, id run.SnapshotID) ([]run.PathDiff, error) {
	snapID := strings.TrimSpace(string(id))
	if !isSafeID(ws.RunID) || !isSafeID(snapID) {
		return nil, fmt.Errorf("invalid run/snapshot id (%q, %q)", ws.RunID, snapID)
	}
	snapDir := filepath.Join(e.runDir(ws.RunID), "snapshots", snapID)
	snap, err := recovery.LoadSnapshot(snapDir)
	if err != nil {
		return nil, err
	}
	postManifest, err := recovery.ComputeManifest(ctx, ws.Path, recovery.StateOptions{
		RunBranch: snap.RunBranch,
		Excludes:  snap.Excludes,
		GitBin:    e.cfg.GitBin,
	})
	if err != nil {
		return nil, err
	}
	return recovery.DiffManifests(snap.PreManifest, postManifest), nil
}

// StateHash computes the deterministic SHA-256 hash of ws.Path including run-branch and HEAD refs.
func (e *Executor) StateHash(ctx context.Context, ws run.Workspace) (string, error) {
	var runBranch string
	if isSafeID(ws.RunID) {
		if meta, err := e.loadMeta(ws.RunID); err == nil {
			runBranch = meta.Branch
		}
	}
	return recovery.StateHash(ctx, ws.Path, recovery.StateOptions{
		RunBranch: runBranch,
		GitBin:    e.cfg.GitBin,
	})
}

// Destroy kills any remaining containers labeled for ws.RunID and removes the worktree and host run state.
func (e *Executor) Destroy(ctx context.Context, ws run.Workspace) error {
	if !isSafeID(ws.RunID) {
		return fmt.Errorf("invalid run id %q", ws.RunID)
	}

	var errs []error
	if err := e.killRunContainers(ctx, ws.RunID); err != nil {
		errs = append(errs, err)
	}
	if err := e.removeRunNetworks(ctx, ws.RunID); err != nil {
		errs = append(errs, err)
	}
	if meta, err := e.loadMeta(ws.RunID); err == nil {
		if cleanupErr := e.cleanupMeta(ctx, meta); cleanupErr != nil {
			errs = append(errs, cleanupErr)
		}
	}
	if rmErr := os.RemoveAll(e.runDir(ws.RunID)); rmErr != nil {
		errs = append(errs, fmt.Errorf("remove run dir: %w", rmErr))
	}
	return errors.Join(errs...)
}

// Exec executes cmd inside a hardened Docker container mounting only ws.Path at /work.
func (e *Executor) Exec(ctx context.Context, ws run.Workspace, cmd run.Command, limits run.Limits) (run.Result, error) {
	if !isSafeID(ws.RunID) {
		return run.Result{ExitCode: 1}, fmt.Errorf("invalid run id %q", ws.RunID)
	}
	if len(cmd.Argv) == 0 {
		return run.Result{ExitCode: 1}, errors.New("command argv must not be empty")
	}

	if len(e.cfg.EgressAllowlist) > 0 && strings.TrimSpace(e.cfg.EgressNetwork) == "" && Available(ctx) {
		if _, nErr := e.ensureEgressNetwork(ctx, ws.RunID); nErr != nil {
			return run.Result{ExitCode: 1}, nErr
		}
	}

	cname, err := uniqueContainerName(ws.RunID)
	if err != nil {
		return run.Result{ExitCode: 1}, err
	}
	args, err := e.BuildRunArgs(ws, cname, cmd, limits)
	if err != nil {
		return run.Result{ExitCode: 1}, err
	}

	timeout := limits.Timeout
	if timeout <= 0 {
		timeout = e.cfg.DefaultLimits.Timeout
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stdoutBuf := newCappedWriter(e.cfg.MaxOutputBytes)
	stderrBuf := newCappedWriter(e.cfg.MaxOutputBytes)

	// #nosec G204 -- invokes docker CLI directly with fixed hardened argument array
	execCmd := exec.Command(e.cfg.DockerBin, args...)
	execCmd.Stdout = stdoutBuf
	execCmd.Stderr = stderrBuf

	started := time.Now()
	if err := execCmd.Start(); err != nil {
		return run.Result{ExitCode: 1, Duration: time.Since(started)}, fmt.Errorf("start docker container: %w", err)
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- execCmd.Wait()
	}()

	var waitErr error
	var timedOutOrCanceled bool
	select {
	case waitErr = <-waitDone:
	case <-execCtx.Done():
		timedOutOrCanceled = true
		killCtx, killCancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = e.killContainer(killCtx, cname)
		killCancel()

		select {
		case waitErr = <-waitDone:
		case <-time.After(3 * time.Second):
			if execCmd.Process != nil {
				_ = execCmd.Process.Kill()
			}
			waitErr = <-waitDone
		}
	}

	dur := time.Since(started)
	res := run.Result{
		Stdout:   stdoutBuf.String(),
		Stderr:   stderrBuf.String(),
		Duration: dur,
	}

	if timedOutOrCanceled {
		res.ExitCode = -1
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		}
		return res, fmt.Errorf("container execution aborted: %w", execCtx.Err())
	}

	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			code := exitErr.ExitCode()
			res.ExitCode = code
			if code == 125 {
				return res, fmt.Errorf("docker runtime error (exit 125): %s", strings.TrimSpace(res.Stderr))
			}
			return res, nil
		}
		res.ExitCode = 1
		return res, fmt.Errorf("wait docker container: %w", waitErr)
	}

	res.ExitCode = 0
	return res, nil
}

// BuildRunArgs builds the hardened `docker run` argument array without shell interpolation.
func (e *Executor) BuildRunArgs(ws run.Workspace, containerName string, cmd run.Command, limits run.Limits) ([]string, error) {
	if !isSafeID(ws.RunID) {
		return nil, fmt.Errorf("invalid run id %q", ws.RunID)
	}
	if strings.TrimSpace(ws.Path) == "" {
		return nil, errors.New("workspace path is required")
	}
	absWork, err := filepath.Abs(ws.Path)
	if err != nil {
		return nil, fmt.Errorf("resolve workspace path: %w", err)
	}
	if len(cmd.Argv) == 0 {
		return nil, errors.New("command argv must not be empty")
	}
	if strings.TrimSpace(containerName) == "" {
		return nil, errors.New("container name is required")
	}
	if err := e.guardContainerLaunch(ws, cmd); err != nil {
		return nil, err
	}

	workDirInContainer, err := resolveContainerWorkDir(cmd.Dir)
	if err != nil {
		return nil, err
	}

	memBytes := limits.MemoryBytes
	if memBytes <= 0 {
		memBytes = e.cfg.DefaultLimits.MemoryBytes
	}
	cpuMillis := limits.CPUMillicores
	if cpuMillis <= 0 {
		cpuMillis = e.cfg.DefaultLimits.CPUMillicores
	}

	networkMode := "none"
	hasAllowlist := len(e.cfg.EgressAllowlist) > 0
	if hasAllowlist {
		netName := strings.TrimSpace(e.cfg.EgressNetwork)
		if netName == "" {
			if meta, mErr := e.loadMeta(ws.RunID); mErr == nil && strings.TrimSpace(meta.NetworkName) != "" {
				netName = meta.NetworkName
			} else {
				netName = "revertly-egress-" + ws.RunID
			}
		}
		networkMode = netName
	}

	args := []string{
		"run",
		"--rm",
		"--init",
		"--name", containerName,
		"--label", "revertly.run=" + ws.RunID,
		"--pull=never",
		"--network=" + networkMode,
		"--user", nonRootUserFlag(),
		"--read-only",
		"--tmpfs", fmt.Sprintf("/tmp:rw,noexec,nosuid,nodev,size=%dm", e.cfg.TmpfsSizeMB),
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		fmt.Sprintf("--cpus=%.3f", float64(cpuMillis)/1000.0),
		fmt.Sprintf("--memory=%d", memBytes),
		fmt.Sprintf("--memory-swap=%d", memBytes),
		fmt.Sprintf("--pids-limit=%d", e.cfg.PIDsLimit),
		"-v", absWork + ":/work",
		"-w", workDirInContainer,
		"-e", "HOME=/tmp",
		"-e", "GIT_TERMINAL_PROMPT=0",
		"-e", "PYTHONDONTWRITEBYTECODE=1",
	}

	if hasAllowlist {
		args = append(args, "--add-host=host.docker.internal:host-gateway")
		if proxyURL := strings.TrimSpace(e.cfg.EgressProxyURL); proxyURL != "" {
			args = append(args,
				"-e", "HTTP_PROXY="+proxyURL,
				"-e", "HTTPS_PROXY="+proxyURL,
				"-e", "http_proxy="+proxyURL,
				"-e", "https_proxy="+proxyURL,
				"-e", "NO_PROXY=localhost,127.0.0.1",
			)
		}
	}

	for _, kv := range cmd.Env {
		key, val, ok := strings.Cut(kv, "=")
		if !ok || strings.TrimSpace(key) == "" {
			continue
		}
		if e.envAllowlist[key] {
			args = append(args, "-e", key+"="+val)
		}
	}

	for _, m := range e.cfg.ExtraMounts {
		trimmedMount := strings.TrimSpace(m)
		if trimmedMount != "" {
			args = append(args, "-v", trimmedMount)
		}
	}
	if e.cfg.ExposeAgentSocket && strings.TrimSpace(e.cfg.AgentSocketPath) != "" {
		absSock, _ := filepath.Abs(strings.TrimSpace(e.cfg.AgentSocketPath))
		args = append(args, "-v", absSock+":/run/revertly/agent.sock", "-e", "REVERTLY_AGENT_SOCKET=/run/revertly/agent.sock")
	}

	args = append(args, e.cfg.Image)
	args = append(args, cmd.Argv...)
	return args, nil
}

func (e *Executor) guardContainerLaunch(ws run.Workspace, cmd run.Command) error {
	if err := e.guardContainerEnv(cmd.Env); err != nil {
		return err
	}
	return e.guardContainerMounts(ws)
}

func (e *Executor) guardContainerEnv(env []string) error {
	forbiddenTokens := e.collectForbiddenTokens()
	for _, kv := range env {
		key, val, ok := strings.Cut(kv, "=")
		trimmedKey := strings.TrimSpace(key)
		if ok && isForbiddenEnvKey(trimmedKey) && e.envAllowlist[trimmedKey] {
			return fmt.Errorf("%w: forbidden env key %q in allowlist", ErrTrustBoundaryViolation, trimmedKey)
		}
		checkVal := kv
		if ok {
			checkVal = val
		}
		if strings.Contains(checkVal, auth.ApprovalTokenPrefix) {
			return fmt.Errorf("%w: approval token prefix forbidden in container env", ErrTrustBoundaryViolation)
		}
		for _, tok := range forbiddenTokens {
			if tok == "" {
				continue
			}
			if subtle.ConstantTimeCompare([]byte(checkVal), []byte(tok)) == 1 || (len(tok) >= 4 && strings.Contains(checkVal, tok)) {
				return fmt.Errorf("%w: approval token secret forbidden in container env", ErrTrustBoundaryViolation)
			}
		}
	}
	return nil
}

func (e *Executor) collectForbiddenTokens() []string {
	var tokens []string
	add := func(t string) {
		trimmed := strings.TrimSpace(t)
		if trimmed != "" {
			tokens = append(tokens, trimmed)
		}
	}
	add(e.cfg.ApprovalToken)
	for _, tok := range e.cfg.ForbiddenTokens {
		add(tok)
	}
	add(os.Getenv("REVERTLY_APPROVAL_TOKEN"))

	readRawToken := func(p string) {
		clean := filepath.Clean(p)
		// #nosec G703 -- reads controlled stateDir or ~/.revertly approval token paths to block accidental container leaks
		info, err := os.Lstat(clean)
		if err != nil || !info.Mode().IsRegular() {
			return
		}
		root, err := os.OpenRoot(filepath.Dir(clean))
		if err != nil {
			return
		}
		defer func() { _ = root.Close() }()
		if raw, rErr := root.ReadFile(filepath.Base(clean)); rErr == nil {
			add(string(raw))
		}
	}

	readRawToken(auth.ApprovalTokenPath(e.cfg.StateDir))
	readRawToken(filepath.Join(e.cfg.StateDir, "approval.token"))
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		readRawToken(auth.ApprovalTokenPath(filepath.Join(home, ".revertly")))
		readRawToken(filepath.Join(home, ".revertly", "approval.token"))
	}
	return tokens
}

func (e *Executor) guardContainerMounts(ws run.Workspace) error {
	absWork, err := filepath.Abs(ws.Path)
	if err != nil {
		return fmt.Errorf("resolve workspace path: %w", err)
	}
	resolvedWork := resolveSymlinkBestEffort(absWork)

	protected := e.protectedRevertlyRoots()
	allowedWorkDir := filepath.Clean(filepath.Join(e.cfg.StateDir, "runs", ws.RunID, "work"))
	allowedWorkResolved := resolveSymlinkBestEffort(allowedWorkDir)

	for _, candidate := range []string{absWork, resolvedWork} {
		for _, root := range protected {
			if isEqualOrSubpath(candidate, root) && candidate != allowedWorkDir && candidate != allowedWorkResolved {
				return fmt.Errorf("%w: workspace mount %q overlaps protected Revertly path %q", ErrTrustBoundaryViolation, ws.Path, root)
			}
		}
		if hasDotRevertlySegment(candidate) && candidate != allowedWorkDir && candidate != allowedWorkResolved {
			return fmt.Errorf("%w: workspace mount %q contains disallowed .revertly path", ErrTrustBoundaryViolation, ws.Path)
		}
		if strings.Contains(candidate, "docker.sock") {
			return fmt.Errorf("%w: docker socket mount forbidden", ErrTrustBoundaryViolation)
		}
	}

	for _, rawMount := range e.cfg.ExtraMounts {
		trimmed := strings.TrimSpace(rawMount)
		if trimmed == "" {
			continue
		}
		src, dst, ok := strings.Cut(trimmed, ":")
		if !ok || strings.TrimSpace(src) == "" || strings.TrimSpace(dst) == "" {
			return fmt.Errorf("%w: malformed container mount %q", ErrTrustBoundaryViolation, rawMount)
		}
		if err := e.guardNonRevertlyMountSource(src, "extra mount", protected); err != nil {
			return err
		}
	}

	if e.cfg.ExposeAgentSocket && strings.TrimSpace(e.cfg.AgentSocketPath) != "" {
		if err := e.guardNonRevertlyMountSource(e.cfg.AgentSocketPath, "agent socket", protected); err != nil {
			return err
		}
	}
	return nil
}

func (e *Executor) guardNonRevertlyMountSource(src, label string, protected []string) error {
	absSrc, err := filepath.Abs(strings.TrimSpace(src))
	if err != nil {
		return fmt.Errorf("%w: resolve %s path: %w", ErrTrustBoundaryViolation, label, err)
	}
	resolvedSrc := resolveSymlinkBestEffort(absSrc)
	for _, candidate := range []string{absSrc, resolvedSrc} {
		for _, root := range protected {
			if isEqualOrSubpath(candidate, root) {
				return fmt.Errorf("%w: %s path %q references protected Revertly path %q", ErrTrustBoundaryViolation, label, src, root)
			}
		}
		if hasDotRevertlySegment(candidate) {
			return fmt.Errorf("%w: %s path %q cannot reference .revertly", ErrTrustBoundaryViolation, label, src)
		}
		if strings.Contains(candidate, "docker.sock") {
			return fmt.Errorf("%w: %s cannot mount docker.sock", ErrTrustBoundaryViolation, label)
		}
	}
	return nil
}

func (e *Executor) protectedRevertlyRoots() []string {
	var roots []string
	add := func(p string) {
		if strings.TrimSpace(p) == "" {
			return
		}
		clean := filepath.Clean(p)
		roots = append(roots, clean)
		if res := resolveSymlinkBestEffort(clean); res != clean {
			roots = append(roots, res)
		}
	}
	add(e.cfg.StateDir)
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		add(filepath.Join(home, ".revertly"))
	}
	return roots
}

func resolveSymlinkBestEffort(target string) string {
	clean := filepath.Clean(target)
	if res, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(res)
	}
	// If leaf doesn't exist yet, resolve deepest existing ancestor.
	cur := clean
	var tail []string
	for cur != "/" && cur != "." {
		if res, err := filepath.EvalSymlinks(cur); err == nil {
			out := res
			for i := len(tail) - 1; i >= 0; i-- {
				out = filepath.Join(out, tail[i])
			}
			return filepath.Clean(out)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
	return clean
}

func isEqualOrSubpath(candidate, root string) bool {
	c := filepath.Clean(candidate)
	r := filepath.Clean(root)
	if c == r {
		return true
	}
	rel, err := filepath.Rel(r, c)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func hasDotRevertlySegment(p string) bool {
	for _, seg := range strings.Split(filepath.ToSlash(filepath.Clean(p)), "/") {
		if seg == ".revertly" {
			return true
		}
	}
	return false
}

func isForbiddenEnvKey(k string) bool {
	up := strings.ToUpper(strings.TrimSpace(k))
	return up == "REVERTLY_APPROVAL_TOKEN" ||
		strings.HasPrefix(up, "REVERTLY_APPROVAL_") ||
		up == "REVERTLY_SIGNING_KEY" ||
		up == "REVERTLY_MASTER_KEY" ||
		up == "REVERTLY_PRIVATE_KEY"
}

// ComputeStateHash delegates deterministic workspace state hashing to internal/recovery.
func ComputeStateHash(ctx context.Context, dir string) (string, error) {
	return recovery.StateHash(ctx, dir, recovery.StateOptions{})
}

func (e *Executor) runDir(runID string) string {
	return filepath.Join(e.cfg.StateDir, "runs", runID)
}

func (e *Executor) saveMeta(runDir string, meta RunMeta) error {
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal run metadata: %w", err)
	}
	rootFS, err := os.OpenRoot(runDir)
	if err != nil {
		return fmt.Errorf("open run dir root: %w", err)
	}
	defer func() { _ = rootFS.Close() }()
	f, err := rootFS.OpenFile("meta.json", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create meta.json: %w", err)
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		return fmt.Errorf("write meta.json: %w", writeErr)
	}
	return closeErr
}

func (e *Executor) loadMeta(runID string) (RunMeta, error) {
	runDir := e.runDir(runID)
	data, err := fs.ReadFile(os.DirFS(runDir), "meta.json")
	if err != nil {
		return RunMeta{}, fmt.Errorf("read run metadata for %s: %w", runID, err)
	}
	var meta RunMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return RunMeta{}, fmt.Errorf("decode run metadata for %s: %w", runID, err)
	}
	return meta, nil
}

func (e *Executor) detectGitRepo(ctx context.Context, src string) (repoRoot string, headSHA string, ok bool) {
	// #nosec G204 -- invokes git rev-parse with fixed arguments
	insideCmd := exec.CommandContext(ctx, e.cfg.GitBin, "-C", src, "rev-parse", "--is-inside-work-tree")
	out, err := insideCmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "true" {
		return "", "", false
	}
	// #nosec G204 -- invokes git rev-parse with fixed arguments
	topCmd := exec.CommandContext(ctx, e.cfg.GitBin, "-C", src, "rev-parse", "--show-toplevel")
	topOut, err := topCmd.CombinedOutput()
	if err != nil {
		return "", "", false
	}
	repoRoot = strings.TrimSpace(string(topOut))
	// #nosec G204 -- invokes git rev-parse with fixed arguments
	headCmd := exec.CommandContext(ctx, e.cfg.GitBin, "-C", repoRoot, "rev-parse", "--verify", "HEAD")
	headOut, err := headCmd.CombinedOutput()
	if err != nil {
		return "", "", false
	}
	return repoRoot, strings.TrimSpace(string(headOut)), true
}

func (e *Executor) cleanupMeta(ctx context.Context, meta RunMeta) error {
	if meta.Mode != ModeGitWorktree || meta.RepoRoot == "" {
		return nil
	}
	var errs []error
	// #nosec G204 -- removes run worktree using fixed git arguments
	rmCmd := exec.CommandContext(ctx, e.cfg.GitBin, "-C", meta.RepoRoot, "worktree", "remove", "--force", meta.WorkDir)
	if out, err := rmCmd.CombinedOutput(); err != nil && !strings.Contains(string(out), "is not a working tree") {
		errs = append(errs, fmt.Errorf("git worktree remove failed: %w (%s)", err, strings.TrimSpace(string(out))))
	}
	if meta.Branch != "" {
		// #nosec G204 -- deletes ephemeral run branch using fixed git arguments
		brCmd := exec.CommandContext(ctx, e.cfg.GitBin, "-C", meta.RepoRoot, "branch", "-D", meta.Branch)
		_ = brCmd.Run()
	}
	return errors.Join(errs...)
}

func (e *Executor) killContainer(ctx context.Context, cname string) error {
	// #nosec G204 -- removes specific container name using fixed args
	cmd := exec.CommandContext(ctx, e.cfg.DockerBin, "rm", "-f", cname)
	return cmd.Run()
}

func (e *Executor) killRunContainers(ctx context.Context, runID string) error {
	if _, err := exec.LookPath(e.cfg.DockerBin); err != nil {
		return nil
	}
	// #nosec G204 -- lists container IDs filtered strictly by revertly.run label
	psCmd := exec.CommandContext(ctx, e.cfg.DockerBin, "ps", "-aq", "--filter", "label=revertly.run="+runID)
	out, err := psCmd.CombinedOutput()
	if err != nil {
		return nil
	}
	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		return nil
	}
	args := append([]string{"rm", "-f"}, ids...)
	// #nosec G204 -- force-removes container IDs discovered for runID
	rmCmd := exec.CommandContext(ctx, e.cfg.DockerBin, args...)
	if rmOut, rmErr := rmCmd.CombinedOutput(); rmErr != nil {
		return fmt.Errorf("docker rm -f failed: %w (%s)", rmErr, strings.TrimSpace(string(rmOut)))
	}
	return nil
}

func (e *Executor) ensureEgressNetwork(ctx context.Context, runID string) (string, error) {
	candidate := "revertly-egress-" + runID
	// #nosec G204 -- inspects per-run internal egress Docker network
	inspCmd := exec.CommandContext(ctx, e.cfg.DockerBin, "network", "inspect", candidate)
	if inspCmd.Run() == nil {
		return candidate, nil
	}
	// #nosec G204 -- creates internal-only per-run Docker bridge network with no external route
	netCmd := exec.CommandContext(ctx, e.cfg.DockerBin, "network", "create", "--internal", "--label", "revertly.run="+runID, candidate)
	if out, nErr := netCmd.CombinedOutput(); nErr != nil {
		return "", fmt.Errorf("create internal egress network: %w (%s)", nErr, strings.TrimSpace(string(out)))
	}
	return candidate, nil
}

func (e *Executor) removeRunNetworks(ctx context.Context, runID string) error {
	if _, err := exec.LookPath(e.cfg.DockerBin); err != nil {
		return nil
	}
	// #nosec G204 -- lists internal egress networks labeled for runID
	lsCmd := exec.CommandContext(ctx, e.cfg.DockerBin, "network", "ls", "-q", "--filter", "label=revertly.run="+runID)
	out, err := lsCmd.CombinedOutput()
	if err != nil {
		return nil
	}
	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		return nil
	}
	args := append([]string{"network", "rm"}, ids...)
	// #nosec G204 -- removes per-run internal egress networks
	rmCmd := exec.CommandContext(ctx, e.cfg.DockerBin, args...)
	if rmOut, rmErr := rmCmd.CombinedOutput(); rmErr != nil {
		return fmt.Errorf("docker network rm failed: %w (%s)", rmErr, strings.TrimSpace(string(rmOut)))
	}
	return nil
}

func resolveContainerWorkDir(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "/work", nil
	}
	var cleaned string
	if strings.HasPrefix(trimmed, "/") {
		cleaned = path.Clean(trimmed)
	} else {
		cleaned = path.Clean(path.Join("/work", trimmed))
	}
	if cleaned != "/work" && !strings.HasPrefix(cleaned, "/work/") {
		return "", fmt.Errorf("container workdir %q escapes /work", raw)
	}
	return cleaned, nil
}

func nonRootUserFlag() string {
	uid := os.Getuid()
	gid := os.Getgid()
	if uid <= 0 || gid <= 0 {
		return "10001:10001"
	}
	return fmt.Sprintf("%d:%d", uid, gid)
}

func defaultStateDir() string {
	if env := strings.TrimSpace(os.Getenv("REVERTLY_STATE_DIR")); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".revertly"
	}
	return filepath.Join(home, ".revertly")
}

func uniqueContainerName(runID string) (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate container suffix: %w", err)
	}
	return fmt.Sprintf("revertly-%s-%d-%s", runID, time.Now().UTC().UnixNano(), hex.EncodeToString(b[:])), nil
}

func isSafeID(id string) bool {
	if len(id) == 0 || len(id) > 128 || strings.Contains(id, "..") {
		return false
	}
	for _, ch := range id {
		isLower := ch >= 'a' && ch <= 'z'
		isUpper := ch >= 'A' && ch <= 'Z'
		isDigit := ch >= '0' && ch <= '9'
		isPunct := ch == '-' || ch == '_' || ch == '.'
		if !isLower && !isUpper && !isDigit && !isPunct {
			return false
		}
	}
	return true
}

type cappedWriter struct {
	mu        sync.Mutex
	limit     int
	buf       bytes.Buffer
	truncated bool
}

func newCappedWriter(limit int) *cappedWriter {
	if limit < 0 {
		limit = 0
	}
	return &cappedWriter{limit: limit}
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	avail := w.limit - w.buf.Len()
	if avail <= 0 {
		if len(p) > 0 {
			w.truncated = true
		}
		return len(p), nil
	}
	if len(p) > avail {
		_, _ = w.buf.Write(p[:avail])
		w.truncated = true
		return len(p), nil
	}
	_, _ = w.buf.Write(p)
	return len(p), nil
}

func (w *cappedWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.truncated {
		return w.buf.String()
	}
	const marker = "\n...[truncated]"
	data := w.buf.Bytes()
	if w.limit <= len(marker) {
		return string(data[:min(len(data), w.limit)])
	}
	keep := min(len(data), w.limit-len(marker))
	return string(data[:keep]) + marker
}
