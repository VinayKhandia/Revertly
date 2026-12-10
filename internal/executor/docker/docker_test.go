package docker_test

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/your-org/revertly/internal/egress"
	"github.com/your-org/revertly/internal/executor/docker"
	"github.com/your-org/revertly/internal/ledger"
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
		t.Skip("docker daemon unavailable; skipping Docker container test")
	}
	img := testImage()
	if !docker.ImageExists(ctx, img) {
		t.Skipf("runner image %q not present locally; run `make test-docker` to build and run container tests without network", img)
	}
	return img
}

func initGitRepo(t *testing.T) (repoDir string, headSHA string) {
	t.Helper()

	repoDir = filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	ctx := context.Background()
	runGit := func(args ...string) string {
		t.Helper()
		// #nosec G204 -- test helper runs git with fixed args on temp dir
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repoDir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init", "-b", "main")
	runGit("config", "user.name", "Revertly Test")
	runGit("config", "user.email", "test@revertly.local")
	if err := os.WriteFile(filepath.Join(repoDir, "tracked.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatalf("write tracked.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "remove_me.txt"), []byte("bye\n"), 0o600); err != nil {
		t.Fatalf("write remove_me.txt: %v", err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "initial commit")
	return repoDir, runGit("rev-parse", "HEAD")
}

func TestBuildRunArgsHardeningAndEnvAllowlist(t *testing.T) {
	t.Parallel()

	stateDir := filepath.Join(t.TempDir(), ".revertly")
	execImpl, err := docker.New(docker.Config{
		StateDir:     stateDir,
		Image:        "revertly-runner:test",
		EnvAllowlist: []string{"LANG", "ALLOWED_VAR"},
	})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}

	ws := run.Workspace{
		RunID: "test-123",
		Path:  filepath.Join(stateDir, "runs", "test-123", "work"),
	}
	cmd := run.Command{
		Argv: []string{"python3", "-c", "print('hi')", "arg with spaces", "single'quote", `double"quote`, "line1\nline2"},
		Env: []string{
			"AWS_SECRET_ACCESS_KEY=super-secret",
			"REVERTLY_APPROVAL_TOKEN=forbidden",
			"HOME=/Users/host",
			"LANG=C.UTF-8",
			"ALLOWED_VAR=ok=value",
			"INVALID_ENTRY_NO_EQUALS",
		},
	}
	limits := run.Limits{
		Timeout:       15 * time.Second,
		MemoryBytes:   128 * 1024 * 1024,
		CPUMillicores: 500,
	}

	args, err := execImpl.BuildRunArgs(ws, "revertly-test-123-1", cmd, limits)
	if err != nil {
		t.Fatalf("BuildRunArgs: %v", err)
	}

	joined := strings.Join(args, "\x00")
	required := []string{
		"--rm",
		"--name\x00revertly-test-123-1",
		"--label\x00revertly.run=test-123",
		"--network=none",
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--pull=never",
		"--cpus=0.500",
		"--memory=134217728",
		"--memory-swap=134217728",
		"--pids-limit=128",
		"-w\x00/work",
		"-v\x00" + ws.Path + ":/work",
		"-e\x00LANG=C.UTF-8",
		"-e\x00ALLOWED_VAR=ok=value",
	}
	for _, want := range required {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing required docker arg sequence %q in %v", want, args)
		}
	}

	if !slices.Contains(args, "--user") {
		t.Fatalf("expected --user flag in %v", args)
	}
	userIdx := slices.Index(args, "--user")
	if userIdx+1 >= len(args) || args[userIdx+1] == "0:0" || args[userIdx+1] == "root" {
		t.Fatalf("expected non-root --user, got %v", args)
	}

	// Verify tmpfs /tmp hardening
	tmpfsIdx := slices.Index(args, "--tmpfs")
	if tmpfsIdx < 0 || tmpfsIdx+1 >= len(args) || !strings.HasPrefix(args[tmpfsIdx+1], "/tmp:") {
		t.Fatalf("expected hardened --tmpfs /tmp mount in %v", args)
	}

	// Must never mount docker socket, host home, ~/.revertly root, or use --privileged.
	forbiddenSubstrings := []string{
		"docker.sock",
		"--privileged",
		"--network=host",
		"HTTP_PROXY=",
		"HTTPS_PROXY=",
		"AWS_SECRET_ACCESS_KEY",
		"REVERTLY_APPROVAL_TOKEN",
		"super-secret",
		"HOME=/Users/host",
		stateDir + ":/",
	}
	for _, bad := range forbiddenSubstrings {
		if strings.Contains(joined, bad) {
			t.Fatalf("forbidden argument %q present in docker args %v", bad, args)
		}
	}

	// Exact trailing argv preservation (including spaces, quotes, newlines).
	gotArgv := args[len(args)-len(cmd.Argv):]
	if !slices.Equal(gotArgv, cmd.Argv) {
		t.Fatalf("trailing argv altered: got %q, want %q", gotArgv, cmd.Argv)
	}

	// Workdir traversal escape must fail closed.
	_, err = execImpl.BuildRunArgs(ws, "cname", run.Command{Dir: "/etc", Argv: []string{"ls"}}, limits)
	if err == nil {
		t.Fatal("expected workdir outside /work to fail closed")
	}
	_, err = execImpl.BuildRunArgs(ws, "cname", run.Command{Dir: "../escape", Argv: []string{"ls"}}, limits)
	if err == nil {
		t.Fatal("expected relative workdir escape to fail closed")
	}
}

func TestPrepareGitWorktreeBranchRestoreAndDestroy(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	repoDir, headSHA := initGitRepo(t)
	stateDir := filepath.Join(t.TempDir(), ".revertly")

	execImpl, err := docker.New(docker.Config{StateDir: stateDir})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}

	r := run.Run{ID: "git-101", WorkspacePath: repoDir}
	ws, err := execImpl.Prepare(ctx, r)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	wantWorkDir := filepath.Join(stateDir, "runs", "git-101", "work")
	if ws.Path != wantWorkDir {
		t.Fatalf("worktree path = %q, want %q", ws.Path, wantWorkDir)
	}

	meta, err := execImpl.Metadata(ctx, r.ID)
	if err != nil {
		t.Fatalf("Metadata: %v", err)
	}
	if meta.Mode != docker.ModeGitWorktree || meta.Branch != "revertly/run-git-101" || meta.BaseSHA != headSHA {
		t.Fatalf("unexpected run metadata: %+v (head=%s)", meta, headSHA)
	}

	// Confirm branch exists in host repo on HEAD.
	// #nosec G204 -- fixed git command checking branch existence
	branchOut, err := exec.CommandContext(ctx, "git", "-C", repoDir, "rev-parse", "--verify", "revertly/run-git-101").CombinedOutput()
	if err != nil {
		t.Fatalf("branch revertly/run-git-101 missing: %v (%s)", err, string(branchOut))
	}
	if strings.TrimSpace(string(branchOut)) != headSHA {
		t.Fatalf("branch HEAD = %s, want %s", strings.TrimSpace(string(branchOut)), headSHA)
	}

	snapID, err := execImpl.Snapshot(ctx, ws)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	preHash, err := execImpl.StateHash(ctx, ws)
	if err != nil {
		t.Fatalf("StateHash pre: %v", err)
	}

	// Mutate worktree: edit tracked, add untracked, delete tracked.
	if err := os.WriteFile(filepath.Join(ws.Path, "tracked.txt"), []byte("mutated\n"), 0o600); err != nil {
		t.Fatalf("edit tracked: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws.Path, "untracked.txt"), []byte("noise\n"), 0o600); err != nil {
		t.Fatalf("write untracked: %v", err)
	}
	if err := os.Remove(filepath.Join(ws.Path, "remove_me.txt")); err != nil {
		t.Fatalf("remove tracked: %v", err)
	}

	midHash, err := execImpl.StateHash(ctx, ws)
	if err != nil {
		t.Fatalf("StateHash mid: %v", err)
	}
	if midHash == preHash {
		t.Fatal("expected worktree mutation to alter state hash")
	}

	if err := execImpl.Restore(ctx, ws, snapID); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	postHash, err := execImpl.StateHash(ctx, ws)
	if err != nil {
		t.Fatalf("StateHash post: %v", err)
	}
	if postHash != preHash {
		t.Fatalf("post-restore hash %s != pre-run hash %s", postHash, preHash)
	}

	if err := execImpl.Destroy(ctx, ws); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "runs", "git-101")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected run dir removed after Destroy, stat err=%v", err)
	}
}

func TestPrepareNonGitCopyFallbackAndRestore(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	srcDir := filepath.Join(t.TempDir(), "plain-dir")
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o750); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "app.py"), []byte("print('ok')\n"), 0o600); err != nil {
		t.Fatalf("write app.py: %v", err)
	}
	if err := os.Symlink("app.py", filepath.Join(srcDir, "sub", "link.py")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	stateDir := filepath.Join(t.TempDir(), ".revertly")
	execImpl, err := docker.New(docker.Config{StateDir: stateDir})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}

	ws, err := execImpl.Prepare(ctx, run.Run{ID: "nongit-1", WorkspacePath: srcDir})
	if err != nil {
		t.Fatalf("Prepare non-git: %v", err)
	}
	meta, err := execImpl.Metadata(ctx, "nongit-1")
	if err != nil {
		t.Fatalf("Metadata: %v", err)
	}
	if meta.Mode != docker.ModeCopy {
		t.Fatalf("expected ModeCopy for non-git dir, got %q", meta.Mode)
	}

	snapID, err := execImpl.Snapshot(ctx, ws)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	preHash, err := execImpl.StateHash(ctx, ws)
	if err != nil {
		t.Fatalf("StateHash pre: %v", err)
	}

	if err := os.WriteFile(filepath.Join(ws.Path, "app.py"), []byte("broken\n"), 0o600); err != nil {
		t.Fatalf("mutate: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws.Path, "extra.txt"), []byte("extra\n"), 0o600); err != nil {
		t.Fatalf("add extra: %v", err)
	}

	if err := execImpl.Restore(ctx, ws, snapID); err != nil {
		t.Fatalf("Restore copy workspace: %v", err)
	}
	postHash, err := execImpl.StateHash(ctx, ws)
	if err != nil {
		t.Fatalf("StateHash post: %v", err)
	}
	if postHash != preHash {
		t.Fatalf("copy restore hash mismatch: post=%s pre=%s", postHash, preHash)
	}

	if err := execImpl.Destroy(ctx, ws); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
}

func TestExecSubprocessCapTimeoutAndExitCodesWithFakeDockerBin(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	binDir := t.TempDir()
	killMarker := filepath.Join(binDir, "killed.txt")
	fakeDocker := filepath.Join(binDir, "fake-docker.sh")
	script := `#!/bin/sh
if [ "$1" = "rm" ] && [ "$2" = "-f" ]; then
  cname="$3"
  echo "$cname" >> "` + killMarker + `"
  if [ -f "` + binDir + `/$cname.pid" ]; then
    target_pid="$(cat "` + binDir + `/$cname.pid")"
    kill -TERM "$target_pid" 2>/dev/null || true
    kill -KILL "$target_pid" 2>/dev/null || true
  fi
  exit 0
fi
if [ "$1" = "ps" ]; then
  exit 0
fi
cname=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--name" ]; then
    cname="$arg"
  fi
  prev="$arg"
done
# Find trailing marker passed as argv
for last in "$@"; do :; done
case "$last" in
  case-flood)
    if command -v python3 >/dev/null 2>&1; then
      python3 -c 'import sys; sys.stdout.write("A"*20000); sys.stderr.write("B"*20000)'
    else
      awk 'BEGIN{for(i=0;i<20000;i++){printf "A"}; for(i=0;i<20000;i++){printf "B" > "/dev/stderr"}}'
    fi
    exit 0
    ;;
  case-exit42)
    echo "cmd fail" >&2
    exit 42
    ;;
  case-docker125)
    echo "daemon failure" >&2
    exit 125
    ;;
  case-sleep)
    sleep 30 &
    child="$!"
    echo "$child" > "` + binDir + `/$cname.pid"
    wait "$child"
    exit 137
    ;;
esac
echo "ok"
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o600); err != nil {
		t.Fatalf("write fake docker script: %v", err)
	}
	// #nosec G302 -- test-only fake docker CLI in t.TempDir() requires owner execute bit
	if err := os.Chmod(fakeDocker, 0o700); err != nil {
		t.Fatalf("chmod fake docker script: %v", err)
	}

	stateDir := filepath.Join(t.TempDir(), ".revertly")
	workDir := filepath.Join(stateDir, "runs", "sub-1", "work")
	if err := os.MkdirAll(workDir, 0o750); err != nil {
		t.Fatalf("mkdir workDir: %v", err)
	}
	ws := run.Workspace{RunID: "sub-1", Path: workDir}

	execImpl, err := docker.New(docker.Config{
		StateDir:       stateDir,
		DockerBin:      fakeDocker,
		MaxOutputBytes: 1024,
	})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}

	t.Run("caps stdout and stderr at MaxOutputBytes", func(t *testing.T) {
		res, execErr := execImpl.Exec(ctx, ws, run.Command{Argv: []string{"case-flood"}}, run.Limits{Timeout: 5 * time.Second})
		if execErr != nil || res.ExitCode != 0 {
			t.Fatalf("flood exec failed: res=%+v err=%v", res, execErr)
		}
		if len(res.Stdout) > 1024 || len(res.Stderr) > 1024 {
			t.Fatalf("expected cap <= 1024 bytes, got stdout=%d stderr=%d", len(res.Stdout), len(res.Stderr))
		}
		if !strings.Contains(res.Stdout, "[truncated]") || !strings.Contains(res.Stderr, "[truncated]") {
			t.Fatalf("expected truncation suffix in stdout/stderr, got stdout=%q stderr=%q", res.Stdout, res.Stderr)
		}
	})

	t.Run("preserves non-zero container exit code", func(t *testing.T) {
		res, execErr := execImpl.Exec(ctx, ws, run.Command{Argv: []string{"case-exit42"}}, run.Limits{Timeout: 5 * time.Second})
		if execErr != nil {
			t.Fatalf("expected nil wrapper error for container exit 42, got %v", execErr)
		}
		if res.ExitCode != 42 || !strings.Contains(res.Stderr, "cmd fail") {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("fails closed on docker runtime exit 125", func(t *testing.T) {
		_, execErr := execImpl.Exec(ctx, ws, run.Command{Argv: []string{"case-docker125"}}, run.Limits{Timeout: 5 * time.Second})
		if execErr == nil || !strings.Contains(execErr.Error(), "exit 125") {
			t.Fatalf("expected docker runtime error on exit 125, got %v", execErr)
		}
	})

	t.Run("timeout invokes docker rm -f", func(t *testing.T) {
		_, execErr := execImpl.Exec(ctx, ws, run.Command{Argv: []string{"case-sleep"}}, run.Limits{Timeout: 250 * time.Millisecond})
		if !errors.Is(execErr, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", execErr)
		}
		_ = killMarker
		data, readErr := fs.ReadFile(os.DirFS(binDir), "killed.txt")
		if readErr != nil || !strings.Contains(string(data), "revertly-sub-1-") {
			t.Fatalf("expected fake docker rm -f recorded container kill, readErr=%v data=%q", readErr, string(data))
		}
	})
}

func TestDockerContainerSecurityAndIsolation(t *testing.T) {
	img := requireDocker(t)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	// Sentinel secret on host stateDir and host env to confirm container cannot see either.
	t.Setenv("REVERTLY_TEST_HOST_SECRET", "host-secret-must-not-leak")

	stateDir := filepath.Join(t.TempDir(), ".revertly")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "ledger.db"), []byte("secret-ledger"), 0o600); err != nil {
		t.Fatalf("write host ledger sentinel: %v", err)
	}

	repoDir, _ := initGitRepo(t)
	execImpl, err := docker.New(docker.Config{
		StateDir:       stateDir,
		Image:          img,
		EnvAllowlist:   []string{"REVERTLY_ALLOWED_FLAG"},
		MaxOutputBytes: 4096,
	})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}

	ws, err := execImpl.Prepare(ctx, run.Run{ID: "container-sec", WorkspacePath: repoDir})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	t.Cleanup(func() {
		_ = execImpl.Destroy(context.Background(), ws)
	})

	t.Run("runner image has required tools", func(t *testing.T) {
		res, execErr := execImpl.Exec(ctx, ws, run.Command{
			Argv: []string{"bash", "-c", "for bin in git bash rg python3 pytest node; do command -v \"$bin\" >/dev/null || exit 1; done; echo ok"},
		}, run.Limits{Timeout: 20 * time.Second})
		if execErr != nil || res.ExitCode != 0 || strings.TrimSpace(res.Stdout) != "ok" {
			t.Fatalf("required tools check failed: res=%+v err=%v", res, execErr)
		}
	})

	t.Run("no network", func(t *testing.T) {
		py := `import socket, sys
try:
    s = socket.create_connection(("1.1.1.1", 53), timeout=2)
    s.close()
    print("UNEXPECTED_NETWORK")
    sys.exit(1)
except OSError as e:
    print("BLOCKED", type(e).__name__)
`
		res, execErr := execImpl.Exec(ctx, ws, run.Command{
			Argv: []string{"python3", "-c", py},
		}, run.Limits{Timeout: 15 * time.Second})
		if execErr != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "BLOCKED") {
			t.Fatalf("expected outbound network blocked under --network=none: res=%+v err=%v", res, execErr)
		}
	})

	t.Run("cannot see revertly state dir or host home or non-allowlisted env", func(t *testing.T) {
		hostHome, _ := os.UserHomeDir()
		py := `import os, json, sys
state_dir = sys.argv[1]
host_home = sys.argv[2]
print(json.dumps({
    "state_exists": os.path.exists(state_dir),
    "host_home_exists": bool(host_home) and host_home != "/tmp" and os.path.exists(host_home),
    "host_secret_in_env": "REVERTLY_TEST_HOST_SECRET" in os.environ,
    "aws_secret_in_env": "AWS_SECRET_ACCESS_KEY" in os.environ,
    "allowed_var": os.environ.get("REVERTLY_ALLOWED_FLAG", ""),
    "uid": os.getuid(),
}))
`
		res, execErr := execImpl.Exec(ctx, ws, run.Command{
			Argv: []string{"python3", "-c", py, stateDir, hostHome},
			Env: []string{
				"AWS_SECRET_ACCESS_KEY=must-be-dropped",
				"REVERTLY_ALLOWED_FLAG=visible",
			},
		}, run.Limits{Timeout: 15 * time.Second})
		if execErr != nil || res.ExitCode != 0 {
			t.Fatalf("env/isolation probe failed: res=%+v err=%v", res, execErr)
		}
		var out struct {
			StateExists     bool   `json:"state_exists"`
			HostHomeExists  bool   `json:"host_home_exists"`
			HostSecretInEnv bool   `json:"host_secret_in_env"`
			AWSSecretInEnv  bool   `json:"aws_secret_in_env"`
			AllowedVar      string `json:"allowed_var"`
			UID             int    `json:"uid"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &out); err != nil {
			t.Fatalf("decode probe output %q: %v", res.Stdout, err)
		}
		if out.StateExists || out.HostHomeExists || out.HostSecretInEnv || out.AWSSecretInEnv || out.AllowedVar != "visible" || out.UID == 0 {
			t.Fatalf("isolation check failed: %+v", out)
		}
	})

	t.Run("cannot write outside /work and /tmp", func(t *testing.T) {
		py := `import os, json
results = {}
for target in ["/etc/revertly_probe", "/var/revertly_probe", "/revertly_root_probe", "/work/writable.txt", "/tmp/writable.txt"]:
    try:
        with open(target, "w") as f:
            f.write("ok")
        results[target] = "written"
    except OSError as e:
        results[target] = "denied"
print(json.dumps(results))
`
		res, execErr := execImpl.Exec(ctx, ws, run.Command{
			Argv: []string{"python3", "-c", py},
		}, run.Limits{Timeout: 15 * time.Second})
		if execErr != nil || res.ExitCode != 0 {
			t.Fatalf("filesystem probe failed: res=%+v err=%v", res, execErr)
		}
		var got map[string]string
		if err := json.Unmarshal([]byte(res.Stdout), &got); err != nil {
			t.Fatalf("decode fs output: %v", err)
		}
		if got["/etc/revertly_probe"] != "denied" || got["/var/revertly_probe"] != "denied" || got["/revertly_root_probe"] != "denied" {
			t.Fatalf("expected writes outside /work and /tmp denied, got %+v", got)
		}
		if got["/work/writable.txt"] != "written" || got["/tmp/writable.txt"] != "written" {
			t.Fatalf("expected writes inside /work and /tmp permitted, got %+v", got)
		}
	})

	t.Run("timeout kills a sleeper", func(t *testing.T) {
		start := time.Now()
		_, execErr := execImpl.Exec(ctx, ws, run.Command{
			Argv: []string{"python3", "-c", "import time; time.sleep(60)"},
		}, run.Limits{Timeout: 600 * time.Millisecond})
		elapsed := time.Since(start)
		if execErr == nil {
			t.Fatal("expected sleeper to fail on timeout")
		}
		if !errors.Is(execErr, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", execErr)
		}
		if elapsed > 10*time.Second {
			t.Fatalf("timeout kill took too long (%s)", elapsed)
		}

		// Ensure no labeled container remains alive.
		// #nosec G204 -- checks container cleanup by label
		out, psErr := exec.CommandContext(ctx, "docker", "ps", "-aq", "--filter", "label=revertly.run="+ws.RunID).CombinedOutput()
		if psErr != nil {
			t.Fatalf("docker ps check: %v (%s)", psErr, string(out))
		}
		if strings.TrimSpace(string(out)) != "" {
			t.Fatalf("expected sleeper container killed/removed, remaining containers: %s", string(out))
		}
	})

	t.Run("memory limit enforced", func(t *testing.T) {
		py := `b = bytearray(96 * 1024 * 1024)
for i in range(0, len(b), 4096):
    b[i] = 1
print("ALLOCATED")
`
		res, execErr := execImpl.Exec(ctx, ws, run.Command{
			Argv: []string{"python3", "-c", py},
		}, run.Limits{
			Timeout:     20 * time.Second,
			MemoryBytes: 32 * 1024 * 1024,
		})
		if execErr == nil && res.ExitCode == 0 {
			t.Fatalf("expected 96MB allocation under 32MB limit to be killed, got exit=0 stdout=%q", res.Stdout)
		}
		if res.ExitCode != 137 && res.ExitCode == 0 {
			t.Fatalf("expected OOM kill exit 137 (or non-zero), got %+v err=%v", res, execErr)
		}
	})

	t.Run("output cap enforced on stdout and stderr", func(t *testing.T) {
		py := `import sys
sys.stdout.write("A" * 65536)
sys.stderr.write("B" * 65536)
`
		res, execErr := execImpl.Exec(ctx, ws, run.Command{
			Argv: []string{"python3", "-c", py},
		}, run.Limits{Timeout: 15 * time.Second})
		if execErr != nil || res.ExitCode != 0 {
			t.Fatalf("output cap command failed: res=%+v err=%v", res, execErr)
		}
		if len(res.Stdout) > 4096 || len(res.Stderr) > 4096 {
			t.Fatalf("expected stdout/stderr <= 4096 bytes, got stdout=%d stderr=%d", len(res.Stdout), len(res.Stderr))
		}
		if !strings.Contains(res.Stdout, "[truncated]") || !strings.Contains(res.Stderr, "[truncated]") {
			t.Fatalf("expected truncation markers, got stdout=%q stderr=%q", res.Stdout, res.Stderr)
		}
	})

	t.Run("args with spaces quotes and newlines passed safely", func(t *testing.T) {
		testArgs := []string{
			"hello world",
			"single 'quote' inside",
			`double "quote" inside`,
			"line1\nline2\nline3",
			"$(touch /tmp/should_not_expand); && ||",
		}
		argv := append([]string{"python3", "-c", "import json, sys; print(json.dumps(sys.argv[1:]))"}, testArgs...)
		res, execErr := execImpl.Exec(ctx, ws, run.Command{Argv: argv}, run.Limits{Timeout: 15 * time.Second})
		if execErr != nil || res.ExitCode != 0 {
			t.Fatalf("argv roundtrip failed: res=%+v err=%v", res, execErr)
		}
		var got []string
		if err := json.Unmarshal([]byte(res.Stdout), &got); err != nil {
			t.Fatalf("decode argv json %q: %v", res.Stdout, err)
		}
		if !slices.Equal(got, testArgs) {
			t.Fatalf("argv altered:\ngot:  %q\nwant: %q", got, testArgs)
		}
	})

	t.Run("run Manager rollback restores git worktree pre-run hash", func(t *testing.T) {
		st, err := store.OpenSQLite(filepath.Join(stateDir, "mgr.db"))
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
		defer func() { _ = st.Close() }()
		priv, err := ledger.LoadOrCreateKeyPair(filepath.Join(stateDir, "keys", "mgr.key"))
		if err != nil {
			t.Fatalf("LoadOrCreateKeyPair: %v", err)
		}
		lg, err := ledger.New(st, ledger.WithSigningKey(priv))
		if err != nil {
			t.Fatalf("ledger.New: %v", err)
		}
		mgr, err := run.NewManager(st, lg, execImpl, run.NewMemoryOutbox(), run.NewMemoryCompensator())
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}

		r, err := mgr.Begin(ctx, run.BeginOptions{ID: "e2e-rb", WorkspacePath: repoDir})
		if err != nil {
			t.Fatalf("Begin: %v", err)
		}
		if _, err := mgr.StartExecuting(ctx, r.ID, "exec"); err != nil {
			t.Fatalf("StartExecuting: %v", err)
		}
		res, err := execImpl.Exec(ctx, run.Workspace{RunID: r.ID, Path: r.WorkspacePath}, run.Command{
			Argv: []string{"bash", "-c", "echo dirty > /work/tracked.txt && echo new > /work/new.txt && rm -f /work/remove_me.txt"},
		}, run.Limits{Timeout: 15 * time.Second})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("mutate container exec: res=%+v err=%v", res, err)
		}

		rolled, err := mgr.Rollback(ctx, r.ID, "verify undo")
		if err != nil {
			t.Fatalf("Rollback: %v", err)
		}
		if rolled.State != run.StateRolledBack || rolled.PostRollbackStateHash != rolled.PreRunStateHash {
			t.Fatalf("rollback verification failed: %+v", rolled)
		}
	})
}

func TestBuildRunArgsEgressProxyAndInternalNetwork(t *testing.T) {
	t.Parallel()

	stateDir := filepath.Join(t.TempDir(), ".revertly")
	ws := run.Workspace{
		RunID: "egress-1",
		Path:  filepath.Join(stateDir, "runs", "egress-1", "work"),
	}

	// Empty allowlist => --network=none and NO HTTP(S)_PROXY vars.
	noNetExec, err := docker.New(docker.Config{
		StateDir:       stateDir,
		Image:          "revertly-runner:test",
		EgressProxyURL: "http://host.docker.internal:3128",
	})
	if err != nil {
		t.Fatalf("docker.New no allowlist: %v", err)
	}
	noNetArgs, err := noNetExec.BuildRunArgs(ws, "c1", run.Command{Argv: []string{"echo", "hi"}}, run.Limits{})
	if err != nil {
		t.Fatalf("BuildRunArgs no allowlist: %v", err)
	}
	joinedNoNet := strings.Join(noNetArgs, "\x00")
	if !strings.Contains(joinedNoNet, "--network=none") || strings.Contains(joinedNoNet, "HTTP_PROXY=") || strings.Contains(joinedNoNet, "HTTPS_PROXY=") {
		t.Fatalf("expected --network=none and NO proxy env when allowlist empty: %v", noNetArgs)
	}

	// Non-empty allowlist => internal per-run network + HTTP(S)_PROXY env vars set.
	egExec, err := docker.New(docker.Config{
		StateDir:        stateDir,
		Image:           "revertly-runner:test",
		EgressAllowlist: []string{"api.github.com"},
		EgressProxyURL:  "http://host.docker.internal:3128",
	})
	if err != nil {
		t.Fatalf("docker.New with allowlist: %v", err)
	}
	egArgs, err := egExec.BuildRunArgs(ws, "c2", run.Command{Argv: []string{"curl", "http://api.github.com"}}, run.Limits{})
	if err != nil {
		t.Fatalf("BuildRunArgs with allowlist: %v", err)
	}
	joinedEg := strings.Join(egArgs, "\x00")
	for _, want := range []string{
		"--network=revertly-egress-egress-1",
		"--add-host=host.docker.internal:host-gateway",
		"-e\x00HTTP_PROXY=http://host.docker.internal:3128",
		"-e\x00HTTPS_PROXY=http://host.docker.internal:3128",
		"-e\x00http_proxy=http://host.docker.internal:3128",
		"-e\x00https_proxy=http://host.docker.internal:3128",
	} {
		if !strings.Contains(joinedEg, want) {
			t.Fatalf("expected %q in egress docker args %v", want, egArgs)
		}
	}
}

func TestDockerContainerCurlNonAllowlistedFails(t *testing.T) {
	img := requireDocker(t)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)

	stateDir := filepath.Join(t.TempDir(), ".revertly")
	st, err := store.OpenSQLite(filepath.Join(stateDir, "ledger.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = st.Close() }()
	priv, err := ledger.LoadOrCreateKeyPair(filepath.Join(stateDir, "keys", "ed25519.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}
	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger.New: %v", err)
	}

	proxy, err := egress.NewProxy(egress.Config{
		RunID:     "docker-curl-deny",
		Allowlist: []string{"allowed.example.test"},
		Ledger:    lg,
	})
	if err != nil {
		t.Fatalf("egress.NewProxy: %v", err)
	}
	addr, shutdown, err := proxy.Start("0.0.0.0:0")
	if err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}
	defer func() { _ = shutdown(context.Background()) }()
	_, port, _ := net.SplitHostPort(addr)

	repoDir, _ := initGitRepo(t)
	execImpl, err := docker.New(docker.Config{
		StateDir:        stateDir,
		Image:           img,
		EgressAllowlist: []string{"allowed.example.test"},
		EgressProxyURL:  "http://host.docker.internal:" + port,
	})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}

	ws, err := execImpl.Prepare(ctx, run.Run{ID: "docker-curl-deny", WorkspacePath: repoDir})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	t.Cleanup(func() { _ = execImpl.Destroy(context.Background(), ws) })

	res, execErr := execImpl.Exec(ctx, ws, run.Command{
		Argv: []string{"curl", "-fsS", "--max-time", "5", "http://blocked.example.test/secret"},
	}, run.Limits{Timeout: 15 * time.Second})
	if execErr == nil && res.ExitCode == 0 {
		t.Fatalf("expected curl to non-allowlisted host inside container to fail, got exit=0 stdout=%q", res.Stdout)
	}
}
