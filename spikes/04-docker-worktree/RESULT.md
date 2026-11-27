# Spike 04 Result: Docker + Git Worktree Snapshot & Rollback

- **Verdict**: **Works with caveat** — deterministic state hashing (including permissions, symlinks, empty directories, and a 100 MB file) and `git worktree` rollback (`git reset --hard` + `git clean -fdx`) pass locally. Container execution via `docker run` was **skipped** because the local Docker/Colima daemon was not running during this verification (`TestDockerWorktreeSnapshotAndRollback` skipped cleanly via `t.Skip`).
- **Runtime environment checked**: macOS Apple silicon (`darwin/arm64`), `docker` CLI `29.9.3` installed (`/opt/homebrew/bin/docker`), `colima` installed (`/opt/homebrew/bin/colima`), daemon stopped.

## Exactly What `ComputeStateHash` Hashes
`ComputeStateHash` walks the worktree using `filepath.WalkDir` (without following symlinks), skips the `.git` worktree pointer file/directory, sorts entries lexicographically by slash-normalized relative path, and feeds each entry into SHA-256:
- **Directories (including empty directories)**: `D\x00<rel>\x00<perm_octal>\n`
- **Symlinks (target string, not dereferenced)**: `L\x00<rel>\x00<perm_octal>\x00<readlink_target>\n`
- **Regular files (streaming `io.Copy` for O(1) memory on 100 MB+ files)**: `F\x00<rel>\x00<perm_octal>\x00<byte_size>\x00<raw_bytes>\n`

## What Could NOT Be Captured (Honest Limits)
- **Timestamps (`mtime`, `ctime`, `atime`)**: intentionally excluded because container/checkout timestamps vary across runs.
- **File ownership (`uid`/`gid`)**: excluded; bind mounts on macOS/Colima/OrbStack remap container UIDs differently from host UIDs.
- **Extended attributes (`xattr`), macOS resource forks, and POSIX ACLs**: not hashed.
- **Hardlink topology**: hashed as separate regular files with identical content.
- **Pre-existing dirty/untracked state before run**: `git reset --hard` + `git clean -fdx` assumes a clean worktree at `baseSHA` (Phase 2 must snapshot/stash or enforce clean worktree start).
- **Host/external side effects outside `--network=none` container**: writes inside the container outside `/workspace` (e.g. `/tmp/outside_mount.txt`) are discarded by `--rm`, while any future egress-enabled run's external effects require the outbox/compensation layer.

## Observed Timings
- `TestComputeStateHash_PermissionsSymlinksEmptyDirsAnd100MBFile` (creating, hashing 4 times, and restoring a 100 MB file + permissions + symlinks + empty dir): **0.39 s** observed under `go test -race -v`.
- `TestWorktreeLocalRollbackRestoresHash` (temp repo + worktree + mutations + `git reset --hard` + `git clean -fdx` + pre/post hash check): **0.12 s** observed.
- `TestDockerWorktreeSnapshotAndRollback`: **skipped** (`0.10 s`, `docker daemon unavailable`); live container startup + bind-mount I/O latency on Colima/Docker Desktop/OrbStack remains unverified until Docker is started.
