# Revertly Recovery & Verified Undo Architecture

Revertly's core wedge is **verified rollback**: after restoring a workspace and reversing eligible side effects, the kernel recomputes the workspace state hash and compares it against the pre-run baseline. Revertly **never** reports a rollback as `rolled_back` unless `post_rollback_state_hash == pre_run_state_hash`.

---

## 1. Deterministic `StateHash` Specification

`internal/recovery.StateHash` (and `ComputeManifest`) hashes a canonical, lexicographically sorted snapshot of filesystem state plus relevant git references:

### Included Filesystem State
- **Walk method**: `filepath.WalkDir` over the workspace root **without dereferencing symlinks**.
- **Tracked, untracked, and `.gitignored` files**: All entries are walked regardless of `.gitignore`. `.gitignored` files and directories **are included** by default so secret/config/artifact mutations hidden from `git status` cannot evade verification.
- **Explicit per-repo excludes**: Only entries matched by `.revertly/recovery.yaml` (`excludes: [...]`) or caller-supplied `StateOptions.Excludes` are skipped. Excluded paths are omitted from both hashing and path diffs.
- **`.git` metadata**: Raw `.git` directories and worktree pointer files are excluded from filesystem entry walking because unstable index stat caches (`mtime`, lock files) vary independently of workspace content. Git state is captured deterministically via ref probing below.
- **Entry encodings**:
  - **Directories (including empty directories)**: `D\x00<slash-rel-path>\x00<perm_octal>\n`
  - **Symlinks**: `L\x00<slash-rel-path>\x00<perm_octal>\x00<readlink_target>\n` (records target string verbatim without dereferencing external paths)
  - **Regular files**: streams bytes into per-file SHA-256 (`content_hash = sha256:<hex>`), then feeds `F\x00<slash-rel-path>\x00<perm_octal>\x00<byte_size>\x00<content_hash>\n` (captures renames via path key, mode edits, binaries, and empty files in O(1) memory per file)
  - **Other special node types**: `O\x00<slash-rel-path>\x00<perm_octal>\n`

### Included Git References
When the workspace is a git repository or worktree:
- **`HEAD`**: records both symbolic attachment (`symbolic-ref -q HEAD` or `DETACHED`) and resolved commit OID (`rev-parse --verify HEAD` or `UNBORN`) as `G\x00HEAD\x00<sym>\x00<oid>\n`.
- **Run branch ref**: if configured (`StateOptions.RunBranch`, e.g. `revertly/run-<id>`), or the currently attached branch, records `G\x00refs/heads/<branch>\x00<oid>\n` (or `MISSING` if deleted). Limiting ref hashing to `HEAD` and the run's own branch keeps parallel runs sharing a repository isolated from one another.
- **Non-git workspaces**: records `G\x00NONE\n`.

---

## 2. `Snapshot` Backup Strategy & Justification

At `Snapshot(ws)`, Revertly captures:
1. `PreRunHash` and full per-path `PreManifest` persisted outside the workspace (`manifest.json`).
2. `HeadRef`, `HeadSHA`, and run `Branch` ref / SHA (for git workspaces).
3. **Host-side backup directory mirror (`backup/`)**:
   - For **non-git directories**: mirrors all non-excluded files, binaries, symlinks, modes, and empty directories into `<snapshotDir>/backup/`.
   - For **git repositories/worktrees**: committed clean files at `HEAD` are stored in the git object database, while **non-git state** (uncommitted tracked edits, staged changes, untracked files, `.gitignored` files, and empty directories — which git does not track) is mirrored into `<snapshotDir>/backup/`.

### Strategy Justification
We chose a **plain host-side directory mirror (`backup/`) + JSON manifest (`manifest.json`) + bottom-up permission restoration** over a custom archive/tar stream or SQLite blob table because:
- **Simplicity & correctness**: POSIX filesystem operations (`os.Root` + `io.Copy` + `Readlink`/`Symlink`) preserve exact binary contents, permissions, symlinks, and empty directories with zero archive header/format quirks.
- **Permission edge-case safety**: During restore, directories are created writable (`0o750`), children and symlinks are written with their exact recorded modes, and recorded directory modes (such as read-only `0o500`) are applied bottom-up from deepest paths to shallowest. Before clearing dirty workspaces, existing workspace directories are temporarily relaxed (`0o700`) so read-only dirty subdirectories created during a run never block `os.RemoveAll` or `git clean -fdx`.
- **Inspectability & per-path tamper detection**: Any corruption to a backed-up file restores corrupted bytes cleanly and produces an exact per-path diff (`DiffManifests`) during post-rollback hash verification rather than failing inside a single monolithic tar checksum before path-level diagnostics can run.

---

## 3. Rollback Verification & Failure Handling (`rolled_back_unverified`)

`Rollback` executes strictly in this order:
1. Validate the run is in a non-terminal state (`begun`, `executing`, or `awaiting_approval`).
2. Execute registered compensations in **reverse (LIFO)** order via `Compensator.Compensate`.
3. Discard pending deferrable external effects via `Outbox.Drop`.
4. Restore workspace state:
   - For git workspaces: restore attached/detached `HEAD` and run branch ref back to pre-run OIDs, run `git reset --hard <preHeadSHA>`, relax read-only dirty dir permissions, run `git clean -fdx` (skipping explicit per-repo excludes), and restore pre-run non-git/dirty/ignored/empty-dir backups bottom-up.
   - For non-git workspaces: relax dirty dir permissions, clear workspace contents (skipping explicit per-repo excludes), and restore `backup/` bottom-up.
5. Recompute full workspace `Manifest` and `StateHash`.
6. Compare `post_rollback_state_hash` vs `pre_run_state_hash`:
   - **Equal**: persist `State = rolled_back`, `PostRollbackStateHash`, log a `"recovery"` entry to the hash-chained ledger, and report `verified: state hash matches <hash>`.
   - **Not equal**: compute `DiffManifests(preManifest, postManifest)`, mark the run **`rolled_back_unverified`**, persist `PostRollbackStateHash`, append a `"recovery"` ledger entry containing the path diff list (`added`, `removed`, `content_changed`, `mode_changed`, `symlink_changed`, `type_changed`, `git_ref_changed`), print the mismatch list, and **exit non-zero**. Revertly never reports success without equality.

---

## 4. What Is NOT Covered & NOT Recoverable (Honest Limits)

Revertly guarantees filesystem + run-branch state verification within the boundaries above; it does **not** claim to recover everything:

1. **Uncaptured POSIX/filesystem metadata**:
   - File timestamps (`mtime`, `ctime`, `atime`), ownership (`uid`/`gid` remapped across container UIDs/macOS VirtioFS), extended attributes (`xattrs`), macOS resource forks, POSIX ACLs, sparse-file hole geometry, and hardlink identity (hardlinked files are hashed and backed up as independent regular files).
2. **External side effects already committed or unbrokered**:
   - External effects flushed at `Commit` (opened PRs, comments, webhooks, messages).
   - Remote git history pushed outside the local worktree (`git_push` commits to upstream remotes cannot be un-pushed by local rollback).
   - Best-effort `compensatable` actions whose external target rejects or partially executes an inverse API call, or leaves provider-side audit/notification trails.
3. **Ephemeral state outside `/work`**:
   - Files written to `/tmp` (`tmpfs`) or container root inside the sandbox are discarded on container destroy, not snapshotted.
   - If the container sandbox was bypassed via kernel/host compromise, arbitrary host modifications outside `/work` are not tracked or restored.
4. **Paths on explicit per-repo exclude lists**:
   - Files/directories configured in `.revertly/recovery.yaml` (`excludes`) are excluded from hashing, backup, and diffing; mutations under excluded paths are neither verified nor recovered.
5. **Disk space limits on large non-git workspaces or untracked build caches**:
   - Non-git snapshots mirror file bytes on disk; very large workspaces or gigabyte ignored caches can exhaust host disk during `Snapshot`.
6. **Unreadable `0o000` files owned by owner on POSIX / root-owned artifacts**:
   - Non-root Revertly processes cannot read contents of `0o000` regular files to compute SHA-256 digests without `CAP_DAC_OVERRIDE`.

---

## 5. Daemon Crash Reconciliation & Crash Matrix (`reconcile.go`)

At daemon startup and via `revertly reconcile --dry-run|--apply [--prune]`, `recovery.Reconcile` scans SQLite (`ledger_entries`, `runs`, `outbox`, `compensations`), Docker containers labelled `revertly.run=<id>`, and workspace worktrees (`~/.revertly/runs/<id>` and `git worktree list`) for crash leftovers.

### Startup Mode Policy (Fail-Safe Defaults)
- **Production config (`dev_mode: false` or missing `config.yaml`)**: `revertly daemon` runs reconciliation in **`--dry-run`** mode at startup and emits a warning to `stderr` if any findings exist; an operator explicitly inspects or runs `revertly reconcile --apply [--prune]`.
- **Development config (`dev_mode: true`)**: `revertly daemon` runs reconciliation in **`--apply`** (without `--prune`) at startup so crashed intents, interrupted runs, stuck outbox entries, and orphan containers are repaired before serving new traffic, while preserving orphan worktrees for debugging unless `--prune` is explicitly requested.

### Crash Matrix

| Crash Point / Leftover Artifact | Observable State After Crash | Reconcile Detection Signal | `--dry-run` Action | `--apply` Action | Post-Reconcile Invariant |
|---|---|---|---|---|---|
| **`after_intent`** (daemon killed after `AppendIntent`, before `AppendResult`) | Ledger has `intent` row (`seq=N`) with no matching `result` or `recovery` (`intent_seq=N`); run may be `begun`/`executing` | `ledger.Unfinished()` returns `seq=N`; JSON payload checked for `run_id` | Lists unfinished intent; plans `"unknown_after_crash"` + `needs_review` | Appends hash-chained `recovery` entry `"unknown_after_crash"` (`intent_seq=N`); flags run **`needs_review`** (never silently continued) | `ledger.Verify()` passes; subsequent `Unfinished()` returns empty |
| **`after_exec`** (daemon killed after sandbox `Exec`, before `AwaitApproval` or container teardown) | Run row stuck in `executing`; container labelled `revertly.run=<id>` may still be alive/exited; worktree exists | `runs` scan finds `state == "executing"`; container scan finds `label=revertly.run` | Lists stuck run + orphan container | Stops & removes orphan container (`docker rm -f`), cleans run network, logs `recovery`, flags run **`needs_review`** | Worktree preserved for human inspection/rollback; run cannot silently resume |
| **`mid_commit`** (daemon killed during `Commit` / `outbox.Flush`) | Run stays `awaiting_approval`; `outbox` row stuck in `executing` (`attempts >= 1`); unfinished `outbox.execute` intent | `ListOutboxByStatus("executing")` + `ledger.Unfinished()` + `awaiting_approval` crash evidence | Lists stuck outbox effect (`would_check_idempotency`), unfinished intent, and interrupted run | Logs `"unknown_after_crash"` for unfinished intent; invokes `EffectRunner.Check(key)` -> resolves outbox to **`done`** (no duplicate execution), **`failed`**, or **`needs_human`**; flags run **`needs_review`** | Zero duplicate external effects; run never auto-committed to `committed` |
| **`mid_rollback`** (daemon killed during `Rollback` after `Compensate`/`Drop`/intent, before `Restore` & `StateHash` verify) | Run remains non-terminal (`begun`/`executing`/`awaiting_approval`); unfinished `run.rollback` intent and/or partial `compensated`/`dropped` rows | `ledger.Unfinished()` + stuck run / partial rollback artifacts + optional orphan container | Lists interrupted rollback, unfinished intent, and orphan container | Logs `"unknown_after_crash"`, stops orphan containers, flags run **`needs_review`** (never pretends rollback succeeded) | Operator can safely re-run `revertly run rollback <id>` (`needs_review -> rolled_back`) and verify hashes |
| **Stuck `awaiting_approval` (clean pause across restart)** | Run in `awaiting_approval` with staged outbox, zero unfinished intents, zero stuck `executing` outbox rows | `runs` scan sees `awaiting_approval` without crash evidence | Lists run in `StuckRuns` (`awaiting_human_review`) and warns | Keeps run in `awaiting_approval` so reviewer can still inspect and commit/rollback | Human approval flow remains intact |
| **Orphan containers (`revertly.run=<id>`)** | Container still running or exited from any crashed/prior daemon | `docker ps -a --filter label=revertly.run` | Lists container (`would_stop_and_remove`) | Stops and removes container (`docker rm -f`) + per-run egress network; logs `recovery` | No leftover sandbox containers survive daemon startup |
| **Orphan worktrees (no matching run record)** | Directory in `~/.revertly/runs/<id>` or `git worktree` on `revertly/run-<id>` absent from `runs` table | Disk `<stateDir>/runs/*` + `git worktree list --porcelain` diffed against `store.ListRuns` | Lists orphan worktree (`listed` / `would_prune` if `--prune`) | **Lists only** (`listed`) by default; deletes worktree + branch + dir and logs `recovery` **only when `--prune` is set** | Unregistered worktrees are never silently destroyed without explicit `--prune` |
