# Spike 03 Result: `mvdan.cc/sh` AST Parsing + `cel-go` Policy Rule

- **Library versions verified (`proxy.golang.org`)**:
  - `mvdan.cc/sh/v3`: **`v3.14.1`** (2026-09-06)
  - `github.com/google/cel-go`: **`v0.30.0`** (2026-07-25)
- **Status**: Throwaway spike implemented and passing 54 table-driven test cases plus fuzz smoke testing (`FuzzEvaluate`). Phase 1 will rewrite this cleanly into `internal/cmdparse` and `internal/policy`.

## What Passes
- **Tree decomposition (`mvdan.cc/sh/v3/syntax` with `LangBash`)**: decomposes pipelines (`|`, `|&`), boolean/sequential lists (`&&`, `||`, `;`, newlines), subshells `( ... )`, brace groups `{ ...; }`, command substitutions `$(...)` and backticks `` `...` `` (including inside assignments and `echo`), process substitutions `<(...)`, redirections, and `time` clauses.
- **Recursive wrapper unwrapping**: unwraps `bash -c`, `sh -c`, combined short flags (`bash -xc`), `sudo`, `env VAR=x`, `xargs`, `find -exec ... ;` / `+`, `nohup`, `time`, `command`, and `exec`, recursing into wrapped `-c` command strings up to `maxParseDepth = 16`.
- **CEL rule (`cel-go` `v0.30.0`)**: evaluates `commands.exists(c, ...)` matching `bin == "git"`, `subcmd == "push"` (after skipping global `git` flags like `-C`), and force flags (`--force`, `--force-with-lease`, `--force-with-lease=...`, and short flags containing `f` such as `-f`, `-uf`, `-fu`).
- **Dynamic / Unknown detection (fail closed)**: `$VAR` or `"$VAR"` as command name, `eval`, `source`/`.`, dynamic `bash -c "$VAR"`, unparseable syntax, `base64 -d | sh`, and `bash <(echo ... | base64 --decode)` classify as `VerdictUnknown`.
- **Safe commands allowed**: `git push origin feature`, `echo "git push --force"`, `git log --oneline`, `git push origin feature-f`, `git push --follow-tags origin main`, `git checkout -f push`, and `git commit -m "avoid git push --force"` all evaluate cleanly to `VerdictAllow`.

## What Is Impossible (or Unreliable) to Analyze Statically
As noted in `AGENTS.md`: *"Command policy is a speed bump; the sandbox is the real wall."*
- **Runtime variable & command expansion**: `$CMD`, arrays, indirect expansion `${!var}`, aliases, shell functions defined earlier in a separate invocation, or `PATH` manipulation cannot be resolved reliably without executing the shell.
- **Arbitrary encoding / interpreter indirection**: `xxd -r | sh`, `gzip -d | bash`, `python3 -c 'import subprocess; ...'`, `awk 'BEGIN{system(...)}'`, or running compiled/repo binaries (`./script.sh`, `make deploy`) hide inner actions from shell AST inspection.
- **Git config & aliases**: `git` aliases (`git config alias.pf "push --force"; git pf`) or repo `.git/hooks/` cannot be caught by inspecting `git` CLI flags alone.
- **Filesystem / symlink indirection**: `cp` / `ln -s` / `env -S` or environment files (`BASH_ENV`) alter what a subsequent shell invocation runs.

## False-Positive & False-Negative Notes
- **False negatives (addressed by sandbox, not command parser)**:
  - `git push --force-if-includes` is not in the spike's CEL list (`--force`, `-f`, `--force-with-lease`).
  - Dynamic argument values like `FLAG="--force"; git push $FLAG` have a static command name (`git`) and dynamic argument (`$FLAG`), so the spike allows `git push $FLAG` unless Phase 1 marks dynamic flags on sensitive binaries as `Unknown`/`ask`.
  - Writing a script file (`cat <<'EOF' > s.sh ... EOF && chmod +x s.sh && ./s.sh`) is not unwrapped statically.
  - `env -S` or `xargs` with unusual GNU flag bundling (e.g. `sudo -uroot` vs `sudo -u root`) can skip an extra arg if combined differently; Phase 1 should harden per-wrapper flag parsers with `pflag`/table rules.
- **False positives (minimized via `subcmd` + `flags` separation)**:
  - Parsing `git` global options separately from `subcmd` and stopping `flags` at `--` avoids false positives on `git checkout -f push`, `git commit -m "avoid git push --force"`, `git push origin feature-f`, and `git push --follow-tags`.
  - Any `pipe | sh` or `eval` conservatively returns `VerdictUnknown` even for benign strings like `echo "ls" | sh` (intentional fail-closed trade-off).
