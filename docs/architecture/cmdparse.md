# Command Analyzer (`internal/cmdparse`)

`internal/cmdparse` parses shell command strings into a structured AST (`Tree` of `Simple`, `Pipeline`, `List`, and `Subshell` nodes) using `mvdan.cc/sh/v3/syntax` (`LangBash`).

## Guarantees
- Bounded input: inputs > 64 KB or > 2000 AST nodes fail closed (`Unknown = true`).
- Bounded recursion: wrapper unwrapping (`bash/sh/zsh -c`, `sudo`, `doas`, `env`, `nohup`, `time`, `timeout`, `nice`, `ionice`, `watch`, `xargs`, `find -exec/-execdir`) stops at depth 8 (`Unknown = true`).
- Dynamic constructs (`$VAR` command names, `eval`, non-fixed `source`, unparseable syntax, here-strings into interpreters, `$(...)` building a command name, `base64`/`xxd` piped to a shell, process substitution into an interpreter) are marked `Unknown`.
- Inline interpreters (`python -c`, `node -e`, `perl -e`, `ruby -e`) are flagged `InlineCode = true` with `Code` populated rather than `Unknown`, so policy can inspect or restrict them.

## Known Limits
- Command policy is a speed bump; the Tier 1 Docker + `git worktree` sandbox is the real wall.
- Static analysis cannot resolve runtime variables in argument position (`FLAG=--force; git push $FLAG`), git aliases, shell functions defined across separate invocations, or arbitrary compiled binaries.
