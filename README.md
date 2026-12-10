<<<<<<< HEAD
# Revertly

Revertly makes AI agent runs transactional: every run executes in an isolated workspace, every action is checked against fail-closed policy, external effects are staged in an outbox for human review, and runs can be rolled back with verified undo.

> Status: Phase 0 scaffold (`cmd/revertly` CLI stub + specs). Read [AGENTS.md](AGENTS.md) and [docs/specs/phase-0.md](docs/specs/phase-0.md) before starting work.

## Architecture

1. **Revertly Kernel (`cmd/revertly`, `internal/*`)**: Go daemon, CLI, policy engine, shell analyzer, SQLite ledger, sandbox executor, approvals, and API.
2. **AgentVerse Crew (`crew/`)**: Python multi-agent team running under the Revertly kernel.
3. **Mission Control (`console/`)**: React + TypeScript console for watching runs, inspecting effect previews, and approving commits.

## Module Placeholder

`go.mod` currently uses `github.com/your-org/revertly` as a Go-valid literal placeholder (Go rejects `<org>` in module paths). Replace `your-org` across `go.mod` and `.golangci.yml` before publishing.

## Quick Start

```sh
make build
./bin/revertly version
make lint test
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
=======
# Revertly
>>>>>>> 0a4c70da4ab22081b87ef2c94521ce98127dfa77
