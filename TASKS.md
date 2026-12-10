# Revertly Tasks

| ID | Chunk Description | Role | Status | Notes |
|---|---|---|---|---|
| T-01 | Initialize Go 1.27.4 module, directory tree, doc.go and .gitkeep stubs | flex | done | created go.mod, 22 internal/*/doc.go, .gitkeep dirs |
| T-02 | Author AGENTS.md verbatim and docs/specs/phase-0.md | flex | done | wrote AGENTS.md verbatim and Phase 0 spec |
| T-03 | Write acceptance tests first for `revertly version` CLI | backend | done | wrote table-driven tests in cmd/revertly/main_test.go; verified red state |
| T-04 | Implement Cobra CLI `version` subcommand in cmd/revertly | backend | done | added cobra v1.10.2, implemented main.go, go test -race passed |
| T-05 | Create Makefile, .golangci.yml, CI workflow, LICENSE, stubs, dependencies.md | flex | done | verified make lint, test, fuzz-smoke, build-all, CI YAML |
| T-06 | Write JSON Schema fixtures (3+ valid, 5+ invalid per kind) and acceptance tests first | backend | done | wrote 56 fixtures and schemas_test.go; verified red state |
| T-07 | Author Draft 2020-12 schemas in schemas/ and embed/validator in internal/schemas | backend | done | 8 schemas in schemas/ + embedded parity + santhosh-tekuri/jsonschema/v6 |
| T-08 | Document invented fields in docs/specs/phase-0.md Open questions and run full verification | flex | done | documented open questions; verified make lint test |
| T-09 | Author STRIDE threat model and multi-agent / self-targeting threat analysis | flex | done | wrote docs/threat-model.md covering STRIDE, self, and multi-agent threats |
| T-10 | Author unverified "Revertly" name-check checklist with empty Result column | flex | done | wrote docs/name-check.md with empty Result column and no availability claims |
| T-11 | Write unit tests first for `stubhook` decision logic and JSON/log output | backend | done | wrote spikes/01-claude-hook/main_test.go; verified red state |
| T-12 | Implement `stubhook`, settings snippet, TEST_PLAN.txt, and RESULT.md | backend | done | built stubhook, verified tests and make lint test |
| T-13 | Write stdio SDK client tests first for `stubmcp` (`echo` and `fake_delete`) | backend | done | wrote stdio subprocess client test in spikes/02-mcp-antigravity/main_test.go |
| T-14 | Implement `stubmcp`, Antigravity MCP config snippet, TEST_PLAN.txt, RESULT.md, deps | backend | done | verified go-sdk v1.8.0 build, client test, and make lint test |
| T-15 | Write 40+ table-driven shell/CEL test cases and fuzz smoke test first | backend | done | wrote 54 test cases and FuzzEvaluate; verified red state |
| T-16 | Implement AST shell tree parser, CEL rule evaluator, RESULT.md, and update deps | backend | done | 54 cases + FuzzEvaluate pass under -race; mvdan.cc/sh v3.14.1, cel-go v0.30.0 |
| T-17 | Write Spike 04 tests first (state hash, 100MB, permissions, symlinks, empty dirs, Docker skip) | backend | done | wrote worktree_test.go; verified red state |
| T-18 | Implement Spike 04 docker-worktree snapshot/rollback and RESULT.md | backend | done | state hash + rollback pass (0.39s / 0.12s); Docker test skips cleanly |
| T-19 | Write walking skeleton integration tests first (daemon+hook+policy+ledger) | backend | in_progress | touches internal/{policy,ledger,hook}/*_test.go |
| T-20 | Implement internal/policy, internal/ledger, revertly daemon/hook, demo/phase0.sh, retro | backend | pending | touches internal/*, cmd/revertly/*, demo/phase0.sh, docs/phase0-retro.md |
| T-21 | Write docs/specs/phase-2.md, store runs table, internal/run state machine/fakes, revertly run CLI | backend | done | verified make lint, go test -race, build |
| T-22 | Implement internal/executor/docker, docker/runner.Dockerfile, docs/dependencies.md, make test-docker | backend | done | unit/subprocess tests pass; container tests skip when Docker stopped |
| T-23 | Implement internal/recovery, docs/architecture/recovery.md, rolled_back_unverified state, CLI rollback output | backend | done | 500-iteration property test + negative backup corruption + make lint test pass |
| T-24 | Implement internal/outbox, internal/compensation, internal/executor broker/runners, FakeForge, AST import boundary test | backend | done | all -race tests, crash idempotency, LIFO compensations, and import boundary pass |
| T-25 | Implement internal/egress proxy, Docker internal-network isolation, store rules, CLI command, and egress docs | backend | done | HTTP/CONNECT allowlist, SSRF/DNS rebinding defenses, ledger logging, and CLI allow verified; live Docker curl test skips when daemon stopped |
| T-26 | Implement startup reconciliation, needs_review, test-only fault injection, reconcile CLI, crash matrix, and SIGKILL kill-at-every-point tests | backend | done | make lint, go test -race -count=1 ./..., make build, and SIGKILL kill tests pass |
| T-27 | Add Phase 2 CLI helpers (exec/stage/await-approval/prs), demo/phase2.sh, test/acceptance/phase2_test.go, and docs/phase2-retro.md | backend | done | all non-container acceptance tests, lint, race tests, and cross-builds pass; live Docker container runs skip when daemon stopped |
