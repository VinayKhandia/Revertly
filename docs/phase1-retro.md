# Phase 1 Retrospective (`docs/phase1-retro.md`)

## 1. Evidence & Verification Summary
- **230-case command corpus (`testdata/cmdparse/cases.yaml`)**: `TestCorpusDefaultPolicy100PercentMatch` in `internal/policy/policy_test.go` passes **230/230 (100%)** across `safe`, `destructive`, `exfil`, `self_bypass`, `obfuscated`, and `wrapped` categories.
- **Fuzzing (`make fuzz-smoke`)**: `FuzzCanonicalize` (`internal/action`), `FuzzAnalyze` (`internal/cmdparse`), and `FuzzDecide` (`internal/policy`), plus `FuzzRedactor` (`internal/ledger`), run cleanly with zero panics and zero false allows on unquoted `git push --force` or invariant-matching inputs.
- **Ledger tampering detection (`internal/ledger` + `demo/phase1.sh`)**: `TestStoreAppendVerifyAndTamperDetection` and `revertly verify` detect direct SQLite payload flips, deleted middle rows, tail truncation against ed25519 checkpoints, and forged checkpoint signatures.
- **Shadow mode**: `revertly init` writes `.revertly/policy.yaml` in `mode: shadow`; `Engine.Decide` returns `decision: allow` while recording `would_have: deny` and `shadow: true`.
- **Performance**: `BenchmarkDecide` measured **~0.40 ms/op** on Apple M5, well under the 50 ms budget.

## 2. Recommendation
Phase 1 kernel primitives (`contracts`, `action`, `cmdparse`, `policy`, `store`, `ledger`, and CLI tooling) are ready for Phase 2 (run transaction manager, Docker + `git worktree` sandbox lifecycle, and rollback hash verification).
