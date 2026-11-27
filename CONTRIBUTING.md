# Contributing to Revertly

Thank you for contributing to Revertly!

## Workflow

1. Read [AGENTS.md](AGENTS.md) and the active phase spec under `docs/specs/`.
2. **Spec first**: ensure interfaces, edge cases, and non-goals are documented in `docs/specs/phase-N.md` before changing behavior.
3. **Tests first**: write acceptance tests before implementation, prefer table-driven Go tests, and run with `-race`.
4. **Dependencies**: do not add any dependency without a one-line justification in [docs/dependencies.md](docs/dependencies.md).
5. **Security-critical packages** (`policy`, `cmdparse`, `ledger`, `approval`, `executor`, `recovery`): keep changes small, explicit, and easy for humans to audit.
6. **Honest documentation**: clearly label effect classes, enforcement tiers, and known limitations.

## Checks

Run all baseline checks before opening a PR:

```sh
make lint
make test
make build-all
```
