# Run tests before each commit

**Type:** CHORE
**Date:** 2026-10-11
**Branch:** chore/precommit-test-gate
**Worktree:** ../changemappers-wt/precommit-test-gate
**Current status:** In Progress

## Scope

Add a tracked Git pre-commit hook that runs the hermetic `make test` suite for every commit, document installation in the contributor guidance, and enable it in the current clone.

## Implementation Steps

- Add `scripts/pre-commit.hook` to run `make test` from the current worktree root.
- Document the installation command in `AGENTS.md` and `README.md`.
- Run the suite before committing and confirm an installed hook executes it.

## Standards & Guardrails Evidence

- [x] Schema & migrations — N/A — hook and contributor instructions only; no schema or database change.
- [x] Cleancode budgets — N/A — this standalone Python repository has no cleancode budget gate.
- [x] i18n & locales — N/A — no user-facing strings or locale files change.
- [x] Tests / shift-left — `Makefile:18` defines the hermetic unit-test target run by the hook.
- [x] GDPR & security — `scripts/pre-push.hook:1` provides the existing tracked-hook installation pattern.
- [x] Reused patterns / grounding — `AGENTS.md:61` documents hermetic tests and `Makefile:18` runs them.

## Verification

- Check the hook's shell syntax.
- `sh -n scripts/pre-commit.hook` — passed.
- `make test` before the implementation commit — passed, 133 tests.
- Confirm the installed Git hook runs `make test` before the plan closeout commit.
