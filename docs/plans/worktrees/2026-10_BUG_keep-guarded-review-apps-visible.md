# Keep guarded review apps visible

**Type:** BUG
**Date:** 2026-10-11
**Branch:** fix/review-guard-reporting
**Worktree:** ../changemappers-wt/review-guard-reporting
**Current status:** In Progress

## Scope

Keep hard-guarded review apps in the stop plan's review list while ensuring they are never eligible for stopping, including in full-complete-sweep mode. The regression was exposed when the new ProtonVPN command-line guard caused the review-app loop to skip the process before recording it.

## Implementation Steps

- Add a regression test covering a hard-guarded review app in full-complete-sweep mode.
- Adjust review reporting so the app remains visible but cannot be selected.
- Run the targeted regression test and the full `make test` suite.

## Standards & Guardrails Evidence

- [x] Schema & migrations — N/A — planner reporting only; no schema or database changes.
- [x] Cleancode budgets — N/A — this standalone Python repository has no cleancode budget gate.
- [x] i18n & locales — N/A — no user-facing strings or locale files change.
- [x] Tests / shift-left — `tests/test_analyze.py:337` contains the review-app planner coverage.
- [x] GDPR & security — `ramopt/analyze.py:526` creates the hard process guard before planning stop actions.
- [x] Reused patterns / grounding — `ramopt/analyze.py:602` handles systemd-managed and review-only apps.

## Verification

- `PYTHONPATH=tests python3 -m unittest test_analyze.PlanStopTests.test_guarded_review_app_stays_visible_but_unstoppable_in_sweep test_analyze.PlanStopTests.test_review_app_surfaced_but_not_eligible -v` — passed.
- `make test` — passed, 133 tests.
