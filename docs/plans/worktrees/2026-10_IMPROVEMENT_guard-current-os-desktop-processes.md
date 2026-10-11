# Guard current OS and desktop baseline processes

**Type:** IMPROVEMENT
**Date:** 2026-10-11
**Branch:** fix/essential-process-baseline
**Worktree:** ../changemappers-wt/essential-process-baseline
**Current status:** In Progress

## Scope

Extend the stop planner's hard guard to cover the OS services and active desktop-session helpers observed in the host process scan, including truncated `/proc` names. Protect the active ProtonVPN UI using a narrow command-line match because its process name is generic `python3`. Do not make application containers essential; the existing policy treats container members through their Docker supervisor.

## Implementation Steps

- Add name globs for observed OS daemons, GNOME session helpers, portals, and terminal integration.
- Add a specific command-line guard for the current ProtonVPN UI.
- Review the resulting diff. Tests are not run in this session.

## Standards & Guardrails Evidence

- [x] Schema & migrations — N/A — process guard only; no schema or database change.
- [x] Cleancode budgets — N/A — this standalone Python repository has no cleancode budget gate.
- [x] i18n & locales — N/A — no user-facing strings or locale files change.
- [x] Tests / shift-left — N/A — this changes only the pure process-selection guard; tests are not run in this session.
- [x] GDPR & security — `ramopt/analyze.py:392` keeps this as a positive safety guard in the pure planner.
- [x] Reused patterns / grounding — `ramopt/collect.py:336` supplies process name and command line to the planner; `ramopt/analyze.py:675` applies the guard.

## Verification

- Inspect the code diff and current process records.
- Automated tests are not run in this session.
