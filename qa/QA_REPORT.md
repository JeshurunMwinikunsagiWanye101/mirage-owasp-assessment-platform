# QA & Security Review — Mirage OWASP Assessment Workbench (P06)

**Reviewer:** Portfolio Director (main session) performing the QA checklist directly.
**Delegation limitation:** Independent subagents were unavailable (platform usage limit). Separate post-build verification with claims re-executed; disclosed here and in the master report.
**Date:** 2026-12-25
**Note:** Built from scratch per brief; no abandoned attempt was treated as completed work.

## Verification executed

| Check | Result |
|---|---|
| `python -m pytest -q` | **11 passed** (OWASP 2021 mapping, risk bands, transitions, header checks incl. banner disclosure, dependency summaries, full finding→retest→closed lifecycle, header-check endpoint vs training app, dependency endpoint, RBAC/validation, dashboard) |
| `ruff check src tests scripts samples` | Clean after fixes (B008 FastAPI `Depends` idiom exempted at file level with justification) |
| `bandit -r src samples -q` | Exit 0 (B105 `bearer` false positive suppressed) |
| `python scripts/run_demo.py` | Exit 0; assessment + 3 labelled EXAMPLE findings + 6 header-check findings + 1 dependency finding persisted; retest→CLOSED verified; stats/report/dashboard verified. Evidence: `evidence/demo-transcript.txt`, `evidence/sample-assessment-report.md` |

## Findings

- **F-01 MEDIUM (fixed):** 20 ruff errors (unused imports, style) across src/tests/scripts/samples; fixed and re-verified clean. One attempted fix misplaced a `# ruff: noqa` inside the module docstring; reviewer caught it, moved it after the docstring, and re-ran tests/demo.
- **F-02 LOW (accepted):** Bandit B105 on `"token_type": "bearer"` — OAuth scheme name, not a credential; suppressed inline.
- **F-03 Scope check (pass):** Confirmed by code inspection that the workbench makes **no outbound network requests** — header checks consume a caller-supplied mapping; the training app is exercised in-process via TestClient only. No third-party scanning capability exists in the codebase.

## Gates

G1 PASS · G2 PASS · G3 PASS (11 tests) · G4 PASS (RBAC 403 + header-check scope verified) · G5 PASS · G6 CONDITIONAL (Director QA; subagent unavailable — disclosed) · G7 PASS pending final master verification.

## Decision

**CONDITIONAL PASS** — no CRITICAL/HIGH findings remain.

## Addendum — Post-audit remediation (2026-12-27)

- SEC-01: removed coded default passwords; Settings.from_env now reads OWASP_*_PASSWORD env vars (or explicit test/demo injection) and require_seed_passwords() fails fast before DB connect. Regression: test_missing_seed_passwords_fail_fast.
- SEC-02: sessions carry expires_at (migration for existing DBs; TTL env-configurable); login throttling with lockout (429). Regressions: test_session_expiry_enforced, test_login_throttling_locks_out.
- Verification: pytest 14 passed (11 original + 3 new); ruff clean (src tests scripts samples); bandit -r src clean; demo runs green. Evidence refreshed under evidence/.

