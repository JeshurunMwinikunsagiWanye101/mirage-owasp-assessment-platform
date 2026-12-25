# Design — OWASP Web Application Security Assessment Workbench (P06)

## Problem
Application security assessments produce findings in scattered notes and spreadsheets: scope is forgotten, OWASP mapping is inconsistent, remediation is untracked, and retesting never happens. This workbench manages the whole authorised-assessment lifecycle in one auditable system.

## Intended users
Application security analysts (create assessments/findings, retest), leads (admin), and read-only stakeholders (viewer).

## Functional requirements
1. Assessment management with authorised target inventory and recorded scope.
2. Findings mapped to **OWASP Top 10 2021** (A01–A10; edition recorded — see `domain.OWASP_TOP10_2021`): Broken Access Control, Cryptographic Failures, Injection, Insecure Design, Security Misconfiguration, Vulnerable and Outdated Components, Identification and Authentication Failures, Software and Data Integrity Failures, Security Logging and Monitoring Failures, Server-Side Request Forgery.
3. Risk classification from likelihood × impact; severity bands; priority via status workflow.
4. Finding lifecycle: OPEN → IN_REMEDIATION → FIXED_AWAITING_RETEST → RETEST_PASSED/FAILED → CLOSED, with retest records.
5. Security-header inspection over a caller-supplied headers mapping (no network requests — see SECURITY.md).
6. Dependency vulnerability report ingestion/summary (mapping to A06 when persisted).
7. Remediation recommendations, evidence fields, Markdown report generation, dashboard/statistics, audit trail.
8. AuthN + RBAC; synthetic demonstration assessment against a local intentionally-weak training app.

## Non-functional requirements
Local-first SQLite; PBKDF2 hashing; session digests; parameterized SQL; HTML escaping; env-based config.

## Dependencies
Python 3.11, FastAPI, Uvicorn, Pydantic, SQLite (stdlib); pytest/httpx for tests.

## Acceptance criteria
- `python scripts/run_demo.py` runs the full workflow (incl. header check against the in-process training app and a retest-to-closed cycle) and writes evidence.
- Invalid OWASP ids and illegal transitions are rejected (tested).
- `python -m pytest -q` passes.
