# Mirage OWASP Web Application Security Assessment Workbench

[![CI](https://github.com/JeshurunMwinikunsagiWanye101/mirage-owasp-assessment-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/JeshurunMwinikunsagiWanye101/mirage-owasp-assessment-platform/actions/workflows/ci.yml)

**Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security**

Status: **Complete — tested locally (see Testing)**

## Overview
A workbench for managing **authorised** web application security assessments end-to-end: assessment & scope records, findings mapped to the **OWASP Top 10 (2021)**, risk classification, remediation tracking, retesting, security-header inspection, dependency-report ingestion, and report generation — with RBAC and a full audit trail.

## Problem
Assessment findings scattered across notes and spreadsheets lose scope, inconsistent OWASP mapping, and retest follow-through. This platform keeps the lifecycle in one auditable place.

## Features
- Assessment CRUD with target inventory + recorded scope; assessment history via audit log.
- Findings with OWASP 2021 mapping (A01–A10), likelihood×impact risk bands, remediation guidance, evidence fields.
- Enforced finding lifecycle incl. retest records (passed/failed) to closure.
- Security-header checker over caller-supplied headers (no network scanning) — demonstrated against a bundled intentionally-weak **local** training app.
- Dependency vulnerability report summarisation (maps vulnerable deps to A06).
- Markdown report export, live dashboard + statistics, RBAC (admin/analyst/viewer), audit trail.
- Synthetic demonstration assessment with clearly labelled `[EXAMPLE]` findings.

## Technology stack
Python 3.11 · FastAPI · Uvicorn · Pydantic · SQLite · pytest/httpx (TestClient)

## Architecture
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/DESIGN.md](docs/DESIGN.md). OWASP reference: Top 10 2021, https://owasp.org/Top10/2021/

## Installation & configuration
```powershell
python -m pip install -r requirements.txt
$env:PYTHONPATH="src"
python -m uvicorn owasp_workbench.app:create_app --factory --host 127.0.0.1 --port 8000
```
See [docs/SETUP.md](docs/SETUP.md) and [.env.example](.env.example).

## Usage — reproducible demonstration
```powershell
python scripts/run_demo.py
```
Evidence: [evidence/demo-transcript.txt](evidence/demo-transcript.txt) · [evidence/sample-assessment-report.md](evidence/sample-assessment-report.md)

### Screenshot — assessment workbench dashboard (seeded synthetic data)

![OWASP Assessment Workbench dashboard — OWASP Top 10 (2021) catalogue and assessments table](docs/screenshots/dashboard.png)

*Genuine capture from the running application seeded with the bundled synthetic demonstration assessment.*

## Testing
```powershell
python -m pytest -q
```
Results in `evidence/test-results.txt` (regenerated during final verification).

## Security considerations
Authorised/synthetic targets only; the workbench performs no outbound scanning. See [docs/SECURITY.md](docs/SECURITY.md).

## Skills demonstrated
Application security assessment management · OWASP Top 10 mapping · risk classification · remediation & retest tracking · secure header review · dependency vulnerability management · RBAC/audit · report generation

## Limitations & future improvements
See [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## License & contributions
MIT — see [LICENSE](LICENSE) and [CONTRIBUTING.md](CONTRIBUTING.md).
