# Setup — OWASP Assessment Workbench (P06)

```powershell
python -m pip install -r requirements.txt
$env:PYTHONPATH="src"
python -m uvicorn owasp_workbench.app:create_app --factory --host 127.0.0.1 --port 8000
```

Local demo accounts: see `.env.example` (override outside a lab).

## Demonstration (isolated temp DB, synthetic data)
```powershell
python scripts/run_demo.py
```
Writes `evidence/demo-transcript.txt` and `evidence/sample-assessment-report.md`.

## Tests
```powershell
python -m pytest -q
```

## API sketch
- `POST /api/auth/login`
- `POST/GET /api/assessments`, `GET /api/assessments/{id}`
- `POST/GET /api/assessments/{id}/findings`
- `POST /api/findings/{id}/transition`, `POST /api/findings/{id}/retests`
- `POST /api/header-check` (supplied headers only), `POST /api/dependency-report`
- `GET /api/stats`, `GET /api/assessments/{id}/report`, `GET /`
