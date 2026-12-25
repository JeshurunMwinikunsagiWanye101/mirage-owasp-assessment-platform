# Architecture — OWASP Assessment Workbench (P06)

```mermaid
flowchart LR
    UI[Dashboard /] --> APP[FastAPI workbench]
    API[JSON API + Bearer auth] --> APP
    APP --> DOM[domain.py<br/>OWASP 2021 · risk bands · transitions<br/>header checks · dep summaries]
    APP --> DB[(SQLite<br/>assessments · findings · retests · users · sessions · audit)]
    TRAIN[samples/training_app.py<br/>intentionally weak LOCAL app] -. headers captured in-process .-> DOM
    APP --> REP[Markdown assessment report]
```

## Trust boundaries / scope safety
- The workbench performs **no outbound scanning**: header checks evaluate a mapping the analyst supplies (e.g. captured from an authorised local target).
- The training app runs in-process via TestClient for the demo and must never be network-exposed.
- RBAC: viewers read-only; all mutations audited.
