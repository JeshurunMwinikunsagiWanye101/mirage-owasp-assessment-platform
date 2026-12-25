# Limitations & Future Improvements — P06

- No active scanning (by design/safety): header checks need headers captured elsewhere by authorised means; injection/authn testing is documented as analyst-recorded findings, not automated exploitation.
- OWASP mapping pins the 2021 edition; a 2025+ edition migration would need a mapping table update.
- Dependency summaries are computed from caller-supplied reports, not a live vulnerability DB lookup.
- Single-node SQLite; minimal server-rendered dashboard (no JS framework).
- Sessions have no automatic expiry (revocation endpoint is future work).
- PDF export not included; Markdown report is generated (HTML dashboard is live).
