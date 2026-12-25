# Security — OWASP Assessment Workbench (P06)

## Scope & authorised use (hard rule)
This workbench manages **authorised** assessments only — synthetic examples, the bundled intentionally-weak localhost training app, or environments with explicit written authorisation. It contains no scanner: the header-check endpoint evaluates headers the caller supplies and makes zero network requests. Do not point any component at third-party systems without authorisation.

## Controls
- PBKDF2-HMAC-SHA256 password hashing (600k iterations); session tokens stored as SHA-256 digests.
- RBAC: viewer read-only (403 on mutations); audit trail for creations, transitions, retests, checks.
- Parameterized SQL; HTML escaping in the dashboard; strict Pydantic input models; OWASP-id/risk validation returning 422 on bad input.
- Demo credentials are local-lab defaults, overridable via `.env`; change them outside a lab.

## References
OWASP Top 10 2021 (https://owasp.org/Top10/2021/) — edition pinned in `domain.OWASP_TOP10_2021` because the catalogue is revised periodically.
