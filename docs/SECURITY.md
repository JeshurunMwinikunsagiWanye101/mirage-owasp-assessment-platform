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

## Post-audit hardening (SEC-01/SEC-02)

- No coded default credentials: seed passwords must come from environment variables; create_app fails fast before opening the database if unset.
- Sessions expire (OWASP_SESSION_TTL_SECONDS, default 28800, bounded 60..604800) and are enforced on every authenticated request; legacy tokens without expiry are rejected.
- Login throttling: OWASP_LOGIN_MAX_ATTEMPTS consecutive failures (default 5) lock the account for OWASP_LOGIN_LOCKOUT_SECONDS (default 300) with HTTP 429.


Deployment scope: throttling state is per-process; run a single instance (documented lab scope). Multi-instance deployments would need a shared throttle store.

