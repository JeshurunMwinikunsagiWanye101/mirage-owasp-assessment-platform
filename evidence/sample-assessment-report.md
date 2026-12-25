# Security Assessment Report — SYNTHETIC DEMO — Local Training App Assessment

- Target (authorised): samples/training_app.py (localhost, in-process training application)
- Scope: Authorised local lab only. Header configuration and example finding workflow. No third-party systems in scope.
- Status: OPEN | Owner: analyst | OWASP edition: Top 10 2021

## Findings
- [HIGH] #1 [EXAMPLE] Missing security headers on training app (A05 Security Misconfiguration, status=CLOSED)
  Remediation: Add security headers via middleware (see P04 sample app for a hardened example).
- [CRITICAL] #2 [EXAMPLE] Broken access control on demo resource (A01 Broken Access Control, status=OPEN)
  Remediation: Enforce server-side authorisation checks per object; deny by default; add regression tests.
- [HIGH] #3 [EXAMPLE] Authentication failures — no lockout in training scenario (A07 Identification and Authentication Failures, status=OPEN)
  Remediation: Add rate limiting/lockout and MFA for privileged accounts.
- [MEDIUM] #4 Missing Content-Security-Policy header (A05 Security Misconfiguration, status=OPEN)
  Remediation: Send a restrictive CSP (e.g. default-src 'self') to mitigate XSS impact.
- [MEDIUM] #5 Missing HSTS header (A05 Security Misconfiguration, status=OPEN)
  Remediation: Send Strict-Transport-Security on HTTPS responses (max-age >= 31536000).
- [MEDIUM] #6 Missing or incorrect X-Content-Type-Options (A05 Security Misconfiguration, status=OPEN)
  Remediation: Send X-Content-Type-Options: nosniff.
- [LOW] #7 Missing clickjacking protection (A05 Security Misconfiguration, status=OPEN)
  Remediation: Send X-Frame-Options: DENY (or CSP frame-ancestors 'none').
- [LOW] #8 Missing Referrer-Policy header (A05 Security Misconfiguration, status=OPEN)
  Remediation: Send Referrer-Policy: no-referrer or strict-origin-when-cross-origin.
- [LOW] #9 Missing Permissions-Policy header (A05 Security Misconfiguration, status=OPEN)
  Remediation: Send Permissions-Policy restricting unused browser features.
- [HIGH] #10 Vulnerable dependency: example-lib-old (A06 Vulnerable and Outdated Components, status=OPEN)
  Remediation: Upgrade to a patched version and re-scan.

Note: example/synthetic findings are labelled as such in the assessment data extracts.
