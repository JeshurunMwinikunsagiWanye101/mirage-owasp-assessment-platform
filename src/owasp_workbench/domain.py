"""Pure domain logic: OWASP Top 10 (2021) mapping, risk scoring, finding
lifecycle, security-header checks, and dependency-vulnerability summaries.

Header checks operate on a headers mapping the caller already possesses
(e.g. captured from an authorised local target). This module never performs
network requests and never scans third-party systems.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping

# OWASP Top 10 — 2021 (https://owasp.org/Top10/2021/). Version recorded here
# because editions change; findings store the id used.
OWASP_TOP10_2021: dict[str, str] = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery",
}

SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}

FINDING_TRANSITIONS: dict[str, set[str]] = {
    "OPEN": {"IN_REMEDIATION"},
    "IN_REMEDIATION": {"FIXED_AWAITING_RETEST"},
    "FIXED_AWAITING_RETEST": {"RETEST_PASSED", "RETEST_FAILED"},
    "RETEST_FAILED": {"IN_REMEDIATION"},
    "RETEST_PASSED": {"CLOSED"},
    "CLOSED": set(),
}


class DomainError(ValueError):
    pass


def validate_owasp_id(owasp_id: str) -> str:
    cleaned = (owasp_id or "").strip().upper()
    if cleaned not in OWASP_TOP10_2021:
        raise DomainError(f"Unknown OWASP category: {owasp_id!r} (expected A01..A10, 2021 edition)")
    return cleaned


def risk_band(likelihood: int, impact: int) -> str:
    for name, value in (("likelihood", likelihood), ("impact", impact)):
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 5:
            raise DomainError(f"{name} must be an integer in 1..5")
    score = likelihood * impact
    if score >= 20:
        return "CRITICAL"
    if score >= 12:
        return "HIGH"
    if score >= 6:
        return "MEDIUM"
    return "LOW"


def validate_finding_transition(current: str, new_status: str) -> None:
    if current not in FINDING_TRANSITIONS:
        raise DomainError(f"Unknown finding status: {current}")
    if new_status not in FINDING_TRANSITIONS:
        raise DomainError(f"Unknown target status: {new_status}")
    if new_status not in FINDING_TRANSITIONS[current]:
        raise DomainError(f"Invalid transition {current} -> {new_status}")


def check_security_headers(headers: Mapping[str, str]) -> list[dict[str, str]]:
    """Evaluate a captured response-header set; return suggested findings."""
    lower = {str(k).lower(): str(v) for k, v in headers.items()}
    findings: list[dict[str, str]] = []

    def add(header: str, severity: str, title: str, recommendation: str) -> None:
        findings.append({"header": header, "severity": severity, "title": title,
                         "owasp_id": "A05", "recommendation": recommendation})

    if "content-security-policy" not in lower:
        add("Content-Security-Policy", "MEDIUM", "Missing Content-Security-Policy header",
            "Send a restrictive CSP (e.g. default-src 'self') to mitigate XSS impact.")
    elif "unsafe-inline" in lower["content-security-policy"] and "script-src" in lower["content-security-policy"]:
        add("Content-Security-Policy", "LOW", "CSP allows unsafe-inline scripts",
            "Remove 'unsafe-inline' from script-src; use nonces/hashes.")
    if "strict-transport-security" not in lower:
        add("Strict-Transport-Security", "MEDIUM", "Missing HSTS header",
            "Send Strict-Transport-Security on HTTPS responses (max-age >= 31536000).")
    if lower.get("x-content-type-options", "").lower() != "nosniff":
        add("X-Content-Type-Options", "MEDIUM", "Missing or incorrect X-Content-Type-Options",
            "Send X-Content-Type-Options: nosniff.")
    frame_ok = "x-frame-options" in lower or "frame-ancestors" in lower.get("content-security-policy", "")
    if not frame_ok:
        add("X-Frame-Options", "LOW", "Missing clickjacking protection",
            "Send X-Frame-Options: DENY (or CSP frame-ancestors 'none').")
    if "referrer-policy" not in lower:
        add("Referrer-Policy", "LOW", "Missing Referrer-Policy header",
            "Send Referrer-Policy: no-referrer or strict-origin-when-cross-origin.")
    if "permissions-policy" not in lower:
        add("Permissions-Policy", "LOW", "Missing Permissions-Policy header",
            "Send Permissions-Policy restricting unused browser features.")
    for banner in ("server", "x-powered-by"):
        if banner in lower:
            add(banner.title(), "LOW", f"Information disclosure via {banner} header",
                "Remove or minimise version/banner headers.")
    return findings


def summarize_dependencies(dependencies: list[Mapping[str, object]]) -> dict[str, object]:
    """Summarise a dependency vulnerability report (caller-supplied data)."""
    by_severity: Counter[str] = Counter()
    vulnerable: list[str] = []
    total_vulns = 0
    for dep in dependencies:
        vulns = dep.get("vulnerabilities") or []
        if not isinstance(vulns, list):
            raise DomainError("vulnerabilities must be a list per dependency")
        total_vulns += len(vulns)
        if vulns:
            vulnerable.append(str(dep.get("name", "?")))
        for vuln in vulns:
            severity = str(vuln.get("severity", "UNKNOWN")).upper() if isinstance(vuln, Mapping) else "UNKNOWN"
            by_severity[severity] += 1
    return {
        "dependencies": len(dependencies),
        "vulnerabilities": total_vulns,
        "vulnerable_dependencies": vulnerable,
        "by_severity": dict(by_severity),
    }
