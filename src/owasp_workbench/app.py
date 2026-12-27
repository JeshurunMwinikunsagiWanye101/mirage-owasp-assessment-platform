"""FastAPI application: OWASP assessment workbench API + dashboard.

Scope guardrails: this workbench manages *authorised* assessments. The
header-check endpoint evaluates a headers mapping supplied by the caller —
it performs no network requests and cannot scan third-party systems.
"""

# ruff: noqa: B008  # FastAPI Depends() in parameter defaults is the framework idiom

from __future__ import annotations

import html
import time
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from .config import Settings
from .db import audit, connect, expiry_timestamp, utc_now
from .domain import (
    OWASP_TOP10_2021,
    DomainError,
    check_security_headers,
    risk_band,
    summarize_dependencies,
    validate_finding_transition,
    validate_owasp_id,
)
from .security import new_session_token, seed_users, token_digest, verify_password

WRITE_ROLES = {"admin", "analyst"}


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class AssessmentIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    target: str = Field(min_length=1, max_length=512)
    scope: str = Field(default="", max_length=4000)
    owner: str | None = Field(default=None, max_length=64)


class FindingIn(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    owasp_id: str = Field(min_length=1, max_length=8)
    likelihood: int = Field(default=3, ge=1, le=5)
    impact: int = Field(default=3, ge=1, le=5)
    description: str = Field(default="", max_length=4000)
    remediation: str = Field(default="", max_length=4000)
    evidence: str = Field(default="", max_length=4000)


class TransitionIn(BaseModel):
    status: str = Field(min_length=1, max_length=40)


class RetestIn(BaseModel):
    result: str = Field(min_length=1, max_length=16)  # passed | failed
    notes: str = Field(default="", max_length=2000)


class HeaderCheckIn(BaseModel):
    headers: dict[str, str] = Field(default_factory=dict)
    assessment_id: int | None = None
    persist: bool = False


class DependencyReportIn(BaseModel):
    dependencies: list[dict[str, Any]] = Field(default_factory=list, max_length=500)
    assessment_id: int | None = None
    persist: bool = False


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    seed_passwords = settings.require_seed_passwords()  # fail fast before opening the DB
    conn = connect(settings.db_path)
    seed_users(conn, seed_passwords)
    app = FastAPI(title="Mirage OWASP Assessment Workbench")
    app.state.connection = conn

    def current_user(request: Request) -> dict[str, Any]:
        header = request.headers.get("Authorization", "")
        if not header.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="Missing bearer token")
        row = conn.execute(
            "SELECT u.username, u.role FROM sessions s JOIN users u ON u.username = s.username "
            "WHERE s.token_digest = ? AND s.expires_at > ?", (token_digest(header[7:].strip()), utc_now())).fetchone()
        if row is None:
            raise HTTPException(status_code=401, detail="Invalid or expired session")
        return dict(row)

    def require_write(user: dict[str, Any]) -> None:
        if user["role"] not in WRITE_ROLES:
            raise HTTPException(status_code=403, detail="Role may not modify assessments")

    def get_assessment(assessment_id: int) -> dict[str, Any]:
        row = conn.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Assessment not found")
        return dict(row)

    def get_finding(finding_id: int) -> dict[str, Any]:
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Finding not found")
        return dict(row)

    def insert_finding(assessment_id: int, title: str, owasp_id: str, severity: str,
                       likelihood: int, impact: int, description: str,
                       remediation: str, evidence: str) -> dict[str, Any]:
        now = utc_now()
        cur = conn.execute(
            "INSERT INTO findings(assessment_id, title, owasp_id, severity, likelihood, impact,"
            " status, description, remediation, evidence, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?, ?)",
            (assessment_id, title, owasp_id, severity, likelihood, impact,
             description, remediation, evidence, now, now))
        conn.commit()
        return get_finding(int(cur.lastrowid))

    _login_failures: dict[str, tuple[int, float]] = {}

    def _login_locked(username: str) -> bool:
        _count, locked_until = _login_failures.get(username, (0, 0.0))
        return locked_until > time.monotonic()

    def _record_failed_login(username: str) -> None:
        count, _locked_until = _login_failures.get(username, (0, 0.0))
        count += 1
        locked_until = time.monotonic() + settings.login_lockout_seconds if count >= settings.login_max_attempts else 0.0
        _login_failures[username] = (count, locked_until)

    @app.post("/api/auth/login")
    def login(payload: LoginIn) -> dict[str, Any]:
        if _login_locked(payload.username):
            raise HTTPException(status_code=429, detail="Too many failed login attempts; try again later")
        row = conn.execute("SELECT username, role, password_hash FROM users WHERE username = ?",
                           (payload.username,)).fetchone()
        if row is None or not verify_password(payload.password, row["password_hash"]):
            _record_failed_login(payload.username)
            raise HTTPException(status_code=401, detail="Invalid username or password")
        _login_failures.pop(payload.username, None)
        token = new_session_token()
        conn.execute("INSERT INTO sessions(token_digest, username, created_at, expires_at) VALUES (?, ?, ?, ?)",
                     (token_digest(token), row["username"], utc_now(), expiry_timestamp(settings.session_ttl_seconds)))
        conn.commit()
        audit(conn, row["username"], "LOGIN", "user", row["username"])
        return {"access_token": token, "token_type": "bearer",  # nosec B105
                "user": {"username": row["username"], "role": row["role"]}}

    @app.post("/api/assessments", status_code=201)
    def create_assessment(payload: AssessmentIn,
                          user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        now = utc_now()
        cur = conn.execute(
            "INSERT INTO assessments(name, target, scope, status, owner, created_at, updated_at)"
            " VALUES (?, ?, ?, 'OPEN', ?, ?, ?)",
            (payload.name, payload.target, payload.scope, payload.owner or user["username"], now, now))
        conn.commit()
        audit(conn, user["username"], "ASSESSMENT_CREATED", f"assessment:{int(cur.lastrowid)}", payload.name)
        return get_assessment(int(cur.lastrowid))

    @app.get("/api/assessments")
    def list_assessments(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        rows = conn.execute("SELECT * FROM assessments ORDER BY id DESC").fetchall()
        return {"assessments": [dict(r) for r in rows], "count": len(rows)}

    @app.get("/api/assessments/{assessment_id}")
    def assessment_detail(assessment_id: int,
                          user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        assessment = get_assessment(assessment_id)
        findings = [dict(r) for r in conn.execute(
            "SELECT * FROM findings WHERE assessment_id = ? ORDER BY id", (assessment_id,)).fetchall()]
        return {"assessment": assessment, "findings": findings}

    @app.post("/api/assessments/{assessment_id}/findings", status_code=201)
    def create_finding(assessment_id: int, payload: FindingIn,
                       user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        get_assessment(assessment_id)
        try:
            owasp_id = validate_owasp_id(payload.owasp_id)
            severity = risk_band(payload.likelihood, payload.impact)
        except DomainError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        finding = insert_finding(assessment_id, payload.title, owasp_id, severity,
                                 payload.likelihood, payload.impact, payload.description,
                                 payload.remediation, payload.evidence)
        audit(conn, user["username"], "FINDING_CREATED", f"finding:{finding['id']}",
              f"{owasp_id} {severity}")
        return finding

    @app.get("/api/assessments/{assessment_id}/findings")
    def list_findings(assessment_id: int,
                      user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        get_assessment(assessment_id)
        rows = conn.execute("SELECT * FROM findings WHERE assessment_id = ? ORDER BY id",
                            (assessment_id,)).fetchall()
        return {"findings": [dict(r) for r in rows], "count": len(rows)}

    @app.post("/api/findings/{finding_id}/transition")
    def transition_finding(finding_id: int, payload: TransitionIn,
                           user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        finding = get_finding(finding_id)
        try:
            validate_finding_transition(finding["status"], payload.status)
        except DomainError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        conn.execute("UPDATE findings SET status = ?, updated_at = ? WHERE id = ?",
                     (payload.status, utc_now(), finding_id))
        conn.commit()
        audit(conn, user["username"], "FINDING_TRANSITION", f"finding:{finding_id}",
              f"{finding['status']}->{payload.status}")
        return get_finding(finding_id)

    @app.post("/api/findings/{finding_id}/retests", status_code=201)
    def record_retest(finding_id: int, payload: RetestIn,
                      user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        finding = get_finding(finding_id)
        result = payload.result.strip().lower()
        if result not in {"passed", "failed"}:
            raise HTTPException(status_code=422, detail="result must be 'passed' or 'failed'")
        if finding["status"] != "FIXED_AWAITING_RETEST":
            raise HTTPException(status_code=422,
                                detail="Retest requires status FIXED_AWAITING_RETEST")
        new_status = "RETEST_PASSED" if result == "passed" else "RETEST_FAILED"
        cur = conn.execute(
            "INSERT INTO retests(finding_id, result, notes, tester, created_at) VALUES (?, ?, ?, ?, ?)",
            (finding_id, result, payload.notes, user["username"], utc_now()))
        conn.commit()
        conn.execute("UPDATE findings SET status = ?, updated_at = ? WHERE id = ?",
                     (new_status, utc_now(), finding_id))
        conn.commit()
        audit(conn, user["username"], "RETEST_RECORDED", f"finding:{finding_id}", result)
        row = conn.execute("SELECT * FROM retests WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        return dict(row) if row else {}

    @app.post("/api/header-check")
    def header_check(payload: HeaderCheckIn,
                     user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        suggested = check_security_headers(payload.headers)
        created: list[dict[str, Any]] = []
        if payload.persist:
            if payload.assessment_id is None:
                raise HTTPException(status_code=422, detail="assessment_id required when persist=true")
            get_assessment(payload.assessment_id)
            for item in suggested:
                created.append(insert_finding(
                    payload.assessment_id, item["title"], item["owasp_id"], item["severity"],
                    3, 3, f"Header check: {item['header']}", item["recommendation"], ""))
            audit(conn, user["username"], "HEADER_CHECK_PERSISTED",
                  f"assessment:{payload.assessment_id}", f"{len(created)} finding(s)")
        return {"suggested_findings": suggested, "persisted": created,
                "note": "Headers were evaluated as supplied; no network requests were made."}

    @app.post("/api/dependency-report")
    def dependency_report(payload: DependencyReportIn,
                          user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        try:
            summary = summarize_dependencies(payload.dependencies)
        except DomainError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        created: list[dict[str, Any]] = []
        if payload.persist:
            if payload.assessment_id is None:
                raise HTTPException(status_code=422, detail="assessment_id required when persist=true")
            get_assessment(payload.assessment_id)
            for dep in payload.dependencies:
                vulns = dep.get("vulnerabilities") or []
                if vulns:
                    created.append(insert_finding(
                        payload.assessment_id,
                        f"Vulnerable dependency: {dep.get('name', '?')}",
                        "A06", "HIGH", 4, 4,
                        f"{len(vulns)} known vulnerability(ies) in caller-supplied report.",
                        "Upgrade to a patched version and re-scan.", "dependency-report"))
            audit(conn, user["username"], "DEPENDENCY_REPORT_PERSISTED",
                  f"assessment:{payload.assessment_id}", f"{len(created)} finding(s)")
        return {"summary": summary, "persisted": created}

    @app.get("/api/stats")
    def stats(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        by_severity = {r["severity"]: r["n"] for r in conn.execute(
            "SELECT severity, COUNT(*) AS n FROM findings GROUP BY severity").fetchall()}
        by_status = {r["status"]: r["n"] for r in conn.execute(
            "SELECT status, COUNT(*) AS n FROM findings GROUP BY status").fetchall()}
        by_owasp = {r["owasp_id"]: r["n"] for r in conn.execute(
            "SELECT owasp_id, COUNT(*) AS n FROM findings GROUP BY owasp_id").fetchall()}
        return {
            "assessments": conn.execute("SELECT COUNT(*) FROM assessments").fetchone()[0],
            "findings": conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0],
            "retests": conn.execute("SELECT COUNT(*) FROM retests").fetchone()[0],
            "by_severity": by_severity, "by_status": by_status, "by_owasp": by_owasp,
        }

    @app.get("/api/assessments/{assessment_id}/report", response_class=PlainTextResponse)
    def assessment_report(assessment_id: int,
                          user: dict[str, Any] = Depends(current_user)) -> str:
        detail = assessment_detail(assessment_id, user)
        a = detail["assessment"]
        lines = [
            f"# Security Assessment Report — {a['name']}",
            "",
            f"- Target (authorised): {a['target']}",
            f"- Scope: {a['scope'] or '(not recorded)'}",
            f"- Status: {a['status']} | Owner: {a['owner']} | OWASP edition: Top 10 2021",
            "", "## Findings",
        ]
        for f in detail["findings"]:
            lines.append(
                f"- [{f['severity']}] #{f['id']} {f['title']} "
                f"({f['owasp_id']} {OWASP_TOP10_2021.get(f['owasp_id'], '')}, status={f['status']})")
            if f["remediation"]:
                lines.append(f"  Remediation: {f['remediation']}")
        if not detail["findings"]:
            lines.append("- (none recorded)")
        lines.append("")
        lines.append("Note: example/synthetic findings are labelled as such in the assessment data extracts.")
        return "\n".join(lines) + "\n"

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        rows = conn.execute("SELECT id, name, target, status FROM assessments ORDER BY id DESC").fetchall()
        body = "".join(
            "<tr>" + "".join(f"<td>{html.escape(str(r[k]))}</td>" for k in ("id", "name", "target", "status")) + "</tr>"
            for r in rows) or "<tr><td colspan='4'>No assessments yet.</td></tr>"
        cats = "".join(f"<li>{html.escape(k)} — {html.escape(v)}</li>" for k, v in OWASP_TOP10_2021.items())
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>Mirage OWASP Assessment Workbench</title></head><body>"
            "<h1>Mirage — OWASP Web Application Security Assessment Workbench</h1>"
            f"<p>Assessments: <strong>{len(rows)}</strong>. Authorised local/synthetic targets only.</p>"
            "<h2>OWASP Top 10 (2021)</h2><ul>" + cats + "</ul>"
            "<h2>Assessments</h2><table border='1' cellspacing='0' cellpadding='4'>"
            "<tr><th>ID</th><th>Name</th><th>Target</th><th>Status</th></tr>" + body + "</table>"
            "</body></html>"
        )

    return app
