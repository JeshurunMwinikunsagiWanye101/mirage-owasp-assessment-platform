"""Tests: domain logic (OWASP mapping, risk, headers, deps) + API lifecycle."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "samples"))

from owasp_workbench.app import create_app
from owasp_workbench.config import Settings
from owasp_workbench.domain import (
    DomainError,
    check_security_headers,
    risk_band,
    summarize_dependencies,
    validate_finding_transition,
    validate_owasp_id,
)


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(Settings.from_env(root=ROOT, db_path=tmp_path / "t.db", seed_passwords={"admin": "MirageAdmin!2026", "analyst": "MirageAnalyst!2026", "viewer": "MirageViewer!2026"})))


def auth(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


@pytest.fixture()
def analyst(client: TestClient) -> dict[str, str]:
    return auth(client, "analyst", "MirageAnalyst!2026")


def make_assessment(client: TestClient, headers: dict[str, str]) -> int:
    resp = client.post("/api/assessments", headers=headers, json={
        "name": "Test Assessment", "target": "samples/training_app.py (local)",
        "scope": "Authorised local lab only."})
    assert resp.status_code == 201, resp.text
    return int(resp.json()["id"])


# -------------------------------------------------------------------- domain

def test_owasp_2021_mapping() -> None:
    assert validate_owasp_id("a05") == "A05"
    assert validate_owasp_id("A10") == "A10"
    with pytest.raises(DomainError):
        validate_owasp_id("A11")
    with pytest.raises(DomainError):
        validate_owasp_id("ZZ")


def test_risk_bands() -> None:
    assert risk_band(5, 5) == "CRITICAL"
    assert risk_band(4, 4) == "HIGH"
    assert risk_band(3, 2) == "MEDIUM"
    assert risk_band(1, 1) == "LOW"
    with pytest.raises(DomainError):
        risk_band(0, 3)


def test_finding_transitions() -> None:
    validate_finding_transition("OPEN", "IN_REMEDIATION")
    validate_finding_transition("FIXED_AWAITING_RETEST", "RETEST_PASSED")
    with pytest.raises(DomainError):
        validate_finding_transition("OPEN", "CLOSED")
    with pytest.raises(DomainError):
        validate_finding_transition("CLOSED", "OPEN")


def test_header_check_missing_and_present() -> None:
    missing = check_security_headers({})
    headers_found = {f["header"] for f in missing}
    assert {"Content-Security-Policy", "Strict-Transport-Security",
            "X-Content-Type-Options", "Referrer-Policy"} <= headers_found
    secure = {
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "Strict-Transport-Security": "max-age=31536000",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()",
    }
    assert check_security_headers(secure) == []
    leaky = check_security_headers({**secure, "Server": "TrainingApp/0.1"})
    assert any(f["header"] == "Server" for f in leaky)


def test_dependency_summary() -> None:
    summary = summarize_dependencies([
        {"name": "a", "vulnerabilities": [{"severity": "HIGH"}, {"severity": "LOW"}]},
        {"name": "b", "vulnerabilities": []},
    ])
    assert summary["vulnerabilities"] == 2
    assert summary["vulnerable_dependencies"] == ["a"]
    assert summary["by_severity"] == {"HIGH": 1, "LOW": 1}


# ----------------------------------------------------------------------- api

def test_full_finding_lifecycle_with_retest(client: TestClient, analyst: dict[str, str]) -> None:
    aid = make_assessment(client, analyst)
    created = client.post(f"/api/assessments/{aid}/findings", headers=analyst, json={
        "title": "[EXAMPLE] Missing CSP", "owasp_id": "A05",
        "likelihood": 4, "impact": 3, "remediation": "Add CSP header."})
    assert created.status_code == 201
    finding = created.json()
    assert finding["severity"] == "HIGH" and finding["status"] == "OPEN"

    for status in ("IN_REMEDIATION", "FIXED_AWAITING_RETEST"):
        assert client.post(f"/api/findings/{finding['id']}/transition",
                           headers=analyst, json={"status": status}).status_code == 200
    retest = client.post(f"/api/findings/{finding['id']}/retests", headers=analyst,
                         json={"result": "passed", "notes": "Verified headers present."})
    assert retest.status_code == 201
    assert client.post(f"/api/findings/{finding['id']}/transition", headers=analyst,
                       json={"status": "CLOSED"}).status_code == 200

    report = client.get(f"/api/assessments/{aid}/report", headers=analyst)
    assert report.status_code == 200 and "Missing CSP" in report.text


def test_retest_requires_awaiting_state(client: TestClient, analyst: dict[str, str]) -> None:
    aid = make_assessment(client, analyst)
    created = client.post(f"/api/assessments/{aid}/findings", headers=analyst, json={
        "title": "t", "owasp_id": "A03", "likelihood": 2, "impact": 2})
    resp = client.post(f"/api/findings/{created.json()['id']}/retests", headers=analyst,
                       json={"result": "passed"})
    assert resp.status_code == 422


def test_header_check_endpoint_and_training_app(client: TestClient, analyst: dict[str, str]) -> None:
    from training_app import app as training_app

    aid = make_assessment(client, analyst)
    training_headers = dict(TestClient(training_app).get("/").headers)
    resp = client.post("/api/header-check", headers=analyst, json={
        "headers": training_headers, "assessment_id": aid, "persist": True})
    assert resp.status_code == 200
    assert resp.json()["suggested_findings"]
    assert resp.json()["persisted"]
    listed = client.get(f"/api/assessments/{aid}/findings", headers=analyst)
    assert listed.json()["count"] >= 1


def test_dependency_report_endpoint(client: TestClient, analyst: dict[str, str]) -> None:
    aid = make_assessment(client, analyst)
    resp = client.post("/api/dependency-report", headers=analyst, json={
        "dependencies": [{"name": "old-lib", "vulnerabilities": [{"severity": "CRITICAL"}]}],
        "assessment_id": aid, "persist": True})
    assert resp.status_code == 200
    assert resp.json()["summary"]["vulnerabilities"] == 1
    assert resp.json()["persisted"][0]["owasp_id"] == "A06"


def test_rbac_and_validation(client: TestClient, analyst: dict[str, str]) -> None:
    viewer = auth(client, "viewer", "MirageViewer!2026")
    assert client.post("/api/assessments", headers=viewer, json={
        "name": "x", "target": "y"}).status_code == 403
    aid = make_assessment(client, analyst)
    assert client.post(f"/api/assessments/{aid}/findings", headers=analyst, json={
        "title": "bad owasp", "owasp_id": "A99"}).status_code == 422
    assert client.get("/api/assessments").status_code == 401


def test_dashboard(client: TestClient) -> None:
    resp = client.get("/")
    assert resp.status_code == 200 and "OWASP Top 10 (2021)" in resp.text


# --- Audit remediation regression tests (SEC-01 credentials / SEC-02 sessions) ---

def _remediation_passwords() -> dict[str, str]:
    return {"admin": "MirageAdmin!2026", "analyst": "MirageAnalyst!2026", "viewer": "MirageViewer!2026"}


def test_missing_seed_passwords_fail_fast(tmp_path, monkeypatch) -> None:
    for role in ("ADMIN", "ANALYST", "VIEWER"):
        monkeypatch.delenv(f"OWASP_{role}_PASSWORD", raising=False)
    settings = Settings.from_env(root=ROOT, db_path=tmp_path / "nocreds.db")
    with pytest.raises(RuntimeError, match="Missing required environment"):
        settings.require_seed_passwords()
    with pytest.raises(RuntimeError, match="Missing required environment"):
        create_app(settings)


def test_session_expiry_enforced(tmp_path) -> None:
    settings = Settings.from_env(root=ROOT, db_path=tmp_path / "expiry.db",
                                 seed_passwords=_remediation_passwords())
    app = create_app(settings)
    client = TestClient(app)
    login = client.post("/api/auth/login", json={"username": "analyst", "password": "MirageAnalyst!2026"})
    assert login.status_code == 200, login.text
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    assert client.get("/api/assessments", headers=headers).status_code == 200
    app.state.connection.execute(
        "UPDATE sessions SET expires_at = '2000-01-01T00:00:00Z'")
    app.state.connection.commit()
    assert client.get("/api/assessments", headers=headers).status_code == 401


def test_login_throttling_locks_out(tmp_path) -> None:
    import time as _time

    settings = Settings.from_env(root=ROOT, db_path=tmp_path / "throttle.db",
                                 seed_passwords=_remediation_passwords(),
                                 login_max_attempts=3, login_lockout_seconds=1)
    client = TestClient(create_app(settings))
    for _ in range(3):
        resp = client.post("/api/auth/login", json={"username": "analyst", "password": "wrong-password"})
        assert resp.status_code == 401
    locked = client.post("/api/auth/login", json={"username": "analyst", "password": "MirageAnalyst!2026"})
    assert locked.status_code == 429
    _time.sleep(1.2)
    ok = client.post("/api/auth/login", json={"username": "analyst", "password": "MirageAnalyst!2026"})
    assert ok.status_code == 200
