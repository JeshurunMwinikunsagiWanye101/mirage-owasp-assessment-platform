"""Reproducible demonstration (TestClient, isolated DB, synthetic data only).

Flow: login -> create authorised local assessment from seed data -> header
check against the in-process training app's headers (persisted as findings)
-> dependency report summary -> remediation + retest lifecycle -> stats ->
Markdown report. Writes evidence/demo-transcript.txt and
evidence/sample-assessment-report.md. No network scanning occurs.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "samples"))

from fastapi.testclient import TestClient

from owasp_workbench.app import create_app
from owasp_workbench.config import Settings


def main() -> int:
    evidence = ROOT / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    lines: list[str] = ["Mirage OWASP Workbench — demonstration (synthetic, authorised local data only)", ""]

    def log(text: str) -> None:
        lines.append(text)
        print(text)

    seed = json.loads((ROOT / "data" / "seed_assessment.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        settings = Settings.from_env(root=ROOT, db_path=Path(tmp) / "demo.db", seed_passwords={"admin": "MirageAdmin!2026", "analyst": "MirageAnalyst!2026", "viewer": "MirageViewer!2026"})
        fastapi_app = create_app(settings)
        client = TestClient(fastapi_app)
        login = client.post("/api/auth/login", json={"username": "analyst",
                                                     "password": "MirageAnalyst!2026"})
        assert login.status_code == 200, login.text
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        log("LOGIN analyst -> HTTP 200")

        created = client.post("/api/assessments", json=seed["assessment"], headers=headers)
        assert created.status_code == 201, created.text
        aid = created.json()["id"]
        log(f"ASSESSMENT #{aid} created: {created.json()['name']}")

        for finding in seed["findings"]:
            r = client.post(f"/api/assessments/{aid}/findings", json=finding, headers=headers)
            assert r.status_code == 201, r.text
            log(f"FINDING #{r.json()['id']} [{r.json()['owasp_id']} {r.json()['severity']}] {r.json()['title']}")

        # Header check against the local training app, in-process (no network).
        from training_app import app as training_app

        training_headers = dict(TestClient(training_app).get("/").headers)
        check = client.post("/api/header-check", headers=headers, json={
            "headers": training_headers, "assessment_id": aid, "persist": True})
        assert check.status_code == 200, check.text
        log(f"HEADER-CHECK suggested={len(check.json()['suggested_findings'])} "
            f"persisted={len(check.json()['persisted'])} (training app headers, in-process)")

        dep = client.post("/api/dependency-report", headers=headers, json={
            "dependencies": seed["dependencies"], "assessment_id": aid, "persist": True})
        assert dep.status_code == 200, dep.text
        log(f"DEPENDENCY-REPORT summary={json.dumps(dep.json()['summary'])} persisted={len(dep.json()['persisted'])}")

        findings = client.get(f"/api/assessments/{aid}/findings", headers=headers).json()["findings"]
        target_finding = findings[0]["id"]
        for status in ("IN_REMEDIATION", "FIXED_AWAITING_RETEST"):
            r = client.post(f"/api/findings/{target_finding}/transition",
                            json={"status": status}, headers=headers)
            assert r.status_code == 200, r.text
        retest = client.post(f"/api/findings/{target_finding}/retests", headers=headers,
                             json={"result": "passed", "notes": "Headers present after fix (demo)"})
        assert retest.status_code == 201, retest.text
        closed = client.post(f"/api/findings/{target_finding}/transition",
                             json={"status": "CLOSED"}, headers=headers)
        assert closed.status_code == 200, closed.text
        log(f"RETEST finding #{target_finding}: remediation -> retest passed -> CLOSED")

        stats = client.get("/api/stats", headers=headers)
        log(f"STATS {json.dumps(stats.json())}")

        report = client.get(f"/api/assessments/{aid}/report", headers=headers)
        assert report.status_code == 200
        (evidence / "sample-assessment-report.md").write_text(report.text, encoding="utf-8")
        log(f"REPORT written: evidence/sample-assessment-report.md ({len(report.text)} chars)")

        dash = client.get("/")
        log(f"DASHBOARD GET / -> HTTP {dash.status_code} contains_owasp={'A01' in dash.text}")

        client.close()
        fastapi_app.state.connection.close()

    (evidence / "demo-transcript.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nTranscript saved: {evidence / 'demo-transcript.txt'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
