"""Intentionally weak LOCAL training application (authorised lab use only).

Deliberate weaknesses for header-check demonstration: no security headers,
a banner header, and a verbose info endpoint. Run only on localhost inside
this lab; never expose it to a network. It contains no real data or secrets.
"""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI(title="Training App (intentionally weak, local only)")


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return (
        "<!doctype html><html><body><h1>Training App</h1>"
        "<p>Intentionally weak local demo. See /api/info.</p>"
        "<form method='post' action='/login'>"
        "Username <input name='u'> Password <input name='p' type='password'>"
        "<button type='submit'>Log in</button></form></body></html>"
    )


@app.get("/api/info")
def info() -> dict[str, str]:
    # Deliberately verbose banner (A05 example) — local training only.
    return {"app": "training-app", "version": "0.1-debug", "debug": "enabled"}
