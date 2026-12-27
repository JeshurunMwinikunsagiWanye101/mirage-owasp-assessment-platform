"""Environment-based configuration (no predictable credential defaults)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    root: Path
    db_path: Path
    seed_password_admin: str | None
    seed_password_analyst: str | None
    seed_password_viewer: str | None
    session_ttl_seconds: int = 28800
    login_max_attempts: int = 5
    login_lockout_seconds: int = 300

    @classmethod
    def from_env(
        cls,
        *,
        root: Path | None = None,
        db_path: Path | None = None,
        seed_passwords: dict[str, str] | None = None,
        session_ttl_seconds: int | None = None,
        login_max_attempts: int | None = None,
        login_lockout_seconds: int | None = None,
    ) -> Settings:
        """Build settings from the environment.

        Seed passwords come from OWASP_*_PASSWORD environment variables. There
        are NO coded defaults (audit SEC-01): operators must configure them.
        Tests/demos may pass ``seed_passwords`` explicitly for isolated lab
        databases — that path is never used by the ``create_app()`` factory
        default, which fails fast via :meth:`require_seed_passwords`.
        """
        base = Path(root or PROJECT_ROOT).resolve()
        overrides = seed_passwords or {}

        def _pw(role: str) -> str | None:
            return os.environ.get(f"OWASP_{role.upper()}_PASSWORD") or overrides.get(role)

        ttl = session_ttl_seconds if session_ttl_seconds is not None else int(
            os.environ.get("OWASP_SESSION_TTL_SECONDS", "28800"))
        if not 60 <= ttl <= 7 * 24 * 3600:
            raise ValueError("OWASP_SESSION_TTL_SECONDS must be within 60..604800")
        max_attempts = login_max_attempts if login_max_attempts is not None else int(
            os.environ.get("OWASP_LOGIN_MAX_ATTEMPTS", "5"))
        lockout = login_lockout_seconds if login_lockout_seconds is not None else int(
            os.environ.get("OWASP_LOGIN_LOCKOUT_SECONDS", "300"))
        if max_attempts < 1 or lockout < 1:
            raise ValueError("login throttling settings must be positive")
        return cls(
            root=base,
            db_path=Path(db_path or os.environ.get("OWASP_DB_PATH", base / "data" / "workbench.db")).resolve(),
            seed_password_admin=_pw("admin"),
            seed_password_analyst=_pw("analyst"),
            seed_password_viewer=_pw("viewer"),
            session_ttl_seconds=ttl,
            login_max_attempts=max_attempts,
            login_lockout_seconds=lockout,
        )

    def require_seed_passwords(self) -> dict[str, str]:
        """Return seed passwords or fail fast with an actionable message."""
        values = {"admin": self.seed_password_admin,
                  "analyst": self.seed_password_analyst,
                  "viewer": self.seed_password_viewer}
        missing = [f"{self._env_prefix()}_{role.upper()}_PASSWORD"
                   for role, value in values.items() if not value]
        if missing:
            raise RuntimeError(
                "Missing required environment variables: " + ", ".join(missing)
                + ". Set them before starting the application (see .env.example);"
                " there are deliberately no default credentials.")
        return {role: value or "" for role, value in values.items()}

    @staticmethod
    def _env_prefix() -> str:
        return "OWASP"
