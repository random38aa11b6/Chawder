"""Settings come only from environment variables (or a local .env loaded by the caller)."""
from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

from .storage.database import Database, PostgresDatabase, SqliteDatabase


@dataclass(frozen=True)
class Settings:
    database_url: str = ""
    virustotal_key: str = ""
    gemini_api_key: str = ""
    gemini_model: str = "gemini-flash-lite-latest"
    admin_username: str = ""
    admin_password: str = ""
    session_secret: str = ""
    safe_browsing_key: str = ""
    face_threshold: float = 0.5
    data_dir: str = "dist/data"
    locales_dir: str = ""
    production: bool = False
    on_vercel: bool = False

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if environ is None else environ
        get = lambda k, d="": (env.get(k) or d).strip()
        return cls(
            database_url=get("DATABASE_URL") or get("POSTGRES_URL"),
            virustotal_key=get("VIRUSTOTAL_KEY"),
            gemini_api_key=get("GEMINI_API_KEY"),
            gemini_model=get("GEMINI_MODEL", "gemini-flash-lite-latest"),
            admin_username=get("ADMIN_USERNAME"),
            admin_password=env.get("ADMIN_PASSWORD") or "",
            session_secret=get("SESSION_SECRET"),
            safe_browsing_key=get("GOOGLE_SAFE_BROWSING_KEY"),
            face_threshold=float(get("FACE_THRESHOLD", "0.5")),
            data_dir=get("CHAWDER_DATA_DIR", "dist/data"),
            locales_dir=get("CHAWDER_LOCALES_DIR"),
            production=get("VERCEL_ENV") == "production",
            on_vercel=bool(get("VERCEL")),
        )


def make_database(settings: Settings, connect: bool = True) -> Database:
    """Postgres when DATABASE_URL is set; SQLite otherwise, except in production where it is required."""
    if settings.database_url:
        return PostgresDatabase(settings.database_url)
    if settings.production:
        raise RuntimeError("DATABASE_URL is required in production")
    path = "/tmp/chawder.sqlite3" if settings.on_vercel else "chawder.sqlite3"
    return SqliteDatabase(path, connect=connect)
