"""Repositories: one class per table group, each depending only on the Database interface."""
from __future__ import annotations

import time
import uuid
from datetime import datetime
from typing import Any, Literal

from ..core.scan_result import ScanResult
from .database import Database

# Large or private values that are useful in the live response but are not kept in history.
_TRANSIENT_DETAILS = {"bitplane_png_b64", "message"}


class CacheRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def get(self, provider: str, key: str) -> Any | None:
        row = self.db.query_one("SELECT value, expires_at FROM provider_cache WHERE provider = %s AND key = %s",
                                (provider, key))
        if not row or row["expires_at"] < time.time():
            return None
        return row["value"]

    def put(self, provider: str, key: str, value: Any, ttl_seconds: int) -> None:
        self.db.execute(
            "INSERT INTO provider_cache (provider, key, value, expires_at) VALUES (%s, %s, %s, %s) "
            "ON CONFLICT (provider, key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at",
            (provider, key, self.db.json(value), time.time() + ttl_seconds))


class ScanRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def save(self, result: ScanResult) -> str:
        result.public_id = uuid.uuid4().hex
        summary = result.to_dict()
        summary["details"] = {k: v for k, v in summary["details"].items() if k not in _TRANSIENT_DETAILS}
        self.db.execute(
            "INSERT INTO scans (public_id, kind, target, verdict, summary, pivots, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (result.public_id, result.kind, result.target[:2000], result.verdict.value,
             self.db.json(summary), self.db.json(result.pivots), time.time()))
        return result.public_id

    def _row(self, row: dict[str, Any] | None) -> dict[str, Any] | None:
        if row is None:
            return None
        data = dict(row["summary"])
        data.update(id=row["id"], public_id=row["public_id"], created_at=row["created_at"])
        return data

    def get_public(self, public_id: str) -> dict[str, Any] | None:
        return self._row(self.db.query_one("SELECT * FROM scans WHERE public_id = %s", (public_id,)))

    def get(self, scan_id: int) -> dict[str, Any] | None:
        return self._row(self.db.query_one("SELECT * FROM scans WHERE id = %s", (scan_id,)))

    def list(self, kind: str | None = None, verdict: str | None = None, since: datetime | None = None,
             limit: int = 200) -> list[dict[str, Any]]:
        clauses, params = [], []
        if kind:
            clauses.append("kind = %s"); params.append(kind)
        if verdict:
            clauses.append("verdict = %s"); params.append(verdict)
        if since:
            clauses.append("created_at >= %s"); params.append(since.timestamp())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(limit, 1000)))
        rows = self.db.query(f"SELECT id, public_id, kind, target, verdict, pivots, created_at FROM scans {where} "
                             "ORDER BY created_at DESC, id DESC LIMIT %s", params)
        return rows


class IncidentStateRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def states(self) -> dict[str, dict[str, Any]]:
        rows = self.db.query("SELECT pivot_kind, pivot_value, status, note, updated_at FROM incidents")
        return {f"{r['pivot_kind']}:{r['pivot_value']}": r for r in rows}

    def set(self, kind: str, value: str, status: Literal["suggested", "confirmed", "dismissed"],
            note: str = "") -> None:
        if status not in ("suggested", "confirmed", "dismissed"):
            raise ValueError(status)
        self.db.execute(
            "INSERT INTO incidents (pivot_kind, pivot_value, status, note, updated_at) VALUES (%s, %s, %s, %s, %s) "
            "ON CONFLICT (pivot_kind, pivot_value) DO UPDATE SET status = excluded.status, note = excluded.note, "
            "updated_at = excluded.updated_at",
            (kind, value, status, note[:1000], time.time()))


# ---------------------------------------------------------------- admin auth
from dataclasses import dataclass  # noqa: E402


@dataclass(frozen=True)
class Admin:
    id: int
    username: str


class AdminRepository:
    """The password hash never leaves this class except through ``_password_hash`` (used by AuthService)."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def create(self, username: str, password_hash: str) -> int:
        return self.db.insert("INSERT INTO admins (username, password_hash, created_at) VALUES (%s, %s, %s) "
                              "RETURNING id", (username.lower(), password_hash, time.time()))

    def count(self) -> int:
        return int(self.db.query_one("SELECT COUNT(*) AS n FROM admins")["n"])

    def get(self, admin_id: int) -> Admin | None:
        row = self.db.query_one("SELECT id, username FROM admins WHERE id = %s", (admin_id,))
        return Admin(row["id"], row["username"]) if row else None

    def _password_hash(self, username: str) -> tuple[int, str] | None:
        row = self.db.query_one("SELECT id, password_hash FROM admins WHERE username = %s", (username.lower(),))
        return (row["id"], row["password_hash"]) if row else None

    def _password_hash_by_id(self, admin_id: int) -> str | None:
        row = self.db.query_one("SELECT password_hash FROM admins WHERE id = %s", (admin_id,))
        return row["password_hash"] if row else None

    def set_password_hash(self, admin_id: int, hash_: str) -> None:
        self.db.execute("UPDATE admins SET password_hash = %s WHERE id = %s", (hash_, admin_id))

    def touch_login(self, admin_id: int) -> None:
        self.db.execute("UPDATE admins SET last_login_at = %s WHERE id = %s", (time.time(), admin_id))


class SessionRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def create(self, token_hash: str, admin_id: int, expires_at: float) -> None:
        self.db.execute("INSERT INTO sessions (token_hash, admin_id, expires_at, created_at) VALUES (%s, %s, %s, %s)",
                        (token_hash, admin_id, expires_at, time.time()))

    def get(self, token_hash: str) -> dict[str, Any] | None:
        return self.db.query_one("SELECT token_hash, admin_id, expires_at FROM sessions WHERE token_hash = %s",
                                 (token_hash,))

    def delete(self, token_hash: str) -> None:
        self.db.execute("DELETE FROM sessions WHERE token_hash = %s", (token_hash,))

    def delete_for_admin(self, admin_id: int, keep: str | None = None) -> None:
        self.db.execute("DELETE FROM sessions WHERE admin_id = %s AND token_hash <> %s", (admin_id, keep or ""))

    def delete_expired(self, now: float) -> None:
        self.db.execute("DELETE FROM sessions WHERE expires_at < %s", (now,))


class LoginAttemptRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def record(self, key: str, at: float) -> None:
        self.db.execute("INSERT INTO login_attempts (key, attempted_at) VALUES (%s, %s)", (key, at))

    def count_since(self, key: str, since: float) -> int:
        row = self.db.query_one("SELECT COUNT(*) AS n FROM login_attempts WHERE key = %s AND attempted_at >= %s",
                                (key, since))
        return int(row["n"])

    def clear(self, key: str) -> None:
        self.db.execute("DELETE FROM login_attempts WHERE key = %s", (key,))


# ---------------------------------------------------------------- face roster
import base64 as _b64  # noqa: E402


class FaceRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def add_person(self, name: str) -> int:
        return self.db.insert("INSERT INTO people (name, created_at) VALUES (%s, %s) RETURNING id",
                              (name, time.time()))

    def rename(self, person_id: int, name: str) -> None:
        self.db.execute("UPDATE people SET name = %s WHERE id = %s", (name, person_id))

    def exists(self, person_id: int) -> bool:
        return self.db.query_one("SELECT id FROM people WHERE id = %s", (person_id,)) is not None

    def delete_person(self, person_id: int) -> None:
        self.db.execute("DELETE FROM face_samples WHERE person_id = %s", (person_id,))
        self.db.execute("DELETE FROM people WHERE id = %s", (person_id,))

    def add_sample(self, person_id: int, descriptor: list[float], thumbnail: bytes) -> int:
        return self.db.insert("INSERT INTO face_samples (person_id, descriptor, thumbnail, created_at) "
                              "VALUES (%s, %s, %s, %s) RETURNING id",
                              (person_id, self.db.json(descriptor), thumbnail, time.time()))

    def delete_sample(self, sample_id: int) -> None:
        self.db.execute("DELETE FROM face_samples WHERE id = %s", (sample_id,))

    def people(self) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT p.id, p.name, p.created_at, COUNT(s.id) AS samples, MIN(s.id) AS first_sample "
                             "FROM people p LEFT JOIN face_samples s ON s.person_id = p.id "
                             "GROUP BY p.id, p.name, p.created_at ORDER BY p.name")
        out = []
        for row in rows:
            thumb = None
            if row["first_sample"]:
                t = self.db.query_one("SELECT thumbnail FROM face_samples WHERE id = %s", (row["first_sample"],))
                thumb = _b64.b64encode(t["thumbnail"]).decode("ascii") if t and t["thumbnail"] else None
            out.append({"id": row["id"], "name": row["name"], "samples": int(row["samples"]),
                        "created_at": row["created_at"], "thumbnail_b64": thumb})
        return out

    def roster(self) -> list[tuple[int, str, list[float]]]:
        rows = self.db.query("SELECT p.id, p.name, s.descriptor FROM face_samples s JOIN people p ON p.id = s.person_id")
        return [(r["id"], r["name"], r["descriptor"]) for r in rows]


class AiUsageRepository:
    """Counts AI calls per hashed IP so the free Gemini quota can't be drained by one visitor."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def record(self, ip_hash: str, at: float | None = None) -> None:
        self.db.execute("INSERT INTO ai_usage (ip_hash, used_at) VALUES (%s, %s)", (ip_hash, at or time.time()))

    def count_since(self, ip_hash: str, since: float) -> int:
        row = self.db.query_one("SELECT COUNT(*) AS n FROM ai_usage WHERE ip_hash = %s AND used_at >= %s",
                                (ip_hash, since))
        return int(row["n"]) if row else 0

    def prune(self, before: float) -> None:
        self.db.execute("DELETE FROM ai_usage WHERE used_at < %s", (before,))
