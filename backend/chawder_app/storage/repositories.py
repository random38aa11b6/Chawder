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
