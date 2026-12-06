"""Database access behind one abstract interface, with SQLite and Postgres implementations."""
from __future__ import annotations

import json
import sqlite3
import threading
from abc import ABC, abstractmethod
from collections.abc import Sequence
from pathlib import Path
from typing import Any

JSON_COLUMNS = {"value", "summary", "pivots", "descriptor"}
_SCHEMAS = Path(__file__).parent


class Database(ABC):
    """SQL is written once with ``%s`` placeholders; subclasses adapt it to their driver."""

    schema_file: str = ""
    name: str = ""

    @abstractmethod
    def execute(self, sql: str, params: Sequence[Any] = ()) -> None: ...

    @abstractmethod
    def query(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]: ...

    @abstractmethod
    def json(self, value: Any) -> Any:
        """Wrap a Python value for a JSON column."""

    def query_one(self, sql: str, params: Sequence[Any] = ()) -> dict[str, Any] | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def insert(self, sql: str, params: Sequence[Any] = ()) -> int:
        """Run an INSERT ending in ``RETURNING id`` and give back the new id."""
        row = self.query_one(sql, params)
        return int(row["id"]) if row else 0

    def migrate(self) -> None:
        script = (_SCHEMAS / self.schema_file).read_text(encoding="utf-8")
        for statement in filter(None, (s.strip() for s in script.split(";"))):
            self.execute(statement)

    @staticmethod
    def _decode(row: dict[str, Any]) -> dict[str, Any]:
        for key in JSON_COLUMNS & row.keys():
            if isinstance(row[key], str):
                row[key] = json.loads(row[key])
        for key, value in row.items():
            if isinstance(value, memoryview):
                row[key] = bytes(value)
        return row


class SqliteDatabase(Database):
    schema_file = "schema_sqlite.sql"
    name = "sqlite"

    def __init__(self, path: str = ":memory:", connect: bool = True) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        if connect:
            self._connection()

    def _connection(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA foreign_keys = ON")
        return self._conn

    @staticmethod
    def _sql(sql: str) -> str:
        return sql.replace("%s", "?")

    def execute(self, sql: str, params: Sequence[Any] = ()) -> None:
        with self._lock:
            self._connection().execute(self._sql(sql), tuple(params))

    def query(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        with self._lock:
            cursor = self._connection().execute(self._sql(sql), tuple(params))
            return [self._decode(dict(r)) for r in cursor.fetchall()]

    def json(self, value: Any) -> str:
        return json.dumps(value, ensure_ascii=False)


class PostgresDatabase(Database):
    """One short-lived connection per call: the right model for serverless functions."""

    schema_file = "schema_postgres.sql"
    name = "postgres"

    def __init__(self, url: str) -> None:
        self.url = url

    def _connect(self):
        import psycopg
        from psycopg.rows import dict_row
        return psycopg.connect(self.url, autocommit=True, row_factory=dict_row, connect_timeout=8)

    def execute(self, sql: str, params: Sequence[Any] = ()) -> None:
        with self._connect() as conn:
            conn.execute(sql, tuple(params))

    def query(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        with self._connect() as conn:
            cursor = conn.execute(sql, tuple(params))
            return [self._decode(dict(r)) for r in cursor.fetchall()] if cursor.description else []

    def json(self, value: Any) -> Any:
        from psycopg.types.json import Jsonb
        return Jsonb(value)
