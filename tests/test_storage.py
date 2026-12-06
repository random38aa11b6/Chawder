import pytest

from chawder_app.config import Settings, make_database
from chawder_app.core import Finding, ScanResult, Severity, Verdict
from chawder_app.storage.database import SqliteDatabase
from chawder_app.storage.repositories import CacheRepository, IncidentStateRepository, ScanRepository


def result(kind="url", host="evil.com"):
    r = ScanResult(kind=kind, target=f"https://{host}/", verdict=Verdict.SUSPICIOUS,
                   findings=[Finding.of("homoglyph", Severity.HIGH)])
    r.add_pivot("host", host)
    return r


def test_migrate_is_idempotent(db):
    db.migrate()
    db.migrate()
    assert db.query_one("SELECT COUNT(*) AS n FROM scans")["n"] == 0


def test_cache_roundtrip_and_expiry(db):
    cache = CacheRepository(db)
    cache.put("vt", "old", {"a": 1}, ttl_seconds=-1)
    assert cache.get("vt", "old") is None
    cache.put("vt", "k", {"a": 1}, ttl_seconds=60)
    assert cache.get("vt", "k") == {"a": 1}
    cache.put("vt", "k", {"a": 2}, ttl_seconds=60)
    assert cache.get("vt", "k") == {"a": 2}


def test_scan_save_and_get_public(db):
    scans = ScanRepository(db)
    public_id = scans.save(result())
    assert len(public_id) == 32 and all(c in "0123456789abcdef" for c in public_id)
    stored = scans.get_public(public_id)
    assert stored["verdict"] == "suspicious"
    assert stored["pivots"] == {"host": ["evil.com"]}
    assert stored["findings"][0]["code"] == "homoglyph"
    assert scans.get_public("nope") is None


def test_scan_list_filters(db):
    scans = ScanRepository(db)
    scans.save(result("url"))
    scans.save(result("url", "other.com"))
    scans.save(result("file"))
    assert len(scans.list(kind="url")) == 2
    assert len(scans.list(verdict="suspicious")) == 3
    assert len(scans.list(verdict="known_malware")) == 0


def test_incident_state_upsert(db):
    states = IncidentStateRepository(db)
    states.set("host", "evil.com", "confirmed", "seen twice")
    states.set("host", "evil.com", "dismissed")
    all_states = states.states()
    assert list(all_states) == ["host:evil.com"]
    assert all_states["host:evil.com"]["status"] == "dismissed"


def test_production_requires_database_url():
    with pytest.raises(RuntimeError):
        make_database(Settings.from_env({"VERCEL_ENV": "production"}))


def test_preview_uses_tmp_sqlite():
    db = make_database(Settings.from_env({"VERCEL": "1", "VERCEL_ENV": "preview"}), connect=False)
    assert isinstance(db, SqliteDatabase) and db.path.replace("\\", "/").endswith("/tmp/chawder.sqlite3")


class _FakePgCursor:
    def __init__(self, rows):
        self.description = [("id",)] if rows is not None else None
        self._rows = rows or []

    def fetchall(self):
        return self._rows


class _FakePgConnection:
    def __init__(self, log, fail_next=False):
        self.log, self.fail_next, self.closed = log, fail_next, False

    def execute(self, sql, params=()):
        if self.fail_next:
            self.fail_next = False
            raise ConnectionError("server closed the connection")
        self.log.append(sql)
        return _FakePgCursor([{"id": 1}] if sql.startswith("SELECT") else None)

    def close(self):
        self.closed = True


def _pg(first_fails=False):
    from chawder_app.storage.database import PostgresDatabase
    opened, log = [], []

    def connect():
        conn = _FakePgConnection(log, fail_next=first_fails and not opened)
        opened.append(conn)
        return conn
    return PostgresDatabase("postgres://unused", connect=connect, reconnect_errors=(ConnectionError,)), opened, log


def test_postgres_reuses_one_connection():
    db, opened, _ = _pg()
    for _ in range(5):
        db.execute("UPDATE t SET x = %s", (1,))
        assert db.query("SELECT id FROM t") == [{"id": 1}]
    assert len(opened) == 1


def test_postgres_reconnects_once_after_a_dropped_connection():
    db, opened, log = _pg(first_fails=True)
    assert db.query("SELECT id FROM t") == [{"id": 1}]
    assert len(opened) == 2 and opened[0].closed and log == ["SELECT id FROM t"]


def test_postgres_migrate_is_one_round_trip():
    db, opened, log = _pg()
    db.migrate()
    assert len(opened) == 1 and len(log) == 1 and "CREATE TABLE" in log[0]


@pytest.mark.skipif(not __import__("os").environ.get("CHAWDER_TEST_POSTGRES_URL"),
                    reason="set CHAWDER_TEST_POSTGRES_URL to run against a real Postgres")
def test_real_postgres_round_trip():
    import os
    from chawder_app.storage.database import PostgresDatabase
    pg = PostgresDatabase(os.environ["CHAWDER_TEST_POSTGRES_URL"])
    pg.migrate()
    pg.migrate()  # safe on every cold start
    scans = ScanRepository(pg)
    stored = scans.get_public(scans.save(result()))
    assert stored["verdict"] == "suspicious" and stored["pivots"] == {"host": ["evil.com"]}
    cache = CacheRepository(pg)
    cache.put("t", "k", {"a": [1, "x"]}, 60)
    assert cache.get("t", "k") == {"a": [1, "x"]}
