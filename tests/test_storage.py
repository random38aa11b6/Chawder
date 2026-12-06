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
