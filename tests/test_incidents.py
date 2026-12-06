import pytest

from chawder_app.core import InputError, ScanResult, Verdict
from chawder_app.incidents import IncidentService
from chawder_app.scanners.registry import ScannerRegistry
from chawder_app.storage.repositories import IncidentStateRepository, ScanRepository
from fakes import make_url_scanner


def save(db, kind, target, verdict, **pivots):
    r = ScanResult(kind, target, verdict)
    for k, values in pivots.items():
        for v in values if isinstance(values, list) else [values]:
            r.add_pivot(k, v)
    ScanRepository(db).save(r)


def service(db, registry=None):
    return IncidentService(ScanRepository(db), IncidentStateRepository(db), registry or ScannerRegistry())


def test_shared_host_creates_case(db):
    save(db, "url", "https://bad.example/a", Verdict.SUSPICIOUS, host="bad.example")
    save(db, "qr", "https://bad.example/b", Verdict.KNOWN_PHISHING, host="bad.example")
    cases = service(db).cases()
    assert len(cases) == 1
    case = cases[0]
    assert case["key"] == "host:bad.example" and len(case["scan_ids"]) == 2
    assert set(case["kinds"]) == {"url", "qr"} and case["worst_verdict"] == "known_phishing"
    assert case["severity"] == "high" and case["status"] == "suggested"


def test_single_scan_no_case(db):
    save(db, "url", "https://one.example", Verdict.SUSPICIOUS, host="one.example")
    save(db, "url", "https://two.example", Verdict.SUSPICIOUS, host="two.example")
    assert service(db).cases() == []


def test_domain_suppressed_when_host_explains(db):
    save(db, "url", "https://a.bad.example", Verdict.SUSPICIOUS, host="a.bad.example", domain="bad.example")
    save(db, "url", "https://a.bad.example/x", Verdict.SUSPICIOUS, host="a.bad.example", domain="bad.example")
    save(db, "url", "https://b.other.example", Verdict.SUSPICIOUS, host="b.other.example", domain="other.example")
    save(db, "url", "https://c.other.example", Verdict.SUSPICIOUS, host="c.other.example", domain="other.example")
    keys = [c["key"] for c in service(db).cases()]
    assert "host:a.bad.example" in keys and "domain:bad.example" not in keys
    assert "domain:other.example" in keys


def test_dismissed_case_lowers_severity(db):
    save(db, "url", "https://bad.example", Verdict.SUSPICIOUS, host="bad.example")
    save(db, "ip", "203.0.113.9", Verdict.SUSPICIOUS, host="bad.example")
    svc = service(db)
    before = svc.cases()[0]["severity"]
    svc.set_status("host", "bad.example", "dismissed", "known test server")
    after = svc.cases()[0]
    assert after["status"] == "dismissed" and after["note"] == "known test server"
    assert ["none", "low", "medium", "high"].index(after["severity"]) < ["none", "low", "medium", "high"].index(before)


def test_confirmed_case_sorts_first(db):
    save(db, "url", "https://x.example", Verdict.NO_THREATS_DETECTED, host="x.example")
    save(db, "url", "https://x.example/2", Verdict.NO_THREATS_DETECTED, host="x.example")
    save(db, "url", "https://y.example", Verdict.SUSPICIOUS, host="y.example")
    save(db, "url", "https://y.example/2", Verdict.SUSPICIOUS, host="y.example")
    svc = service(db)
    assert svc.cases()[0]["value"] == "y.example"
    with pytest.raises(ValueError):
        svc.set_status("host", "x.example", "bogus")


def test_replay_url_scan(db):
    registry = ScannerRegistry()
    registry.register(make_url_scanner())
    save(db, "url", "https://example.com/login", Verdict.SUSPICIOUS, host="example.com")
    scan_id = ScanRepository(db).list()[0]["id"]
    result = service(db, registry).replay(scan_id)
    assert result.kind == "url" and result.public_id
    assert len(ScanRepository(db).list()) == 2


def test_replay_rejects_unknown_kind(db):
    save(db, "password", "", Verdict.NO_THREATS_DETECTED)
    scan_id = ScanRepository(db).list()[0]["id"]
    with pytest.raises(InputError) as err:
        service(db).replay(scan_id)
    assert err.value.message_key == "err_cannot_replay"
    with pytest.raises(InputError):
        service(db).replay(99999)
