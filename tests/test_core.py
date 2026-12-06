import json

import pytest

from chawder_app.core import Finding, ScanResult, Scanner, Severity, Verdict
from chawder_app.scanners.registry import ScannerRegistry


def make_result(**kw):
    base = dict(kind="url", target="https://evil.com", verdict=Verdict.SUSPICIOUS,
                findings=[Finding("homoglyph", Severity.HIGH, "f_homoglyph", {"host": "evil.com"})],
                pivots={}, checks_run=["dns"], checks_failed=[], details={})
    base.update(kw)
    return ScanResult(**base)


def test_worst_verdict_ranks():
    assert Verdict.worst(Verdict.NO_THREATS_DETECTED, Verdict.SUSPICIOUS, Verdict.INCOMPLETE) is Verdict.SUSPICIOUS
    assert Verdict.worst(Verdict.KNOWN_PHISHING, Verdict.KNOWN_MALWARE) is Verdict.KNOWN_MALWARE


def test_scan_result_to_dict_is_json_ready():
    d = make_result().to_dict()
    json.dumps(d)
    assert d["verdict"] == "suspicious"
    assert d["findings"][0]["severity"] == "high"


def test_add_pivot_dedupes_and_lowercases():
    r = make_result()
    r.add_pivot("host", "Evil.COM")
    r.add_pivot("host", "evil.com")
    assert r.pivots == {"host": ["evil.com"]}


def test_registry_dispatches_polymorphically():
    class A(Scanner):
        kind = "a"

        def scan(self, request):
            return make_result(kind=self.kind)

    class B(Scanner):
        kind = "b"

        def scan(self, request):
            return make_result(kind=self.kind)

    registry = ScannerRegistry()
    registry.register(A())
    registry.register(B())
    assert registry.get("a").scan({}).kind == "a"
    assert registry.kinds() == ["a", "b"]
    with pytest.raises(KeyError):
        registry.get("zzz")
