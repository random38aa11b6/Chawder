import pytest

from chawder_app.core import InputError, ProviderUnavailable, Verdict
from chawder_app.providers.ip_intel import GeoInfo
from chawder_app.providers.rdap import NetworkInfo
from chawder_app.scanners.ip import IpScanner
from fakes import FakeDns

codes = lambda result: {f.code for f in result.findings}


class Recorder:
    def __init__(self):
        self.calls = []


class FakeGeo(Recorder):
    def __init__(self, info=GeoInfo("Germany", "Frankfurt", "Hetzner", "AS24940", False, True, 50.1, 8.7)):
        super().__init__(); self.info = info

    def lookup(self, ip):
        self.calls.append(ip); return self.info


class FakeInternetDb(Recorder):
    def __init__(self, data=None):
        super().__init__(); self.data = data if data is not None else {"ports": [22, 443], "vulns": [], "tags": [], "hostnames": []}

    def lookup(self, ip):
        self.calls.append(ip); return self.data


class FakeBlocklist:
    def __init__(self, listed=()):
        self.listed = set(listed)

    def contains(self, ip):
        return ip in self.listed


class FakeRdapIp(Recorder):
    def ip(self, ip):
        self.calls.append(ip); return NetworkInfo("AS24940", "HETZNER-NET", "DE")


def make(**kw):
    parts = dict(geo=FakeGeo(), internetdb=FakeInternetDb(), blocklist=FakeBlocklist(), rdap=FakeRdapIp(),
                 dns=FakeDns({"A": ["5.9.10.11"]}))
    parts.update(kw)
    return IpScanner(**parts), parts


def test_private_ip_no_external_calls():
    scanner, parts = make()
    result = scanner.scan({"query": "192.168.1.1"})
    assert result.verdict is Verdict.NO_THREATS_DETECTED and "private_address" in codes(result)
    assert parts["geo"].calls == [] and parts["internetdb"].calls == [] and parts["rdap"].calls == []


def test_blocklisted_suspicious():
    scanner, _ = make(blocklist=FakeBlocklist({"5.9.10.11"}))
    assert scanner.scan({"query": "5.9.10.11"}).verdict is Verdict.SUSPICIOUS


def test_risky_ports_findings():
    scanner, _ = make(internetdb=FakeInternetDb({"ports": [22, 3389], "vulns": ["CVE-2019-0708"], "tags": [], "hostnames": []}))
    result = scanner.scan({"query": "5.9.10.11"})
    risky = [f for f in result.findings if f.code == "risky_port"]
    assert [f.evidence["port"] for f in risky] == [3389]
    assert "known_cves" in codes(result)
    assert result.details["ports"] == [22, 3389] and result.details["country"] == "Germany"


def test_domain_resolved_first():
    scanner, parts = make()
    result = scanner.scan({"query": "example.com"})
    assert result.details["ip"] == "5.9.10.11" and result.details["resolved_from"] == "example.com"


def test_provider_outage_still_answers():
    class Down:
        def lookup(self, ip):
            raise ProviderUnavailable("geo")
    scanner, _ = make(geo=Down())
    result = scanner.scan({"query": "5.9.10.11"})
    assert "geo" in result.checks_failed


@pytest.mark.parametrize("bad", ["999.1.1.1", "", "not an ip !!"])
def test_bad_input(bad):
    scanner, _ = make()
    with pytest.raises(InputError) as err:
        scanner.scan({"query": bad})
    assert err.value.message_key == "err_bad_ip"


def test_describe_visitor_fields():
    scanner, _ = make()
    info = scanner.describe_visitor("5.9.10.11")
    assert set(info) >= {"ip", "country", "city", "isp", "asn", "proxy", "hosting"}
    assert scanner.describe_visitor("127.0.0.1")["country"] is None
