import pytest

from chawder_app.core import ProviderUnavailable
from chawder_app.providers.http import HttpClient
from chawder_app.providers.ip_intel import IpBlocklist
from chawder_app.providers.rdap import RdapClient
from chawder_app.providers.reputation import PhishingDomainList, TopSites
from chawder_app.providers.virustotal import VirusTotalClient
from chawder_app.storage.repositories import CacheRepository
from fakes import FakeHttp, fixture


class StubResponse:
    def __init__(self, status, payload=None):
        self.status_code = status
        self._payload = payload

    def json(self):
        return self._payload

    @property
    def text(self):
        return ""


class StubSession:
    def __init__(self, status):
        self.status = status

    def request(self, method, url, **kw):
        return StubResponse(self.status, {})


def test_http_429_raises_provider_unavailable():
    with pytest.raises(ProviderUnavailable):
        HttpClient(session=StubSession(429)).get_json("https://example.test/x")
    assert HttpClient(session=StubSession(404)).get_json("https://example.test/x") is None


def test_vt_url_report_parses_fixture(db):
    http = FakeHttp({"https://www.virustotal.com/api/v3/urls/": fixture("vt_url_malicious.json")})
    report = VirusTotalClient(http, "key", CacheRepository(db)).url_report("https://evil.com/")
    assert report.malicious == 7
    assert report.permalink.startswith("https://www.virustotal.com/gui/url/")


def test_vt_report_is_cached(db):
    http = FakeHttp({"https://www.virustotal.com/api/v3/files/": fixture("vt_file_clean.json")})
    vt = VirusTotalClient(http, "key", CacheRepository(db))
    vt.file_report("ab" * 32)
    vt.file_report("ab" * 32)
    assert len(http.calls) == 1


def test_vt_without_key_unavailable(db):
    with pytest.raises(ProviderUnavailable):
        VirusTotalClient(FakeHttp(), "", CacheRepository(db)).file_report("ab" * 32)


def test_phishing_list_contains(tmp_path):
    path = tmp_path / "phish.txt"
    path.write_text("# comment\nevil.com\n", encoding="utf-8")
    lst = PhishingDomainList(str(path))
    assert lst.contains("evil.com") and not lst.contains("good.com")


def test_top_sites_rank(tmp_path):
    path = tmp_path / "top.txt"
    path.write_text("\n".join(f"site{i}.com" for i in range(1, 10)) + "\nyoutube.com\n", encoding="utf-8")
    assert TopSites(str(path)).rank("youtube.com") == 10
    assert TopSites(str(path)).rank("nowhere.com") is None


def test_rdap_domain_created_parsed(db):
    http = FakeHttp({"https://rdap.org/domain/": fixture("rdap_domain.json")})
    info = RdapClient(http, CacheRepository(db)).domain("youtube.com")
    assert info.created.year == 2005 and info.registrar == "MarkMonitor Inc."


def test_blocklist_cidr(tmp_path):
    path = tmp_path / "firehol.netset"
    path.write_text("# header\n1.2.3.0/24\n9.9.9.9\n", encoding="utf-8")
    bl = IpBlocklist(str(path))
    assert bl.contains("1.2.3.9") and bl.contains("9.9.9.9") and not bl.contains("8.8.8.8")
