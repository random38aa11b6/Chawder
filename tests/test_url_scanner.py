import pytest

from chawder_app.core import InputError, Verdict
from fakes import FakeSource, make_url_scanner


@pytest.mark.parametrize("raw", ["youtube.com", "  https://YouTube.com/ ", "hxxps://evil[.]com/x",
                                 "see 👉 https://youtube.com/watch?v=1 هنا"])
def test_normalizes_messy_input(raw):
    result = make_url_scanner().scan({"url": raw})
    url = result.details["url"]
    assert url.startswith("https://")
    host = url.split("/")[2]
    assert host == host.lower()


def test_no_url_raises_input_error():
    with pytest.raises(InputError) as err:
        make_url_scanner().scan({"url": "hello"})
    assert err.value.message_key == "err_no_url"


def test_popular_clean_site():
    result = make_url_scanner().scan({"url": "https://youtube.com/watch?v=1"})
    assert result.verdict is Verdict.NO_THREATS_DETECTED
    assert "popular_site" in {f.code for f in result.findings}
    assert result.details["rank"] == 10


def test_blocklisted_is_known_phishing():
    scanner = make_url_scanner(sources=[FakeSource("listA", hit="phishing"), FakeSource("listB")])
    result = scanner.scan({"url": "https://evil-login.top/"})
    assert result.verdict is Verdict.KNOWN_PHISHING
    assert "blocklisted" in {f.code for f in result.findings}


def test_cyrillic_homoglyph_flagged():
    result = make_url_scanner().scan({"url": "https://\u0440\u0430ypal.com"})
    assert result.verdict is Verdict.SUSPICIOUS
    assert "homoglyph" in {f.code for f in result.findings}
    assert result.details["homoglyph_positions"] == [0, 1]


def test_registrable_domain_exposed():
    result = make_url_scanner().scan({"url": "https://login.paypal.com-secure-verify.co/a"})
    assert result.details["registrable_domain"] == "com-secure-verify.co"
    assert [p["label"] for p in result.details["parts"]] == ["protocol", "subdomain", "domain", "path"]
    assert "brand_lookalike" in {f.code for f in result.findings}


def test_all_reputation_down_is_incomplete():
    scanner = make_url_scanner(sources=[FakeSource("listA", error=True), FakeSource("listB", error=True)])
    result = scanner.scan({"url": "https://unknown-site.example/"})
    assert result.verdict is Verdict.INCOMPLETE
    assert set(result.checks_failed) >= {"listA", "listB"}


def test_bidi_override_flagged():
    result = make_url_scanner().scan({"url": "https://example.com/\u202efdp.exe"})
    assert "bidi_control" in {f.code for f in result.findings}


def test_ip_host_and_userinfo():
    result = make_url_scanner().scan({"url": "http://paypal.com@185.10.10.10/login"})
    codes = {f.code for f in result.findings}
    assert {"ip_host", "userinfo_at"} <= codes
    assert result.verdict is Verdict.SUSPICIOUS


class CountingAuditor:
    def __init__(self):
        self.calls = 0

    def audit(self, url):
        self.calls += 1
        return {"grade": "A", "score": 100, "checks": []}


def test_auditor_skipped_for_known_threat():
    auditor = CountingAuditor()
    scanner = make_url_scanner(sources=[FakeSource("listA", hit="phishing")], auditor=auditor)
    scanner.scan({"url": "https://evil-login.top/"})
    assert auditor.calls == 0
    clean = make_url_scanner(auditor=auditor).scan({"url": "https://youtube.com/"})
    assert auditor.calls == 1 and clean.details["site_security"]["grade"] == "A"


@pytest.mark.parametrize("raw", ["https://a.com:99999/", "http://a.com:abc/", "http://[::1"])
def test_malformed_port_or_bracket_is_input_error(raw):
    with pytest.raises(InputError) as err:
        make_url_scanner().scan({"url": raw})
    assert err.value.message_key == "err_no_url"
