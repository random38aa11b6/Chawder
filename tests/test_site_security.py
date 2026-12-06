from datetime import datetime, timedelta, timezone

import pytest

from chawder_app.core import InputError, ProviderUnavailable
from chawder_app.scanners.site_security import (CertInfo, ProbeResponse, SiteProbe, SiteSecurityAuditor,
                                                SocketSiteProbe)
from fakes import FakeDns

GOOD_HEADERS = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=()",
}


def good_cert(days=200):
    return CertInfo(True, "Let's Encrypt", datetime.now(timezone.utc) + timedelta(days=days), True, None)


class FakeProbe(SiteProbe):
    def __init__(self, responses, cert=None):
        self.responses = responses
        self.cert = cert or good_cert()
        self.fetched = []

    def fetch_head(self, url):
        self.fetched.append(url)
        return self.responses[url]

    def certificate(self, host):
        return self.cert


def ok(headers=None, cookies=None):
    return ProbeResponse(200, dict(GOOD_HEADERS if headers is None else headers), cookies or [], None, "93.184.216.34")


def redirect(to):
    return ProbeResponse(301, {}, [], to, "93.184.216.34")


GOOD_DNS = FakeDns(txt={"example.com": ["v=spf1 -all"], "_dmarc.example.com": ["v=DMARC1; p=reject"]})


def outcomes(report):
    return {c["id"]: c for c in report["checks"]}


def test_perfect_site_grades_a():
    probe = FakeProbe({"https://example.com/": ok(), "http://example.com/": redirect("https://example.com/")})
    report = SiteSecurityAuditor(probe, GOOD_DNS).audit("https://example.com/login")
    assert report["grade"] == "A" and report["score"] == 100


def test_missing_headers_lower_grade():
    headers = {k: v for k, v in GOOD_HEADERS.items() if k not in ("strict-transport-security", "content-security-policy")}
    probe = FakeProbe({"https://example.com/": ok(headers), "http://example.com/": redirect("https://example.com/")})
    report = SiteSecurityAuditor(probe, GOOD_DNS).audit("https://example.com/")
    assert report["grade"] != "A"
    checks = outcomes(report)
    assert checks["hsts"]["passed"] is False and checks["hsts"]["tip_key"] == "t_hsts"
    assert checks["csp"]["passed"] is False


def test_expired_cert_fails_certificate_check():
    probe = FakeProbe({"https://example.com/": ok(), "http://example.com/": redirect("https://example.com/")},
                      cert=CertInfo(False, "Old CA", datetime.now(timezone.utc) - timedelta(days=3), True,
                                    "certificate has expired"))
    report = SiteSecurityAuditor(probe, GOOD_DNS).audit("https://example.com/")
    assert outcomes(report)["certificate"]["passed"] is False
    assert report["grade"] in ("C", "D", "F")


def test_redirect_limit():
    chain = {f"https://example.com/{i}": redirect(f"https://example.com/{i + 1}") for i in range(10)}
    chain["https://example.com/"] = redirect("https://example.com/0")
    chain["http://example.com/"] = redirect("https://example.com/")
    probe = FakeProbe(chain)
    report = SiteSecurityAuditor(probe, GOOD_DNS).audit("https://example.com/")
    https_fetches = [u for u in probe.fetched if u.startswith("https://")]
    assert len(https_fetches) == 6  # the first request plus 5 redirects
    assert report["redirect_limit_reached"] is True


@pytest.mark.parametrize("address", ["169.254.169.254", "127.0.0.1", "10.0.0.5", "::1"])
def test_private_address_refused(address):
    probe = SocketSiteProbe(resolve=lambda host: [address])
    with pytest.raises(InputError) as err:
        probe.fetch_head("https://internal.test/")
    assert err.value.message_key == "err_private_address"
    with pytest.raises(InputError):
        probe.certificate("internal.test")


class _DownProbe(SiteProbe):
    def fetch_head(self, url):
        raise ProviderUnavailable("site", "no address")

    def certificate(self, host):
        raise ProviderUnavailable("site", "no address")


def test_unreachable_site_gets_no_grade_even_if_email_checks_ran():
    report = SiteSecurityAuditor(_DownProbe(), FakeDns(txt={})).audit("https://gone.example/")
    assert report["grade"] is None and report["reachable"] is False
    assert {o["id"] for o in report["checks"] if o["passed"] is not None} <= {"spf", "dmarc"}


def test_reachable_site_reports_reachable():
    probe = FakeProbe({"https://example.com/": ok(), "http://example.com/": redirect("https://example.com/")}, good_cert())
    assert SiteSecurityAuditor(probe, GOOD_DNS).audit("https://example.com/")["reachable"] is True
