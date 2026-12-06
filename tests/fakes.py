"""Test doubles. Everything here is offline."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

FIXTURES = Path(__file__).parent / "fixtures"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class FakeHttp:
    """Matches requests by URL prefix (longest prefix wins). Values may be data or an Exception to raise."""

    def __init__(self, routes: dict[str, Any] | None = None) -> None:
        self.routes = dict(routes or {})
        self.calls: list[tuple[str, str]] = []

    def _answer(self, method: str, url: str) -> Any:
        self.calls.append((method, url))
        for prefix in sorted(self.routes, key=len, reverse=True):
            if url.startswith(prefix):
                value = self.routes[prefix]
                if isinstance(value, Exception):
                    raise value
                return value(url) if callable(value) else value
        return None

    def get_json(self, url, *, headers=None, params=None):
        return self._answer("GET", url)

    def get_text(self, url, *, headers=None, params=None):
        return self._answer("GET", url)

    def post_json(self, url, *, json=None, headers=None, files=None, data=None):
        return self._answer("POST", url)


# ---- link scanning doubles -------------------------------------------------
from chawder_app.core import ProviderUnavailable  # noqa: E402
from chawder_app.providers.rdap import DomainInfo  # noqa: E402
from chawder_app.providers.reputation import ReputationHit, ReputationSource  # noqa: E402


class FakeSource(ReputationSource):
    def __init__(self, name="fake", hit=None, error=False):
        self.name = name
        self.hit = hit
        self.error = error
        self.calls = []

    def check(self, url, host):
        self.calls.append(url)
        if self.error:
            raise ProviderUnavailable(self.name)
        return ReputationHit(self.name, self.hit) if self.hit else None


class FakeTopSites:
    def __init__(self, ranks=None):
        self.ranks = ranks if ranks is not None else {"youtube.com": 10, "google.com": 1, "paypal.com": 120}

    def rank(self, domain):
        return self.ranks.get(domain)


class FakeRdap:
    def __init__(self, created=None, registrar="Example Registrar", error=False):
        self.created, self.registrar, self.error = created, registrar, error

    def domain(self, domain):
        if self.error:
            raise ProviderUnavailable("rdap")
        return DomainInfo(self.created, self.registrar)


class FakeDns:
    def __init__(self, answers=None, txt=None, error=False):
        self.answers = answers if answers is not None else {"A": ["93.184.216.34"]}
        self.txt_records = txt or {}
        self.error = error

    def resolve(self, name, rtype="A"):
        if self.error:
            raise ProviderUnavailable("dns")
        return list(self.answers.get(rtype, []))

    def txt(self, name):
        return list(self.txt_records.get(name, []))


def make_url_scanner(**overrides):
    from chawder_app.scanners.url import UrlScanner
    kwargs = dict(sources=[FakeSource("listA"), FakeSource("listB")], top_sites=FakeTopSites(),
                  rdap=FakeRdap(), dns=FakeDns(), auditor=None)
    kwargs.update(overrides)
    return UrlScanner(**kwargs)
