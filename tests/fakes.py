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
