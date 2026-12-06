"""A small HTTP client that turns every network failure into ProviderUnavailable."""
from __future__ import annotations

from typing import Any

import requests

from ..core.errors import ProviderUnavailable

USER_AGENT = "Chawder/3.0 (+security scanner)"


class HttpClient:
    def __init__(self, timeout: float = 6.0, session: requests.Session | None = None, name: str = "http") -> None:
        self.timeout = timeout
        self.session = session or requests.Session()
        self.name = name

    def _request(self, method: str, url: str, **kw: Any):
        headers = {"User-Agent": USER_AGENT, **(kw.pop("headers", None) or {})}
        try:
            response = self.session.request(method, url, headers=headers, timeout=self.timeout, **kw)
        except requests.RequestException as exc:  # timeouts, DNS failures, refused connections
            raise ProviderUnavailable(self._host(url), type(exc).__name__) from exc
        status = response.status_code
        if status == 404:
            return None
        if status == 429 or status >= 500:
            raise ProviderUnavailable(self._host(url), f"HTTP {status}")
        if status >= 400:
            raise ProviderUnavailable(self._host(url), f"HTTP {status}")
        return response

    @staticmethod
    def _host(url: str) -> str:
        return url.split("/")[2] if "//" in url else url

    def get_json(self, url: str, *, headers: dict | None = None, params: dict | None = None) -> Any:
        response = self._request("GET", url, headers=headers, params=params)
        return None if response is None else self._json(response, url)

    def get_text(self, url: str, *, headers: dict | None = None, params: dict | None = None) -> str | None:
        response = self._request("GET", url, headers=headers, params=params)
        return None if response is None else response.text

    def post_json(self, url: str, *, json: Any = None, headers: dict | None = None, files: Any = None,
                  data: Any = None) -> Any:
        response = self._request("POST", url, json=json, headers=headers, files=files, data=data)
        return None if response is None else self._json(response, url)

    def _json(self, response, url: str) -> Any:
        try:
            return response.json()
        except ValueError as exc:
            raise ProviderUnavailable(self._host(url), "bad JSON") from exc
