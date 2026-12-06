"""DNS over HTTPS through dns.google, so lookups work inside serverless functions."""
from __future__ import annotations

from ..storage.repositories import CacheRepository

_TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "TXT": 16}


class DohResolver:
    ENDPOINT = "https://dns.google/resolve"
    TTL = 600

    def __init__(self, http, cache: CacheRepository) -> None:
        self.http = http
        self.cache = cache

    def resolve(self, name: str, rtype: str = "A") -> list[str]:
        key = f"{rtype}:{name.lower()}"
        cached = self.cache.get("dns", key)
        if cached is not None:
            return cached
        data = self.http.get_json(self.ENDPOINT, params={"name": name, "type": rtype}) or {}
        want = _TYPES.get(rtype)
        answers = [a.get("data", "").strip('"') for a in data.get("Answer", []) if a.get("type") == want]
        self.cache.put("dns", key, answers, self.TTL)
        return answers

    def txt(self, name: str) -> list[str]:
        return [t.replace('" "', "") for t in self.resolve(name, "TXT")]
