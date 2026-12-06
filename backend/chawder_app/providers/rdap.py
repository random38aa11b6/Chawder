"""RDAP: who registered a domain and when, and who owns an IP network."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from ..storage.repositories import CacheRepository


@dataclass(frozen=True)
class DomainInfo:
    created: datetime | None
    registrar: str | None


@dataclass(frozen=True)
class NetworkInfo:
    asn: str | None
    name: str | None
    country: str | None


def _date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


class RdapClient:
    BASE = "https://rdap.org"
    TTL = 86_400

    def __init__(self, http, cache: CacheRepository) -> None:
        self.http = http
        self.cache = cache

    def _get(self, path: str) -> dict | None:
        cached = self.cache.get("rdap", path)
        if cached is not None:
            return cached or None
        data = self.http.get_json(f"{self.BASE}/{path}")
        self.cache.put("rdap", path, data or {}, self.TTL)
        return data

    def domain(self, domain: str) -> DomainInfo | None:
        data = self._get(f"domain/{domain.lower()}")
        if not data:
            return None
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
        registrar = None
        for entity in data.get("entities", []):
            if "registrar" in entity.get("roles", []):
                vcard = (entity.get("vcardArray") or [None, []])[1]
                fn = next((v for v in vcard if v and v[0] == "fn"), None)
                registrar = fn[3] if fn else ((entity.get("publicIds") or [{}])[0].get("identifier"))
                break
        return DomainInfo(_date(events.get("registration")), registrar)

    def ip(self, ip: str) -> NetworkInfo | None:
        data = self._get(f"ip/{ip}")
        if not data:
            return None
        asn = None
        for key in ("arin_originas0_originautnums", "originautnums"):
            if data.get(key):
                asn = f"AS{data[key][0]}"
        return NetworkInfo(asn, data.get("name"), data.get("country"))
