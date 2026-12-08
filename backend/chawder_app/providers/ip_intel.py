"""IP intelligence: location and network, exposed services, and blocklist membership."""
from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass
from typing import Any

from ..storage.repositories import CacheRepository
from .reputation import _LineFile


@dataclass(frozen=True)
class GeoInfo:
    country: str | None
    city: str | None
    isp: str | None
    asn: str | None
    proxy: bool = False
    hosting: bool = False
    lat: float | None = None
    lon: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class IpGeo:
    """ip-api.com free endpoint (no key; HTTP only on the free tier)."""

    ENDPOINT = "http://ip-api.com/json/{ip}?fields=status,country,city,isp,as,proxy,hosting,lat,lon"
    TTL = 86_400

    def __init__(self, http, cache: CacheRepository) -> None:
        self.http = http
        self.cache = cache

    BATCH = "http://ip-api.com/batch?fields=status,query,country,city,isp,as,proxy,hosting,lat,lon"

    def lookup(self, ip: str) -> GeoInfo | None:
        cached = self.cache.get("ipgeo", ip)
        if cached is None:
            cached = self.http.get_json(self.ENDPOINT.format(ip=ip)) or {}
            self.cache.put("ipgeo", ip, cached, self.TTL)
        return self._info(cached)

    def lookup_many(self, ips: list[str]) -> dict[str, GeoInfo]:
        """Locate many addresses with one request per hundred (the free batch endpoint), using the cache first."""
        rows = {ip: self.cache.get("ipgeo", ip) for ip in dict.fromkeys(ips)}
        missing = [ip for ip, row in rows.items() if row is None]
        for i in range(0, len(missing), 100):
            for row in self.http.post_json(self.BATCH, json=[{"query": ip} for ip in missing[i:i + 100]]) or []:
                ip = row.get("query")
                if ip in rows:
                    rows[ip] = row
                    self.cache.put("ipgeo", ip, row, self.TTL)
        found = {ip: self._info(row) for ip, row in rows.items() if row}
        return {ip: info for ip, info in found.items() if info}

    @staticmethod
    def _info(cached: dict) -> GeoInfo | None:
        if cached.get("status") != "success":
            return None
        asn = (cached.get("as") or "").split(" ")[0] or None
        return GeoInfo(cached.get("country"), cached.get("city"), cached.get("isp"), asn,
                       bool(cached.get("proxy")), bool(cached.get("hosting")), cached.get("lat"), cached.get("lon"))


class InternetDb:
    """Shodan InternetDB: open ports, known CVEs and tags for an IP (free, no key)."""

    ENDPOINT = "https://internetdb.shodan.io/{ip}"
    TTL = 86_400

    def __init__(self, http, cache: CacheRepository) -> None:
        self.http = http
        self.cache = cache

    def lookup(self, ip: str) -> dict | None:
        cached = self.cache.get("internetdb", ip)
        if cached is None:
            cached = self.http.get_json(self.ENDPOINT.format(ip=ip)) or {}
            self.cache.put("internetdb", ip, cached, self.TTL)
        if not cached:
            return None
        return {k: cached.get(k, []) for k in ("ports", "vulns", "tags", "hostnames")}


class IpBlocklist:
    """FireHOL level1: networks that are attacking or hijacked right now."""

    def __init__(self, path: str) -> None:
        self._networks = []
        for line in _LineFile.lines(path):
            try:
                self._networks.append(ipaddress.ip_network(line, strict=False))
            except ValueError:
                continue

    def contains(self, ip: str) -> bool:
        address = ipaddress.ip_address(ip)
        return any(address in net for net in self._networks if net.version == address.version)
