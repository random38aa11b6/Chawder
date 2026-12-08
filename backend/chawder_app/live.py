"""The home page's live attack globe: where today's phishing sites are hosted."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlsplit

from .core import ProviderUnavailable
from .storage.repositories import CacheRepository


class LiveThreatMap:
    TTL = 600
    MAX_HOSTS = 300

    def __init__(self, feed, dns, geo, cache: CacheRepository, tally=None) -> None:
        self.feed = feed      # OpenPhish: the newest phishing links, drawn as arcs
        self.dns = dns
        self.geo = geo
        self.cache = cache
        self.tally = tally    # Phishing Army: how many phishing domains are known right now

    def _resolve(self, host: str) -> tuple[str, str] | None:
        try:
            ips = self.dns.resolve(host, "A")
        except ProviderUnavailable:
            return None
        return (host, ips[0]) if ips else None

    def _count(self, fallback: int) -> tuple[int, str]:
        if self.tally is not None:
            try:
                return self.tally.count(), "Phishing Army"
            except ProviderUnavailable:
                pass
        return fallback, "OpenPhish"

    def snapshot(self) -> dict[str, Any]:
        cached = self.cache.get("live", "threats")
        if cached is not None:
            return cached
        try:
            urls, count = self.feed.recent(200), self.feed.count()
        except ProviderUnavailable:
            return {"count_today": 0, "source": "OpenPhish", "arcs": []}
        hosts: list[str] = []
        for url in urls:
            host = (urlsplit(url).hostname or "").lower()
            if host and host not in hosts:
                hosts.append(host)
            if len(hosts) >= self.MAX_HOSTS:
                break
        with ThreadPoolExecutor(max_workers=24) as pool:
            resolved = [r for r in pool.map(self._resolve, hosts) if r]
        try:
            if hasattr(self.geo, "lookup_many"):
                places = self.geo.lookup_many([ip for _, ip in resolved])
            else:
                places = {ip: self.geo.lookup(ip) for _, ip in resolved}
        except ProviderUnavailable:
            places = {}
        arcs = []
        for host, ip in resolved:
            info = places.get(ip)
            if info and info.lat is not None and info.lon is not None:
                arcs.append({"host": host, "lat": info.lat, "lon": info.lon, "country": info.country})
        total, source = self._count(count)
        data = {"count_today": total, "count_source": source, "source": "OpenPhish", "arcs": arcs}
        self.cache.put("live", "threats", data, self.TTL)
        return data
