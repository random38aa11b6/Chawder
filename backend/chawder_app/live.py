"""The home page's live attack globe: where today's phishing sites are hosted."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlsplit

from .core import ProviderUnavailable
from .storage.repositories import CacheRepository


class LiveThreatMap:
    TTL = 600
    MAX_HOSTS = 40

    def __init__(self, feed, dns, geo, cache: CacheRepository) -> None:
        self.feed = feed
        self.dns = dns
        self.geo = geo
        self.cache = cache

    def _locate(self, host: str) -> dict[str, Any] | None:
        try:
            ips = self.dns.resolve(host, "A")
            info = self.geo.lookup(ips[0]) if ips else None
        except (ProviderUnavailable, IndexError):
            return None
        if not info or info.lat is None or info.lon is None:
            return None
        return {"host": host, "lat": info.lat, "lon": info.lon, "country": info.country}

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
        with ThreadPoolExecutor(max_workers=8) as pool:
            arcs = [a for a in pool.map(self._locate, hosts) if a]
        data = {"count_today": count, "source": "OpenPhish", "arcs": arcs}
        self.cache.put("live", "threats", data, self.TTL)
        return data
