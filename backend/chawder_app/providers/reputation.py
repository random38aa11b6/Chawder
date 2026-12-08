"""Reputation sources: each one answers "is this link known to be bad?" through the same interface."""
from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from ..core import ProviderUnavailable
from ..storage.repositories import CacheRepository

Category = Literal["phishing", "malware", "suspicious"]


@dataclass(frozen=True)
class ReputationHit:
    source: str
    category: Category
    detail: str = ""


class ReputationSource(ABC):
    name: str = ""

    @abstractmethod
    def check(self, url: str, host: str) -> ReputationHit | None:
        """Return a hit when the source lists this URL or host, None when it does not."""

    @property
    def enabled(self) -> bool:
        return True


class _LineFile:
    """Loads a newline-separated list once per process (class-level cache, shared by instances)."""

    _cache: dict[str, list[str]] = {}

    @classmethod
    def lines(cls, path: str) -> list[str]:
        if path not in cls._cache:
            p = Path(path)
            text = p.read_text(encoding="utf-8", errors="ignore") if p.exists() else ""
            cls._cache[path] = [ln.strip().lower() for ln in text.splitlines()
                                if ln.strip() and not ln.lstrip().startswith("#")]
        return cls._cache[path]


class TopSites:
    """Tranco top list. A popularity signal only: popular is not the same as safe."""

    def __init__(self, path: str) -> None:
        self._rank = {d: i + 1 for i, d in enumerate(_LineFile.lines(path))}

    def rank(self, registrable_domain: str) -> int | None:
        return self._rank.get(registrable_domain.lower())

    def top(self, n: int) -> list[str]:
        """The n most visited domains, most visited first."""
        return sorted(self._rank, key=self._rank.get)[:n]


class PhishingDomainList(ReputationSource):
    name = "phishing_database"

    def __init__(self, path: str) -> None:
        self._domains = frozenset(_LineFile.lines(path))

    def contains(self, domain: str) -> bool:
        return domain.lower() in self._domains

    def check(self, url: str, host: str) -> ReputationHit | None:
        labels = host.lower().split(".")
        for i in range(len(labels) - 1):
            candidate = ".".join(labels[i:])
            if candidate in self._domains:
                return ReputationHit(self.name, "phishing", candidate)
        return None


class OpenPhishFeed(ReputationSource):
    name = "openphish"
    FEED = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
    TTL = 600

    def __init__(self, http, cache: CacheRepository) -> None:
        self.http = http
        self.cache = cache

    def _urls(self) -> list[str]:
        cached = self.cache.get(self.name, "feed")
        if cached is not None:
            return cached
        text = self.http.get_text(self.FEED) or ""
        urls = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("http")]
        self.cache.put(self.name, "feed", urls, self.TTL)
        return urls

    def recent(self, limit: int = 60) -> list[str]:
        return self._urls()[:limit]

    def count(self) -> int:
        return len(self._urls())

    def check(self, url: str, host: str) -> ReputationHit | None:
        target = url.rstrip("/").lower()
        host = host.lower()
        for entry in self._urls():
            e = entry.rstrip("/").lower()
            if e == target or e.split("/")[2:3] == [host]:
                return ReputationHit(self.name, "phishing", entry)
        return None


class PhishingArmyCount:
    """How many phishing domains the Phishing Army community blocklist holds right now (free, no key).

    The list aggregates PhishTank, OpenPhish, CERT.PL, urlscan.io and others and is rebuilt every few hours,
    so the number moves. Only its header is read: the full list is about 3 MB."""

    name = "phishing_army"
    URL = "https://phishing.army/download/phishing_army_blocklist.txt"
    TTL = 3 * 3600

    def __init__(self, http, cache: CacheRepository) -> None:
        self.http = http
        self.cache = cache

    def count(self) -> int:
        cached = self.cache.get(self.name, "count")
        if cached is not None:
            return cached
        head = self.http.get_head_text(self.URL, max_bytes=2048) or ""
        match = re.search(r"^#\s*Entries:\s*(\d+)", head, re.M)
        if not match:
            raise ProviderUnavailable("phishing.army", "no entry count")
        n = int(match.group(1))
        self.cache.put(self.name, "count", n, self.TTL)
        return n


class SafeBrowsing(ReputationSource):
    name = "safe_browsing"
    ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

    def __init__(self, http, key: str) -> None:
        self.http = http
        self._key = key

    @property
    def enabled(self) -> bool:
        return bool(self._key)

    def check(self, url: str, host: str) -> ReputationHit | None:
        if not self._key:
            return None
        body = {"client": {"clientId": "chawder", "clientVersion": "3.0"},
                "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                                               "POTENTIALLY_HARMFUL_APPLICATION"],
                               "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                               "threatEntries": [{"url": url}]}}
        data = self.http.post_json(self.ENDPOINT, json=body, headers={"X-Goog-Api-Key": self._key}) or {}
        for match in data.get("matches", []):
            kind = match.get("threatType", "")
            category: Category = "phishing" if kind == "SOCIAL_ENGINEERING" else "malware"
            return ReputationHit(self.name, category, kind)
        return None


class VirusTotalUrlSource(ReputationSource):
    name = "virustotal"

    def __init__(self, vt) -> None:
        self.vt = vt

    @property
    def enabled(self) -> bool:
        return self.vt.has_key

    def check(self, url: str, host: str) -> ReputationHit | None:
        report = self.vt.url_report(url)
        if report is None:
            return None
        if report.malicious >= 2:
            labels = " ".join(report.names).lower()
            category: Category = "malware" if "malware" in labels and "phish" not in labels else "phishing"
            return ReputationHit(self.name, category, f"{report.malicious} engines")
        if report.malicious == 1 or report.suspicious >= 2:
            return ReputationHit(self.name, "suspicious", f"{report.malicious + report.suspicious} engines")
        return None
