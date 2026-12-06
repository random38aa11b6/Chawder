"""VirusTotal API v3 client (URL and file reports, uploads, analyses)."""
from __future__ import annotations

import base64
from dataclasses import asdict, dataclass, field
from typing import Any

from ..core.errors import ProviderUnavailable
from ..storage.repositories import CacheRepository

API = "https://www.virustotal.com/api/v3"
GUI = "https://www.virustotal.com/gui"


@dataclass
class VtReport:
    malicious: int
    suspicious: int
    harmless: int
    undetected: int
    names: list[str] = field(default_factory=list)
    permalink: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _report(data: dict[str, Any] | None, gui_kind: str, ident: str) -> VtReport | None:
    if not data or "data" not in data:
        return None
    attrs = data["data"].get("attributes", {})
    stats = attrs.get("last_analysis_stats") or attrs.get("stats") or {}
    results = attrs.get("last_analysis_results") or attrs.get("results") or {}
    names = sorted({r.get("result") for r in results.values()
                    if r.get("category") in ("malicious", "suspicious") and r.get("result")})
    return VtReport(int(stats.get("malicious", 0)), int(stats.get("suspicious", 0)), int(stats.get("harmless", 0)),
                    int(stats.get("undetected", 0)), names, f"{GUI}/{gui_kind}/{ident}")


class VirusTotalClient:
    TTL = 86_400

    def __init__(self, http, key: str, cache: CacheRepository) -> None:
        self.http = http
        self._key = key  # kept private: never logged or returned
        self.cache = cache

    @property
    def has_key(self) -> bool:
        return bool(self._key)

    def _headers(self) -> dict[str, str]:
        if not self._key:
            raise ProviderUnavailable("virustotal", "no key")
        return {"x-apikey": self._key}

    def _cached(self, key: str, fetch) -> VtReport | None:
        hit = self.cache.get("virustotal", key)
        if hit is not None:
            return VtReport(**hit) if hit else None
        report = fetch()
        self.cache.put("virustotal", key, report.to_dict() if report else {}, self.TTL)
        return report

    @staticmethod
    def url_id(url: str) -> str:
        return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

    def url_report(self, url: str) -> VtReport | None:
        headers = self._headers()
        ident = self.url_id(url)
        return self._cached(f"url:{ident}", lambda: _report(
            self.http.get_json(f"{API}/urls/{ident}", headers=headers), "url", ident))

    def file_report(self, sha256: str) -> VtReport | None:
        headers = self._headers()
        sha256 = sha256.lower()
        return self._cached(f"file:{sha256}", lambda: _report(
            self.http.get_json(f"{API}/files/{sha256}", headers=headers), "file", sha256))

    def upload_file(self, name: str, data: bytes) -> str:
        headers = self._headers()
        reply = self.http.post_json(f"{API}/files", headers=headers, files={"file": (name, data)}) or {}
        analysis_id = (reply.get("data") or {}).get("id")
        if not analysis_id:
            raise ProviderUnavailable("virustotal", "upload rejected")
        return analysis_id

    def analysis(self, analysis_id: str) -> tuple[str, VtReport | None]:
        headers = self._headers()
        reply = self.http.get_json(f"{API}/analyses/{analysis_id}", headers=headers) or {}
        attrs = (reply.get("data") or {}).get("attributes", {})
        status = attrs.get("status", "queued")
        if status != "completed":
            return "queued", None
        sha256 = ((reply.get("meta") or {}).get("file_info") or {}).get("sha256", analysis_id)
        return "completed", _report(reply, "file", sha256)
