"""Strips personal data and secrets before anything is sent to Gemini."""
from __future__ import annotations

import re
from typing import Any

_URL_QUERY = re.compile(r"(https?://[^\s?#<>\"']+)[?#][^\s<>\"']*")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_IPV4 = re.compile(r"\b((?:\d{1,3}\.){3})\d{1,3}\b")
_PHONE = re.compile(r"(?<![\w.])\+?\d[\d \-().]{5,}\d(?![\w.])")
_TOKEN = re.compile(r"(?<![\w-])[A-Za-z0-9_+=]{24,}(?![\w-])")

SAFE_DETAIL_KEYS = {"registrable_domain", "rank", "domain_created", "registrar", "resolves", "payload_type",
                    "magic_type", "declared_type", "size", "country", "city", "isp", "asn", "org", "ports",
                    "format", "width", "height", "shortener", "homoglyph_positions"}
SAFE_RESULT_KEYS = {"name", "algorithm", "family", "salted", "reversible", "crack_seconds"}


class Redactor:
    def redact_text(self, text: str) -> str:
        text = _URL_QUERY.sub(r"\1?[redacted]", str(text))
        text = _EMAIL.sub("[email]", text)
        text = _IPV4.sub(r"\1x", text)
        text = _PHONE.sub(lambda m: "[phone]" if sum(c.isdigit() for c in m.group()) >= 7 else m.group(), text)
        return _TOKEN.sub("[token]", text)

    def _value(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.redact_text(value)[:300]
        if isinstance(value, (int, float, bool)) or value is None:
            return value
        if isinstance(value, list):
            return [self._value(v) for v in value[:20]]
        return None  # nested objects are not forwarded unless allow-listed

    def _target(self, scan: dict[str, Any]) -> str:
        target = str(scan.get("target") or "")
        if scan.get("kind") in ("file", "hidden"):  # a file name can carry a person's name: keep only the type
            stem, dot, ext = target.rpartition(".")
            return "*." + ext.lower()[:10] if dot and stem else "*"
        return self.redact_text(target)[:300]

    def redact_scan(self, scan: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {"kind": scan.get("kind"), "verdict": scan.get("verdict"),
                               "target": self._target(scan)}
        out["findings"] = [{"code": f.get("code"), "severity": f.get("severity"), "message_key": f.get("message_key")}
                           for f in (scan.get("findings") or [])[:20]]
        details = scan.get("details") or {}
        for key in SAFE_DETAIL_KEYS & details.keys():
            out[key] = self._value(details[key])
        site = details.get("site_security")
        if isinstance(site, dict):
            out["site_security"] = {"grade": site.get("grade"),
                                    "failed": [c.get("id") for c in site.get("checks", []) if not c.get("passed")]}
        dest = details.get("destination")
        if isinstance(dest, dict):
            out["destination"] = self.redact_scan(dest)
        results = details.get("results")
        if isinstance(results, list):
            out["results"] = [{k: r[k] for k in SAFE_RESULT_KEYS & r.keys()} for r in results if isinstance(r, dict)]
        return out
