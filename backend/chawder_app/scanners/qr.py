"""QrScanner: a safety scanner. It classifies the decoded payload and checks where it leads."""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from ..core import Finding, InputError, ScanResult, Scanner, Severity, Verdict
from ..core.text import normalize_url_input

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "t.ly", "ow.ly", "s.id"}
PREMIUM_PREFIXES = ("+1900", "1900", "0900", "+449", "09")
_URL_IN_TEXT = re.compile(r"https?://\S+", re.IGNORECASE)


def classify_payload(payload: str) -> str:
    p = payload.strip()
    low = p.lower()
    if low.startswith(("http://", "https://")):
        return "url"
    for prefix, kind in (("wifi:", "wifi"), ("otpauth://", "otpauth"), ("mailto:", "mailto"), ("tel:", "tel"),
                         ("smsto:", "sms"), ("sms:", "sms"), ("geo:", "geo")):
        if low.startswith(prefix):
            return kind
    return "text"


def _wifi_fields(payload: str) -> dict[str, str]:
    body = payload[5:]
    fields, key, buf, escape = {}, None, "", False
    for ch in body:
        if escape:
            buf += ch; escape = False
        elif ch == "\\":
            escape = True
        elif ch == ":" and key is None:
            key, buf = buf.upper(), ""
        elif ch == ";":
            if key:
                fields[key] = buf
            key, buf = None, ""
        else:
            buf += ch
    return fields


class QrScanner(Scanner):
    kind = "qr"

    def __init__(self, url_scanner) -> None:
        self.url_scanner = url_scanner  # composition: every link goes through the same UrlScanner

    def scan(self, request: Mapping[str, Any]) -> ScanResult:
        payload = str(request.get("payload") or "").strip()
        if not payload:
            raise InputError("err_no_qr")
        kind = classify_payload(payload)
        handler = getattr(self, f"_{kind}")
        result: ScanResult = handler(payload)
        result.kind = self.kind
        result.details["payload_type"] = kind
        box = request.get("box")
        if isinstance(box, list) and len(box) <= 8 and all(isinstance(v, (int, float)) for v in box):
            result.details["box"] = box
        return result

    # -- payload types --------------------------------------------------------
    def _url(self, payload: str) -> ScanResult:
        result = self.url_scanner.scan_url(payload)
        url = result.details.get("url", payload)
        result.details["destination"] = url
        host = url.split("/")[2].lower() if "//" in url else ""
        if host in SHORTENERS:
            result.findings.append(Finding.of("shortener", Severity.MEDIUM, host=host))
        return result

    def _text(self, payload: str) -> ScanResult:
        match = _URL_IN_TEXT.search(payload)
        if match:
            try:
                return self._url(normalize_url_input(match.group(0)))
            except InputError:
                pass
        return ScanResult(self.kind, payload[:200], Verdict.NO_THREATS_DETECTED,
                          findings=[Finding.of("plain_text", Severity.INFO)], details={"text": payload[:500]})

    def _wifi(self, payload: str) -> ScanResult:
        fields = _wifi_fields(payload)
        security = (fields.get("T") or "nopass").upper()
        ssid = fields.get("S", "")
        result = ScanResult(self.kind, f"Wi-Fi: {ssid}", Verdict.NO_THREATS_DETECTED,
                            details={"ssid": ssid, "security": security, "has_password": bool(fields.get("P")),
                                     "hidden": fields.get("H", "").lower() == "true"})
        if security in ("NOPASS", ""):
            result.findings.append(Finding.of("wifi_open", Severity.MEDIUM, ssid=ssid))
        elif security == "WEP":
            result.findings.append(Finding.of("wifi_weak", Severity.HIGH, ssid=ssid))
            result.verdict = Verdict.SUSPICIOUS
        else:
            result.findings.append(Finding.of("wifi_network", Severity.INFO, ssid=ssid, security=security))
        return result

    def _otpauth(self, payload: str) -> ScanResult:
        label = payload.split("?", 1)[0].split("/")[-1]
        return ScanResult(self.kind, "otpauth", Verdict.SUSPICIOUS,
                          findings=[Finding.of("otpauth_shared", Severity.HIGH, label=label[:80])],
                          details={"label": label[:80]})

    def _number(self, payload: str, kind: str) -> ScanResult:
        rest = payload.split(":", 1)[1]
        number = re.sub(r"[^\d+]", "", rest.split(":", 1)[0])
        result = ScanResult(self.kind, f"{kind}: {number}", Verdict.NO_THREATS_DETECTED,
                            details={"number": number})
        if number.startswith(PREMIUM_PREFIXES):
            result.findings.append(Finding.of("premium_number", Severity.MEDIUM, number=number))
        else:
            result.findings.append(Finding.of(f"{kind}_number", Severity.INFO, number=number))
        return result

    def _tel(self, payload: str) -> ScanResult:
        return self._number(payload, "tel")

    def _sms(self, payload: str) -> ScanResult:
        return self._number(payload, "sms")

    def _mailto(self, payload: str) -> ScanResult:
        address = payload[7:].split("?", 1)[0]
        return ScanResult(self.kind, f"mailto: {address}", Verdict.NO_THREATS_DETECTED,
                          findings=[Finding.of("email_address", Severity.INFO, address=address)],
                          details={"address": address})

    def _geo(self, payload: str) -> ScanResult:
        return ScanResult(self.kind, payload[:80], Verdict.NO_THREATS_DETECTED,
                          findings=[Finding.of("geo_location", Severity.INFO)], details={"geo": payload[4:80]})
