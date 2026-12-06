"""FileScanner: antivirus check through an AntivirusEngine (VirusTotal) plus static file checks.

Archives are inspected through their directory only; members are never extracted.
"""
from __future__ import annotations

import hashlib
import io
import re
import zipfile
from abc import ABC, abstractmethod
from collections.abc import Mapping
from typing import Any

from ..core import Finding, InputError, ProviderUnavailable, ScanResult, Scanner, Severity, Verdict
from ..providers.virustotal import VirusTotalClient, VtReport

EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
EXECUTABLE_EXT = {"exe", "scr", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "jar", "msi", "lnk", "hta", "iso",
                  "com", "pif", "dll", "cpl", "wsf", "reg", "apk", "img"}
DOCUMENT_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "mp4",
                "mp3", "zip", "rar", "csv", "rtf", "odt"}
MAGIC = ((b"MZ", "exe"), (b"\x7fELF", "elf"), (b"%PDF", "pdf"), (b"PK\x03\x04", "zip"), (b"\x89PNG", "png"),
         (b"\xff\xd8\xff", "jpg"), (b"GIF8", "gif"), (b"\xd0\xcf\x11\xe0", "ole"), (b"Rar!", "rar"),
         (b"7z\xbc\xaf", "7z"))
EXT_FAMILY = {**{e: "exe" for e in ("exe", "dll", "scr", "com", "sys", "cpl")}, "pdf": "pdf",
              **{e: "zip" for e in ("zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "jar", "apk", "odt")},
              "png": "png", "jpg": "jpg", "jpeg": "jpg", "gif": "gif",
              **{e: "ole" for e in ("doc", "xls", "ppt", "msi")}, "rar": "rar", "7z": "7z"}
ZIP_MAX_ENTRIES = 1000
ZIP_MAX_TOTAL = 200 * 1024 * 1024
ZIP_MAX_RATIO = 100
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class AntivirusEngine(ABC):
    name: str = ""

    @abstractmethod
    def lookup(self, sha256: str) -> VtReport | None: ...

    @abstractmethod
    def submit(self, name: str, data: bytes) -> str: ...

    @abstractmethod
    def poll(self, analysis_id: str) -> tuple[str, VtReport | None]: ...


class VirusTotalEngine(AntivirusEngine):
    name = "virustotal"

    def __init__(self, client: VirusTotalClient) -> None:
        self.client = client

    def lookup(self, sha256: str) -> VtReport | None:
        return self.client.file_report(sha256)

    def submit(self, name: str, data: bytes) -> str:
        return self.client.upload_file(name, data)

    def poll(self, analysis_id: str) -> tuple[str, VtReport | None]:
        return self.client.analysis(analysis_id)


def magic_type(data: bytes) -> str | None:
    return next((kind for sig, kind in MAGIC if data.startswith(sig)), None)


class FileScanner(Scanner):
    kind = "file"

    def __init__(self, engine: AntivirusEngine, known_good, max_full_bytes: int = 4_000_000) -> None:
        self.engine = engine
        self.known_good = known_good
        self.max_full_bytes = max_full_bytes

    # -- public API -----------------------------------------------------------
    def scan(self, request: Mapping[str, Any]) -> ScanResult:
        name = str(request.get("name") or "file")[:255]
        if request.get("data") is not None:
            data = bytes(request["data"])
            if len(data) > self.max_full_bytes:
                raise InputError("err_too_large")
            return self._scan(name, data, len(data), hashlib.sha256(data).hexdigest(), full=True)
        sha256 = str(request.get("sha256") or "").lower()
        if not _HEX64.match(sha256):
            raise InputError("err_bad_hash")
        header = bytes(request.get("header") or b"")[:4096]
        return self._scan(name, header, int(request.get("size") or 0), sha256, full=False)

    def submit(self, name: str, data: bytes) -> dict[str, str]:
        if len(data) > self.max_full_bytes:
            raise InputError("err_too_large")
        return {"analysis_id": self.engine.submit(name[:255], data)}

    def poll(self, analysis_id: str) -> ScanResult:
        status, report = self.engine.poll(analysis_id)
        result = ScanResult(self.kind, analysis_id, Verdict.INCOMPLETE, checks_run=[self.engine.name])
        if status != "completed" or report is None:
            result.findings.append(Finding.of("analysis_running", Severity.INFO))
            result.details["analysis_id"] = analysis_id
            return result
        result.details["vt"] = report.to_dict()
        result.verdict = self._av_verdict(result, report) or Verdict.NO_THREATS_DETECTED
        return result

    # -- the pipeline -----------------------------------------------------------
    def _scan(self, name: str, data: bytes, size: int, sha256: str, *, full: bool) -> ScanResult:
        result = ScanResult(self.kind, name, Verdict.NO_THREATS_DETECTED)
        result.add_pivot("hash", sha256)
        detected = magic_type(data)
        result.details.update(sha256=sha256, size=size, name=name, type_guess=detected, zip=None, vt=None,
                              full_scan=full, can_submit=False)
        if full:
            result.details["md5"] = hashlib.md5(data).hexdigest()
        eicar = EICAR.encode() in data
        if eicar:
            result.findings.append(Finding.of("eicar_test", Severity.CRITICAL))
        self._name_checks(result, name, detected)
        if detected == "zip" and full:
            self._zip_checks(result, data)
        if detected == "ole" and (b"VBA" in data or b"_VBA_PROJECT" in data or b"Macros" in data):
            result.findings.append(Finding.of("office_macro", Severity.HIGH))

        report, av_failed = None, False
        result.checks_run.append(self.engine.name)
        try:
            report = self.engine.lookup(sha256)
        except ProviderUnavailable:
            av_failed = True
            result.checks_failed.append(self.engine.name)
        known = None
        result.checks_run.append("known_good")
        try:
            known = self.known_good.known(sha256)
        except ProviderUnavailable:
            result.checks_failed.append("known_good")

        if report:
            result.details["vt"] = report.to_dict()
        av_verdict = self._av_verdict(result, report) if report else None
        if eicar:
            result.verdict = Verdict.KNOWN_MALWARE
        elif av_verdict:
            result.verdict = av_verdict
        elif result.has_severity(Severity.HIGH):
            result.verdict = Verdict.SUSPICIOUS
        elif known and not (report and report.malicious):
            result.findings.append(Finding.of("known_good", Severity.INFO, name=known.get("FileName")))
            result.verdict = Verdict.NO_THREATS_DETECTED
        elif report:
            result.verdict = Verdict.NO_THREATS_DETECTED
        elif av_failed:
            result.verdict = Verdict.INCOMPLETE
        elif full:
            result.findings.append(Finding.of("vt_unknown", Severity.INFO))
            result.details["can_submit"] = True
            result.verdict = Verdict.INCOMPLETE
        else:
            result.findings.append(Finding.of("too_large_for_full_scan", Severity.INFO, size=size))
            result.verdict = Verdict.INCOMPLETE
        return result

    @staticmethod
    def _av_verdict(result: ScanResult, report: VtReport) -> Verdict | None:
        if report.malicious >= 3:
            result.findings.append(Finding.of("vt_detections", Severity.CRITICAL, engines=report.malicious,
                                              names=report.names[:5]))
            return Verdict.KNOWN_MALWARE
        if report.malicious >= 1 or report.suspicious >= 2:
            result.findings.append(Finding.of("vt_detections", Severity.HIGH,
                                              engines=report.malicious + report.suspicious, names=report.names[:5]))
            return Verdict.SUSPICIOUS
        if report.malicious == 0:
            result.findings.append(Finding.of("vt_clean", Severity.INFO,
                                              engines=report.harmless + report.undetected))
        return None

    @staticmethod
    def _name_checks(result: ScanResult, name: str, detected: str | None) -> None:
        add = result.findings.append
        if "\u202e" in name or "\u202d" in name:
            add(Finding.of("rtl_override_name", Severity.HIGH))
        clean = name.replace("\u202e", "").replace("\u202d", "")
        parts = clean.lower().rsplit(".", 2)
        ext = parts[-1] if len(parts) > 1 else ""
        if len(parts) == 3 and ext in EXECUTABLE_EXT and parts[1] in DOCUMENT_EXT:
            add(Finding.of("double_extension", Severity.HIGH, shown=f".{parts[1]}", real=f".{ext}"))
        family = EXT_FAMILY.get(ext)
        if detected and family and family != detected:
            severity = Severity.HIGH if detected in ("exe", "elf") or ext in EXECUTABLE_EXT else Severity.MEDIUM
            add(Finding.of("magic_mismatch", severity, extension=ext, content=detected))
        if ext in EXECUTABLE_EXT or detected in ("exe", "elf"):
            add(Finding.of("executable_type", Severity.MEDIUM, extension=ext, content=detected))

    @staticmethod
    def _zip_checks(result: ScanResult, data: bytes) -> None:
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
            members = archive.infolist()
        except (zipfile.BadZipFile, OSError):
            return
        total = sum(m.file_size for m in members)
        packed = sum(m.compress_size for m in members) or 1
        ratio = round(total / packed, 1)
        nested = [m.filename for m in members if m.filename.lower().endswith((".zip", ".rar", ".7z"))]
        result.details["zip"] = {"entries": len(members), "uncompressed": total, "ratio": ratio,
                                 "nested_archives": len(nested)}
        add = result.findings.append
        if len(members) > ZIP_MAX_ENTRIES or total > ZIP_MAX_TOTAL or (ratio > ZIP_MAX_RATIO and total > 1_000_000):
            add(Finding.of("zip_bomb", Severity.HIGH, entries=len(members), uncompressed=total, ratio=ratio))
        if any(m.flag_bits & 0x1 for m in members):
            add(Finding.of("zip_encrypted", Severity.MEDIUM))
        risky = [m.filename for m in members if m.filename.lower().rsplit(".", 1)[-1] in EXECUTABLE_EXT]
        if risky:
            add(Finding.of("zip_risky_member", Severity.HIGH, members=risky[:10]))
        if any(m.filename.lower().endswith("vbaproject.bin") for m in members):
            add(Finding.of("office_macro", Severity.HIGH))
