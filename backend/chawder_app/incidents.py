"""Incident cases: scans that share evidence (a host, a domain, an IP, a file hash) are grouped together.

A port of correlate() and severity() from the original Chawder app.
"""
from __future__ import annotations

from typing import Any

from .core import InputError, ScanResult, Verdict
from .scanners.registry import ScannerRegistry
from .storage.repositories import IncidentStateRepository, ScanRepository

PIVOT_KINDS = ("url", "host", "domain", "ip", "hash")
LEVELS = ["none", "low", "medium", "high"]
REPLAYABLE = {"url", "qr", "ip", "file"}


class IncidentService:
    def __init__(self, scans: ScanRepository, states: IncidentStateRepository, registry: ScannerRegistry) -> None:
        self.scans = scans
        self.states = states
        self.registry = registry

    # -- correlation ------------------------------------------------------------
    @staticmethod
    def _groups(rows: list[dict[str, Any]]) -> dict[tuple[str, str], list[int]]:
        groups: dict[tuple[str, str], list[int]] = {}
        for row in rows:
            for kind, values in (row.get("pivots") or {}).items():
                if kind not in PIVOT_KINDS:
                    continue
                for value in values:
                    ids = groups.setdefault((kind, value), [])
                    if row["id"] not in ids:
                        ids.append(row["id"])
        return {key: ids for key, ids in groups.items() if len(ids) > 1}

    @staticmethod
    def _severity(members: list[dict[str, Any]], status: str) -> str:
        if status == "dismissed":
            return "none"
        verdicts = [Verdict(m["verdict"]) for m in members]
        score = 2 if any(v.is_threat for v in verdicts) else 1 if Verdict.SUSPICIOUS in verdicts else 0
        kinds = {m["kind"] for m in members}
        score += (len(kinds) >= 2) + (len(kinds) >= 3) + (status == "confirmed")
        return LEVELS[min(score, 2) + 1]  # low, medium or high

    def cases(self) -> list[dict[str, Any]]:
        rows = self.scans.list(limit=1000)
        by_id = {row["id"]: row for row in rows}
        shared = self._groups(rows)
        host_sets = [set(ids) for (kind, _), ids in shared.items() if kind == "host"]
        states = self.states.states()
        out = []
        for (kind, value), ids in shared.items():
            if kind == "domain" and set(ids) in host_sets:
                continue  # a shared hostname already explains this shared domain
            if kind == "url" and any(set(ids) <= hs for hs in host_sets):
                continue  # the same URL is already covered by its host
            key = f"{kind}:{value}"
            state = states.get(key) or {}
            status = state.get("status", "suggested")
            members = [by_id[i] for i in ids]
            out.append({"key": key, "kind": kind, "value": value, "scan_ids": ids,
                        "kinds": sorted({m["kind"] for m in members}),
                        "worst_verdict": Verdict.worst(*(Verdict(m["verdict"]) for m in members)).value,
                        "severity": self._severity(members, status), "status": status,
                        "note": state.get("note", ""),
                        "last_seen": max(m["created_at"] for m in members)})
        out.sort(key=lambda c: (LEVELS.index(c["severity"]), c["last_seen"]), reverse=True)
        return out

    def set_status(self, kind: str, value: str, status: str, note: str = "") -> None:
        if kind not in PIVOT_KINDS:
            raise ValueError(kind)
        self.states.set(kind, value, status, note)  # type: ignore[arg-type]

    # -- replay -----------------------------------------------------------------
    def replay(self, scan_id: int) -> ScanResult:
        stored = self.scans.get(scan_id)
        if stored is None:
            raise InputError("err_not_found")
        kind = stored.get("kind")
        if kind not in REPLAYABLE:
            raise InputError("err_cannot_replay")
        target = stored.get("target") or ""
        if kind == "url":
            request: dict[str, Any] = {"url": target}
        elif kind == "qr":
            if (stored.get("details") or {}).get("payload_type") != "url":
                raise InputError("err_cannot_replay")  # Wi-Fi, phone and OTP codes are not re-checkable
            request = {"payload": target}
        elif kind == "ip":
            request = {"query": target}
        else:
            details = stored.get("details") or {}
            sha256 = details.get("sha256") or ((stored.get("pivots") or {}).get("hash") or [""])[0]
            request = {"name": target, "sha256": sha256, "size": details.get("size") or 0, "header": b""}
        result = self.registry.get(kind).scan(request)
        self.scans.save(result)
        return result
