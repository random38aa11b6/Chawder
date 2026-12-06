"""The result object every scanner returns."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .finding import Finding
from .verdict import Severity, Verdict

_LOWERCASE_PIVOTS = {"host", "domain", "sender", "hash"}


@dataclass
class ScanResult:
    kind: str
    target: str
    verdict: Verdict
    findings: list[Finding] = field(default_factory=list)
    pivots: dict[str, list[str]] = field(default_factory=dict)
    checks_run: list[str] = field(default_factory=list)
    checks_failed: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    public_id: str | None = None

    def add_pivot(self, kind: str, value: str) -> None:
        """Record an indicator that can link this scan to others (deduplicated)."""
        if not value:
            return
        value = value.lower() if kind in _LOWERCASE_PIVOTS else value
        bucket = self.pivots.setdefault(kind, [])
        if value not in bucket:
            bucket.append(value)

    def has_severity(self, severity: Severity) -> bool:
        return any(f.severity.rank >= severity.rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        ordered = sorted(self.findings, key=lambda f: -f.severity.rank)
        return {
            "kind": self.kind,
            "target": self.target,
            "verdict": self.verdict.value,
            "findings": [f.to_dict() for f in ordered],
            "pivots": {k: list(v) for k, v in self.pivots.items()},
            "checks_run": list(self.checks_run),
            "checks_failed": list(self.checks_failed),
            "details": self.details,
            "public_id": self.public_id,
        }
