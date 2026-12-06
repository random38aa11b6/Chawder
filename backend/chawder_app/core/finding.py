"""A single piece of evidence produced by a scanner."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .verdict import Severity


@dataclass(frozen=True)
class Finding:
    code: str
    severity: Severity
    message_key: str
    evidence: dict[str, Any] = field(default_factory=dict)
    source: str = "chawder"

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "severity": self.severity.value, "message_key": self.message_key,
                "evidence": dict(self.evidence), "source": self.source}

    @classmethod
    def of(cls, code: str, severity: Severity, source: str = "chawder", **evidence: Any) -> "Finding":
        """Shorthand: the message key is always ``f_<code>``."""
        return cls(code, severity, f"f_{code}", evidence, source)
