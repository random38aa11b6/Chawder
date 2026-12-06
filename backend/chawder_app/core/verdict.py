"""Verdicts and severities shared by every scanner."""
from __future__ import annotations

from enum import Enum


class Verdict(str, Enum):
    """The final answer a scan gives. Ordered by how serious it is (``rank``)."""

    KNOWN_MALWARE = "known_malware"
    KNOWN_PHISHING = "known_phishing"
    SUSPICIOUS = "suspicious"
    INCOMPLETE = "incomplete"
    NO_THREATS_DETECTED = "no_threats_detected"

    @property
    def rank(self) -> int:
        return _RANKS[self]

    @property
    def is_threat(self) -> bool:
        return self in (Verdict.KNOWN_MALWARE, Verdict.KNOWN_PHISHING)

    @staticmethod
    def worst(*verdicts: "Verdict") -> "Verdict":
        """Combine several verdicts by keeping the most serious one."""
        return max(verdicts, key=lambda v: v.rank)


_RANKS = {
    Verdict.KNOWN_MALWARE: 5,
    Verdict.KNOWN_PHISHING: 4,
    Verdict.SUSPICIOUS: 3,
    Verdict.INCOMPLETE: 2,
    Verdict.NO_THREATS_DETECTED: 1,
}


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)
