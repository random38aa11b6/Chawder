"""Looks scanners up by kind so callers never depend on a concrete class."""
from __future__ import annotations

from ..core.scanner import Scanner


class ScannerRegistry:
    def __init__(self) -> None:
        self._scanners: dict[str, Scanner] = {}

    def register(self, scanner: Scanner) -> None:
        self._scanners[scanner.kind] = scanner

    def get(self, kind: str) -> Scanner:
        return self._scanners[kind]

    def kinds(self) -> list[str]:
        return list(self._scanners)
