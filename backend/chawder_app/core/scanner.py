"""The abstract base class every scanner inherits from."""
from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from typing import Any, ClassVar

from .scan_result import ScanResult


class Scanner(ABC):
    """A scanner turns one input into a :class:`ScanResult`.

    Subclasses set ``kind`` and implement :meth:`scan`. The web layer calls ``scan`` without
    knowing which subclass it holds (polymorphism through :class:`ScannerRegistry`).
    """

    kind: ClassVar[str] = ""

    @abstractmethod
    def scan(self, request: Mapping[str, Any]) -> ScanResult:
        """Inspect the input and return a verdict with its evidence."""
