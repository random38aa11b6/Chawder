"""CIRCL hashlookup: recognises known-good software (NSRL) by hash."""
from __future__ import annotations


class CirclHashLookup:
    BASE = "https://hashlookup.circl.lu/lookup/sha256"

    def __init__(self, http) -> None:
        self.http = http

    def known(self, sha256: str) -> dict | None:
        data = self.http.get_json(f"{self.BASE}/{sha256.lower()}", headers={"accept": "application/json"})
        return data if data and "message" not in data else None
