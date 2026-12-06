"""Argon2id password hashing (the current OWASP recommendation)."""
from __future__ import annotations

from argon2 import PasswordHasher as _Argon2
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError


class PasswordHasher:
    def __init__(self) -> None:
        self._argon2 = _Argon2()

    def hash(self, password: str) -> str:
        return self._argon2.hash(password)

    def verify(self, hash_: str, password: str) -> bool:
        try:
            return self._argon2.verify(hash_, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    def needs_rehash(self, hash_: str) -> bool:
        return self._argon2.check_needs_rehash(hash_)
