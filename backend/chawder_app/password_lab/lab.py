"""PasswordLab runs one password through every algorithm. Nothing is stored or logged."""
from __future__ import annotations

import base64
import binascii
from typing import Any

from cryptography.exceptions import InvalidTag

from ..core import InputError
from .algorithms import DEFAULT_ALGORITHMS, PasswordAlgorithm, _Aead
from .attack import ATTACKERS, DictionaryAttack
from .crack_time import charset_size, guesses_log10

MAX_LENGTH = 128


class PasswordLab:
    def __init__(self, algorithms: list[PasswordAlgorithm] | None = None) -> None:
        self.algorithms = algorithms if algorithms is not None else [cls() for cls in DEFAULT_ALGORITHMS]

    def run(self, password: str) -> dict[str, Any]:
        if not isinstance(password, str) or not 1 <= len(password) <= MAX_LENGTH:
            raise InputError("err_password_length")
        attack = DictionaryAttack().run(password)
        needed = guesses_log10(attack, password)
        return {"length": len(password), "charset": charset_size(password), "attack": attack,
                "guesses_log10": needed, "attackers": [dict(a) for a in ATTACKERS],
                "results": [algorithm.process(password, needed) for algorithm in self.algorithms]}

    def decrypt(self, algorithm: str, key_b64: str, nonce_b64: str, ciphertext_b64: str) -> str:
        cipher = next((a for a in self.algorithms if a.name == algorithm and isinstance(a, _Aead)), None)
        if cipher is None:
            raise InputError("err_decrypt")
        try:
            raw = [base64.b64decode(v, validate=True) for v in (key_b64, nonce_b64, ciphertext_b64)]
            return cipher.decrypt(*raw)
        except (InvalidTag, ValueError, binascii.Error, UnicodeDecodeError) as exc:
            raise InputError("err_decrypt") from exc
