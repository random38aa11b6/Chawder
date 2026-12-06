"""One password, many algorithms. Each algorithm is a subclass of PasswordAlgorithm.

Guess rates are for one NVIDIA RTX 4090 running hashcat (public hashcat v6 benchmarks), scaled to the
work factors used here. They are order-of-magnitude figures for teaching, not exact predictions.
"""
from __future__ import annotations

import base64
import hashlib
import os
import time
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

import bcrypt as _bcrypt
from argon2 import PasswordHasher as _Argon2Hasher
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305 as _ChaCha

from .crack_time import estimate, seconds_for

b64 = lambda raw: base64.b64encode(raw).decode("ascii")


@dataclass
class AlgorithmOutput:
    name: str
    family: Literal["hash", "kdf", "cipher"]
    output: str
    millis: float
    reversible: bool
    salted: bool
    crack_seconds: float | None
    extra: dict[str, Any] = field(default_factory=dict)
    guesses_per_second: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PasswordAlgorithm(ABC):
    name: str = ""
    family: Literal["hash", "kdf", "cipher"] = "hash"
    reversible: bool = False
    salted: bool = False
    guesses_per_second: float | None = None

    def process(self, password: str, guesses_log10: float | None = None) -> AlgorithmOutput:
        """Template method: time the computation and attach the crack-time estimate.

        guesses_log10 is how many guesses the attacker needs (from the word-list attack); without it
        the estimate assumes blind brute force."""
        start = time.perf_counter()
        output, extra = self._compute(password)
        millis = round((time.perf_counter() - start) * 1000, 2)
        crack = None
        if self.guesses_per_second:
            crack = estimate(password, self.guesses_per_second) if guesses_log10 is None else seconds_for(guesses_log10, self.guesses_per_second)
        return AlgorithmOutput(self.name, self.family, output, millis, self.reversible, self.salted, crack, extra,
                               self.guesses_per_second)

    @abstractmethod
    def _compute(self, password: str) -> tuple[str, dict[str, Any]]: ...


class _Digest(PasswordAlgorithm):
    digest: str = ""

    def _compute(self, password):
        return hashlib.new(self.digest, password.encode("utf-8")).hexdigest(), {}


class Md5(_Digest):
    name, digest, guesses_per_second = "MD5", "md5", 164e9


class Sha1(_Digest):
    name, digest, guesses_per_second = "SHA-1", "sha1", 50e9


class Sha256(_Digest):
    name, digest, guesses_per_second = "SHA-256", "sha256", 22e9


class Pbkdf2(PasswordAlgorithm):
    name, family, salted = "PBKDF2", "kdf", True
    iterations = 600_000
    guesses_per_second = 8.8e6 * 999 / 600_000  # hashcat 10900 at 999 iterations, scaled

    def _compute(self, password):
        salt = os.urandom(16)
        key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, self.iterations)
        return f"pbkdf2_sha256${self.iterations}${b64(salt)}${b64(key)}", {"iterations": self.iterations}


class Bcrypt(PasswordAlgorithm):
    name, family, salted = "bcrypt", "kdf", True
    cost = 12
    guesses_per_second = 184e3 / 2 ** (12 - 5)  # hashcat 3200 at cost 5, scaled to cost 12

    def _compute(self, password):
        return _bcrypt.hashpw(password.encode("utf-8")[:72], _bcrypt.gensalt(self.cost)).decode(), {"cost": self.cost}


class Scrypt(PasswordAlgorithm):
    name, family, salted = "scrypt", "kdf", True
    n, r, p = 2 ** 14, 8, 1
    guesses_per_second = 7.1e3  # hashcat 8900, N=16384 r=8 p=1

    def _compute(self, password):
        salt = os.urandom(16)
        key = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=self.n, r=self.r, p=self.p, dklen=32)
        return f"$scrypt$ln=14,r=8,p=1${b64(salt)}${b64(key)}", {"n": self.n, "r": self.r, "p": self.p}


class Argon2id(PasswordAlgorithm):
    name, family, salted = "Argon2id", "kdf", True
    guesses_per_second = 200.0  # memory-hard: 64 MiB per guess limits GPU parallelism

    def _compute(self, password):
        hasher = _Argon2Hasher()
        return hasher.hash(password), {"memory_kib": hasher.memory_cost, "time_cost": hasher.time_cost}


class _Aead(PasswordAlgorithm):
    family, reversible, salted = "cipher", True, True
    cipher_cls: Any = None

    def _compute(self, password):
        key = self.cipher_cls.generate_key(bit_length=256) if self.cipher_cls is AESGCM else self.cipher_cls.generate_key()
        nonce = os.urandom(12)
        ciphertext = self.cipher_cls(key).encrypt(nonce, password.encode("utf-8"), None)
        return b64(ciphertext), {"key": b64(key), "nonce": b64(nonce)}

    def decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes) -> str:
        return self.cipher_cls(key).decrypt(nonce, ciphertext, None).decode("utf-8")


class AesGcm(_Aead):
    name, cipher_cls = "AES-256-GCM", AESGCM


class ChaCha20Poly1305(_Aead):
    name, cipher_cls = "ChaCha20-Poly1305", _ChaCha


DEFAULT_ALGORITHMS = (Md5, Sha1, Sha256, Pbkdf2, Bcrypt, Scrypt, Argon2id, AesGcm, ChaCha20Poly1305)
