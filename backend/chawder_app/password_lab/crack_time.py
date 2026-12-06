"""Brute-force time estimates. Computed in log space so huge keyspaces never overflow."""
from __future__ import annotations

import math
import string

MAX_SECONDS = 1e30


def charset_size(password: str) -> int:
    size = 0
    if any(c in string.ascii_lowercase for c in password):
        size += 26
    if any(c in string.ascii_uppercase for c in password):
        size += 26
    if any(c in string.digits for c in password):
        size += 10
    if any(c in string.punctuation or c == " " for c in password):
        size += 33
    if any(not c.isascii() for c in password):
        size += 100
    return max(size, 1)


def keyspace_log10(password: str) -> float:
    return len(password) * math.log10(charset_size(password))


def estimate(password: str, guesses_per_second: float) -> float:
    """Average seconds to find the password by exhaustive search (half the keyspace)."""
    exponent = keyspace_log10(password) - math.log10(2) - math.log10(guesses_per_second)
    return 10 ** min(exponent, math.log10(MAX_SECONDS))


def seconds_for(guesses_log10: float, guesses_per_second: float) -> float:
    return 10 ** min(guesses_log10 - math.log10(guesses_per_second), math.log10(MAX_SECONDS))


def guesses_log10(attack: dict, password: str) -> float:
    """Guesses needed: the word-list position if found there, else the whole list plus half the keyspace."""
    if attack["found"]:
        return math.log10(attack["tries"])
    brute = keyspace_log10(password) - math.log10(2)
    return max(brute, math.log10(attack["tries"])) + math.log10(1 + 10 ** -abs(brute - math.log10(attack["tries"])))
