"""How a real attacker guesses: a leaked-password word list first, then rules that bend each word
(capital first letter, digits on the end, a year, a→@), and only then blind brute force.

The word list is a short sample of the most common leaked passwords; real lists hold millions.
Candidates are tried rule by rule across the whole list, the way cracking tools run.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

COMMON = (
    "123456 password 12345678 qwerty 123456789 12345 1234 111111 1234567 dragon 123123 baseball abc123 "
    "football monkey letmein 696969 shadow master 666666 qwertyuiop 123321 mustang 1234567890 michael "
    "654321 superman 1qaz2wsx 7777777 121212 000000 qazwsx 123qwe killer trustno1 jordan jennifer zxcvbnm "
    "asdfgh hunter buster soccer harley batman andrew tigger sunshine iloveyou 2000 charlie robert thomas "
    "hockey ranger daniel starwars klaster 112233 george computer michelle jessica pepper 1111 zxcvbn "
    "555555 11111111 131313 freedom 777777 pass maggie 159753 aaaaaa ginger princess joshua cheese amanda "
    "summer love ashley nicole chelsea biteme matthew access yankees 987654321 dallas austin thunder taylor "
    "matrix mobilemail mom monitor monitoring montana moon moscow welcome hello whatever winter spring "
    "autumn flower secret admin login qwerty123 password1 pokemon minecraft samsung google apple orange "
    "banana chocolate cookie purple blue red green angel friend family forever lovely school teacher "
    "student kurdistan erbil sulaymaniyah duhok baghdad istanbul tehran london paris chawder"
).split()

LEET = (("a", "@"), ("a", "4"), ("o", "0"), ("e", "3"), ("i", "1"), ("s", "$"), ("s", "5"))
SUFFIXES = tuple(str(n) for n in range(100)) + tuple(d * 3 for d in "0123456789") + (
    "123", "1234", "12345", "321", "007", "234", "456", "789", "2580")
YEARS = tuple(str(y) for y in range(1950, 2031))


def _cap(word: str) -> str:
    return word[:1].upper() + word[1:]


def _leet(word: str) -> Iterator[str]:
    seen = {word}
    for old, new in LEET:
        if old in word and (variant := word.replace(old, new)) not in seen:
            seen.add(variant)
            yield variant
    every = word
    for old, new in LEET[::2]:
        every = every.replace(old, new)
    if every not in seen:
        yield every


# Rule order matters: cheap, common tricks first, exactly as a cracking tool would run them.
RULES: tuple[tuple[str, Callable[[str], Iterator[str]]], ...] = (
    ("as_is", lambda w: iter((w,))),
    ("capital", lambda w: iter((_cap(w),)) if _cap(w) != w else iter(())),
    ("exclaim", lambda w: iter((w + "!", _cap(w) + "!"))),
    ("leet", _leet),
    ("digits", lambda w: (w + s for s in SUFFIXES)),
    ("capital_digits", lambda w: (_cap(w) + s for s in SUFFIXES) if _cap(w) != w else iter(())),
    ("year", lambda w: (v + y for y in YEARS for v in dict.fromkeys((w, _cap(w))))),
)

# Guess rates relative to one RTX 4090 (the rate each algorithm's guesses_per_second assumes).
ATTACKERS = (
    {"id": "laptop", "scale": 0.01},  # a laptop processor, no graphics card
    {"id": "gamer", "scale": 1.0},    # one gaming graphics card
    {"id": "rig", "scale": 8.0},      # a cracking rig with eight cards
    {"id": "cloud", "scale": 1000.0}, # a thousand rented cloud graphics cards
)


class DictionaryAttack:
    TRAIL = 40

    def __init__(self, words: tuple[str, ...] = COMMON) -> None:
        self.words = words

    def candidates(self) -> Iterator[tuple[str, str]]:
        for rule, make in RULES:
            for word in self.words:
                for guess in make(word):
                    yield guess, rule

    def run(self, password: str) -> dict[str, Any]:
        """Try every candidate in order. The trail is an even sample of what was tried, ending at the match,
        so the page can replay the attack moving through the rules."""
        steps: list[tuple[str, str]] = []
        for guess, rule in self.candidates():
            steps.append((guess, rule))
            if guess == password:
                word = next(w for w in self.words if password in dict(RULES)[rule](w))
                return {"found": True, "word": word, "rule": rule, "tries": len(steps),
                        "list_size": len(self.words), "trail": self._sample(steps)}
        return {"found": False, "word": None, "rule": None, "tries": len(steps),
                "list_size": len(self.words), "trail": self._sample(steps)}

    def _sample(self, steps: list[tuple[str, str]]) -> list[dict[str, Any]]:
        every = max(1, -(-len(steps) // (self.TRAIL - 1)))
        picked = list(range(0, len(steps) - 1, every))[: self.TRAIL - 1] + [len(steps) - 1]
        return [{"n": i + 1, "guess": steps[i][0], "rule": steps[i][1]} for i in picked]
