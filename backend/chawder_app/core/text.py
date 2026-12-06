"""Text helpers for link analysis: input clean-up, look-alike letters and registrable domains."""
from __future__ import annotations

import re
import unicodedata
from functools import lru_cache

from .errors import InputError

INVISIBLE = set("\u200b\u200c\u200d\u2060\ufeff\u00ad")
BIDI_CONTROLS = "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
_BIDI_RE = re.compile(f"[{BIDI_CONTROLS}]")
_URL_RE = re.compile(r"https?://[^\s<>\"'`]+", re.IGNORECASE)
_BARE_RE = re.compile(r"(?<![@\w])((?:[\w-]+\.)+[^\W\d_]{2,}(?::\d+)?(?:/[^\s<>\"'`]*)?)", re.UNICODE)
_CONFUSABLE = set("аеорсхуіјѕԁԛɡοѵӏ")  # Cyrillic/Greek letters that render like Latin ones
# Latin look-alikes for comparing a host with brand names.
SKELETON = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
                          "ј": "j", "ѕ": "s", "ԁ": "d", "ԛ": "q", "ɡ": "g", "ο": "o", "ѵ": "v", "ӏ": "l",
                          "0": "o", "1": "l", "3": "e", "5": "s", "@": "a"})


def has_bidi_controls(text: str) -> bool:
    return bool(_BIDI_RE.search(text))


def normalize_url_input(raw: str) -> str:
    """Turn whatever the user pasted into one absolute URL, or raise InputError('err_no_url')."""
    text = "".join(c for c in str(raw or "") if c not in INVISIBLE)
    text = _BIDI_RE.sub("", text).strip()
    text = re.sub(r"(?i)\bhxxp", "http", text)
    text = text.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[dot]", ".")
    match = _URL_RE.search(text)
    if match:
        url = match.group(0)
    else:
        bare = _BARE_RE.search(text)
        if not bare:
            raise InputError("err_no_url")
        url = "https://" + bare.group(1)
    return url.rstrip(".,;:!?)]}»”’")


def script_of(char: str) -> str | None:
    if not char.isalpha():
        return None
    try:
        return unicodedata.name(char).split()[0]
    except ValueError:
        return "UNKNOWN"


def homoglyph_reason(unicode_host: str) -> str | None:
    """'mixed' when one label mixes scripts, 'whole' when a label is made only of Latin look-alikes."""
    for label in unicode_host.split("."):
        scripts = {s for s in map(script_of, label) if s}
        if len(scripts) > 1:
            return "mixed"
        letters = [c for c in label if c.isalpha()]
        if letters and not label.isascii() and all(c in _CONFUSABLE for c in letters):
            return "whole"
    return None


@lru_cache(maxsize=1)
def _extractor():
    import tldextract
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)  # bundled snapshot, never online


def registrable_domain(host: str) -> str:
    host = host.lower().strip(".")
    parts = _extractor()(host)
    if not parts.suffix or not parts.domain:
        return host
    return f"{parts.domain}.{parts.suffix}"
