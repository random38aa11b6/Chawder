"""Multi-script text normalisation and six-language wording cues.

Everything here is deterministic and offline. Normalisation is applied to BOTH
the scanned text and the cue lists, so keyboard/OCR variants of the same word
(e.g. Arabic ك vs Persian/Kurdish ک, Turkish İ/ı) compare equal.
"""
import re
import unicodedata

INVISIBLE = set("\u200b\u200c\u200d\u2060\ufeff\u0640")  # ZWSP, ZWNJ, ZWJ, WJ, BOM, tatweel
BIDI_CONTROLS = "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
BIDI_RE = re.compile(f"[{BIDI_CONTROLS}]")

_DIGITS = {ord(c): str(i) for i, c in enumerate("٠١٢٣٤٥٦٧٨٩")}
_DIGITS.update({ord(c): str(i) for i, c in enumerate("۰۱۲۳۴۵۶۷۸۹")})
CHAR_MAP = {
    **_DIGITS,
    ord("ك"): "ک", ord("ي"): "ی", ord("ى"): "ی", ord("ې"): "ی", ord("ێ"): "ی",
    ord("ە"): "ه", ord("ة"): "ه", ord("ۆ"): "و", ord("ڕ"): "ر", ord("ڵ"): "ل",
    ord("ı"): "i",
}


def normalize(text):
    """Fold case, diacritics, invisible characters and script variants."""
    text = unicodedata.normalize("NFKD", str(text).replace("İ", "i"))
    text = "".join(c for c in text if unicodedata.category(c) != "Mn" and c not in INVISIBLE
                   and c not in BIDI_CONTROLS)
    return text.lower().translate(CHAR_MAP)


# Urgency / credential-pressure cues. Whole words or phrases only.
CUES = {
    "en": ["urgent", "urgently", "immediately", "act now", "verify your", "password",
           "account suspended", "confirm your identity", "within 24 hours"],
    "ckb": ["بە پەلە", "وشەی نهێنی", "پاسۆرد", "پشتڕاستکردنەوەی هەژمار",
            "هەژمارەکەت ڕادەگیرێت", "هەژمارەکەت دادەخرێت"],
    "ar": ["عاجل", "فورا", "كلمة المرور", "تحقق من حسابك", "سيتم تعليق حسابك",
           "تأكيد هويتك", "خلال 24 ساعة"],
    "tr": ["acil", "hemen", "şifrenizi", "şifreniz", "hesabınız askıya", "doğrulayın",
           "kimliğinizi doğrulayın", "24 saat içinde"],
    "fa": ["فوری", "رمز عبور", "حساب شما مسدود", "تایید هویت", "تأیید هویت", "ظرف 24 ساعت"],
    "ru": ["срочно", "немедленно", "подтвердите", "пароль", "ваш аккаунт заблокирован",
           "в течение 24 часов"],
}
_COMPILED = {
    lang: [re.compile(r"(?<!\w)" + re.escape(normalize(cue)) + r"(?!\w)") for cue in cues]
    for lang, cues in CUES.items()
}


def urgency_languages(text):
    """Return the languages whose urgency/credential cues appear in the text."""
    folded = normalize(text)
    return [lang for lang, patterns in _COMPILED.items() if any(p.search(folded) for p in patterns)]


# --- hostname look-alike analysis -------------------------------------------
_CONFUSABLE = set("аеорсхуіјѕԁԛɡοѵӏ")  # Cyrillic/Greek letters that render like Latin


def script_of(char):
    if not char.isalpha():
        return None
    try:
        return unicodedata.name(char).split()[0]
    except ValueError:
        return "UNKNOWN"


def homoglyph_reason(unicode_host):
    """Return 'mixed' or 'whole' when a hostname label abuses look-alike scripts."""
    for label in unicode_host.split("."):
        scripts = {s for s in map(script_of, label) if s}
        if len(scripts) > 1:
            return "mixed"
        letters = [c for c in label if c.isalpha()]
        if letters and not label.isascii() and all(c in _CONFUSABLE for c in letters):
            return "whole"
    return None


def registrable_domain(host):
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if len(labels[-1]) == 2 and labels[-2] in {"co", "com", "org", "net", "gov", "edu", "ac"}:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])
