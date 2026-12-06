"""The six locale files must be complete and consistent with what the code can display."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LOCALES = ROOT / "src" / "locales"
LANGS = ["en", "ckb", "ar", "fa", "tr", "ru"]
PLACEHOLDER = re.compile(r"\{[a-z_]+\}")


def load(lang: str) -> dict:
    return json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8"))


def python_keys() -> set[str]:
    source = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "backend").rglob("*.py"))
    keys = {"f_" + code for code in re.findall(r'Finding\.of\(\s*"([a-z_]+)"', source)}
    keys |= set(re.findall(r'"(err_[a-z_]+)"', source))
    for check in re.findall(r'id(?:, weight)?(?:, header)? = "([a-z_]+)"', source):
        keys |= {"c_" + check, "t_" + check}
    return keys


@pytest.mark.parametrize("lang", LANGS[1:])
def test_all_locales_have_same_keys(lang):
    en, other = load("en"), load(lang)
    assert sorted(set(en) - set(other)) == [], f"{lang} is missing keys"
    assert sorted(set(other) - set(en)) == [], f"{lang} has keys English doesn't"


@pytest.mark.parametrize("lang", LANGS[1:])
def test_placeholders_match_english(lang):
    en, other = load("en"), load(lang)
    wrong = [k for k in en if k in other and set(PLACEHOLDER.findall(en[k])) != set(PLACEHOLDER.findall(other[k]))]
    assert wrong == []


def test_every_message_key_used_by_python_exists():
    assert sorted(python_keys() - set(load("en"))) == []


@pytest.mark.skipif(shutil.which("node") is None, reason="node is needed to scan the front end")
def test_every_key_used_by_the_front_end_exists():
    out = subprocess.run(["node", str(ROOT / "scripts" / "i18n_keys.mjs")], capture_output=True, text=True,
                         encoding="utf-8", check=True).stdout
    used = {line.strip() for line in out.splitlines() if line.strip()}
    assert sorted(used - set(load("en"))) == []


def test_no_exhibition_wording():
    bad = [k for k, v in load("en").items() if re.search(r"exhibition|demo|school", v, re.I)]
    assert bad == []
