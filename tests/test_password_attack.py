import math

from chawder_app.password_lab.attack import ATTACKERS, DictionaryAttack
from chawder_app.password_lab.lab import PasswordLab


def test_plain_common_password_found_almost_at_once():
    result = DictionaryAttack().run("password")
    assert result["found"] is True
    assert result["word"] == "password" and result["rule"] == "as_is"
    assert result["tries"] <= 5


def test_capital_plus_digits_found_with_its_rule():
    result = DictionaryAttack().run("Monkey123")
    assert result["found"] is True
    assert result["word"] == "monkey" and result["rule"] == "capital_digits"
    assert result["trail"][-1] == {"n": result["tries"], "guess": "Monkey123", "rule": "capital_digits"}
    rules = [step["rule"] for step in result["trail"]]
    assert rules[0] == "as_is" and len(set(rules)) >= 4  # the replay moves through the rules


def test_leet_and_year_found():
    assert DictionaryAttack().run("p@ssword")["rule"] == "leet"
    assert DictionaryAttack().run("summer2024")["rule"] == "year"


def test_random_password_not_in_list_but_trail_shown():
    result = DictionaryAttack().run("q7#Vx!m2Lp")
    assert result["found"] is False and result["word"] is None
    assert 10 <= len(result["trail"]) <= DictionaryAttack.TRAIL
    assert result["tries"] > result["list_size"] == len(DictionaryAttack().words)


def test_trail_is_capped():
    assert len(DictionaryAttack().run("Sunshine999")["trail"]) <= DictionaryAttack.TRAIL


def test_lab_uses_dictionary_for_crack_time():
    lab = PasswordLab()
    weak, strong = lab.run("Monkey123"), lab.run("q7#Vx!m2Lp")
    assert weak["attack"]["found"] and not strong["attack"]["found"]
    assert weak["guesses_log10"] < 7 < strong["guesses_log10"]
    md5 = next(r for r in weak["results"] if r.name == "MD5")
    assert md5.crack_seconds < 1


def test_lab_lists_attackers():
    run = PasswordLab().run("password")
    assert [a["id"] for a in run["attackers"]] == [a["id"] for a in ATTACKERS]
    assert all(a["scale"] > 0 for a in run["attackers"])
    assert math.isclose(run["guesses_log10"], math.log10(run["attack"]["tries"]))


def test_results_carry_guess_rate_for_the_race():
    by = {r.name: r for r in PasswordLab().run("abc")["results"]}
    assert by["MD5"].guesses_per_second == 164e9
    assert by["AES-256-GCM"].guesses_per_second is None
