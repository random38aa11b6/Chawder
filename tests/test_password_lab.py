import pytest

from chawder_app.core import InputError
from chawder_app.password_lab.crack_time import charset_size, estimate
from chawder_app.password_lab.lab import PasswordLab

NAMES = ["MD5", "SHA-1", "SHA-256", "PBKDF2", "bcrypt", "scrypt", "Argon2id", "AES-256-GCM", "ChaCha20-Poly1305"]


@pytest.fixture(scope="module")
def run():
    return PasswordLab().run("Tr0ub4dor")


def by_name(run):
    return {r.name: r for r in run["results"]}


def test_all_algorithms_present(run):
    assert [r.name for r in run["results"]] == NAMES
    assert run["length"] == 9


def test_md5_known_vector():
    out = by_name(PasswordLab().run("password"))["MD5"]
    assert out.output == "5f4dcc3b5aa765d61d8327deb882cf99"
    assert out.reversible is False and out.salted is False


def test_salted_hashes_differ_each_run():
    lab = PasswordLab()
    assert by_name(lab.run("same"))["bcrypt"].output != by_name(lab.run("same"))["bcrypt"].output


def test_crack_time_ordering(run):
    r = by_name(run)
    assert r["MD5"].crack_seconds < r["SHA-256"].crack_seconds < r["bcrypt"].crack_seconds < r["Argon2id"].crack_seconds
    assert r["AES-256-GCM"].crack_seconds is None and r["AES-256-GCM"].reversible is True


def test_cipher_roundtrip(run):
    lab = PasswordLab()
    for name in ("AES-256-GCM", "ChaCha20-Poly1305"):
        out = by_name(run)[name]
        assert lab.decrypt(name, out.extra["key"], out.extra["nonce"], out.output) == "Tr0ub4dor"


def test_tampered_ciphertext_rejected(run):
    out = by_name(run)["AES-256-GCM"]
    tampered = ("A" if out.output[0] != "A" else "B") + out.output[1:]
    with pytest.raises(InputError) as err:
        PasswordLab().decrypt("AES-256-GCM", out.extra["key"], out.extra["nonce"], tampered)
    assert err.value.message_key == "err_decrypt"


def test_length_limits():
    with pytest.raises(InputError):
        PasswordLab().run("")
    with pytest.raises(InputError):
        PasswordLab().run("x" * 129)


def test_charset_and_estimate_are_finite():
    assert charset_size("abc") == 26 and charset_size("aB1!") == 26 + 26 + 10 + 33
    assert estimate("é" * 128, 1e3) <= 1e30
