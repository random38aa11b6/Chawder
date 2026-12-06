import hashlib
import io
import zipfile

import pytest

from chawder_app.core import InputError, Verdict
from chawder_app.scanners.file import EICAR, FileScanner
from fakes import FakeAntivirusEngine, FakeKnownGood, vt

sha = lambda data: hashlib.sha256(data).hexdigest()
codes = lambda result: {f.code for f in result.findings}


def scanner(**kw):
    return FileScanner(kw.pop("engine", FakeAntivirusEngine()), kw.pop("known_good", FakeKnownGood()), **kw)


def make_zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members:
            z.writestr(name, data)
    return buf.getvalue()


def test_eicar_known_malware_without_vt():
    data = EICAR.encode()
    result = scanner(engine=FakeAntivirusEngine(error=True)).scan({"name": "test.txt", "data": data})
    assert result.verdict is Verdict.KNOWN_MALWARE and "eicar_test" in codes(result)
    assert result.pivots["hash"] == [sha(data)]


def test_vt_detections_known_malware():
    data = b"MZ" + b"\x00" * 200
    engine = FakeAntivirusEngine({sha(data): vt(malicious=12)})
    result = scanner(engine=engine).scan({"name": "setup.exe", "data": data})
    assert result.verdict is Verdict.KNOWN_MALWARE and result.details["vt"]["malicious"] == 12


def test_few_detections_suspicious():
    data = b"%PDF-1.7 hello"
    result = scanner(engine=FakeAntivirusEngine({sha(data): vt(malicious=1)})).scan({"name": "a.pdf", "data": data})
    assert result.verdict is Verdict.SUSPICIOUS


def test_clean_known_file():
    data = b"%PDF-1.7 report"
    result = scanner(engine=FakeAntivirusEngine({sha(data): vt()})).scan({"name": "report.pdf", "data": data})
    assert result.verdict is Verdict.NO_THREATS_DETECTED
    assert result.details["type_guess"] == "pdf"


def test_double_extension_and_magic_mismatch():
    data = b"%PDF-1.4 fake"
    result = scanner(engine=FakeAntivirusEngine({sha(data): vt()})).scan({"name": "invoice.pdf.exe", "data": data})
    assert {"double_extension", "magic_mismatch"} <= codes(result)
    assert result.verdict is Verdict.SUSPICIOUS


def test_rtl_override_name():
    data = b"MZ" + b"\x00" * 10
    result = scanner(engine=FakeAntivirusEngine({sha(data): vt()})).scan({"name": "photo\u202egnp.exe", "data": data})
    assert "rtl_override_name" in codes(result)


def test_zip_bomb_shape():
    data = make_zip([(f"f{i}.txt", b"x") for i in range(1001)])
    result = scanner(engine=FakeAntivirusEngine({sha(data): vt()})).scan({"name": "a.zip", "data": data})
    assert "zip_bomb" in codes(result) and result.details["zip"]["entries"] == 1001


def test_zip_risky_member():
    data = make_zip([("readme.txt", b"hi"), ("invoice.scr", b"MZ")])
    result = scanner(engine=FakeAntivirusEngine({sha(data): vt()})).scan({"name": "docs.zip", "data": data})
    assert "zip_risky_member" in codes(result)


def test_office_macro_detected():
    data = make_zip([("[Content_Types].xml", b"<x/>"), ("word/vbaProject.bin", b"\xd0\xcf\x11\xe0VBA")])
    result = scanner(engine=FakeAntivirusEngine({sha(data): vt()})).scan({"name": "cv.docm", "data": data})
    assert "office_macro" in codes(result)


def test_unknown_file_can_submit():
    data = b"just some text nobody has seen"
    result = scanner().scan({"name": "notes.txt", "data": data})
    assert result.verdict is Verdict.INCOMPLETE and "vt_unknown" in codes(result)
    assert result.details["can_submit"] is True


def test_known_good_from_circl():
    data = b"MZ known good"
    result = scanner(known_good=FakeKnownGood({sha(data): {"FileName": "notepad.exe"}})).scan(
        {"name": "notepad.exe", "data": data})
    assert result.verdict is Verdict.NO_THREATS_DETECTED and "known_good" in codes(result)


def test_large_file_header_only_incomplete():
    header = b"MZ" + b"\x00" * 100
    result = scanner().scan({"name": "big.exe", "size": 50_000_000, "sha256": "ab" * 32, "header": header})
    assert result.verdict is Verdict.INCOMPLETE and "too_large_for_full_scan" in codes(result)
    assert result.details.get("can_submit") is False


def test_bad_hash_rejected():
    with pytest.raises(InputError):
        scanner().scan({"name": "big.exe", "size": 5, "sha256": "nothex", "header": b""})


def test_poll_running_then_done():
    engine = FakeAntivirusEngine(poll_states=[("queued", None), ("completed", vt(malicious=5))])
    s = scanner(engine=engine)
    assert s.submit("a.exe", b"MZ")["analysis_id"] == "analysis-1"
    first = s.poll("analysis-1")
    assert first.verdict is Verdict.INCOMPLETE and "analysis_running" in codes(first)
    assert s.poll("analysis-1").verdict is Verdict.KNOWN_MALWARE
