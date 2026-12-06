import json

import pytest

from chawder_app.core import InputError, ScanResult, Verdict
from chawder_app.scanners.qr import QrScanner, classify_payload
from fakes import FakeSource, make_url_scanner


class RecordingUrlScanner:
    def __init__(self, verdict=Verdict.SUSPICIOUS):
        self.urls = []
        self.verdict = verdict

    def scan_url(self, url, *, audit=True):
        self.urls.append(url)
        r = ScanResult(kind="url", target=url, verdict=self.verdict)
        r.details["url"] = url
        r.add_pivot("host", url.split("/")[2])
        return r


def test_classify_payloads():
    assert classify_payload("https://x.com") == "url"
    assert classify_payload("WIFI:T:WPA;S:Home;P:pw;;") == "wifi"
    assert classify_payload("otpauth://totp/Bank?secret=ABC") == "otpauth"
    assert classify_payload("SMSTO:+1900555:hi") == "sms"
    assert classify_payload("tel:+44123") == "tel"
    assert classify_payload("mailto:a@b.c") == "mailto"
    assert classify_payload("hello") == "text"


def test_url_payload_routes_to_url_scanner():
    inner = RecordingUrlScanner(Verdict.SUSPICIOUS)
    result = QrScanner(inner).scan({"payload": "https://evil.example/pay", "box": [1, 2, 3, 4, 5, 6, 7, 8]})
    assert inner.urls == ["https://evil.example/pay"]
    assert result.kind == "qr" and result.verdict is Verdict.SUSPICIOUS
    assert result.details["destination"] == "https://evil.example/pay"
    assert result.details["box"] == [1, 2, 3, 4, 5, 6, 7, 8]


def test_qr_with_real_url_scanner_known_phishing():
    scanner = QrScanner(make_url_scanner(sources=[FakeSource("listA", hit="phishing")]))
    assert scanner.scan({"payload": "https://evil-login.top/"}).verdict is Verdict.KNOWN_PHISHING


def test_shortener_flagged():
    result = QrScanner(RecordingUrlScanner(Verdict.NO_THREATS_DETECTED)).scan({"payload": "https://bit.ly/3xyz"})
    assert "shortener" in {f.code for f in result.findings}


def test_open_wifi():
    result = QrScanner(RecordingUrlScanner()).scan({"payload": "WIFI:T:nopass;S:Cafe Free;;"})
    assert "wifi_open" in {f.code for f in result.findings}
    assert result.details["ssid"] == "Cafe Free"


def test_wep_wifi_suspicious():
    result = QrScanner(RecordingUrlScanner()).scan({"payload": "WIFI:T:WEP;S:Old;P:12345;;"})
    assert result.verdict is Verdict.SUSPICIOUS


def test_wifi_password_not_echoed():
    result = QrScanner(RecordingUrlScanner()).scan({"payload": "WIFI:T:WPA;S:Home;P:secret-pass;;"})
    text = json.dumps(result.to_dict())
    assert "secret-pass" not in text and result.details["has_password"] is True
    assert "secret-pass" not in result.target


def test_otpauth_suspicious():
    result = QrScanner(RecordingUrlScanner()).scan({"payload": "otpauth://totp/Bank:me?secret=JBSWY3DP"})
    assert result.verdict is Verdict.SUSPICIOUS and "JBSWY3DP" not in json.dumps(result.to_dict())


def test_premium_sms():
    result = QrScanner(RecordingUrlScanner()).scan({"payload": "SMSTO:+1900555123:WIN"})
    assert "premium_number" in {f.code for f in result.findings}


def test_text_with_embedded_url():
    inner = RecordingUrlScanner()
    QrScanner(inner).scan({"payload": "Pay here: https://pay.example/x thanks"})
    assert inner.urls == ["https://pay.example/x"]


def test_plain_text_no_threats():
    result = QrScanner(RecordingUrlScanner()).scan({"payload": "Table 12"})
    assert result.verdict is Verdict.NO_THREATS_DETECTED


def test_empty_payload_error():
    with pytest.raises(InputError) as err:
        QrScanner(RecordingUrlScanner()).scan({"payload": "  "})
    assert err.value.message_key == "err_no_qr"


def test_url_payload_with_bad_port_is_input_error():
    with pytest.raises(InputError):
        QrScanner(make_url_scanner()).scan({"payload": "https://a.com:99999"})
