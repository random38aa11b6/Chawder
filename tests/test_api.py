import pytest
import base64
import io

from PIL import Image

from chawder_app.core import ProviderUnavailable
from chawder_app.storage.repositories import FaceRepository
from fakes import FakeSource, make_container, make_url_scanner

ORIGIN = {"Origin": "http://localhost"}


def count_scans(container):
    return len(container.scans.list())


def png_bytes(size=(64, 64)):
    buf = io.BytesIO()
    Image.new("RGB", size, (90, 140, 200)).save(buf, "PNG")
    return buf.getvalue()


def test_scan_link_roundtrip(client):
    r = client.post("/api/scan/link", json={"url": "youtube.com"})
    assert r.status_code == 200
    body = r.get_json()
    assert body["verdict"] == "no_threats_detected" and len(body["public_id"]) == 32
    again = client.get(f"/api/scans/{body['public_id']}").get_json()
    assert again["verdict"] == body["verdict"] and again["kind"] == "url"
    assert "id" not in again


def test_bad_link_400_with_key(client):
    r = client.post("/api/scan/link", json={"url": "   "})
    assert r.status_code == 400 and r.get_json() == {"error": "err_no_url"}
    assert client.post("/api/scan/link", data="nope", content_type="text/plain").status_code == 400


def test_unknown_scan_404(client):
    r = client.get("/api/scans/" + "0" * 32)
    assert r.status_code == 404 and r.get_json() == {"error": "err_not_found"}
    assert client.get("/api/nope").get_json() == {"error": "err_not_found"}


def test_oversized_upload_413(client):
    big = io.BytesIO(b"\0" * 5_000_000)
    r = client.post("/api/scan/file", data={"file": (big, "big.bin")}, content_type="multipart/form-data")
    assert r.status_code == 413 and r.get_json() == {"error": "err_too_large"}


def test_file_upload_and_hash_only(client):
    r = client.post("/api/scan/file", data={"file": (io.BytesIO(b"hello world"), "note.txt")},
                    content_type="multipart/form-data")
    assert r.status_code == 200 and r.get_json()["kind"] == "file"
    header = base64.b64encode(b"MZ\x90\x00").decode()
    r = client.post("/api/scan/file", json={"name": "setup.exe", "size": 90_000_000, "sha256": "a" * 64,
                                            "header_b64": header})
    assert r.status_code == 200 and r.get_json()["details"]["full_scan"] is False


def test_file_submit_needs_consent(client, container):
    data = {"file": (io.BytesIO(b"unknown bytes"), "x.bin")}
    r = client.post("/api/scan/file/submit", data=data, content_type="multipart/form-data")
    assert r.get_json() == {"error": "err_consent"}
    data = {"file": (io.BytesIO(b"unknown bytes"), "x.bin"), "consent": "yes"}
    r = client.post("/api/scan/file/submit", data=data, content_type="multipart/form-data")
    assert r.get_json() == {"analysis_id": "analysis-1"}
    assert client.get("/api/scan/file/analysis/analysis-1").get_json()["verdict"] == "incomplete"


def test_password_lab_not_persisted(client, container):
    before = count_scans(container)
    r = client.post("/api/password/lab", json={"password": "Tr0ub4dor&3"})
    assert r.status_code == 200
    lab = r.get_json()
    assert before == count_scans(container)
    aes = next(a for a in lab["results"] if a["name"] == "AES-256-GCM")
    r = client.post("/api/password/decrypt", json={"algorithm": "AES-256-GCM", "key": aes["extra"]["key"],
                                                   "nonce": aes["extra"]["nonce"], "ciphertext": aes["output"]})
    assert r.get_json() == {"plaintext": "Tr0ub4dor&3"}


def test_hidden_hide_then_inspect_reveals(client):
    r = client.post("/api/hidden/hide", data={"file": (io.BytesIO(png_bytes()), "p.png"), "message": "hello there"},
                    content_type="multipart/form-data")
    assert r.status_code == 200 and r.mimetype == "image/png"
    hidden = r.data
    r = client.post("/api/scan/hidden", data={"file": (io.BytesIO(hidden), "p.png")}, content_type="multipart/form-data")
    body = r.get_json()
    assert "stego_message" in {f["code"] for f in body["findings"]}
    assert body["details"]["message"] == "hello there"
    r = client.post("/api/hidden/clean", data={"file": (io.BytesIO(hidden), "p.png")}, content_type="multipart/form-data")
    assert r.status_code == 200 and r.mimetype == "image/png"
    r = client.post("/api/hidden/extract", data={"file": (io.BytesIO(hidden), "p.png")}, content_type="multipart/form-data")
    assert r.status_code == 400 and r.get_json() == {"error": "err_nothing_appended"}


def test_faces_match_public(client, container):
    repo = FaceRepository(container.db)
    pid = repo.add_person("Alice")
    repo.add_sample(pid, [0.0] * 128, png_bytes((16, 16)))
    r = client.post("/api/faces/match", json={"faces": [{"track_id": "a", "descriptor": [0.01] * 128},
                                                        {"track_id": "b", "descriptor": [0.9] * 128}]})
    faces = r.get_json()["faces"]
    assert faces[0]["name"] == "Alice" and faces[1]["matched"] is False
    assert client.post("/api/faces/match", json={"faces": [{"descriptor": [1]}]}).status_code == 400


def test_whoami_not_saved(client, container):
    before = count_scans(container)
    r = client.get("/api/whoami", headers={"X-Forwarded-For": "5.9.10.11, 10.0.0.1"}, environ_base={"REMOTE_ADDR": "5.9.10.11"})
    assert r.status_code == 200 and r.get_json()["ip"] == "5.9.10.11"
    assert count_scans(container) == before


def test_health_has_no_secrets(client):
    r = client.get("/api/health")
    body = r.get_json()
    assert body == {"ok": True, "database": "sqlite", "ai": False, "virustotal": True}  # fixture wires no model
    assert "vt-secret-123" not in r.text and "gem-secret-456" not in r.text


def test_api_no_store_header(client):
    r = client.get("/api/health")
    assert r.headers["Cache-Control"] == "no-store" and r.headers["X-Content-Type-Options"] == "nosniff"


def test_provider_outage_returns_incomplete_200(db, app_settings):
    from chawder_app.web.app import create_app
    scanner = make_url_scanner(sources=[FakeSource("a", error=True), FakeSource("b", error=True)])
    c = make_container(db, app_settings, url_scanner=scanner)
    r = create_app(app_settings, c).test_client().post("/api/scan/link", json={"url": "example.org"})
    assert r.status_code == 200 and r.get_json()["verdict"] == "incomplete"


def test_ai_explain_falls_back_without_model(client):
    pid = client.post("/api/scan/link", json={"url": "youtube.com"}).get_json()["public_id"]
    r = client.post("/api/ai/explain", json={"public_id": pid, "lang": "en"})
    assert r.get_json()["source"] == "template" and "No threats detected" in r.get_json()["text"]
    r = client.post("/api/ai/chat", json={"question": "hi", "history": [], "lang": "en"})
    assert r.get_json()["source"] == "unavailable"


def test_live_threats(client):
    body = client.get("/api/threats/live").get_json()
    assert body["source"] == "OpenPhish" and body["count_today"] == 2
    assert body["arcs"][0] == {"host": "bad.example", "lat": 50.1, "lon": 8.7, "country": "Germany"}


def test_ip_scan(client):
    r = client.post("/api/scan/ip", json={"query": "5.9.10.11"})
    assert r.status_code == 200 and r.get_json()["kind"] == "ip"


def test_unexpected_error_is_500_json(db, app_settings):
    from chawder_app.web.app import create_app

    class Broken:
        kind = "url"
        def scan(self, request):
            raise RuntimeError("boom secret")

    c = make_container(db, app_settings, url_scanner=Broken())
    r = create_app(app_settings, c).test_client().post("/api/scan/link", json={"url": "x.com"})
    assert r.status_code == 500 and r.get_json() == {"error": "err_internal"}


def test_escaped_provider_error_is_503(db, app_settings):
    from chawder_app.web.app import create_app

    class Down:
        kind = "url"
        def scan(self, request):
            raise ProviderUnavailable("x")

    c = make_container(db, app_settings, url_scanner=Down())
    r = create_app(app_settings, c).test_client().post("/api/scan/link", json={"url": "x.com"})
    assert r.status_code == 503 and r.get_json() == {"error": "err_provider"}


@pytest.mark.parametrize("path", ["NjY6MTc5Ng==", "NjY6MTc5Ng%3D%3D", "NjY6MTc5Ng%253D%253D"])
def test_analysis_id_survives_encoding(client, path):
    # VirusTotal ids end in "=="; Vercel's rewrite encodes the browser's %3D a second time
    r = client.get("/api/scan/file/analysis/" + path)
    assert r.status_code == 200 and r.get_json()["verdict"] == "incomplete"


def test_analysis_id_still_rejects_junk(client):
    assert client.get("/api/scan/file/analysis/abc%253Cscript").status_code == 400


def test_live_count_comes_from_the_phishing_army_tally(db):
    from chawder_app.live import LiveThreatMap
    from chawder_app.storage.repositories import CacheRepository
    from fakes import FakeDns, FakeFeed, FakeGeo

    class Tally:
        def count(self):
            return 149024

    live = LiveThreatMap(FakeFeed(), FakeDns({"A": ["5.9.10.11"]}), FakeGeo(), CacheRepository(db), tally=Tally())
    data = live.snapshot()
    assert data["count_today"] == 149024 and data["count_source"] == "Phishing Army"


def test_live_count_falls_back_to_the_feed_when_the_tally_is_down(db):
    from chawder_app.core import ProviderUnavailable
    from chawder_app.live import LiveThreatMap
    from chawder_app.storage.repositories import CacheRepository
    from fakes import FakeDns, FakeFeed, FakeGeo

    class Down:
        def count(self):
            raise ProviderUnavailable("phishing.army", "HTTP 503")

    data = LiveThreatMap(FakeFeed(), FakeDns({"A": ["5.9.10.11"]}), FakeGeo(), CacheRepository(db), tally=Down()).snapshot()
    assert data["count_today"] == 2 and data["count_source"] == "OpenPhish"
