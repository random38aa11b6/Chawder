import base64
import io

import pytest
from PIL import Image

ORIGIN = {"Origin": "http://localhost"}
PROTECTED = [("get", "/api/admin/me"), ("post", "/api/admin/logout"), ("post", "/api/admin/password"),
             ("get", "/api/admin/people"), ("post", "/api/admin/people"), ("patch", "/api/admin/people/1"),
             ("delete", "/api/admin/people/1"), ("post", "/api/admin/people/1/samples"),
             ("get", "/api/admin/scans"), ("get", "/api/admin/cases"), ("patch", "/api/admin/cases"),
             ("post", "/api/admin/scans/1/replay")]


def thumb():
    buf = io.BytesIO()
    Image.new("RGB", (32, 32), (200, 150, 120)).save(buf, "JPEG")
    return base64.b64encode(buf.getvalue()).decode()


def login(client, password="correct horse battery"):
    return client.post("/api/admin/login", json={"username": "admin", "password": password}, headers=ORIGIN)


@pytest.mark.parametrize("method,path", PROTECTED)
def test_admin_routes_require_session(client, method, path):
    r = getattr(client, method)(path, headers=ORIGIN)
    assert r.status_code == 401 and r.get_json() == {"error": "err_auth"}


def test_login_sets_secure_cookie(client):
    r = login(client)
    assert r.status_code == 200 and r.get_json() == {"username": "admin"}
    cookie = r.headers["Set-Cookie"]
    assert cookie.startswith("chawder_session=") and "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie and "Path=/" in cookie
    assert client.get("/api/admin/me").get_json() == {"username": "admin"}


def test_cookie_secure_off_localhost(client):
    r = client.post("/api/admin/login", json={"username": "admin", "password": "correct horse battery"},
                    base_url="https://chawder.example", headers={"Origin": "https://chawder.example"})
    assert "Secure" in r.headers["Set-Cookie"]


def test_wrong_password_401(client):
    r = login(client, "nope")
    assert r.status_code == 401 and r.get_json() == {"error": "err_login"}


def test_cross_origin_post_forbidden(client):
    login(client)
    r = client.post("/api/admin/people", json={"name": "X", "samples": []}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and r.get_json() == {"error": "err_origin"}
    r = client.post("/api/admin/login", json={"username": "admin", "password": "x"},
                    headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_add_person_then_public_match(client):
    login(client)
    sample = {"descriptor": [0.2] * 128, "faces_found": 1, "thumbnail_b64": thumb()}
    r = client.post("/api/admin/people", json={"name": "Dilan", "samples": [sample]}, headers=ORIGIN)
    assert r.status_code == 200
    pid = r.get_json()["id"]
    people = client.get("/api/admin/people").get_json()
    assert people[0]["name"] == "Dilan" and people[0]["thumbnail_b64"]
    match = client.post("/api/faces/match", json={"faces": [{"track_id": "t", "descriptor": [0.21] * 128}]})
    assert match.get_json()["faces"][0]["name"] == "Dilan"
    assert client.patch(f"/api/admin/people/{pid}", json={"name": "Dilan K"}, headers=ORIGIN).status_code == 204
    assert client.post(f"/api/admin/people/{pid}/samples", json={"samples": [sample]}, headers=ORIGIN).status_code == 204
    assert client.get("/api/admin/people").get_json()[0]["samples"] == 2
    assert client.delete(f"/api/admin/people/{pid}", headers=ORIGIN).status_code == 204
    assert client.get("/api/admin/people").get_json() == []


def test_lockout_returns_429(client):
    for _ in range(5):
        assert login(client, "wrong").status_code == 401
    r = login(client)
    assert r.status_code == 429 and r.get_json() == {"error": "err_locked"}


def test_cases_and_status_update(client):
    for path in ("/a", "/b"):
        client.post("/api/scan/link", json={"url": "https://shared.example" + path})
    login(client)
    scans = client.get("/api/admin/scans?kind=url&limit=10").get_json()
    assert len(scans) == 2 and scans[0]["target"].startswith("https://shared.example")
    cases = client.get("/api/admin/cases").get_json()
    host_case = next(c for c in cases if c["key"] == "host:shared.example")
    r = client.patch("/api/admin/cases", json={"kind": "host", "value": "shared.example", "status": "confirmed",
                                               "note": "same campaign"}, headers=ORIGIN)
    assert r.status_code == 204
    updated = next(c for c in client.get("/api/admin/cases").get_json() if c["key"] == host_case["key"])
    assert updated["status"] == "confirmed" and updated["note"] == "same campaign"
    bad = client.patch("/api/admin/cases", json={"kind": "host", "value": "x", "status": "bogus"}, headers=ORIGIN)
    assert bad.status_code == 400
    replay = client.post(f"/api/admin/scans/{scans[0]['id']}/replay", headers=ORIGIN)
    assert replay.status_code == 200 and replay.get_json()["kind"] == "url"


def test_logout_clears_session(client):
    login(client)
    r = client.post("/api/admin/logout", headers=ORIGIN)
    assert r.status_code == 204 and "chawder_session=;" in r.headers["Set-Cookie"]
    assert client.get("/api/admin/me").status_code == 401


def test_change_password(client):
    login(client)
    r = client.post("/api/admin/password", json={"old": "correct horse battery", "new": "short"}, headers=ORIGIN)
    assert r.get_json() == {"error": "err_password_weak"}
    r = client.post("/api/admin/password", json={"old": "wrong", "new": "a much longer password"}, headers=ORIGIN)
    assert r.status_code == 401
    r = client.post("/api/admin/password", json={"old": "correct horse battery", "new": "a much longer password"},
                    headers=ORIGIN)
    assert r.status_code == 204 and client.get("/api/admin/me").status_code == 200
