import io, os, sys, tempfile, unittest, zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import numpy as np, cv2
import app as chawder
from faces import FaceEngine, FaceService, FaceRepository
from textnorm import urgency_languages, normalize, homoglyph_reason


class NoReputation:
    def lookup(self, url):
        return None


class FakeAV:
    def __init__(self, state="clear", detail=""):
        self.state, self.detail = state, detail
    def scan(self, contents):
        return self.state, self.detail


class StubEngine(FaceEngine):
    """Deterministic engine: a face is a bright square; its embedding is set by square brightness."""
    def ready(self): return True
    def faces(self, image):
        grey = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
        ys, xs = np.where(grey > 200)
        if not len(xs): return []
        box = (int(xs.min()), int(ys.min()), int(xs.max() - xs.min()) + 1, int(ys.max() - ys.min()) + 1)
        who = 0 if image[:, :, 2].max() > 250 else 1
        return [(box, np.array([1.0, 0.0] if who == 0 else [0.0, 1.0], dtype="float32"))]


def png(img):
    return cv2.imencode(".png", img)[1].tobytes()


class Scanners(unittest.TestCase):
    def setUp(self):
        self.links = chawder.LinkScanner(NoReputation())
        self.email = chawder.EmailScanner(self.links)

    def codes(self, result): return {f.code for f in result.findings}

    def test_bidi_and_homoglyph(self):
        r = self.links.scan("https://exa\u202emple.com/a")
        self.assertIn("bidi_override", self.codes(r))
        r = self.links.scan("https://\u0430pple.com/login")   # Cyrillic a
        self.assertIn("homoglyph", self.codes(r)); self.assertIn("idna", self.codes(r))
        self.assertEqual(r.verdict, "suspicious")

    def test_scheme_and_unavailable(self):
        self.assertEqual(self.links.scan("javascript:alert(1)").verdict, "unknown")
        r = self.links.scan("https://example.org/")
        self.assertIn("reputation_unavailable", self.codes(r)); self.assertEqual(r.verdict, "unknown")

    def test_demo_fixture_and_pivots(self):
        r = self.links.scan("https://wifi-renewal.example/connect")
        self.assertEqual(r.verdict, "demo_phishing")
        self.assertIn({"kind": "host", "value": "wifi-renewal.example"}, r.pivots)

    def test_email_multilingual_html_and_auth(self):
        raw = (b"From: IT <it@campus.example>\nReply-To: x@evil.example\nSubject: \xd8\xb9\xd8\xa7\xd8\xac\xd9\x84\n"
               b"Content-Type: text/html; charset=utf-8\n\n<a href='https://evil.example/x'>https://campus.example/login</a>")
        r = self.email.scan(raw)
        c = self.codes(r)
        self.assertTrue({"auth_missing", "reply_mismatch", "link_text_mismatch", "email_pressure"} <= c, c)
        self.assertIn("sender_unverified", c)

    def test_auth_misaligned(self):
        raw = b"From: a@campus.example\nAuthentication-Results: mx; dkim=pass header.d=other.test; spf=pass smtp.mailfrom=other.test\n\nhi"
        self.assertIn("auth_misaligned", self.codes(self.email.scan(raw)))

    def test_wording_normalisation(self):
        self.assertEqual(normalize("ŞİFRENİZİ"), normalize("şifrenizi"))
        self.assertEqual(normalize("كتاب"), normalize("کتاب"))
        for text, lang in [("كلمة المرور", "ar"), ("وشەی نهێنی", "ckb"), ("رمز عبور", "fa"), ("СРОЧНО", "ru"), ("ACİL", "tr"), ("Verify your account", "en")]:
            self.assertIn(lang, urgency_languages(text), text)
        self.assertEqual(urgency_languages("açılış"), [])

    def test_file_rules(self):
        s = chawder.FileScanner(FakeAV("clear"))
        self.assertEqual(s.scan(("note.txt", b"hello")).verdict, "clear")
        r = s.scan(("photo.jpg", b"MZ" + b"\0" * 20)); self.assertIn("file_mismatch", self.codes(r)); self.assertEqual(r.verdict, "suspicious")
        r = s.scan(("invoice.pdf.exe", b"MZ" + b"\0" * 20)); self.assertIn("double_extension", self.codes(r))
        r = s.scan(("big.bin", b"0" * (chawder.MAX_FILE_BYTES + 1))); self.assertEqual(r.verdict, "incomplete")
        self.assertEqual(chawder.FileScanner(FakeAV("unavailable")).scan(("a.txt", b"x")).verdict, "incomplete")
        self.assertEqual(chawder.FileScanner(FakeAV("match", "Win.Test")).scan(("a.txt", b"x")).verdict, "malware_file")

    def test_eicar_fixture_when_av_missing(self):
        r = chawder.FileScanner(FakeAV("unavailable")).scan(("eicar.com", chawder.EICAR))
        self.assertEqual(r.verdict, "malware_file"); self.assertIn("av_fixture", self.codes(r))

    def test_zip_limits_and_executables(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("readme.txt", "x"); z.writestr("run.exe", "x")
        r = chawder.FileScanner(FakeAV("clear")).scan(("a.zip", buf.getvalue()))
        self.assertIn("archive_executable", self.codes(r))
        bomb = io.BytesIO()
        with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("zeros", b"\0" * (30 * 1024 * 1024))
        r = chawder.FileScanner(FakeAV("clear")).scan(("b.zip", bomb.getvalue()))
        self.assertIn("archive_limits", self.codes(r)); self.assertEqual(r.verdict, "incomplete")

    def test_qr_classification(self):
        for payload, kind in [("WIFI:S:x;T:WPA;P:y;;", "WIFI"), ("mailto:a@b.c", "mailto"), ("tel:+1", "tel"), ("SMSTO:1:hi", "sms"), ("otpauth://totp/x", "otpauth"), ("hello", "text")]:
            self.assertEqual(chawder.classify_qr(payload), kind)

    def test_sample_qr_decodes(self):
        data = (Path(__file__).resolve().parent.parent / "static" / "sample.png").read_bytes()
        r = chawder.ImageScanner(self.links).scan(data)
        self.assertEqual(r.verdict, "demo_phishing"); self.assertTrue(r.regions)


class Incidents(unittest.TestCase):
    def test_correlation_severity_and_replay(self):
        with tempfile.TemporaryDirectory() as d:
            repo = chawder.ScanRepository(Path(d) / "t.sqlite3")
            links = chawder.LinkScanner(NoReputation())
            a = repo.add("link", links.scan("https://wifi-renewal.example/connect"))
            b = repo.add("qr", links.scan("https://wifi-renewal.example/other"))
            c = repo.add("email", links.scan("https://login.shared-evil.test/x"))
            e = repo.add("screenshot", links.scan("https://shared-evil.test/y"))
            case = repo.create_case("t")
            repo.attach(case, a)
            self.assertEqual(repo.case(case)["links"], [])
            repo.attach(case, b)
            first = repo.case(case)
            self.assertEqual([l["kind"] for l in first["links"]], ["host"])
            self.assertEqual(first["timeline"][0], "high")           # demo phishing is high on its own
            repo.attach(case, c); repo.attach(case, e)
            kinds = {l["kind"] for l in repo.case(case)["links"]}
            self.assertEqual(kinds, {"host", "domain"})              # different subdomains share a registrable domain
            repo.decide(case, "host:wifi-renewal.example", "confirmed")
            self.assertEqual(repo.case(case)["severity"], "critical")
            repo.decide(case, "host:wifi-renewal.example", "dismissed")
            self.assertNotEqual(repo.case(case)["timeline"][1], "critical")

    def test_reputation_cache_survives_outage(self):
        with tempfile.TemporaryDirectory() as d:
            repo = chawder.ScanRepository(Path(d) / "t.sqlite3")
            class Flaky:
                up = True
                def lookup(self, url):
                    if not self.up: raise OSError
                    return {"SOCIAL_ENGINEERING"}
            flaky = Flaky(); cached = chawder.CachedReputation(flaky, repo)
            self.assertEqual(cached.lookup("https://x.test/"), {"SOCIAL_ENGINEERING"})
            flaky.up = False
            self.assertEqual(cached.lookup("https://x.test/"), {"SOCIAL_ENGINEERING"})
            self.assertIsNone(cached.lookup("https://other.test/"))


class Api(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.client = chawder.create_app(Path(self.tmp.name) / "t.sqlite3", StubEngine()).test_client()
        self.h = {"Host": "127.0.0.1:7860"}

    def tearDown(self): self.tmp.cleanup()

    def test_local_only_and_headers(self):
        self.assertEqual(self.client.get("/api/history", headers={"Host": "evil.test"}).status_code, 403)
        r = self.client.get("/api/history", headers=self.h)
        self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"])

    def test_ask_rejects_bad_language_safely(self):
        r = self.client.post("/api/scan/link", data={"text": "https://wifi-renewal.example/c"}, headers=self.h).get_json()
        a = self.client.post(f"/api/ask/{r['id']}", json={"intent": "why", "lang": "xx"}, headers=self.h)
        self.assertEqual(a.status_code, 200); self.assertIsNone(a.get_json()["answer"])

    def _face(self, red, shift=0):
        img = np.zeros((120, 160, 3), np.uint8)
        img[30 + shift:80 + shift, 40 + shift:90 + shift] = (255, 255, 255) if red else (255, 255, 200)
        if red: img[30 + shift, 40 + shift] = (0, 0, 255)
        return png(img)

    def test_face_flow_consent_match_nomatch_motion_delete(self):
        def enroll(consent):
            return self.client.post("/api/face/enroll", headers=self.h, data={
                "name": "Test Volunteer", "student_id": "TIU-001", "department": "IT", "consent": consent,
                "upload": (io.BytesIO(self._face(True)), "a.png")}, content_type="multipart/form-data")
        self.assertEqual(enroll("false").get_json()["status"], "consent_required")
        self.assertEqual(self.client.get("/api/face/profiles", headers=self.h).get_json(), [])
        self.assertEqual(enroll("true").get_json()["status"], "enrolled")
        profiles = self.client.get("/api/face/profiles", headers=self.h).get_json()
        self.assertNotIn("template", profiles[0])
        def check(frames):
            return self.client.post("/api/face/check", headers=self.h, content_type="multipart/form-data",
                                    data={"frames": [(io.BytesIO(f), f"{i}.png") for i, f in enumerate(frames)]}).get_json()
        hit = check([self._face(True, 0), self._face(True, 6), self._face(True, 12)])
        self.assertEqual(hit["status"], "match"); self.assertEqual(hit["profile"]["student_id"], "TIU-001")
        self.assertEqual(check([self._face(False, 0), self._face(False, 6)])["status"], "no_match")
        self.assertEqual(check([self._face(True, 0), self._face(True, 0)])["status"], "motion_failed")
        self.assertEqual(check([png(np.zeros((50, 50, 3), np.uint8))] * 2)["status"], "no_face")
        self.assertEqual(len(self.client.get("/api/history", headers=self.h).get_json()), 0)   # never logged as a scan
        self.client.delete("/api/face/profiles", headers=self.h)
        self.assertEqual(self.client.get("/api/face/profiles", headers=self.h).get_json(), [])

    def test_face_engine_unavailable_is_reported(self):
        c = chawder.create_app(Path(self.tmp.name) / "u.sqlite3").test_client()
        self.assertEqual(c.get("/api/face/status", headers=self.h).get_json()["engine"], "unavailable")


if __name__ == "__main__":
    unittest.main()
