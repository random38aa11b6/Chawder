import base64
import io

import pytest
from PIL import Image

from chawder_app.core import InputError, Verdict
from chawder_app.samples import make_samples
from chawder_app.scanners.hidden_data import HiddenDataInspector, LsbCodec

codes = lambda result: {f.code for f in result.findings}


def png_bytes(img):
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def plain_image():
    img = Image.new("RGB", (120, 80))
    img.putdata([((x * 3) % 256, (y * 5) % 256, 128) for y in range(80) for x in range(120)])
    return img


@pytest.fixture(scope="module")
def samples(tmp_path_factory):
    out = tmp_path_factory.mktemp("samples")
    make_samples(out)
    return {p.name: p.read_bytes() for p in out.iterdir()}


def test_roundtrip_plain():
    codec = LsbCodec()
    assert codec.extract(codec.embed(plain_image(), "hello سڵاو")) == "hello سڵاو"


def test_roundtrip_with_password():
    codec = LsbCodec()
    hidden = codec.embed(plain_image(), "secret", password="pw123")
    assert codec.extract(hidden, password="pw123") == "secret"


def test_wrong_password_errors():
    codec = LsbCodec()
    hidden = codec.embed(plain_image(), "secret", password="pw123")
    for bad in (None, "nope"):
        with pytest.raises(InputError) as err:
            codec.extract(hidden, password=bad)
        assert err.value.message_key == "err_stego_password"


def test_message_too_long():
    with pytest.raises(InputError) as err:
        LsbCodec().embed(Image.new("RGB", (10, 10)), "x" * 500)
    assert err.value.message_key == "err_message_too_long"


def test_no_message_returns_none():
    assert LsbCodec().extract(plain_image()) is None


def test_gps_found_in_sample(samples):
    result = HiddenDataInspector().scan({"name": "gps-landscape.jpg", "data": samples["gps-landscape.jpg"]})
    gps = next(f for f in result.findings if f.code == "gps_location")
    assert round(gps.evidence["lat"], 2) == 36.19 and round(gps.evidence["lon"], 2) == 44.01
    assert "device_info" in codes(result) and result.verdict is Verdict.SUSPICIOUS
    assert result.details["metadata"]["device"] == "Samsung Galaxy S24"


def test_stego_sample_reveals_message(samples):
    result = HiddenDataInspector().scan({"name": "secret-message.png", "data": samples["secret-message.png"]})
    assert result.details["message"] == "Meet at the north gate at 9 pm"
    assert "stego_message" in codes(result)
    plane = Image.open(io.BytesIO(base64.b64decode(result.details["bitplane_png_b64"])))
    assert max(plane.size) <= 512


def test_appended_zip_detected(samples):
    inspector = HiddenDataInspector()
    data = samples["appended-zip.jpg"]
    result = inspector.scan({"name": "appended-zip.jpg", "data": data})
    appended = next(f for f in result.findings if f.code == "appended_data")
    assert appended.evidence["type"] == "zip"
    extracted, ext = inspector.extract_appended(data)
    assert extracted.startswith(b"PK\x03\x04") and ext == "zip"


def test_clean_strips_exif(samples):
    inspector = HiddenDataInspector()
    cleaned, mime = inspector.clean(samples["gps-landscape.jpg"])
    assert mime == "image/jpeg"
    result = inspector.scan({"name": "clean.jpg", "data": cleaned})
    assert "gps_location" not in codes(result)


def test_hide_then_scan_reveals():
    inspector = HiddenDataInspector()
    png = inspector.hide(png_bytes(plain_image()), "north gate", None)
    assert png.startswith(b"\x89PNG")
    assert inspector.scan({"name": "x.png", "data": png}).details["message"] == "north gate"


def test_encrypted_message_needs_password():
    inspector = HiddenDataInspector()
    png = inspector.hide(png_bytes(plain_image()), "north gate", "pw")
    locked = inspector.scan({"name": "x.png", "data": png})
    assert "stego_encrypted" in codes(locked) and locked.details.get("message") is None
    assert inspector.scan({"name": "x.png", "data": png, "password": "pw"}).details["message"] == "north gate"


def test_rejects_non_image():
    with pytest.raises(InputError) as err:
        HiddenDataInspector().scan({"name": "x.png", "data": b"hello"})
    assert err.value.message_key == "err_not_image"


def test_clean_photo_no_threats():
    result = HiddenDataInspector().scan({"name": "plain.png", "data": png_bytes(plain_image())})
    assert result.verdict is Verdict.NO_THREATS_DETECTED


@pytest.mark.parametrize("fmt", ["PNG", "GIF"])
def test_clean_keeps_palette_colours(fmt):
    img = Image.new("RGB", (40, 30), (220, 20, 20)).convert("P", palette=Image.ADAPTIVE, colors=4)
    buf = io.BytesIO()
    img.save(buf, fmt)
    cleaned, _ = HiddenDataInspector().clean(buf.getvalue())
    r, g, b = Image.open(io.BytesIO(cleaned)).convert("RGB").getpixel((5, 5))
    assert r > 200 and g < 40 and b < 40
