"""Generates the three demo photos. Everything is drawn here: no real person's photo is used."""
from __future__ import annotations

import io
import random
import zipfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

from .scanners.hidden_data import LsbCodec

ERBIL_CITADEL = (36.1912, 44.0094)
SECRET = "Meet at the north gate at 9 pm"


def landscape(width: int = 960, height: int = 640, seed: int = 7) -> Image.Image:
    rng = random.Random(seed)
    img = Image.new("RGB", (width, height))
    draw = ImageDraw.Draw(img)
    horizon = int(height * 0.55)
    for y in range(horizon):  # dusk sky
        t = y / horizon
        draw.line([(0, y), (width, y)], fill=(int(40 + 205 * t), int(60 + 110 * t), int(120 - 10 * t)))
    draw.ellipse([width * 0.62, horizon * 0.55, width * 0.62 + 90, horizon * 0.55 + 90], fill=(255, 226, 160))
    for layer, (color, amp) in enumerate((((74, 82, 120), 90), ((48, 54, 86), 70), ((26, 30, 50), 50))):
        points, y0 = [(0, height)], horizon - 40 + layer * 70
        for x in range(0, width + 20, 20):
            points.append((x, y0 - amp * abs(((x / 160 + layer) % 2) - 1) - rng.randint(0, 12)))
        points.append((width, height))
        draw.polygon(points, fill=color)
    noise = Image.effect_noise((width, height), 18).convert("RGB")
    return Image.blend(img, noise, 0.06).filter(ImageFilter.SMOOTH)


def _jpeg(img: Image.Image, exif=None) -> bytes:
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=90, **({"exif": exif} if exif is not None else {}))
    return buf.getvalue()


def _dms(value: float) -> tuple[float, float, float]:
    d = int(value)
    m = int((value - d) * 60)
    s = round(((value - d) * 60 - m) * 60, 2)
    return (float(d), float(m), s)


def make_samples(out_dir: str | Path) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    photo = landscape()

    exif = Image.Exif()
    exif[271], exif[272], exif[306] = "Samsung", "Galaxy S24", "2026:11:21 17:42:09"
    exif.get_ifd(0x8769)[36867] = "2026:11:21 17:42:09"
    lat, lon = ERBIL_CITADEL
    gps = exif.get_ifd(0x8825)
    gps.update({1: "N", 2: _dms(lat), 3: "E", 4: _dms(lon)})
    gps_path = out / "gps-landscape.jpg"
    gps_path.write_bytes(_jpeg(photo, exif))

    stego_path = out / "secret-message.png"
    LsbCodec().embed(landscape(seed=11), SECRET).save(stego_path, "PNG")

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("readme.txt", "This file was hidden after the end of a normal-looking photo.\n")
    appended_path = out / "appended-zip.jpg"
    appended_path.write_bytes(_jpeg(landscape(seed=3)) + archive.getvalue())
    return [gps_path, stego_path, appended_path]
