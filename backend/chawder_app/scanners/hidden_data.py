"""HiddenDataInspector: finds what a photo carries besides its pixels.

1. Metadata (EXIF GPS, device, dates, XMP, thumbnails).
2. Messages hidden in the lowest bit of each colour value (LSB steganography).
3. Files appended after the image's end marker.
"""
from __future__ import annotations

import base64
import hashlib
import io
import math
import os
from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PIL import Image, ImageOps, UnidentifiedImageError

from ..core import Finding, InputError, ScanResult, Scanner, Severity, Verdict
from .file import magic_type

Image.MAX_IMAGE_PIXELS = 50_000_000
MAX_BYTES = 4_000_000
_LOSSLESS = {"PNG", "BMP", "TIFF"}
_EXT_MIME = {"zip": "application/zip", "pdf": "application/pdf", "exe": "application/octet-stream"}


def _open(data: bytes) -> Image.Image:
    if len(data) > MAX_BYTES:
        raise InputError("err_too_large")
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
        return img
    except Image.DecompressionBombError as exc:
        raise InputError("err_image_too_large") from exc
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as exc:
        raise InputError("err_not_image") from exc


class LsbCodec:
    """Chawder's hiding format: CHWD | version | flags | uint32 length | payload, one bit per colour byte."""

    MAGIC = b"CHWD"
    VERSION = 1
    HEADER = 10

    @staticmethod
    def _key(password: str, salt: bytes) -> bytes:
        return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)

    def capacity(self, img: Image.Image) -> int:
        return (img.width * img.height * 3) // 8 - self.HEADER

    def embed(self, img: Image.Image, message: str, password: str | None = None) -> Image.Image:
        payload, flags = message.encode("utf-8"), 0
        if password:
            salt, nonce = os.urandom(16), os.urandom(12)
            payload = salt + nonce + AESGCM(self._key(password, salt)).encrypt(nonce, payload, None)
            flags = 1
        rgb = img.convert("RGB")
        if len(payload) > self.capacity(rgb):
            raise InputError("err_message_too_long")
        blob = self.MAGIC + bytes([self.VERSION, flags]) + len(payload).to_bytes(4, "big") + payload
        pixels = bytearray(rgb.tobytes())
        for i, byte in enumerate(blob):
            for b in range(8):
                index = i * 8 + b
                pixels[index] = (pixels[index] & 0xFE) | ((byte >> (7 - b)) & 1)
        return Image.frombytes("RGB", rgb.size, bytes(pixels))

    @staticmethod
    def _read(pixels: bytes, start: int, count: int) -> bytes:
        out = bytearray()
        for i in range(start, start + count):
            value = 0
            for b in range(8):
                value = (value << 1) | (pixels[i * 8 + b] & 1)
            out.append(value)
        return bytes(out)

    def header(self, img: Image.Image) -> tuple[int, int] | None:
        """(flags, length) when the image carries a Chawder message, otherwise None."""
        rgb = img.convert("RGB")
        if self.capacity(rgb) <= 0:
            return None
        pixels = rgb.tobytes()
        head = self._read(pixels, 0, self.HEADER)
        if head[:4] != self.MAGIC or head[4] != self.VERSION:
            return None
        length = int.from_bytes(head[6:10], "big")
        return (head[5], length) if length <= self.capacity(rgb) else None

    def extract(self, img: Image.Image, password: str | None = None) -> str | None:
        found = self.header(img)
        if not found:
            return None
        flags, length = found
        payload = self._read(img.convert("RGB").tobytes(), self.HEADER, length)
        if flags & 1:
            if not password or len(payload) < 29:
                raise InputError("err_stego_password")
            salt, nonce, ciphertext = payload[:16], payload[16:28], payload[28:]
            try:
                payload = AESGCM(self._key(password, salt)).decrypt(nonce, ciphertext, None)
            except InvalidTag as exc:
                raise InputError("err_stego_password") from exc
        return payload.decode("utf-8", errors="replace")


def _rational(value) -> float:
    try:
        return float(value)
    except (TypeError, ZeroDivisionError):
        return 0.0


def _dms(values, ref: str) -> float | None:
    try:
        d, m, s = (_rational(v) for v in values)
    except (TypeError, ValueError):
        return None
    decimal = d + m / 60 + s / 3600
    return -decimal if ref in ("S", "W") else decimal


def _upper_tail_chi2(chi: float, df: int) -> float:
    """P(X > chi) for a chi-square variable (Wilson-Hilferty approximation; no SciPy needed)."""
    if df <= 0:
        return 0.0
    z = ((chi / df) ** (1 / 3) - (1 - 2 / (9 * df))) / math.sqrt(2 / (9 * df))
    return 0.5 * math.erfc(z / math.sqrt(2))


def lsb_pair_probability(img: Image.Image) -> float:
    """Westfeld-Pfitzmann chi-square attack: values near 1 mean pairs of values were evened out by LSB embedding."""
    hist = img.convert("RGB").histogram()
    probabilities = []
    for channel in range(3):
        h = hist[channel * 256:(channel + 1) * 256]
        chi, pairs = 0.0, 0
        for k in range(0, 256, 2):
            expected = (h[k] + h[k + 1]) / 2
            if expected > 4:
                chi += (h[k] - expected) ** 2 / expected
                pairs += 1
        if pairs >= 20:
            probabilities.append(_upper_tail_chi2(chi, pairs - 1))
    probabilities.sort()
    return probabilities[len(probabilities) // 2] if probabilities else 0.0


def image_end(data: bytes) -> int | None:
    """Offset just after the image's own data (JPEG EOI / PNG IEND), or None if unknown."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = 8
        while pos + 8 <= len(data):
            length = int.from_bytes(data[pos:pos + 4], "big")
            kind = data[pos + 4:pos + 8]
            pos += 12 + length
            if kind == b"IEND":
                return min(pos, len(data))
        return None
    if data.startswith(b"\xff\xd8"):
        pos = 2
        while pos + 4 <= len(data):
            if data[pos] != 0xFF:
                return None
            marker = data[pos + 1]
            if marker == 0xD9:
                return pos + 2
            if marker in (0x01, *range(0xD0, 0xD8)):
                pos += 2
                continue
            length = int.from_bytes(data[pos + 2:pos + 4], "big")
            pos += 2 + length
            if marker == 0xDA:  # entropy-coded data until the next real marker
                while pos + 1 < len(data):
                    if data[pos] == 0xFF and data[pos + 1] not in (0x00, *range(0xD0, 0xD8)):
                        break
                    pos += 1
        return None
    return None


class HiddenDataInspector(Scanner):
    kind = "hidden"

    def __init__(self, codec: LsbCodec | None = None) -> None:
        self.codec = codec or LsbCodec()

    # -- scanning -------------------------------------------------------------
    def scan(self, request: Mapping[str, Any]) -> ScanResult:
        data = bytes(request.get("data") or b"")
        name = str(request.get("name") or "image")[:255]
        img = _open(data)
        result = ScanResult(self.kind, name, Verdict.NO_THREATS_DETECTED,
                            checks_run=["metadata", "steganography", "appended_data"])
        result.details.update(format=img.format, width=img.width, height=img.height, metadata={}, message=None,
                              appended=None, sha256=hashlib.sha256(data).hexdigest())
        result.add_pivot("hash", result.details["sha256"])
        self._metadata(result, img, data)
        self._stego(result, img, request.get("password"))
        self._appended(result, data)
        result.details["bitplane_png_b64"] = self._bitplane(img)
        if result.has_severity(Severity.HIGH):
            result.verdict = Verdict.SUSPICIOUS
        return result

    def _metadata(self, result: ScanResult, img: Image.Image, data: bytes) -> None:
        meta = result.details["metadata"]
        exif = img.getexif()
        gps = exif.get_ifd(0x8825) if exif else {}
        if gps and 2 in gps and 4 in gps:
            lat, lon = _dms(gps[2], gps.get(1, "N")), _dms(gps[4], gps.get(3, "E"))
            if lat is not None and lon is not None and (lat or lon):
                meta["gps"] = {"lat": round(lat, 6), "lon": round(lon, 6)}
                result.findings.append(Finding.of("gps_location", Severity.HIGH, lat=lat, lon=lon))
        make, model = str(exif.get(271, "")).strip("\x00 "), str(exif.get(272, "")).strip("\x00 ")
        if make or model:
            device = model if model.lower().startswith(make.lower()) else f"{make} {model}".strip()
            meta["device"] = device
            result.findings.append(Finding.of("device_info", Severity.LOW, device=device))
        taken = exif.get_ifd(0x8769).get(36867) if exif else None
        taken = taken or exif.get(306)
        if taken:
            meta["taken"] = str(taken)
            result.findings.append(Finding.of("timestamp", Severity.INFO, taken=str(taken)))
        if exif.get(305):
            meta["software"] = str(exif.get(305))
        if img.info.get("xmp") or b"<x:xmpmeta" in data[:200_000]:
            result.findings.append(Finding.of("xmp_metadata", Severity.LOW))
        if data.startswith(b"\xff\xd8") and data[:200_000].count(b"\xff\xd8\xff") > 1:
            result.findings.append(Finding.of("embedded_thumbnail", Severity.LOW))

    def _stego(self, result: ScanResult, img: Image.Image, password: str | None) -> None:
        header = self.codec.header(img)
        if header:
            flags, length = header
            try:
                message = self.codec.extract(img, password)
            except InputError:
                result.findings.append(Finding.of("stego_encrypted", Severity.HIGH, bytes=length,
                                                  wrong_password=bool(password)))
                result.details["needs_password"] = True
                return
            result.details["message"] = message
            result.findings.append(Finding.of("stego_message", Severity.HIGH, length=len(message or ""),
                                              encrypted=bool(flags & 1)))
            return
        if img.format in _LOSSLESS:
            probability = lsb_pair_probability(img)
            result.details["lsb_probability"] = round(probability, 3)
            if probability > 0.95:
                result.findings.append(Finding.of("lsb_anomaly", Severity.MEDIUM, probability=round(probability, 3)))

    def _appended(self, result: ScanResult, data: bytes) -> None:
        end = image_end(data)
        if end is None or end >= len(data):
            return
        tail = data[end:]
        if len(tail) < 16 or not tail.strip(b"\x00"):
            return
        kind = magic_type(tail) or "unknown"
        result.details["appended"] = {"offset": end, "size": len(tail), "type": kind}
        result.findings.append(Finding.of("appended_data", Severity.HIGH, offset=end, size=len(tail), type=kind))

    @staticmethod
    def _bitplane(img: Image.Image) -> str:
        rgb = img.convert("RGB")
        r, g, b = rgb.split()
        plane = Image.merge("RGB", [ch.point(lambda v: 255 if v & 1 else 0) for ch in (r, g, b)]).convert("L")
        plane.thumbnail((512, 512), Image.Resampling.NEAREST)
        buf = io.BytesIO()
        plane.save(buf, "PNG", optimize=True)
        return base64.b64encode(buf.getvalue()).decode("ascii")

    # -- tools ----------------------------------------------------------------
    def hide(self, data: bytes, message: str, password: str | None) -> bytes:
        if not message or len(message) > 2000:
            raise InputError("err_message_length")
        img = ImageOps.exif_transpose(_open(data))
        hidden = self.codec.embed(img, message, password or None)
        buf = io.BytesIO()
        hidden.save(buf, "PNG")  # lossless: JPEG compression would destroy the message
        return buf.getvalue()

    def clean(self, data: bytes) -> tuple[bytes, str]:
        img = _open(data)
        fmt = "JPEG" if img.format == "JPEG" else "PNG"
        pixels = ImageOps.exif_transpose(img)
        if fmt == "JPEG" and pixels.mode not in ("RGB", "L"):
            pixels = pixels.convert("RGB")
        elif pixels.mode in ("P", "PA", "1"):  # palette images: a bare paste would drop the colours
            pixels = pixels.convert("RGBA")
        fresh = Image.new(pixels.mode, pixels.size)
        fresh.paste(pixels)  # a new image carries no metadata
        buf = io.BytesIO()
        fresh.save(buf, fmt, **({"quality": 95} if fmt == "JPEG" else {}))
        return buf.getvalue(), f"image/{fmt.lower()}"

    def extract_appended(self, data: bytes) -> tuple[bytes, str]:
        _open(data)
        end = image_end(data)
        if end is None or end >= len(data):
            raise InputError("err_nothing_appended")
        tail = data[end:]
        return tail, magic_type(tail) or "bin"
