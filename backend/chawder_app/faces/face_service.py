"""Face roster and matching. The browser sends 128-number face descriptors; Python decides who it is."""
from __future__ import annotations

import base64
import binascii
import io
import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from PIL import Image, UnidentifiedImageError

from ..core import InputError
from ..storage.repositories import FaceRepository

DESCRIPTOR_LENGTH = 128
MAX_FACES_PER_CALL = 10
MAX_SAMPLES = 5
MAX_THUMBNAIL = 64 * 1024


@dataclass(frozen=True)
class FaceMatch:
    person_id: int
    name: str
    distance: float


def validate_descriptor(value: Any) -> list[float]:
    if not isinstance(value, (list, tuple)) or len(value) != DESCRIPTOR_LENGTH:
        raise InputError("err_bad_descriptor")
    try:
        out = [float(v) for v in value]
    except (TypeError, ValueError) as exc:
        raise InputError("err_bad_descriptor") from exc
    if not all(math.isfinite(v) for v in out) or any(isinstance(v, bool) for v in value):
        raise InputError("err_bad_descriptor")
    return out


class FaceMatcher:
    def __init__(self, threshold: float = 0.5) -> None:
        self.threshold = threshold

    def match(self, descriptor: Sequence[float], roster: list[tuple[int, str, list[float]]]) -> FaceMatch | None:
        best: FaceMatch | None = None
        for person_id, name, sample in roster:
            distance = math.dist(descriptor, sample)
            if distance < self.threshold and (best is None or distance < best.distance):
                best = FaceMatch(person_id, name, distance)
        return best


class FaceService:
    def __init__(self, repo: FaceRepository, matcher: FaceMatcher) -> None:
        self.repo = repo
        self.matcher = matcher

    def match_many(self, faces: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not isinstance(faces, list):
            raise InputError("err_bad_descriptor")
        if len(faces) > MAX_FACES_PER_CALL:
            raise InputError("err_too_many_faces")
        checked = [(str(f.get("track_id", ""))[:40], validate_descriptor(f.get("descriptor"))) for f in faces]
        roster = self.repo.roster() if checked else []
        out = []
        for track_id, descriptor in checked:
            match = self.matcher.match(descriptor, roster)
            if match:
                confidence = round(max(0.0, 1 - match.distance / self.matcher.threshold), 2)
                out.append({"track_id": track_id, "matched": True, "name": match.name,
                            "distance": round(match.distance, 4), "confidence": confidence})
            else:
                out.append({"track_id": track_id, "matched": False, "name": None, "distance": None, "confidence": 0})
        return out

    @staticmethod
    def _name(name: Any) -> str:
        name = str(name or "").strip()
        if not 1 <= len(name) <= 80:
            raise InputError("err_bad_name")
        return name

    @staticmethod
    def _sample(sample: dict[str, Any]) -> tuple[list[float], bytes]:
        if int(sample.get("faces_found", 0)) != 1:
            raise InputError("err_face_count")
        descriptor = validate_descriptor(sample.get("descriptor"))
        try:
            thumbnail = base64.b64decode(str(sample.get("thumbnail_b64") or ""), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise InputError("err_bad_thumbnail") from exc
        if not thumbnail or len(thumbnail) > MAX_THUMBNAIL:
            raise InputError("err_bad_thumbnail")
        try:
            with Image.open(io.BytesIO(thumbnail)) as img:
                if img.format not in ("JPEG", "PNG", "WEBP"):
                    raise InputError("err_bad_thumbnail")
                img.verify()
        except (UnidentifiedImageError, OSError, SyntaxError) as exc:
            raise InputError("err_bad_thumbnail") from exc
        return descriptor, thumbnail

    def _samples(self, samples: Any) -> list[tuple[list[float], bytes]]:
        if not isinstance(samples, list) or not 1 <= len(samples) <= MAX_SAMPLES:
            raise InputError("err_sample_count")
        return [self._sample(s) for s in samples]

    def add_person(self, name: str, samples: list[dict[str, Any]]) -> int:
        name = self._name(name)
        checked = self._samples(samples)  # validate everything before writing anything
        person_id = self.repo.add_person(name)
        for descriptor, thumbnail in checked:
            self.repo.add_sample(person_id, descriptor, thumbnail)
        return person_id

    def rename(self, person_id: int, name: str) -> None:
        if not self.repo.exists(person_id):
            raise InputError("err_not_found")
        self.repo.rename(person_id, self._name(name))

    def add_samples(self, person_id: int, samples: list[dict[str, Any]]) -> None:
        if not self.repo.exists(person_id):
            raise InputError("err_not_found")
        for descriptor, thumbnail in self._samples(samples):
            self.repo.add_sample(person_id, descriptor, thumbnail)

    def delete(self, person_id: int) -> None:
        self.repo.delete_person(person_id)
