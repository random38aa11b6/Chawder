"""Opt-in face check for the exhibition.

Design rules (see README, "Face check"):
  * Only volunteers who enrol with an explicit consent flag are ever matched.
  * Only a numeric face template (embedding) and the volunteer's own typed
    details are stored, never photos. Camera frames are processed in memory.
  * Checks are never written to scan history.
  * Data stays in the local SQLite file and can be deleted from the UI.
"""
import json
import sqlite3
from abc import ABC, abstractmethod
from pathlib import Path

MATCH_THRESHOLD = 0.363   # cosine similarity recommended for OpenCV SFace
MOTION_MIN = 1.5          # mean grey-level change inside the face box between frames
MAX_FRAMES = 5


class EngineUnavailable(Exception):
    """Raised when the face models are not installed."""


class FaceEngine(ABC):
    @abstractmethod
    def faces(self, image):
        """Return [(box, embedding)] for each face in a BGR image."""

    @abstractmethod
    def ready(self):
        """True when the engine can run."""


class OpenCVFaceEngine(FaceEngine):
    """YuNet detector + SFace recognizer from the OpenCV model zoo (offline ONNX)."""
    DETECTOR = "face_detection_yunet_2023mar.onnx"
    RECOGNIZER = "face_recognition_sface_2021dec.onnx"

    def __init__(self, models_dir):
        self.dir = Path(models_dir)
        self._detector = self._recognizer = None

    def ready(self):
        return (self.dir / self.DETECTOR).is_file() and (self.dir / self.RECOGNIZER).is_file()

    def _load(self):
        if self._detector is None:
            if not self.ready():
                raise EngineUnavailable
            import cv2
            try:
                self._detector = cv2.FaceDetectorYN.create(str(self.dir / self.DETECTOR), "", (320, 320), 0.85)
                self._recognizer = cv2.FaceRecognizerSF.create(str(self.dir / self.RECOGNIZER), "")
            except (AttributeError, cv2.error) as error:
                raise EngineUnavailable from error

    def faces(self, image):
        self._load()
        height, width = image.shape[:2]
        self._detector.setInputSize((width, height))
        _, found = self._detector.detect(image)
        output = []
        for row in (found if found is not None else []):
            aligned = self._recognizer.alignCrop(image, row)
            feature = self._recognizer.feature(aligned).flatten().astype("float32")
            output.append((tuple(int(v) for v in row[:4]), feature))
        return output


class FaceRepository:
    def __init__(self, connect):
        self.connect = connect
        with self.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS face_profile (
                id INTEGER PRIMARY KEY, display_name TEXT NOT NULL, student_id TEXT NOT NULL,
                department TEXT NOT NULL, template TEXT NOT NULL,
                consent_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")

    def add(self, name, student_id, department, template):
        with self.connect() as db:
            return db.execute(
                "INSERT INTO face_profile(display_name,student_id,department,template) VALUES (?,?,?,?)",
                (name, student_id, department, json.dumps([float(v) for v in template]))).lastrowid

    def profiles(self):
        with self.connect() as db:
            return [dict(row) for row in db.execute(
                "SELECT id, display_name AS name, student_id, department, consent_at FROM face_profile ORDER BY id")]

    def templates(self):
        with self.connect() as db:
            return [(row["id"], row["display_name"], row["student_id"], row["department"], json.loads(row["template"]))
                    for row in db.execute("SELECT * FROM face_profile")]

    def delete(self, profile_id):
        with self.connect() as db:
            return db.execute("DELETE FROM face_profile WHERE id=?", (profile_id,)).rowcount

    def delete_all(self):
        with self.connect() as db:
            db.execute("DELETE FROM face_profile")


def cosine(a, b):
    import numpy as np
    a, b = np.asarray(a, dtype="float32"), np.asarray(b, dtype="float32")
    denominator = float(np.linalg.norm(a) * np.linalg.norm(b))
    return float(a @ b) / denominator if denominator else 0.0


def decode(data):
    import cv2
    import numpy as np
    return cv2.imdecode(np.frombuffer(data, dtype=np.uint8), cv2.IMREAD_COLOR)


def motion_between(first, second, box):
    """Mean absolute grey change inside the face box. Near zero = a frozen image."""
    import cv2
    x, y, w, h = box
    crops = []
    for image in (first, second):
        grey = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
        crop = grey[max(0, y):y + max(1, h), max(0, x):x + max(1, w)]
        crops.append(cv2.resize(crop, (64, 64)).astype("float32"))
    return float(abs(crops[0] - crops[1]).mean())


class FaceService:
    def __init__(self, engine, repository):
        self.engine, self.repo = engine, repository

    def status(self):
        return {"engine": "ready" if self.engine.ready() else "unavailable",
                "enrolled": len(self.repo.profiles())}

    def _single(self, image):
        found = self.engine.faces(image)
        if not found:
            return None, "no_face"
        if len(found) > 1:
            return None, "multiple_faces"
        return found[0], None

    def enroll(self, data, name, student_id, department, consent):
        if not consent:
            return {"status": "consent_required"}
        if not (data and name and student_id and department):
            return {"status": "missing_input"}
        image = decode(data)
        if image is None:
            return {"status": "bad_image"}
        try:
            face, problem = self._single(image)
        except EngineUnavailable:
            return {"status": "unavailable"}
        if problem:
            return {"status": problem}
        return {"status": "enrolled", "id": self.repo.add(name, student_id, department, face[1])}

    def check(self, frames):
        images = [decode(data) for data in frames[:MAX_FRAMES]]
        if len(images) < 2 or any(image is None for image in images):
            return {"status": "bad_image" if images else "missing_input"}
        try:
            detected = []
            for image in images:
                face, problem = self._single(image)
                if problem:
                    return {"status": problem}
                detected.append(face)
        except EngineUnavailable:
            return {"status": "unavailable"}
        # Basic anti-replay: the face must move between frames. This stops a frozen
        # image, but it is NOT full liveness detection (a waved photo can still pass).
        if motion_between(images[0], images[-1], detected[0][0]) < MOTION_MIN:
            return {"status": "motion_failed"}
        known = self.repo.templates()
        best_ids = []
        for _, embedding in detected:
            scored = [(cosine(embedding, template), pid, name, sid, dept) for pid, name, sid, dept, template in known]
            top = max(scored, default=None)
            best_ids.append(top if top and top[0] >= MATCH_THRESHOLD else None)
        first = best_ids[0]
        if first is None or any(item is None or item[1] != first[1] for item in best_ids):
            return {"status": "no_match"}
        return {"status": "match", "score": round(first[0], 3),
                "profile": {"id": first[1], "name": first[2], "student_id": first[3], "department": first[4]}}
