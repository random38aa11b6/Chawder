import base64
import io
import math

import pytest
from PIL import Image

from chawder_app.core import InputError
from chawder_app.faces.face_service import FaceMatcher, FaceService
from chawder_app.storage.repositories import FaceRepository


def thumb():
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), (120, 90, 80)).save(buf, "JPEG")
    return base64.b64encode(buf.getvalue()).decode()


def vec(first, rest=0.0):
    return [first] + [rest] * 127


def sample(descriptor, faces=1):
    return {"descriptor": descriptor, "faces_found": faces, "thumbnail_b64": thumb()}


@pytest.fixture
def service(db):
    return FaceService(FaceRepository(db), FaceMatcher(0.5))


def test_match_nearest_under_threshold(service):
    service.add_person("Alice", [sample(vec(0.0))])
    service.add_person("Bob", [sample(vec(0.75))])
    out = service.match_many([{"track_id": "t1", "descriptor": vec(0.3)}])[0]
    assert out["matched"] and out["name"] == "Alice" and out["distance"] == pytest.approx(0.3)
    assert 0 < out["confidence"] <= 1


def test_no_match_over_threshold(service):
    service.add_person("Alice", [sample(vec(0.0))])
    out = service.match_many([{"track_id": "t1", "descriptor": vec(0.9)}])[0]
    assert out == {"track_id": "t1", "matched": False, "name": None, "distance": None, "confidence": 0}


def test_empty_roster_matches_nobody(service):
    assert service.match_many([{"track_id": "a", "descriptor": vec(0.1)}])[0]["matched"] is False


@pytest.mark.parametrize("bad", [[0.1] * 127, [math.nan] + [0.0] * 127, ["x"] * 128])
def test_rejects_bad_descriptor(service, bad):
    with pytest.raises(InputError) as err:
        service.match_many([{"track_id": "t", "descriptor": bad}])
    assert err.value.message_key == "err_bad_descriptor"


def test_rejects_multiple_faces(service):
    with pytest.raises(InputError) as err:
        service.add_person("Group", [sample(vec(0.1), faces=2)])
    assert err.value.message_key == "err_face_count"


def test_rejects_bad_name_and_sample_count(service):
    with pytest.raises(InputError):
        service.add_person("", [sample(vec(0.1))])
    with pytest.raises(InputError):
        service.add_person("Too many", [sample(vec(0.1))] * 6)


def test_delete_person_removes_samples(db, service):
    person = service.add_person("Alice", [sample(vec(0.0)), sample(vec(0.05))])
    repo = FaceRepository(db)
    assert repo.people()[0]["samples"] == 2 and repo.people()[0]["thumbnail_b64"]
    repo.delete_person(person)
    assert repo.people() == [] and db.query("SELECT * FROM face_samples") == []


def test_rename_and_add_samples(db, service):
    person = service.add_person("Alice", [sample(vec(0.0))])
    service.rename(person, "Alice Smith")
    service.add_samples(person, [sample(vec(0.02))])
    people = FaceRepository(db).people()
    assert people[0]["name"] == "Alice Smith" and people[0]["samples"] == 2


def test_max_faces_per_call(service):
    with pytest.raises(InputError) as err:
        service.match_many([{"track_id": str(i), "descriptor": vec(0.1)} for i in range(11)])
    assert err.value.message_key == "err_too_many_faces"
