from __future__ import annotations

from flask import Blueprint, jsonify

from ...core import InputError
from ..security import container
from ._util import body

bp = Blueprint("faces", __name__, url_prefix="/api/faces")


@bp.post("/match")
def match():
    faces = body().get("faces")
    if not isinstance(faces, list):
        raise InputError("err_bad_descriptor")
    return jsonify(faces=container().face_service.match_many(faces))
