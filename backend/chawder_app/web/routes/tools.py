"""Tools that transform instead of judge: the password lab and the hidden-data workshop. Nothing is stored."""
from __future__ import annotations

import io
from pathlib import PurePath

from flask import Blueprint, jsonify, request, send_file

from ...core import InputError
from ..security import container
from ._util import body, upload

bp = Blueprint("tools", __name__, url_prefix="/api")


def _stem(name: str) -> str:
    stem = "".join(c for c in PurePath(name).stem if c.isalnum() or c in "-_")[:60]
    return stem or "image"


@bp.post("/password/lab")
def password_lab():
    return jsonify(container().password_lab.run(str(body().get("password") or "")))


@bp.post("/password/decrypt")
def password_decrypt():
    data = body()
    plaintext = container().password_lab.decrypt(str(data.get("algorithm") or ""), str(data.get("key") or ""),
                                                 str(data.get("nonce") or ""), str(data.get("ciphertext") or ""))
    return jsonify(plaintext=plaintext)


@bp.post("/hidden/hide")
def hidden_hide():
    name, data = upload()
    message = request.form.get("message") or ""
    png = container().hidden.hide(data, message, request.form.get("password") or None)
    return send_file(io.BytesIO(png), mimetype="image/png", as_attachment=True,
                     download_name=f"{_stem(name)}-chawder.png")


@bp.post("/hidden/clean")
def hidden_clean():
    name, data = upload()
    cleaned, mime = container().hidden.clean(data)
    ext = "jpg" if mime == "image/jpeg" else "png"
    return send_file(io.BytesIO(cleaned), mimetype=mime, as_attachment=True,
                     download_name=f"{_stem(name)}-clean.{ext}")


@bp.post("/hidden/extract")
def hidden_extract():
    name, data = upload()
    tail, ext = container().hidden.extract_appended(data)
    if not tail:
        raise InputError("err_nothing_appended")
    return send_file(io.BytesIO(tail), mimetype="application/octet-stream", as_attachment=True,
                     download_name=f"{_stem(name)}-hidden.{ext}")
