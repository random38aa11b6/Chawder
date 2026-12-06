from __future__ import annotations

from typing import Any

from flask import request

from ...core import InputError


def body() -> dict[str, Any]:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise InputError("err_bad_request")
    return data


def upload(field: str = "file") -> tuple[str, bytes]:
    file = request.files.get(field)
    if file is None:
        raise InputError("err_no_file")
    return (file.filename or "file")[:255], file.read()
