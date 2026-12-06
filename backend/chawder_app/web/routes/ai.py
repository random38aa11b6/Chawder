from __future__ import annotations

from flask import Blueprint, jsonify

from ...core import InputError
from ..security import container, visitor_hash
from ._util import body

bp = Blueprint("ai", __name__, url_prefix="/api/ai")
LANGS = {"en", "ckb", "ar", "fa", "tr", "ru"}


def _lang(data: dict) -> str:
    lang = str(data.get("lang") or "en")
    return lang if lang in LANGS else "en"


def _scan(public_id) -> dict | None:
    if not public_id:
        return None
    scan = container().scans.get_public(str(public_id)) if len(str(public_id)) == 32 else None
    if scan is None:
        raise InputError("err_not_found")
    return scan


@bp.post("/explain")
def explain():
    data = body()
    scan = _scan(data.get("public_id"))
    if scan is None:
        raise InputError("err_not_found")
    return jsonify(container().assistant.explain(scan, _lang(data), visitor_hash()))


@bp.post("/chat")
def chat():
    data = body()
    history = data.get("history") if isinstance(data.get("history"), list) else []
    page = str(data.get("page"))[:30] if data.get("page") else None
    return jsonify(container().assistant.chat(str(data.get("question") or ""), history, _lang(data),
                                              visitor_hash(), scan=_scan(data.get("public_id")), page=page))
