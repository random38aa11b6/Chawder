"""Scanning routes. Every scan is stored and gets a public id for sharing and the AI."""
from __future__ import annotations

import base64
from urllib.parse import unquote
import binascii

from flask import Blueprint, jsonify, request

from ...core import InputError, ScanResult, Verdict
from ..security import container
from ._util import body, upload

bp = Blueprint("scans", __name__, url_prefix="/api")

PUBLIC_DROP = {"id"}


def saved(result: ScanResult):
    container().scans.save(result)
    return jsonify(result.to_dict())


def run(kind: str, request_data: dict):
    return saved(container().registry.get(kind).scan(request_data))


@bp.post("/scan/link")
def scan_link():
    return run("url", {"url": str(body().get("url") or "")})


@bp.post("/scan/qr")
def scan_qr():
    data = body()
    return run("qr", {"payload": str(data.get("payload") or ""), "box": data.get("box")})


@bp.post("/scan/ip")
def scan_ip():
    return run("ip", {"query": str(body().get("query") or "")})


@bp.post("/scan/file")
def scan_file():
    if request.files:
        name, data = upload()
        return run("file", {"name": name, "data": data})
    data = body()
    try:
        header = base64.b64decode(str(data.get("header_b64") or ""), validate=True)[:4096]
    except (binascii.Error, ValueError) as exc:
        raise InputError("err_bad_request") from exc
    try:
        size = int(data.get("size") or 0)
    except (TypeError, ValueError) as exc:
        raise InputError("err_bad_request") from exc
    return run("file", {"name": str(data.get("name") or "file"), "size": size,
                        "sha256": str(data.get("sha256") or ""), "header": header})


@bp.post("/scan/file/submit")
def submit_file():
    if request.form.get("consent") != "yes":
        raise InputError("err_consent")
    name, data = upload()
    return jsonify(container().file_scanner.submit(name, data))


@bp.get("/scan/file/analysis/<analysis_id>")
def file_analysis(analysis_id: str):
    # VirusTotal ids end in "=="; behind Vercel's rewrite the browser's %3D arrives encoded twice
    for _ in range(2):
        analysis_id = unquote(analysis_id)
    if not analysis_id.replace("-", "").replace("=", "").isalnum() or len(analysis_id) > 200:
        raise InputError("err_bad_request")
    result = container().file_scanner.poll(analysis_id)
    if result.verdict is Verdict.INCOMPLETE:
        return jsonify(result.to_dict())
    return saved(result)


@bp.post("/scan/hidden")
def scan_hidden():
    name, data = upload()
    return run("hidden", {"name": name, "data": data, "password": request.form.get("password") or None})


@bp.get("/scans/<public_id>")
def get_scan(public_id: str):
    scan = container().scans.get_public(public_id) if len(public_id) == 32 else None
    if scan is None:
        raise InputError("err_not_found")
    return jsonify({k: v for k, v in scan.items() if k not in PUBLIC_DROP})
