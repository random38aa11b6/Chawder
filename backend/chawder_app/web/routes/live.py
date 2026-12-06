"""Read-only endpoints for the home page and monitoring."""
from __future__ import annotations

from flask import Blueprint, jsonify

from ..security import client_ip, container

bp = Blueprint("live", __name__, url_prefix="/api")


@bp.get("/health")
def health():
    return jsonify(container().health())


@bp.get("/whoami")
def whoami():
    return jsonify(container().ip_scanner.describe_visitor(client_ip()))


@bp.get("/threats/live")
def threats():
    return jsonify(container().live.snapshot())
