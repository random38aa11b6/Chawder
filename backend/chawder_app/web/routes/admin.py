"""Admin console API: login, the face roster, scan history and incident cases."""
from __future__ import annotations

from datetime import datetime, timezone

from flask import Blueprint, Response, g, jsonify, request

from ...auth.auth_service import SESSION_TTL, InvalidCredentials, LoginLocked
from ...core import InputError
from ..security import SESSION_COOKIE, admin_required, client_ip, container, same_origin_required
from ._util import body

bp = Blueprint("admin", __name__, url_prefix="/api/admin")


def _no_content() -> Response:
    return Response(status=204)


def _secure_cookie() -> bool:
    settings = container().settings
    local = (request.host or "").split(":")[0] in ("localhost", "127.0.0.1")
    return settings.production or not local


@bp.errorhandler(InvalidCredentials)
def invalid(exc):
    return jsonify(error="err_login"), 401


@bp.errorhandler(LoginLocked)
def locked(exc):
    return jsonify(error="err_locked"), 429


@bp.post("/login")
@same_origin_required
def login():
    data = body()
    token = container().auth.login(str(data.get("username") or "")[:80], str(data.get("password") or "")[:256],
                                   client_ip())
    admin = container().auth.current_admin(token)
    response = jsonify(username=admin.username if admin else "")
    response.set_cookie(SESSION_COOKIE, token, max_age=int(SESSION_TTL.total_seconds()), httponly=True,
                        secure=_secure_cookie(), samesite="Strict", path="/")
    return response


@bp.post("/logout")
@admin_required
@same_origin_required
def logout():
    container().auth.logout(request.cookies.get(SESSION_COOKIE))
    response = _no_content()
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, secure=_secure_cookie(), samesite="Strict")
    return response


@bp.get("/me")
@admin_required
def me():
    return jsonify(username=g.admin.username)


@bp.post("/password")
@admin_required
@same_origin_required
def change_password():
    data = body()
    container().auth.change_password(g.admin.id, str(data.get("old") or ""), str(data.get("new") or "")[:256],
                                     keep_token=request.cookies.get(SESSION_COOKIE))
    return _no_content()


# -- face roster ------------------------------------------------------------------
@bp.get("/people")
@admin_required
def people():
    return jsonify(container().faces.people())


@bp.post("/people")
@admin_required
@same_origin_required
def add_person():
    data = body()
    return jsonify(id=container().face_service.add_person(data.get("name"), data.get("samples")))


@bp.patch("/people/<int:person_id>")
@admin_required
@same_origin_required
def rename_person(person_id: int):
    container().face_service.rename(person_id, body().get("name"))
    return _no_content()


@bp.delete("/people/<int:person_id>")
@admin_required
@same_origin_required
def delete_person(person_id: int):
    container().face_service.delete(person_id)
    return _no_content()


@bp.post("/people/<int:person_id>/samples")
@admin_required
@same_origin_required
def add_samples(person_id: int):
    container().face_service.add_samples(person_id, body().get("samples"))
    return _no_content()


# -- history and cases -------------------------------------------------------------
@bp.get("/scans")
@admin_required
def scans():
    args = request.args
    since = None
    if args.get("since"):
        try:
            since = datetime.fromtimestamp(float(args["since"]), tz=timezone.utc)
        except (ValueError, OverflowError) as exc:
            raise InputError("err_bad_request") from exc
    try:
        limit = int(args.get("limit", 200))
    except ValueError as exc:
        raise InputError("err_bad_request") from exc
    return jsonify(container().scans.list(kind=args.get("kind") or None, verdict=args.get("verdict") or None,
                                          since=since, limit=limit))


@bp.get("/scans/<int:scan_id>")
@admin_required
def scan_detail(scan_id: int):
    scan = container().scans.get(scan_id)
    if scan is None:
        raise InputError("err_not_found")
    return jsonify(scan)


@bp.post("/scans/<int:scan_id>/replay")
@admin_required
@same_origin_required
def replay(scan_id: int):
    return jsonify(container().incidents.replay(scan_id).to_dict())


@bp.get("/cases")
@admin_required
def cases():
    return jsonify(container().incidents.cases())


@bp.patch("/cases")
@admin_required
@same_origin_required
def update_case():
    data = body()
    try:
        container().incidents.set_status(str(data.get("kind") or ""), str(data.get("value") or "")[:2000],
                                         str(data.get("status") or ""), str(data.get("note") or ""))
    except ValueError as exc:
        raise InputError("err_bad_request") from exc
    return _no_content()
