"""Request helpers: the visitor's IP, hashed IPs for rate limits, admin and same-origin guards."""
from __future__ import annotations

import hashlib
import hmac
import secrets
from functools import wraps
from typing import Any, Callable
from urllib.parse import urlsplit

from flask import current_app, g, jsonify, request

SESSION_COOKIE = "chawder_session"
_FALLBACK_SECRET = secrets.token_bytes(32)  # local dev without SESSION_SECRET: hashes change per process


def container():
    return current_app.extensions["chawder"]


def client_ip(req=None) -> str:
    req = req or request
    if container().settings.on_vercel:
        forwarded = req.headers.get("x-forwarded-for", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
        if req.headers.get("x-real-ip"):
            return req.headers["x-real-ip"].strip()
    return req.remote_addr or ""


def ip_hash(ip: str, secret: str) -> str:
    key = secret.encode() if secret else _FALLBACK_SECRET
    return hmac.new(key, ip.encode(), hashlib.sha256).hexdigest()


def visitor_hash() -> str:
    return ip_hash(client_ip(), container().settings.session_secret)


def admin_required(view: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(view)
    def wrapper(*args: Any, **kwargs: Any):
        admin = container().auth.current_admin(request.cookies.get(SESSION_COOKIE))
        if admin is None:
            return jsonify(error="err_auth"), 401
        g.admin = admin
        return view(*args, **kwargs)
    return wrapper


def same_origin_required(view: Callable[..., Any]) -> Callable[..., Any]:
    """Blocks cross-site form posts against cookie-authenticated endpoints (CSRF)."""
    @wraps(view)
    def wrapper(*args: Any, **kwargs: Any):
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            origin = request.headers.get("Origin")
            if origin:
                if urlsplit(origin).netloc.lower() != (request.host or "").lower():
                    return jsonify(error="err_origin"), 403
            elif request.headers.get("Sec-Fetch-Site") in ("cross-site", "same-site"):
                return jsonify(error="err_origin"), 403
        return view(*args, **kwargs)
    return wrapper
