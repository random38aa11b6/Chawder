"""Every API error is JSON with a translatable key; internals are never leaked."""
from __future__ import annotations

import logging

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

from ..core import InputError, ProviderUnavailable

log = logging.getLogger("chawder")
NOT_FOUND_KEYS = {"err_not_found"}


def register_error_handlers(app: Flask) -> None:
    @app.errorhandler(InputError)
    def input_error(exc: InputError):
        status = 404 if exc.message_key in NOT_FOUND_KEYS else 400
        return jsonify(error=exc.message_key), status

    @app.errorhandler(RequestEntityTooLarge)
    def too_large(exc):
        return jsonify(error="err_too_large"), 413

    @app.errorhandler(ProviderUnavailable)
    def provider(exc: ProviderUnavailable):
        log.warning("provider unavailable: %s (%s)", exc.provider, request.path)
        return jsonify(error="err_provider"), 503

    @app.errorhandler(HTTPException)
    def http_error(exc: HTTPException):
        key = {404: "err_not_found", 405: "err_method", 400: "err_bad_request"}.get(exc.code or 500, "err_http")
        return jsonify(error=key), exc.code or 500

    @app.errorhandler(Exception)
    def unexpected(exc: Exception):
        log.error("unhandled %s on %s %s", type(exc).__name__, request.method, request.path)
        return jsonify(error="err_internal"), 500
