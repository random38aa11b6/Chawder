"""Flask application factory."""
from __future__ import annotations

from flask import Flask

from ..config import Settings
from .deps import Container
from .errors import register_error_handlers
from .routes import register_routes

MAX_UPLOAD = 4_400_000  # Vercel allows 4.5 MB request bodies


def create_app(settings: Settings | None = None, container: Container | None = None) -> Flask:
    settings = settings or Settings.from_env()
    app = Flask(__name__)
    app.config.update(MAX_CONTENT_LENGTH=MAX_UPLOAD, JSON_SORT_KEYS=False)
    app.json.sort_keys = False
    app.extensions["chawder"] = container or Container.build(settings)
    register_error_handlers(app)
    register_routes(app)

    @app.after_request
    def api_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    return app
