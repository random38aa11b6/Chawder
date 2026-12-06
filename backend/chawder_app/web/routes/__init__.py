from flask import Flask

from . import admin, ai, faces, live, scans, tools


def register_routes(app: Flask) -> None:
    for module in (scans, tools, ai, faces, live, admin):
        app.register_blueprint(module.bp)
