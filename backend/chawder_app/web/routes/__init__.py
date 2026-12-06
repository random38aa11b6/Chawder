from flask import Flask

from . import ai, faces, live, scans, tools


def register_routes(app: Flask) -> None:
    for module in (scans, tools, ai, faces, live):
        app.register_blueprint(module.bp)
