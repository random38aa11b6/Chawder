"""Vercel entry point: every /api/* request is rewritten here and served by the Flask app."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from chawder_app.web.app import create_app  # noqa: E402

app = create_app()
