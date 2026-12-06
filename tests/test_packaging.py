"""Vercel installs Python packages from pyproject.toml, so it must list everything requirements.txt does."""
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_declares_the_runtime_dependencies():
    wanted = {line.strip() for line in (ROOT / "requirements.txt").read_text().splitlines()
              if line.strip() and not line.startswith("#")}
    declared = set(tomllib.loads((ROOT / "pyproject.toml").read_text())["project"].get("dependencies", []))
    assert wanted and declared == wanted
