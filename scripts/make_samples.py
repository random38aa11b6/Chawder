"""Usage: python scripts/make_samples.py src/assets/samples"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from chawder_app.samples import make_samples  # noqa: E402

if __name__ == "__main__":
    for path in make_samples(sys.argv[1] if len(sys.argv) > 1 else "src/assets/samples"):
        print(path)
