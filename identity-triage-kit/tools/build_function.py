"""Assemble the Function deployment package in dist/function/ (and a zip next to it).

The package holds function_app.py + handlers.py plus the exact itk/, scoring/, enrichment/ and
detections/ the local runner and tests use, so the cloud runs tested code, byte for byte.
Deploy (during the trial week):
    python tools/build_function.py
    az functionapp deployment source config-zip -g rg-itk-lab -n <func-name> --src dist/function.zip
"""
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist" / "function"


def build() -> Path:
    if DIST.exists():
        shutil.rmtree(DIST)
    DIST.mkdir(parents=True)
    for f in ("function_app.py", "handlers.py", "host.json", "requirements.txt"):
        shutil.copy2(ROOT / "functions" / f, DIST / f)
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc")
    for d in ("itk", "scoring", "enrichment", "detections"):
        shutil.copytree(ROOT / d, DIST / d, ignore=ignore)
    zip_path = shutil.make_archive(str(DIST), "zip", DIST)
    return Path(zip_path)


if __name__ == "__main__":
    print("built", build())
