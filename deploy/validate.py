"""Validate environment & deployment readiness before production startup."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from app.config import get_settings


def main() -> int:
    settings = get_settings()
    try:
        warnings = settings.validate_startup()
    except RuntimeError as exc:
        print(f"DEPLOYMENT VALIDATION FAILED: {exc}")
        return 1
    print(f"Configuration valid for APP_ENV={settings.app_env}, version={settings.app_version}")
    for w in warnings:
        print(f"WARNING: {w}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
