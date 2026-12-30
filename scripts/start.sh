#!/usr/bin/env bash
set -euo pipefail
cd backend
exec ../.venv/bin/uvicorn app.main:app --host "${HOST:-127.0.0.1}" --port "${PORT:-8000}"
