#!/usr/bin/env bash
# Start TraceOS as one process (API + built dashboard) on Linux/macOS.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/backend"
if [ ! -f data/traceos.db ]; then
  python -m alembic upgrade head
fi
exec python -m uvicorn app.main:app --host "${TRACEOS_HOST:-127.0.0.1}" --port "${TRACEOS_PORT:-8000}"
