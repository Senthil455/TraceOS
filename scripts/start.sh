#!/usr/bin/env bash
# Start TraceOS as one process (API + built dashboard) on Linux/macOS.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/backend"
# Always apply migrations so an existing database is upgraded before startup.
python -m alembic upgrade head
exec python -m uvicorn app.main:app \
  --host "${TRACEOS_HOST:-127.0.0.1}" \
  --port "${TRACEOS_PORT:-8000}" \
  --proxy-headers \
  --forwarded-allow-ips "${TRACEOS_FORWARDED_ALLOW_IPS:-127.0.0.1}"
