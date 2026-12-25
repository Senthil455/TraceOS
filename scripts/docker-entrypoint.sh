#!/bin/sh
# Production container entrypoint: apply database migrations, then start the API and dashboard.
set -eu
cd /app/backend
python -m alembic upgrade head
exec python -m uvicorn app.main:app \
  --host 0.0.0.0 \
  --port 8000 \
  --proxy-headers \
  --forwarded-allow-ips "${TRACEOS_FORWARDED_ALLOW_IPS:-127.0.0.1}"
