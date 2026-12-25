#!/usr/bin/env bash
# Start the backend API and Vite dev server together. Press Ctrl+C to stop both.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cleanup() { kill "${API_PID:-}" 2>/dev/null || true; }
trap cleanup EXIT INT TERM
(cd "$ROOT/backend" && python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload) &
API_PID=$!
cd "$ROOT/frontend"
npm run dev
