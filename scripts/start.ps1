# Start TraceOS as one process on Windows (API + built dashboard).
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location (Join-Path $Root "backend")
if (-not (Test-Path "data\traceos.db")) {
    python -m alembic upgrade head
}
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
