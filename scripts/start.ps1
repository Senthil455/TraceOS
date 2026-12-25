# Start TraceOS as one process on Windows (API + built dashboard).
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location (Join-Path $Root "backend")
# Always apply migrations so an existing database is upgraded before startup.
python -m alembic upgrade head
$HostAddr = if ($env:TRACEOS_HOST) { $env:TRACEOS_HOST } else { "127.0.0.1" }
$Port = if ($env:TRACEOS_PORT) { $env:TRACEOS_PORT } else { "8000" }
$ProxyIps = if ($env:TRACEOS_FORWARDED_ALLOW_IPS) { $env:TRACEOS_FORWARDED_ALLOW_IPS } else { "127.0.0.1" }
python -m uvicorn app.main:app --host $HostAddr --port $Port --proxy-headers --forwarded-allow-ips $ProxyIps
