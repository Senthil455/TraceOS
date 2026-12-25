# TraceOS Operations Guide

## Development and production configuration

| Setting | Development | Production |
| --- | --- | --- |
| `TRACEOS_ENV` | `development` | `production` (disables `/api/docs`) |
| Bind | `127.0.0.1:8000` | Behind HTTPS reverse proxy; compose publishes only to loopback |
| `TRACEOS_ADMIN_TOKEN` | optional generated token | required long random secret |
| `TRACEOS_ALLOWED_ROOTS` | demo lab + data dir | explicit real evidence roots only |
| CORS | Vite localhost origins | empty or exact dashboard origin |
| Data dir | `backend/data` | persistent volume with restrictive permissions |
| Process user | current user | non-root service user (Docker image UID 10001) |

## Startup

```bash
# Managed host
cd backend
python -m alembic upgrade head
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

# One-process local start (serves built dashboard)
bash scripts/start.sh

# Docker compose
docker compose up --build -d
docker compose logs -f traceos
```

The first collection creates an automatic initial baseline if none exists. If monitored directories do not exist yet, it records an empty baseline and later cycles can still collect; create a new named baseline after directories are ready.

## Health and logs

- `GET /api/health` returns `{"status":"ok","database":true,...}` or `degraded`.
- Structured JSON logs go to stdout / `backend/data/server.log` when started with the demo command. Each request logs method, path, status, duration, client IP and request ID. Tokens and request bodies are not logged.
- Last collection summary is in `GET /api/system/status` and the Overview page.
- Full request logs include `/api/docs` access logs in development only.

## Backup

Stop the backend or use SQLite's online backup while running.

```bash
# Preferred online backup (requires sqlite3 CLI)
sqlite3 backend/data/traceos.db ".backup 'backup/traceos-$(date +%Y%m%dT%H%M%S).db'"

# Cold backup
# 1. Stop TraceOS.
# 2. Copy the whole data directory: database, WAL files, reports, token, demo data.
cp -a backend/data backup/traceos-data-$(date +%Y%m%dT%H%M%S)
```

Back up:

- `traceos.db` (and `-wal` / `-shm` if copied cold)
- `reports/` (PDF files referenced by the reports table)
- `admin_token` if auto-generated (treat as a secret)
- `.env` / environment configuration (treat as a secret)

Report content for HTML/Markdown/JSON is stored in the database; PDF bytes live under `reports/`. A backup missing `reports/` will pass database checks but PDF download/verify fails.

## Recovery

```bash
# 1. Stop TraceOS.
# 2. Keep the broken data directory for inspection.
mv backend/data backend/data.broken-$(date +%Y%m%dT%H%M%S)
mkdir -p backend/data
# 3. Restore DB and reports from backup.
cp backup/traceos-YYYYMMDDTHHMMSS.db backend/data/traceos.db
cp -a backup/reports backend/data/reports
# 4. Restore admin_token or set TRACEOS_ADMIN_TOKEN.
# 5. Ensure ownership is the TraceOS service user.
# 6. Start TraceOS and check /api/health.
# 7. Open Security Centre and confirm the ledger chain, report hashes and an investigation.
```

If a backup was taken while the SQLite database was live and includes a WAL file, copy all three files together (`traceos.db`, `traceos.db-wal`, `traceos.db-shm`). Verify with `PRAGMA integrity_check;`.

## Upgrades

```bash
cd backend
python -m alembic upgrade head
# rolled back? inspect first:
python -m alembic current
python -m alembic history
```

Back up first. The application calls `Base.metadata.create_all` at startup for new development databases, but managed deployments should use Alembic. Do not run autogenerate against a database that is behind head.

## Retention

`retention_days` is stored and editable but automatic cleanup is disabled in this release. No evidence is deleted automatically. Any future retention job must preview affected records and require explicit approval.

## Resource limits

- SQLite WAL mode with busy timeout 30 seconds.
- One collection cycle at a time; overlapping manual/scheduled triggers return `skipped`.
- File scan is capped (default 5,000 files), hashing is capped (default 20 MB complete hash; larger files are partially hashed and marked `complete_hash: false`), excerpts are capped (default 16 KB).
- Log reads are capped at 256 KB per source per cycle with a per-source event cap; long lines without newline are skipped rather than buffering forever.
- Process/service events per cycle are capped for start/stop process events; service scopes should be restricted to approved names in production.
- Investigation evidence events are capped at 300 per run; report timelines follow the same cap.

## Docker notes

- The compose service drops all Linux capabilities, enables `no-new-privileges`, sets a read-only root filesystem, mounts a writable named volume at `/app/backend/data`, and uses a 64 MB `/tmp`.
- The image was not built in this environment because Docker was unavailable. Validate with `docker compose build` on the target host before relying on it.
- For real Linux host monitoring, prefer a native install or carefully scoped bind mounts; do not mount `/` read-only into the container.
