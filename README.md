# TraceOS

**Autonomous Digital Forensics and System Investigation Platform**

> Every Change Has a Story. Uncover It.

TraceOS reconstructs what changed on a computer system, when it changed, and which stored evidence supports the conclusion. It separates **confirmed observations** from **possible explanations**. It does not present a temporal correlation as a proven cause.

This repository contains a working backend, evidence engine, investigation engine, MCP tool bridge for OpenClaw, OpenShell policy files, an eight-page React dashboard, automated tests, and a reproducible demonstration.

---

## 1. Project introduction

Traditional monitoring tools show current state. TraceOS keeps historical evidence and explains changes:

- What changed, and what was the previous state?
- What are the previous and current SHA-256 hashes?
- Which service, process and log events occurred around that change?
- What does the evidence confirm, and what remains uncertain?
- What evidence is missing, and what should an administrator check next?

**Primary technology:** OpenClaw (optional orchestrator, detected at runtime).  
**Security isolation:** NVIDIA OpenShell where supported, plus an always-on TraceOS read-only tool guard.  
**Primary language:** Python. **Dashboard:** React + TypeScript.

## 2. Problem statement

System logs and file timestamps are scattered across collectors, services, process tables and logs. When something breaks, an administrator often has to reconstruct the sequence by hand. Generic "AI chatbot over logs" tools make this worse when they invent causes or log lines.

TraceOS addresses this by:

1. Storing authorized observations as hash-sealed events and immutable snapshots.
2. Building explanations only from stored evidence.
3. Exposing narrow evidence tools to an investigation agent.
4. Labelling causal explanations as hypotheses that need human verification.

## 3. Solution overview

- **Observation engine** collects process, service, file, log, network metadata and resource samples.
- **Historical state engine** stores file snapshots (hash, metadata, redacted excerpt) and detects modification, creation, deletion, permission, ownership and metadata changes.
- **Correlation engine** groups events by explicit service-to-file mappings and a time window. It states the observed relation and explicitly says it is not proof of causation.
- **Anomaly engine** applies explainable rules and assigns severity, confidence and supporting evidence.
- **Investigation engine** gathers evidence, builds a timeline and produces a structured report over HTTP, including confirmed changes, hypotheses, missing evidence, next steps and openable evidence references.
- **OpenClaw adapter** invokes the documented `openclaw agent` CLI when installed. It consumes the read-only `traceos__*` MCP tools. If OpenClaw is absent, auto mode uses a clearly labelled local deterministic fallback.
- **Execution boundary** checks every file-oriented tool request against authorized evidence roots and a protected-name list. Allowed and denied tool calls go into a hash-chained security ledger.
- **Reports** are generated as HTML, Markdown, JSON and PDF with a stored SHA-256 seal and a verification endpoint.

## 4. Architecture

```mermaid
flowchart LR
    subgraph Host["Authorized host scope"]
        FS["Monitored directories\nread-only scan"]
        OS["Process table\nServices\nNetwork metadata"]
        LOG["Configured log files\nappend-only reads"]
    end

    subgraph Backend["TraceOS backend (FastAPI)"]
        COL["Collectors\nfile · process · service · log · network · system"]
        DB[("SQLite / SQLAlchemy\nmigrations with Alembic")]
        COR["Correlation engine"]
        ANOM["Explainable anomaly rules"]
        INV["Investigation engine"]
        MCP["MCP server\n9 read-only traceos__* tools"]
        GUARD["Tool guard + hash-chained\nsecurity ledger"]
        REP["Report generator\nHTML · MD · JSON · PDF + SHA-256"]
    end

    subgraph UI["Dashboard (React + Vite + Tailwind)"]
        PAGES["Overview · Events · Investigation Centre\nFiles · Services · Security · Reports · Settings"]
    end

    OC["OpenClaw agent\n(optional, detected)"]
    OSHELL["NVIDIA OpenShell\n(optional policy boundary)"]
    FB["Local deterministic\ninvestigation fallback"]

    FS --> COL
    OS --> COL
    LOG --> COL
    COL --> DB
    DB --> ANOM
    DB --> COR
    ANOM --> DB
    COR --> DB
    DB --> INV
    DB --> MCP
    MCP --> GUARD
    GUARD --> DB
    OC -->|"openclaw agent --json"| MCP
    INV -->|"when OpenClaw installed"| OC
    INV -.->|"fallback"| FB
    INV --> REP
    REP --> DB
    Backend --> PAGES
    OC -. "optional policy" .-> OSHELL
```

### Request and trust boundaries

```mermaid
flowchart TB
    Browser["Admin browser\nbearer token in sessionStorage"] -->|"HTTPS in production / localhost"| API["FastAPI routes\nBearer auth · rate limit · validation · audit"]
    API --> Engine["Evidence engine / investigation engine"]
    Engine --> Store["EvidenceStore tool boundary"]
    Store -->|"inside authorized roots"| Evidence["Stored evidence + authorized files"]
    Store -->|"outside roots / protected names"| Deny["ToolAccessDenied\nrecorded in security ledger"]
    OpenClaw["OpenClaw agent"] -->|"MCP stdio"| MCP["TraceOS MCP server"]
    MCP --> Store
```

## 5. Feature list

| Area | Implemented |
| --- | --- |
| Observation | Process start/end, service state transitions, file snapshot changes, log error/warning extraction, network listening-port metadata, CPU/memory/disk samples |
| Historical state | SHA-256 snapshots, metadata, redacted excerpts, modification/creation/deletion/permission/ownership detection, additive baselines, snapshot comparison with diff |
| Correlation | Configurable window, explicit service↔file mappings, correlation records with member relations and explanation text |
| Anomaly rules | Mapped config modification, new executable, permission/ownership change, unexpected service stop, service failure, repeated failures, repeated log errors |
| Investigations | Actual progress steps, structured timeline, confirmed changes, hypotheses, missing evidence, next steps, evidence references, confidence rationale |
| OpenClaw | CLI adapter using documented `openclaw agent --agent <id> --message-file - --json [--local] --timeout <n>` syntax; MCP server with 9 read-only tools; skill and config fragment; output validation against stored event IDs |
| OpenShell | Policy file and adapter that runs only offline detection/lint; never claims enforcement unless a real sandbox is independently started and tested |
| Security | Bearer token auth, rate limiting, strict input validation, path traversal and symlink escape checks, protected secret/database paths, untrusted evidence rules, audit log, hash-chained tool decisions, prompt-injection-resistant report pipeline |
| Reports | HTML, Markdown, JSON, PDF; SHA-256 seal; download and verify endpoints; tamper detection |
| Dashboard | 8 pages covering overview, event explorer, investigation centre, file history, service intelligence, security centre, reports and settings |
| Deployment | Requirements, package.json, `.env.example`, Alembic migrations, startup/dev scripts, non-root Dockerfile, Docker Compose, health check, backup and recovery docs |

## 6. Technology stack

- **Backend:** Python 3.14 tested (3.11+ expected), FastAPI 0.168, Uvicorn, SQLAlchemy 2.0, Alembic, Pydantic 2 / pydantic-settings 2.14.2, psutil, ReportLab, MCP Python SDK 1.30.
- **Frontend:** React 18, TypeScript 5.7, Vite 8, Tailwind CSS 3.4, Recharts 2, Lucide icons, React Router 7.
- **Storage:** SQLite by default (WAL mode, foreign keys); SQLAlchemy URL can point at PostgreSQL in a larger deployment (driver and migration verification required).
- **Optional integrations:** OpenClaw CLI (not installed in the build environment), NVIDIA OpenShell (not installed in the build environment).

## 7. Installation

### Prerequisites

- Python 3.11 or newer (this build was tested on Python 3.14.4).
- Node.js 20 or newer with npm (tested on Node 24.14.1).
- Linux, macOS or Windows. Linux is the recommended production host for real systemd/log observation.

### Local setup (Windows Git Bash / Linux / macOS)

```bash
python -m venv .venv
# Windows Git Bash:
source .venv/Scripts/activate
# Linux/macOS:
# source .venv/bin/activate

pip install -r backend/requirements.txt

cd frontend
npm install
npm run build
cd ..

cd backend
python -m alembic upgrade head
cd ..

# Single-process start: API + built dashboard on http://127.0.0.1:8000
bash scripts/start.sh
```

On Windows PowerShell, run `powershell -ExecutionPolicy Bypass -File scripts/start.ps1` from the repository root.

Open `http://127.0.0.1:8000`. On first start TraceOS generates an administrator token at `backend/data/admin_token` unless `TRACEOS_ADMIN_TOKEN` is set. Copy the token from that file into the login screen. The token is never logged or returned by the API.

### Development mode

```bash
pip install -r backend/requirements-dev.txt
cd frontend && npm install && cd ..
bash scripts/dev.sh
# UI: http://127.0.0.1:5173  (Vite proxies /api to 127.0.0.1:8000)
```

### Docker (production image)

```bash
cp .env.example .env
# In .env set at least: TRACEOS_ENV=production, a random TRACEOS_ADMIN_TOKEN
# (32+ chars), explicit TRACEOS_ALLOWED_ROOTS, and TRACEOS_DATA_DIR if needed.
docker compose up --build -d
curl http://127.0.0.1:8000/api/health
docker compose logs -f traceos
```

The image runs as non-root user `traceos` (UID 10001), drops Linux capabilities, uses a read-only root filesystem, stores data in the `traceos_data` volume, and runs Alembic migrations in its entrypoint before starting Uvicorn. Compose fails early if the token or allowed roots are missing. Docker was not available in the build environment, so the image build itself was not executed here.

**Production checklist:** follow [docs/PRODUCTION_CHECKLIST.md](docs/PRODUCTION_CHECKLIST.md) before go-live. Production refuses to start without a 32+ character `TRACEOS_ADMIN_TOKEN`, explicit non-root `TRACEOS_ALLOWED_ROOTS`, safe CORS origins and a database at the latest migration. Production starts with an empty monitoring scope; configure approved paths in **Settings** after first login.

### Linux-specific notes

- `systemctl` is used read-only to observe approved services (`systemctl list-units --type=service ...`). If it is unavailable, the collector reports a capability note instead of failing the cycle.
- Files under `/etc`, `/var/log` or `/srv` are readable only when the TraceOS process user has OS permission and the path is inside `TRACEOS_ALLOWED_ROOTS`.
- Do not run TraceOS as root. Grant narrowly scoped group permissions instead. Some Linux distributions restrict network socket metadata; the network collector degrades to `limited` with a reason.
- Real Apache demo requires no Apache installation: the bundled lab starts a labelled local Python process and synthetic log fixture. See [docs/DEMO.md](docs/DEMO.md).

## 8. Configuration

Copy `.env.example` to `.env`. Environment variables use the `TRACEOS_` prefix.

| Variable | Default | Purpose |
| --- | --- | --- |
| `TRACEOS_ADMIN_TOKEN` | auto-generated | Administrator bearer token. Prefer a long random secret. |
| `TRACEOS_DATA_DIR` | `backend/data` | SQLite DB, reports, token, demo lab and exports. |
| `TRACEOS_DATABASE_URL` | SQLite under data dir | SQLAlchemy URL for another supported database. |
| `TRACEOS_ALLOWED_ROOTS` | demo lab + data dir | Semicolon-separated absolute roots. API settings and evidence tools cannot escape these. |
| `TRACEOS_CORS_ORIGINS` | local Vite origins | Comma-separated browser origins. Production rejects `*`; leave empty for same-origin. |
| `TRACEOS_FORWARDED_ALLOW_IPS` | `127.0.0.1` | Proxy IPs trusted for `X-Forwarded-*` headers and client IP logging. |
| `TRACEOS_SCHEDULER_ENABLED` | `true` | Runs the collection loop. |
| `TRACEOS_OPENCLAW_BIN` / `TRACEOS_OPENCLAW_AGENT` | `openclaw` / `traceos` | CLI path and agent ID. |
| `TRACEOS_OPENCLAW_TIMEOUT_SECONDS` / `TRACEOS_OPENCLAW_LOCAL` | `120` / `true` | Agent timeout and local runtime flag. |
| `TRACEOS_OPENSHELL_BIN` | `openshell` | OpenShell CLI path for detection/lint. |
| `TRACEOS_ENV` | `development` | `production` disables public API docs, enforces config checks and migration check, and uses an empty default monitoring scope. |

Application settings are stored in the `app_settings` table and edited on the **Settings** page: monitored directories, log sources, services, process watches, service-to-file mapping, collection interval, correlation window, retention days, display timezone, excerpt and hashing limits, anomaly thresholds and OpenClaw preferences.

**Secrets:** no secret is stored in source code or the settings table. The admin token remains in the environment or `backend/data/admin_token`. Integration credentials for OpenClaw belong in the OpenClaw configuration, not in TraceOS.

## 9. OpenClaw integration

OpenClaw was **not installed** in the build environment. TraceOS does not claim that a live OpenClaw investigation was executed here. What is implemented and tested:

- `backend/mcp_server.py`: an MCP stdio server exposing exactly nine read-only tools: `get_system_status`, `list_recent_events`, `get_file_history`, `compare_file_versions`, `get_service_history`, `search_authorized_logs`, `get_event_details`, `build_event_timeline`, `get_correlations`.
- The MCP server was tested end to end with the official Python MCP client (`tests/test_openclaw_and_mcp.py`): tool listing, allowed read, and a recorded denial for an unauthorized path.
- `backend/app/integrations/openclaw/adapter.py`: invokes documented `openclaw agent` syntax and parses the JSON envelope. Unit tests cover the command arguments, envelope parsing and error paths. The child process receives only an allowlisted non-secret environment; `TRACEOS_ADMIN_TOKEN` is not passed to OpenClaw.
- `integrations/openclaw/skills/traceos-investigator/SKILL.md`: workflow and output schema for the agent.
- `integrations/openclaw/openclaw.traceos.json5`: config fragment with MCP server, an agent allowlist of only `traceos__*`, explicit denial of shell/filesystem/browser/messaging tools, and skill loading.
- AI output merging: when OpenClaw is used, the engine validates its JSON draft, rejects findings/explanations that cite no valid stored event ID, keeps deterministic confirmed changes/timeline/hashes, and clamps confidence to what the evidence supports.

### Setup sketch (Linux)

```bash
pip install -r backend/requirements.txt
openclaw --version                         # confirm installed version
python scripts/setup_openclaw.py --dry-run # inspect commands
python scripts/setup_openclaw.py           # mcp set + skills install + mcp doctor --probe
# Merge the agent + skills + mcp sections from the JSON5 fragment into your OpenClaw config.
openclaw mcp doctor traceos --probe
```

`setup_openclaw.py` registers the MCP server (absolute Python, `mcp_server.py`, `TRACEOS_DATA_DIR`) and installs the skill. It deliberately does **not** overwrite your agent tool policy. Apply the reviewed fragment yourself.

### Runtime behaviour

- **Auto** (default): if OpenClaw integration is enabled, preferred, and detected, use it. Otherwise run the local deterministic engine and label the report `local-fallback` with a reason.
- **OpenClaw only:** if OpenClaw is unavailable or returns invalid output, the investigation ends `failed`, with `engine: openclaw-unavailable` or `openclaw-failed`, and a clear error. It does not silently claim OpenClaw work.
- **Local only:** never invokes OpenClaw.

Official references used: [OpenClaw agent CLI](https://docs.openclaw.ai/cli/agent), [MCP servers](https://docs.openclaw.ai/tools/mcp), [MCP config](https://docs.openclaw.ai/gateway/config-extensions), [tool policy](https://docs.openclaw.ai/gateway/config-tools/tool-policy), [skills](https://docs.openclaw.ai/tools/skills).

## 10. NVIDIA OpenShell integration

OpenShell was **not installed** in the build environment, so the policy file was not linted or started here. What is included:

- `integrations/openshell/traceos-policy.yaml`: `version: 1`, read-only system and `/srv/traceos/evidence` paths, `/tmp` read-write, Landlock `best_effort`, non-root `sandbox` user/group, and no `network_policies` (outbound network denied by default).
- `backend/app/integrations/openshell/adapter.py`: detects the CLI, reads its version, and runs the documented offline `openshell policy lint <file>` command. It reports `enforcement_active: false` unless a real sandbox is independently started and tested. It never simulates an OpenShell block.
- The **Security Centre → Boundary probe** exercises the real TraceOS application tool guard. It returns a recorded denial or allowed read with a clear note: *this is not an OpenShell sandbox test*.

To test on Linux with OpenShell installed, see [docs/SECURITY.md](docs/SECURITY.md#openshell). Do not describe the development tool guard as kernel sandboxing.

## 11. Database architecture

SQLAlchemy models live in `backend/app/models/entities.py`. Alembic migrations are in `backend/alembic/versions/`:

1. `3783168437ea_initial_schema.py`
2. `67a6768ffdb1_track_log_offset_mtime.py`

Core tables: `events`, `file_snapshots`, `file_states`, `file_changes`, `baselines`, `baseline_entries`, `service_states`, `service_observations`, `process_states`, `system_metrics`, `network_observations`, `log_offsets`, `collector_state`, `correlations`, `correlation_members`, `anomalies`, `investigations`, `investigation_findings`, `evidence_refs`, `reports`, `security_events`, `audit_logs`, `app_settings`.

Design rules:

- Events carry a SHA-256 hash over stored fields. Event detail recomputes it.
- Snapshots and baseline entries are append-only in normal operation; new baselines never delete old ones.
- Reports and findings reference evidence IDs and hashes.
- Common query fields have indexes (timestamp, category, severity, resource, file path, investigation ID).
- Foreign keys are enabled on SQLite.
- Retention days are configurable, but **no automatic deletion runs in this release**. This avoids silent evidence loss.
- For PostgreSQL: set `TRACEOS_DATABASE_URL`, install a driver such as `psycopg`, and run `alembic upgrade head`. PostgreSQL was not tested in this build.

## 12. Usage instructions

1. Log in with the admin token.
2. Open **Settings** and review monitored directories, log sources, services and mappings. Only paths under `TRACEOS_ALLOWED_ROOTS` can be saved.
3. Create a baseline (or let the first collection create one).
4. Wait for a collection cycle or press **Collect now**.
5. Inspect changes in **Overview**, **Event Explorer**, **File History** and **Service Intelligence**.
6. Use **Investigation Centre** with a question such as *"Which configuration files changed yesterday?"*.
7. Open any event ID in the report to reach the stored payload and integrity check.
8. Export a sealed report from the investigation or **Reports** page.
9. Use **Security Centre** to triage anomaly findings and run a boundary probe.

API reference: [docs/API.md](docs/API.md).

## 13. Demonstration scenario

`python scripts/run_demo.py` runs **APACHE CONFIGURATION INCIDENT** against a running backend:

1. Configures the isolated `backend/data/demo_lab` scope.
2. Starts the real local `scripts/apache_lab_service.py` process (a labelled synthetic lab fixture, not Apache).
3. Captures a baseline.
4. Changes the synthetic `apache2.conf`.
5. Appends lab error log lines, stops and restarts the process.
6. Runs **Collect now** between steps so TraceOS observes real file, service and log transitions.
7. Starts an investigation and prints the evidence-based report.
8. Downloads JSON, Markdown, HTML and PDF reports into `backend/data/demo_output/` and verifies each hash.

A verified run on this Windows host produced: file modification of `apache2.conf` with a redacted diff, service stop/start, two log errors, rule-based anomaly, correlations, and a report with moderate-confidence hypotheses, explicit uncertainty and 17 evidence references. The report was labelled `local-fallback` because OpenClaw was not installed.

Full guide: [docs/DEMO.md](docs/DEMO.md).

## 14. Testing

```bash
pip install -r backend/requirements-dev.txt
cd backend
python -m pytest -q
```

Verified result on this host: **26 passed, 1 skipped**. The skipped test checks POSIX `chmod` permission bits and is skipped on Windows.

Covered by tests:

- Baseline creation, modification detection, deletion detection, historical retention, additive baselines.
- New file and executable anomaly, anomaly de-duplication, log append and same-size rewrite handling.
- POSIX permission change detection (skipped on Windows); cross-platform ownership/mode snapshot comparison.
- Correlation explanation does not claim causation.
- Local investigation from real stored evidence; no-evidence case; explicit OpenClaw-unavailable failure.
- Prompt-injection text is stored as untrusted evidence and does not alter behaviour.
- Auth failures, API validation, settings root enforcement, file API path denial, boundary probe allowed/denied with ledger verification.
- Report generation for all four formats, download hash, verify pass, and tamper detection.
- OpenClaw adapter CLI arguments and envelope parsing using a mocked subprocess.
- Real MCP stdio server: exact tool list, allowed read and recorded denial using the official MCP client.
- Production hardening: config gate, migration-at-head check, protected file skip, protected/data-dir scope rejection, security headers/CSP, subprocess environment filtering and scheduler shutdown safety.

Not tested here: live OpenClaw agent turn, OpenShell policy lint or sandbox enforcement, Docker build/run, Linux systemd collector, PostgreSQL.

Frontend check: `cd frontend && npm run build` completed successfully with Vite 8 and React Router 7. `npm audit` reports 0 vulnerabilities. A headless Chrome/Playwright smoke run under the new CSP logged in with the real token, loaded all eight routes, opened an event drawer, an investigation, a file comparison, the HTML report preview and a denied boundary probe. It recorded zero page errors and zero console errors. Screenshots from that run are in `backend/data/ui_shots/`.

Python dependency audit: `python -m pip_audit -r backend/requirements.txt` reports one remaining advisory (Pillow 13.0.0, no fixed release at review; PDF reports are text-only). `mcp`, `pydantic-settings` and `python-multipart` advisories found in the review were fixed by upgrading.

Production startup smoke: in a clean temporary environment, TraceOS rejected a missing/weak token, missing roots, wildcard CORS and an unmigrated database. With valid configuration and migrations, it served health, returned 401 without auth, hid API docs (404), applied CSP/cache headers and started with an empty production monitoring scope. See [docs/PRODUCTION_CHECKLIST.md](docs/PRODUCTION_CHECKLIST.md).

## 15. Security model

Details: [docs/SECURITY.md](docs/SECURITY.md).

- **Auth:** single administrator bearer token, constant-time comparison. The token itself is never logged or stored in the database. Failed auth is audited. The browser keeps it in `sessionStorage`.
- **Input validation:** Pydantic models limit field lengths, enum values, numeric ranges and reject unknown settings. Tool arguments are clamped.
- **Path safety:** every file tool resolves symlinks and checks the target is inside authorized roots. Protected names (`.env`, `admin_token`, `traceos.db*`, private keys) are denied even inside a root.
- **No dangerous tools:** the agent has no shell, write, delete, restart, remediation, browser or network tools. TraceOS never automatically modifies configurations or restarts services.
- **Evidence as untrusted data:** prompts and skill instructions forbid following instructions in logs/file content. Event payloads are marked untrusted where applicable. Report validation removes unsupported AI event IDs.
- **Integrity:** event hashes, report hashes, security ledger chain, verification endpoints.
- **Audit:** admin actions, auth failures, report generation, settings changes and anomaly triage are stored in `audit_logs`.
- **Rate limiting:** in-process 600 requests/minute per client IP. For multi-worker deployments, replace with a shared rate limiter.
- **Transport:** serve behind HTTPS in production. The default bind is `127.0.0.1`.

## 16. Known limitations

- **OpenClaw live integration not verified here.** Adapter, MCP server and config fragment are implemented; an installed OpenClaw version may require config adjustments.
- **OpenShell enforcement is not active.** The policy is a template to review and test on Linux. The in-app guard is application-level, not kernel sandboxing.
- **Windows permission detection** is limited by OS `chmod` semantics; the POSIX permission test is skipped on Windows. Linux is the target for full permission/ownership detection.
- **Windows Event Log and Linux journald are not parsed directly.** Log sources are configured files. Service status comes from systemd / Windows SCM; system logs are not automatically ingested.
- **Process events are not linked to service history** in the investigation timeline. The report notes this as missing evidence when relevant.
- **No writer attribution.** TraceOS cannot say which person or process wrote a file unless the OS/log evidence shows it.
- **Content excerpts only** for small text files, redacted and size-limited. No full file contents; binary diffs are unavailable.
- **Retention cleanup is not active.** Evidence is not automatically deleted.
- **No multi-user roles or SSO.** One admin token. No password login.
- **No multi-worker rate limiting.** In-process limiter only; run one application worker with SQLite.
- **Local lab service is synthetic.** The Apache demo is an isolated simulation, not a real Apache installation.
- **Docker image was not built in this environment.** Build and health-check it on the target host before go-live.
- **Frontend bundle is ~720 KB (195 KB gzip)** and is not code-split. Acceptable for the local forensic console; can be optimized later.
- **Production deployment still needs operator steps:** HTTPS reverse proxy, scoped OS permissions, explicit monitoring scope, backup/restore test and optional OpenClaw/OpenShell verification. See [docs/PRODUCTION_CHECKLIST.md](docs/PRODUCTION_CHECKLIST.md).
- **A passing demo is not production forensic certification.** Chain-of-custody, signed exports, hardened OS permissions and independent validation are still needed for evidentiary use.

## 17. Troubleshooting

| Symptom | Check |
| --- | --- |
| `401` after login | Token mismatch. Read `backend/data/admin_token` or set `TRACEOS_ADMIN_TOKEN`. Re-copy from the same server instance. |
| Dashboard shows "Not started" | Wait for first scheduler cycle, or press **Collect now**. Check `backend/data/server.log` for collector errors. |
| No files monitored | Confirm directories exist and are inside `TRACEOS_ALLOWED_ROOTS`; check Settings; create a baseline. |
| "Directory is outside TRACEOS_ALLOWED_ROOTS" | Add the absolute root to `TRACEOS_ALLOWED_ROOTS` (semicolon-separated) and restart the backend. |
| OpenClaw reports unavailable | Install OpenClaw or set `TRACEOS_OPENCLAW_BIN`; verify `openclaw --version`; run `openclaw mcp doctor traceos --probe`. |
| OpenClaw-only investigation fails | The error field contains the CLI diagnostic. Use Auto mode or local engine to continue. |
| OpenShell shows "not claimed" | Expected unless OpenShell is installed, its policy lint passes, and you separately start and test a sandbox. |
| `systemctl observation failed` | The service collector records a capability note and continues. Run on a systemd host with permission to query units. |
| Demo cannot connect | Start the backend first on `127.0.0.1:8000`; pass `--api-url`, `--token`, and `--data-dir` when using custom settings. |
| Port 18080 in use | Run demo with `--port 18081`. |
| Alembic target database not up to date | Run `cd backend && python -m alembic upgrade head` before autogenerate. |
| PDF export fails | Confirm `reportlab` installed (`pip install -r backend/requirements.txt`). HTML/Markdown/JSON still work. |

## 18. Future development

- Run a live OpenClaw version matrix and add an end-to-end Gateway test.
- Add Linux OpenShell lint and sandbox verification job with a recorded enforcement transcript.
- Add journald/Windows Event Log collectors with explicit source controls.
- Add optional PostgreSQL integration tests and row-level retention preview/approval workflow.
- Add report signing (Ed25519) and export bundle manifests for chain-of-custody.
- Add evidence-writer attribution via auditd on Linux.
- Add per-user roles, OIDC/SSO and multi-worker rate limiting.
- Add optional ML anomaly scoring as a secondary signal; keep rules-based core.
- Split frontend bundle by route and add visual regression tests.

---

**TraceOS** · Every Change Has a Story. Uncover It.  
*AI-generated causal explanations and correlations are hypotheses that require human verification.*
