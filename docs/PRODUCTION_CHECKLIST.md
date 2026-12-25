# TraceOS Production Readiness Checklist

Date of review: 2026-12-25. Review host: Windows 11, Python 3.14.4, Node 24.14.1.

## Verdict

**Code-level blockers found in this review are fixed.** TraceOS is ready for a controlled production trial after the operator actions below are completed on the target host.

**Do not call it fully production-certified yet.** Docker, live OpenClaw, OpenShell enforcement, Linux systemd collection, PostgreSQL, HTTPS reverse-proxy setup and a real backup restore were not executed in this environment.

## What was fixed in this review

| Issue | Fix |
| --- | --- |
| Frontend production dependency had a high-severity React Router advisory | Upgraded `react-router-dom` to `7.18.8`; `npm audit` now reports 0 vulnerabilities for production and dev dependencies. Vite upgraded to `8.4.6`. |
| Python dependency scan flagged `mcp`, `pydantic-settings` and `python-multipart` | Upgraded `mcp` to `1.30.0`, `pydantic-settings` to `2.14.2` and `python-multipart` to `0.0.37`. `pip-audit -r backend/requirements.txt` now reports only one Pillow advisory with no fixed release. |
| Production could start with an auto-generated token, no allowed roots, wildcard CORS or full API docs | `TRACEOS_ENV=production` now rejects a missing/short token, missing or unsafe allowed roots, wildcard CORS origins and non-durable SQLite URLs. API docs are disabled in production. |
| Docker and start scripts did not migrate an existing database | `scripts/docker-entrypoint.sh`, `scripts/start.sh` and `scripts/start.ps1` always run `python -m alembic upgrade head`. Production startup refuses to run unless the database is at the latest Alembic revision. |
| Production defaulted to monitoring the demo lab | Production starts with an empty monitoring scope. An administrator must explicitly configure approved directories, logs, services and mappings. |
| Collector could scan secret files or the application data directory | File scan skips protected names (`.env*`, `admin_token`, databases, keys, certificates). Settings validation rejects protected files and the runtime data directory, except the explicit demo lab in development. |
| Optional CLI adapters inherited the admin token and other secrets | OpenClaw and OpenShell subprocesses receive a small allowlist of non-secret environment variables. |
| Boundary probe schema accepted an unsupported tool name | Removed `search_authorized_logs` from the boundary probe schema; only file history and file compare are accepted. |
| Graceful shutdown could close a database session while the scheduler worker thread was still using it | Scheduler cancellation now waits for the current collection cycle to finish before closing its session. Regression test added. |
| Browser response lacked a script-blocking CSP for the dashboard | Added a strict same-origin CSP for the SPA, retained strict API CSP, and added immutable caching for hashed `/assets/*`. |
| `.env.example` had an invalid `[TEMPLATE]` first line | Removed. |
| Compose could start without production secrets and had no log limits | Compose now fails early without `TRACEOS_ADMIN_TOKEN` and `TRACEOS_ALLOWED_ROOTS`; added JSON log rotation, stop grace period and extra runtime variables. |
| Test-only dependency `pytest` installed in production image | Moved to `backend/requirements-dev.txt`. |
| Compose/Dockerfile baked in a default demo root | Removed from the image. Define `TRACEOS_ALLOWED_ROOTS` explicitly. |

## Checks run after the fixes

| Check | Result |
| --- | --- |
| `cd backend && python -m pytest -q` | **26 passed, 1 skipped** (POSIX permission test on Windows) |
| `cd frontend && npm run build` | Passed with Vite 8 / React Router 7 |
| `cd frontend && npm audit` | **0 vulnerabilities** |
| `python -m pip_audit -r backend/requirements.txt` | 1 remaining advisory: Pillow 13.0.0 `CVE-2026-137940` has no fixed release (see Limitations) |
| Headless Chrome UI smoke | All 8 routes, login, event drawer, investigation, file diff, report page and denied boundary probe loaded with **0 page errors and 0 console errors** |
| Production startup smoke (temp data, random token) | Missing token/roots/wildcard CORS rejected; unmigrated DB rejected; migrated server served health, auth 401, docs 404, CSP, asset cache and empty production scope |
| `bash -n` on shell scripts | Passed |
| Demo scenario (previous run before hardening) | Completed; 4 sealed reports hash-valid; engine labelled `local-fallback` because OpenClaw is not installed |

## Must do before production go-live

### 1. Host and runtime
- Prefer Linux for real service/log observation (`systemd`, file permissions, POSIX ownership).
- Use a dedicated non-root service account. Ensure `backend/data` is writable only by that account (for example `chmod 700`).
- Verify Python 3.12+ and all pinned packages from `backend/requirements.txt`, or build the Docker image on the target host.
- If using Docker: build and start the image on the target host, confirm health check, logs, volume ownership and graceful stop. This was **not run** in this environment.

### 2. Required configuration
Create `.env` from `.env.example` (or environment variables) with:
- `TRACEOS_ENV=production`
- `TRACEOS_ADMIN_TOKEN=<random value, at least 32 characters>` (for example `python -c "import secrets; print(secrets.token_urlsafe(48))"`)
- `TRACEOS_ALLOWED_ROOTS=/exact/approved/path1;/exact/approved/path2` — not `/`, not the TraceOS data directory, not broad system roots unless explicitly approved.
- `TRACEOS_CORS_ORIGINS=` (empty for same-origin dashboard) or exact HTTPS origin(s). Never `*`.
- `TRACEOS_DATA_DIR` on persistent encrypted storage.
- `TRACEOS_FORWARDED_ALLOW_IPS=<reverse proxy IP>` if the proxy is not loopback. Leave as `127.0.0.1` when the proxy runs on the same host so untrusted clients cannot spoof `X-Forwarded-For`.

### 3. HTTPS reverse proxy
- Expose only the reverse proxy on 443. Keep the app bound to `127.0.0.1:8000` or the Docker loopback port.
- Terminate TLS with a valid certificate; redirect HTTP to HTTPS; add HSTS at the proxy.
- Pass `X-Forwarded-For` and `X-Forwarded-Proto`; set proxy request-size limits and reasonable timeouts (investigations can take up to their configured OpenClaw timeout).
- Confirm `/api/docs` and `/api/openapi.json` return 404.
- Do not cache API responses at the proxy (`Cache-Control: no-store` is set by TraceOS).

### 4. First-run data scope and baseline
- Log in with the admin token.
- Because production starts with an empty scope, open **Settings** and add only approved monitored directories, log files, services and file mappings.
- Give the TraceOS OS user read permission to those paths; do not run as root.
- Create a named baseline and run **Collect now**. Confirm real events appear.
- Verify the Security Centre boundary probe denies a path outside the scope and records the denial.
- Keep retention cleanup disabled or define an approved archive/cleanup process outside TraceOS. Evidence is not deleted automatically.

### 5. Backups and recovery
- Schedule off-host encrypted backups of `traceos.db` (or database backup), `reports/` and configuration/secrets.
- Perform at least one **real restore test** into a separate directory. Verify `/api/health`, report hash verification, investigation evidence, and the security chain.
- Record RPO/RTO and who can restore.

### 6. Optional OpenClaw integration
Only if OpenClaw is part of the production scope:
- Install OpenClaw on the target host and confirm the CLI version.
- Run `python scripts/setup_openclaw.py` and merge `integrations/openclaw/openclaw.traceos.json5`.
- Verify the agent allowlist is only `traceos__*` and shell/read/write/browser/messaging tools are denied.
- Run `openclaw mcp doctor traceos --probe`.
- Execute an investigation in **OpenClaw only** mode, inspect the returned report, confirm unsupported event IDs are rejected, and confirm child processes do not contain `TRACEOS_ADMIN_TOKEN`.
- If this cannot be verified, keep Auto/local mode and tell users that the report uses the local deterministic fallback.

### 7. Optional OpenShell sandbox
- Install and test OpenShell on Linux only.
- Lint the policy with `openshell policy lint integrations/openshell/traceos-policy.yaml`.
- Start a sandbox with the reviewed policy and prove an allowed read and a denied path.
- Until then, TraceOS correctly reports `enforcement_active: false`. The application guard is not a kernel sandbox.

### 8. Operations and monitoring
- Monitor `GET /api/health`, API 5xx responses, collection `partial`/`error` status and security-chain verification.
- Add host alerting for disk use, memory, CPU, backup failure and certificate expiry.
- Configure log rotation (Compose has it; host/systemd needs it separately).
- Plan database growth and evidence retention. SQLite is single-node; stay on one app worker.
- If deploying PostgreSQL: install the driver, test migrations and queries on a staging database first. PostgreSQL is not verified here.
- Add CI checks: backend tests, frontend build, `npm audit`, image scan, secret scan, and dependency updates.

### 9. Access and incident response
- One admin token exists. Limit who has it, rotate it on change of staff, and restart TraceOS after rotation.
- Treat the token like a root credential. Store it in a secret manager, not in chat or git.
- Document who reviews findings and who approves any host remediation. TraceOS performs no remediation.

## Go/no-go gate

Go live when all items below are true:
- [ ] Production config passes startup validation.
- [ ] HTTPS proxy and firewall are active; app is not exposed directly.
- [ ] Monitoring scope is configured and collection produces real baseline evidence.
- [ ] Backup and a real restore test are complete.
- [ ] Docker image (if used) has been built, started and health-checked on the target host.
- [ ] OpenClaw and/or OpenShell claims match what was actually tested.
- [ ] On-call owner, incident process and retention policy are agreed.
- [ ] Users understand causal explanations are hypotheses requiring human review.

## Remaining limitations
- **Pillow advisory:** `pip-audit` reports `CVE-2026-137940` for Pillow 13.0.0, the latest available release at review, with no fixed version. Pillow is pulled in by ReportLab. TraceOS PDF reports currently embed text only and do not process uploaded or untrusted images, so exposure is limited. Rebuild when a fixed Pillow release is available and monitor the advisory.
- **Tracked compiled files:** the repository currently tracks some `__pycache__/*.pyc` files. Remove them from version control before releasing the repository; `.gitignore` already ignores new bytecode.
- Live OpenClaw and OpenShell behavior unverified here.
- Docker image build/run unverified here.
- Linux `systemd` and PostgreSQL unverified here.
- No MFA, RBAC, SSO or multi-user accounts.
- SQLite single-node; in-process rate limiter; one worker recommended.
- No automatic retention cleanup.
- No digital signature or external timestamp on reports (SHA-256 seal only).
- No full mobile layout review.
- No independent penetration test or forensic certification.
