# Implementation Status — Genuine vs Optional vs Not Verified

This page separates what is implemented and tested from optional integrations and known gaps. It was verified on a Windows 11 host with Python 3.14.4, Node 24.14.1 and npm 11.11.0.

| Capability | Status | Evidence / limits |
| --- | --- | --- |
| FastAPI backend, SQLite, Alembic migrations | Implemented and tested | 26 tests passed, 1 skipped; two Alembic revisions applied cleanly on a fresh DB; production startup checks Alembic head. |
| Production config and deployment hardening | Implemented and tested | Production rejects weak/missing token, missing/unsafe roots, wildcard CORS and unmigrated DB; Docker/start scripts migrate; compose fails early without secrets; startup smoke passed in a temp environment. |
| File observation with SHA-256 snapshots | Implemented and tested | Baseline, modify, delete, new file tests; real file collector. |
| Permission/ownership change detection | Implemented; POSIX permission test skipped on Windows | Metadata change detection is cross-platform; real `chmod` test runs on POSIX. Snapshot metadata comparison test passes on all platforms. |
| Historical baselines and snapshot comparison | Implemented and tested | Additive baselines, retained snapshots, redacted unified diff. |
| Process observation | Implemented and tested manually in demo | `psutil` process start/exit tracking; process events are not included in service-filtered investigation timeline. |
| Service observation | Implemented; Windows path exercised in demo | `systemctl` on Linux, Windows SCM via psutil, configured process watches. Linux systemd not tested here. |
| Log observation | Implemented and tested | Extracts error/warning lines; handles append, rotation and same-size rewrite. File logs only, not journald/Event Log. |
| Network metadata | Implemented; limited by OS permissions | Listening-port metadata in status; no packet capture or payload inspection. |
| Anomaly rules | Implemented and tested | Rules, severities, explanations, de-duplicated on repeated passes. |
| Correlation engine | Implemented and tested | Mapping + window; states explicitly that temporal order is not proof of causation. |
| Local investigation engine | Implemented and tested end to end | Real stored evidence, structured report, evidence references, missing evidence, next steps. |
| OpenClaw adapter and prompt builder | Implemented; unit tested with mocked subprocess | Live OpenClaw was NOT installed, so a live agent turn was NOT executed. |
| OpenClaw MCP server | Implemented and tested with official Python MCP client | Exact 9 read-only tools; allowed read; recorded unauthorized denial. |
| OpenClaw skill and config fragment | Provided | Based on official docs (Dec 2026); merge into target OpenClaw config; not run against a live Gateway. |
| OpenShell integration | Detection and offline lint adapter + policy template provided; NOT verified | OpenShell not installed. `enforcement_active` stays false. Policy file was NOT linted here. |
| Application tool guard | Implemented and tested | Real allowed/denied probe, protected names, symlink-safe root checks, hash-chained ledger. Clearly labelled as not OpenShell. |
| Reports HTML / Markdown / JSON / PDF | Implemented and tested | Generated from real evidence; download hash and verify; tamper detection tested. |
| Authentication, validation, audit, rate limit | Implemented and tested | Single admin bearer token; 600 req/min in-process limiter. |
| React dashboard, 8 pages | Implemented; production build passes; browser smoke passed under CSP | React Router 7.18.8, Vite 8.4.6, `npm audit` 0 vulnerabilities. Headless Chrome/Playwright run logged in and loaded all 8 routes, the event drawer, investigation detail, file comparison and a denied boundary probe with zero page/console errors. Screenshots are in `backend/data/ui_shots/`. |
| Apache lab demonstration | Implemented and run successfully | Real local lab process + synthetic log fixture; labelled synthetic. Produced sealed reports with fallback engine label. |
| Dockerfile / Compose | Provided and hardened; not built | Docker was not available in the build environment. Compose requires token and allowed roots, rotates logs, and the entrypoint runs migrations. |
| PostgreSQL support | Modular SQLAlchemy layer; not tested | No driver installed or integration test run. |
| Retention cleanup | Configurable but intentionally inactive | No evidence deletion. |

## Key verified commands

```text
cd backend && python -m pytest -q
=> 26 passed, 1 skipped

cd frontend && npm audit
=> 0 vulnerabilities

python scripts/prod_smoke.py  (isolated production startup smoke)
=> all production smoke checks passed

cd frontend && npm run build
=> built successfully (TypeScript + Vite)

python scripts/run_demo.py
=> completed; 4 sealed reports hash-valid; engine local-fallback (OpenClaw unavailable)
```

## Explicit non-claims

- TraceOS does not claim that OpenClaw investigated anything in this environment; the demo used the local deterministic fallback.
- TraceOS does not claim that NVIDIA OpenShell enforced anything in this environment.
- TraceOS does not claim production forensic certification.
- TraceOS does not attribute file writers.
- Rule-based anomalies are not confirmed security incidents.
