# TraceOS API Reference

Base URL: `http://127.0.0.1:8000` (development).  
All routes except `GET /api/health` require `Authorization: Bearer <admin token>`.  
Interactive OpenAPI docs are served at `/api/docs` when `TRACEOS_ENV` is not `production`.

Errors use `{"detail": "..."}`. Validation errors return HTTP 422. Denied tool paths return HTTP 403.

## Health and system

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/health` | Public health check: status, database connectivity. |
| GET | `/api/system/status` | Host, counts, coverage, resources, last collection, OpenClaw and OpenShell detection. |
| POST | `/api/system/collect` | Run one collection cycle now. Returns summary or `skipped` if a cycle is already running. |
| GET | `/api/system/baselines` | List every stored baseline, newest first. |
| POST | `/api/system/baselines` | Create a baseline. Body: `{"name": "...", "note": "..."}`. Older baselines remain. |
| POST | `/api/system/correlate?lookback_hours=168` | Run correlation over recent stored events and mappings. Returns `{"created": n}`. |

## Dashboard

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/dashboard/overview` | Aggregated real state for the Overview page: counters, 24 hourly buckets, severity mix, recent changes, anomalies, investigations, coverage, engine health. |

## Events

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/events` | Query params: `q`, `category`, `severity`, `resource`, `service`, `event_type`, `investigation_id`, `status`, `start`, `end` (ISO time), `sort=timestamp\|severity\|category`, `order=asc\|desc`, `page`, `page_size` (1–200). |
| GET | `/api/events/{event_id}` | Full event, stored payload, recomputed hash check, correlations, anomaly and file-change links. |

## Files

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/files` | Query params: `q`, `status=present\|missing`, `page`, `page_size`. Current tracked states and snapshots. |
| GET | `/api/files/history?path=...&limit=100` | Stored snapshots, change records, baseline references, current state. Denied outside authorized roots. |
| GET | `/api/files/compare?path=...&from_snapshot_id=&to_snapshot_id=` | Compare two stored snapshots (latest two by default). Returns hash/metadata flags and redacted diff excerpt. |

## Services

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/services` | Current states, sources, mapped paths, 24h event counts, configured process watches. |
| GET | `/api/services/{service_name}/history?since=&until=&limit=100` | Current state, observations, lifecycle events, mapped paths. |

## Investigations

| Method | Path | Description |
| --- | --- | --- |
| POST | `/api/investigations` | Create and queue an investigation (HTTP 202). Add `?wait=true` to run synchronously (HTTP 200). |
| GET | `/api/investigations?status=&limit=30&offset=0` | List investigations without full report bodies. |
| GET | `/api/investigations/{id}` | Investigation with progress, findings, evidence references, reports list and report JSON. |

Request body for creation:

```json
{
  "question": "Why did the Apache service stop working?",
  "mode": "auto",
  "time_start": "2026-12-24T00:00:00Z",
  "time_end": "2026-12-25T00:00:00Z",
  "scope": {"service": "apache2-lab", "category": "file", "severity": "medium", "resource": "apache2.conf"}
}
```

- `mode`: `auto` | `openclaw` | `local`.
- `scope` is optional and accepts only `service`, `resource`, `category`, `severity` strings.
- If times are omitted, TraceOS chooses 24 hours by default and understands `yesterday`, `today`, `last hour`, `last week`.
- Statuses: `queued`, `running`, `completed`, `failed`.
- `engine`: `openclaw`, `local-deterministic`, `local-fallback`, `openclaw-unavailable`, `openclaw-failed`.

### Report JSON structure

`report` fields: `summary`, `question`, `time_range`, `scope`, `evidence_sources`, `confirmed_changes`, `timeline`, `related_events`, `correlations`, `potential_explanations`, `confidence {level, rationale}`, `missing_evidence`, `recommended_next_steps`, `unresolved_questions`, `disclaimer`, `provenance`.

Every confirmed change includes `confidence: "confirmed"`, severity, event IDs and evidence references. Every potential explanation has `is_hypothesis: true`, confidence, supporting event IDs and reasoning.

## Reports

| Method | Path | Description |
| --- | --- | --- |
| POST | `/api/reports/{investigation_id}` | Body: `{"format": "html"\|"markdown"\|"json"\|"pdf"}`. Generates and stores a sealed report. HTTP 409 if investigation has no report. |
| GET | `/api/reports?investigation_id=&format=` | List stored reports. |
| GET | `/api/reports/{report_id}` | Report metadata and text content (HTML/Markdown/JSON). PDF content is stored as a file. |
| GET | `/api/reports/{report_id}/download` | Download bytes. Headers include `Content-Disposition` and `X-Content-SHA256`. |
| GET | `/api/reports/{report_id}/verify` | Recompute SHA-256 over stored bytes and compare with stored seal. Returns `valid`, expected and actual hashes. |

## Security

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/security/overview` | Anomalies, boundary policy, OpenShell status, security ledger chain check, recent decisions and audit logs. |
| PATCH | `/api/security/anomalies/{id}` | Body: `{"status": "open"\|"investigating"\|"resolved"\|"false_positive"}`. |
| POST | `/api/security/boundary-probe` | Body: `{"path": "...", "tool": "get_file_history"\|"compare_file_versions"}`. Exercises the real TraceOS tool guard and records the decision. Not an OpenShell test. |
| GET | `/api/security/security-events?limit=100&decision=` | Hash-chained security records and chain status. |

## Settings

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/settings` | Editable settings, host-approved roots, secret-handling note, integration detection. |
| PUT | `/api/settings` | Partial update of allowed keys. Rejects unknown keys, paths outside `TRACEOS_ALLOWED_ROOTS`, filesystem roots, invalid numbers/timezones and malformed mappings. |

Editable keys: `monitored_directories`, `monitored_log_files`, `monitored_services`, `process_services`, `service_file_map`, `collection_interval_seconds`, `correlation_window_seconds`, `retention_days`, `retention_cleanup_enabled`, `timezone`, `capture_excerpts`, `max_hash_file_bytes`, `max_excerpt_bytes`, `max_files_per_scan`, `anomaly_thresholds`, `openclaw_enabled`, `openclaw_prefer_for_investigations`, `openclaw_agent`, `openclaw_timeout_seconds`, `openclaw_local`.

## MCP tools (OpenClaw bridge)

The stdio MCP server at `backend/mcp_server.py` exposes only:

`get_system_status`, `list_recent_events`, `get_file_history`, `compare_file_versions`, `get_service_history`, `search_authorized_logs`, `get_event_details`, `build_event_timeline`, `get_correlations`.

There are no shell, write, delete, restart, browser or network tools. Denied file requests return `{"error": "access_denied", ...}` and are recorded in the security ledger.
