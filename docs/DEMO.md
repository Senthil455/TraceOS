# TraceOS Demonstration Guide — Apache Configuration Incident

This scenario is an **isolated synthetic lab**. It does not modify real Apache configuration, does not manage a real Apache service and does not delete evidence. It uses a real local Python process with a configured `apache2-lab` process watch so that service start/stop events are genuinely observed.

## What the scenario proves

- File observation and hash history detect a configuration change with a redacted diff.
- Service observation records a real process stop and start.
- Log collection extracts error lines appended to a mapped log file.
- Anomaly rules flag the mapped configuration change.
- Correlation groups the preceding mapped change, service lifecycle event and mapped log errors, without claiming causation.
- Investigation returns confirmed changes, timeline, hypotheses, missing evidence, next steps and evidence references.
- Four reports are generated and hash-verified.

## Prerequisites

1. Backend running from the repository root:

   ```bash
   # terminal 1
   bash scripts/start.sh
   # or: cd backend && python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```

2. Python packages installed (`pip install -r backend/requirements.txt`). The demo script uses `httpx`, already in requirements.
3. Port 18080 free on `127.0.0.1` (or pass `--port`).

## Run

```bash
# terminal 2, repository root
python scripts/run_demo.py
```

Optional flags:

```bash
python scripts/run_demo.py --token YOUR_TOKEN --api-url http://127.0.0.1:8000 --port 18081 --mode auto
python scripts/run_demo.py --data-dir /var/lib/traceos --lab-dir /var/lib/traceos/demo_lab
```

`--data-dir` must match the backend data directory so the script can read `admin_token` and write `demo_output/`. `--lab-dir` must be inside the backend's `TRACEOS_ALLOWED_ROOTS`.

## Steps performed by the script

| Step | Action |
| --- | --- |
| 1 | Calls `/api/health`. |
| 2 | Adds the isolated lab directory, log file, `apache2-lab` service, process watch and service-to-file mapping through `PUT /api/settings`. |
| 3 | Writes a baseline synthetic `apache2.conf` and empty lab log, starts `scripts/apache_lab_service.py`, runs a collection cycle, creates a named baseline, then records the investigation window start. |
| 4 | Changes `Listen 80 → 8080`, `MaxRequestWorkers 150 → 10`, adds a comment, runs collection. A `file_modified` event, snapshot and anomaly are recorded. |
| 5 | Appends two clearly labelled `[LAB FIXTURE]` error lines to the lab log, terminates the lab process, runs collection. Log errors, log-file modification, process end and service stop are observed; correlation is created. |
| 6 | Restarts the lab process, runs collection. Service start is observed. |
| 7 | Calls `POST /api/investigations?wait=true` with the scenario question in auto mode. |
| 8 | Generates JSON, Markdown, HTML and PDF reports through the API, downloads them to `<data-dir>/demo_output/`, and verifies each SHA-256. |
| 9 | Prints paths and exits. The lab process is always stopped in a `finally` block. |

## Expected output (verified on this Windows host)

- Investigation status `completed`, engine `local-fallback` when OpenClaw is absent, confidence `high` or `moderate` depending on window/events. Confidence refers to evidence completeness, not proven causation.
- Confirmed changes: `File modified: apache2.conf`, `File modified: apache_error.log`, `Service stopped: apache2-lab`, `Service started: apache2-lab`.
- Timeline includes two `log_error` events from `apache_error.log` between the file changes and service events.
- Potential explanations are labelled as hypotheses, for example:

  > A monitored file mapped to service apache2-lab changed before the observed service event (service_stopped). This sequence is consistent with the file change contributing to the service behavior. It is a possible explanation, not a confirmed cause.

- Missing evidence notes that no process creation/termination events were linked to the investigation window.
- Evidence references include events, file snapshots and correlations.
- Reports: `hash valid=True` for all four formats.
- `provenance.openclaw_used` is `false` unless a live OpenClaw agent completed the run.

## After the demo

1. Open `http://127.0.0.1:8000`.
2. Log in with the token from `backend/data/admin_token`.
3. Open **Investigation Centre** and select the newest investigation.
4. Open a timeline row to inspect the stored payload, hash integrity check and correlation.
5. Open **File History → apache2.conf** to compare snapshots and view the redacted diff.
6. Open **Security Centre** and run a boundary probe with a path outside the evidence roots to see a recorded denial.
7. Open **Reports** to preview/download the sealed reports.

## Re-running

Re-running creates new events, a new baseline and new reports. Old evidence is retained by design. To start from an empty database during development, stop the backend, delete `backend/data/traceos.db*` and rerun `python -m alembic upgrade head`. Do not delete evidence in a real investigation.
