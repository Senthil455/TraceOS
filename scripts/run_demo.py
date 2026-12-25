"""Reproducible TraceOS demonstration: APACHE CONFIGURATION INCIDENT (isolated synthetic lab).

Prerequisites:
  1. Start the TraceOS backend (backend/: uvicorn app.main:app --port 8000).
  2. Run this script: python scripts/run_demo.py

The script changes only files under backend/data/demo_lab (or --lab-dir), starts
and stops scripts/apache_lab_service.py, calls the public TraceOS API, and saves
generated reports under backend/data/demo_output. It does not modify real system
configuration, does not restart real services and does not delete evidence.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
SERVICE_SCRIPT = ROOT / "scripts" / "apache_lab_service.py"
SERVICE_NAME = "apache2-lab"
QUESTION = "Investigate why the Apache service started behaving unexpectedly. Identify configuration changes and examine related service events."


def token_from(args: argparse.Namespace, data_dir: Path) -> str:
    value = args.token or os.environ.get("TRACEOS_ADMIN_TOKEN")
    if value:
        return value.strip()
    token_file = data_dir / "admin_token"
    if token_file.is_file():
        return token_file.read_text(encoding="utf-8").strip()
    raise SystemExit(f"No admin token found. Set TRACEOS_ADMIN_TOKEN or pass --token (looked in {token_file}).")


def start_lab(port: int) -> subprocess.Popen:
    process = subprocess.Popen(
        [sys.executable, str(SERVICE_SCRIPT), "--port", str(port)],
        cwd=str(ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.8)
    if process.poll() is not None:
        raise RuntimeError("Lab service exited before it could be observed. Is the port already in use?")
    return process


def stop_lab(process: subprocess.Popen | None) -> None:
    if process is None:
        return
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=6)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)
    time.sleep(0.5)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--api-url", default=os.environ.get("TRACEOS_API_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--token", default=None, help="Admin token. Defaults to TRACEOS_ADMIN_TOKEN or backend/data/admin_token.")
    parser.add_argument("--data-dir", default=str(ROOT / "backend" / "data"), help="TraceOS data directory (must match the server).")
    parser.add_argument("--lab-dir", default=None, help="Isolated lab directory. Default: <data-dir>/demo_lab")
    parser.add_argument("--port", type=int, default=18080, help="Local port for the isolated lab process.")
    parser.add_argument("--mode", default="auto", choices=["auto", "local", "openclaw"], help="Investigation mode. Auto falls back to the local engine when OpenClaw is unavailable.")
    args = parser.parse_args()

    data_dir = Path(args.data_dir).resolve()
    lab_dir = Path(args.lab_dir).resolve() if args.lab_dir else data_dir / "demo_lab"
    token = token_from(args, data_dir)
    output_dir = data_dir / "demo_output"
    output_dir.mkdir(parents=True, exist_ok=True)
    conf = lab_dir / "etc" / "apache2" / "apache2.conf"
    log = lab_dir / "logs" / "apache_error.log"
    conf.parent.mkdir(parents=True, exist_ok=True)
    log.parent.mkdir(parents=True, exist_ok=True)

    client = httpx.Client(base_url=args.api_url.rstrip("/"), headers={"Authorization": f"Bearer {token}"}, timeout=240.0)

    def call(method: str, path: str, **kwargs):
        response = client.request(method, path, **kwargs)
        if response.status_code >= 400:
            raise RuntimeError(f"{method} {path} -> {response.status_code}: {response.text[:1000]}")
        return response

    def collect() -> dict:
        for attempt in range(12):
            summary = call("POST", "/api/system/collect").json()
            if summary.get("status") != "skipped":
                return summary
            time.sleep(0.6)
        raise RuntimeError("Could not run a manual collection cycle because the scheduler kept holding the lock.")

    process: subprocess.Popen | None = None
    try:
        health = client.get("/api/health")
        health.raise_for_status()
        print("[1/9] Backend is healthy:", health.json())

        # Ensure the isolated lab is in scope without changing real host configuration.
        bundle = call("GET", "/api/settings").json()["settings"]
        updates: dict = {}
        dirs = list(bundle.get("monitored_directories") or [])
        logs = list(bundle.get("monitored_log_files") or [])
        services = list(bundle.get("monitored_services") or [])
        watch = list(bundle.get("process_services") or [])
        mapping = dict(bundle.get("service_file_map") or {})
        if str(lab_dir) not in dirs:
            dirs.append(str(lab_dir)); updates["monitored_directories"] = dirs
        if str(log) not in logs:
            logs.append(str(log)); updates["monitored_log_files"] = logs
        if SERVICE_NAME not in services:
            services.append(SERVICE_NAME); updates["monitored_services"] = services
        if not any(item.get("name") == SERVICE_NAME for item in watch):
            watch.append({"name": SERVICE_NAME, "process_name": "python", "cmdline_contains": "apache_lab_service.py", "description": "Isolated lab process used by the demonstration scenario.", "synthetic_lab": True})
            updates["process_services"] = watch
        current_map = {str(Path(p).resolve()) for p in mapping.get(SERVICE_NAME, [])}
        if str(conf) not in current_map or str(log) not in current_map:
            mapping[SERVICE_NAME] = sorted(current_map | {str(conf), str(log)})
            updates["service_file_map"] = mapping
        if updates:
            call("PUT", "/api/settings", json=updates)
            print("[2/9] Monitoring scope updated for the isolated lab:", ", ".join(sorted(updates.keys())))
        else:
            print("[2/9] Monitoring scope already includes the isolated lab.")

        # Baseline state.
        conf.write_text("# TraceOS synthetic Apache lab configuration (not a real system file)\nListen 80\nServerName localhost\nMaxRequestWorkers 150\n", encoding="utf-8")
        log.write_text("", encoding="utf-8")
        process = start_lab(args.port)
        summary = collect()
        baseline_time = datetime.now(timezone.utc)
        baseline = call("POST", "/api/system/baselines", json={"name": f"Apache demo baseline {baseline_time.strftime('%Y%m%dT%H%M%SZ')}", "note": "Isolated synthetic lab baseline. Apache lab is a real local process watch, not a real Apache install."}).json()
        # Start the investigation window after the baseline so setup observations
        # (first discovery of the lab files, initial lab process start) are not
        # mixed into the incident evidence.
        incident_window_start = datetime.now(timezone.utc)
        print(f"[3/9] Baseline captured: {baseline['id']} ({baseline['file_count']} files). Collection events in this cycle: {summary.get('events_created', 0)}.")

        # Administrator changes the configuration, then the service fails/restarts.
        time.sleep(0.3)
        conf.write_text("# TraceOS synthetic Apache lab configuration (not a real system file)\n# Change note: worker directive adjusted during approved maintenance window\nListen 8080\nServerName localhost\nMaxRequestWorkers 10\n", encoding="utf-8")
        summary = collect()
        print(f"[4/9] Configuration modified. Collection created {summary.get('events_created', 0)} events and {summary.get('anomalies_created', 0)} anomalies.")

        time.sleep(0.25)
        with log.open("a", encoding="utf-8") as handle:
            handle.write(f"[{(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()}] [core:error] [LAB FIXTURE] AH00534: apache2-lab configuration test failed after MaxRequestWorkers was reduced to 10\n")
            handle.write(f"[{(datetime.now(timezone.utc)).isoformat()}] [mpm_event:error] [LAB FIXTURE] AH00169: apache2-lab health check failed, shutting down\n")
        stop_lab(process)
        process = None
        summary = collect()
        print(f"[5/9] Lab service stopped after configuration change. Collection created {summary.get('events_created', 0)} events and {summary.get('correlations_created', 0)} correlations.")

        process = start_lab(args.port)
        summary = collect()
        print(f"[6/9] Lab service restarted. Collection created {summary.get('events_created', 0)} events and {summary.get('correlations_created', 0)} correlations.")

        # Ask the investigation engine.
        time.sleep(0.4)
        payload = {
            "question": QUESTION,
            "mode": args.mode,
            "time_start": incident_window_start.isoformat(),
            "time_end": (datetime.now(timezone.utc) + timedelta(seconds=10)).isoformat(),
        }
        investigation = call("POST", "/api/investigations?wait=true", json=payload).json()
        print(f"[7/9] Investigation {investigation['id']} finished with status={investigation['status']} engine={investigation['engine']} confidence={investigation.get('confidence')}.")
        if investigation["status"] != "completed":
            print("Investigation did not complete:", investigation.get("error"))
            return 1

        report = investigation["report"]
        print("\n=== TRACEOS INVESTIGATION SUMMARY ===")
        print("Question:", report["question"])
        print("Window (UTC):", report["time_range"]["start"], "to", report["time_range"]["end"])
        print("Engine provenance:", json.dumps(report.get("provenance", {}), ensure_ascii=False))
        print("\nSummary:\n", report["summary"])
        print("\nConfirmed changes:")
        for item in report["confirmed_changes"]:
            print(f"  - [{item['severity']}] {item['title']}")
            print("   ", item["description"].split("\n")[0])
        print("\nChronological timeline:")
        for item in report["timeline"]:
            print(f"  {item['timestamp']}  {item['category']:<8} {item['event_type']:<24} {Path(item['resource']).name}  hash={item['evidence_hash'][:12]}")
        print("\nPotential explanations (hypotheses, not proven causes):")
        for item in report["potential_explanations"]:
            print(f"  - ({item['confidence']}) {item['explanation']}")
        print("\nMissing evidence:")
        for item in report["missing_evidence"]:
            print("  -", item)
        print("\nRecommended next steps:")
        for item in report["recommended_next_steps"]:
            print("  -", item)
        print(f"\nStored evidence references: {investigation['evidence_count']}")

        # Export and download sealed reports.
        print("\n[8/9] Generating sealed reports…")
        saved: list[str] = []
        for fmt in ("json", "markdown", "html", "pdf"):
            meta = call("POST", f"/api/reports/{investigation['id']}", json={"format": fmt}).json()
            content = call("GET", f"/api/reports/{meta['id']}/download").content
            target = output_dir / meta["filename"]
            target.write_bytes(content)
            verified = call("GET", f"/api/reports/{meta['id']}/verify").json()
            print(f"  - {fmt:<8} {target.name} ({len(content)} bytes, hash valid={verified['valid']})")
            saved.append(str(target))
        (output_dir / f"{investigation['id']}-investigation.json").write_text(json.dumps(investigation, indent=2, ensure_ascii=False), encoding="utf-8")
        print("\n[9/9] Demonstration complete. Reports saved to:", output_dir)
        return 0
    finally:
        stop_lab(process)
        client.close()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except httpx.ConnectError as exc:
        print(f"Could not reach the TraceOS API: {exc}. Start the backend first.", file=sys.stderr)
        raise SystemExit(2)
    except Exception as exc:  # noqa: BLE001
        print(f"Demo failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
