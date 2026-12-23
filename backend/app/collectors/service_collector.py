from __future__ import annotations

import platform
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any

import psutil
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import ServiceObservation, ServiceState
from ..services.event_service import add_event
from ..services.settings_service import get_all_settings
from .common import CollectorResult, redact_cmdline


class ServiceCollector:
    name = "service_collector"

    def _linux_systemd_services(self, monitored: list[str]) -> tuple[dict[str, dict[str, Any]], str]:
        if not shutil.which("systemctl"):
            return {}, "systemctl is not available on this host"
        cmd = ["systemctl", "list-units", "--type=service", "--all", "--no-pager", "--plain", "--no-legend"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8, check=False, shell=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {}, f"systemctl observation failed: {exc}"
        if proc.returncode != 0:
            return {}, f"systemctl returned exit code {proc.returncode}"
        services: dict[str, dict[str, Any]] = {}
        allowed = {item.lower() for item in monitored}
        monitor_all = "*" in allowed
        for line in proc.stdout.splitlines():
            parts = line.split(None, 4)
            if len(parts) < 4:
                continue
            unit, _load, active, sub = parts[0], parts[1], parts[2], parts[3]
            name = unit.removesuffix(".service")
            if not monitor_all and name.lower() not in allowed and unit.lower() not in allowed:
                continue
            if active == "active":
                status = "running"
            elif active == "failed" or sub == "failed":
                status = "failed"
            elif active == "activating":
                status = "starting"
            elif active == "deactivating":
                status = "stopping"
            else:
                status = "stopped"
            services[name] = {"status": status, "pid": None, "source": "systemd", "details": {"unit": unit, "active": active, "sub": sub, "description": parts[4] if len(parts) > 4 else ""}}
        return services, ""

    def _windows_services(self, monitored: list[str]) -> tuple[dict[str, dict[str, Any]], str]:
        if not hasattr(psutil, "win_service_iter"):
            return {}, "Windows service enumeration is unavailable"
        allowed = {item.lower() for item in monitored}
        monitor_all = "*" in allowed
        services: dict[str, dict[str, Any]] = {}
        try:
            all_names = [svc.name() for svc in psutil.win_service_iter()]
            for name in all_names:
                if not monitor_all and name.lower() not in allowed:
                    continue
                try:
                    info = psutil.win_service_get(name).as_dict()
                except (psutil.Error, OSError):
                    continue
                raw_status = str(info.get("status") or "").lower()
                if raw_status == "running":
                    status = "running"
                elif raw_status in {"paused", "start_pending", "continue_pending"}:
                    status = "running" if raw_status != "paused" else "paused"
                elif raw_status in {"stop_pending"}:
                    status = "stopping"
                else:
                    status = "stopped"
                services[name] = {
                    "status": status,
                    "pid": info.get("pid") if status == "running" else None,
                    "source": "windows-service-control-manager",
                    "details": {
                        "display_name": info.get("display_name"),
                        "binpath": redact_cmdline(info.get("binpath")),
                        "start_type": info.get("start_type"),
                        "raw_status": raw_status,
                    },
                }
        except (psutil.Error, OSError) as exc:
            return {}, f"Windows service observation failed: {exc}"
        return services, ""

    def _process_services(self, configs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        procs = []
        for proc in psutil.process_iter(["pid", "name", "cmdline", "username"]):
            info = proc.info
            procs.append(
                {
                    "pid": info.get("pid"),
                    "name": (info.get("name") or "").lower(),
                    "cmdline": redact_cmdline(info.get("cmdline"), 600),
                    "username": info.get("username") or "",
                }
            )
        services: dict[str, dict[str, Any]] = {}
        for cfg in configs:
            name = str(cfg.get("name") or "").strip()
            if not name:
                continue
            process_name = str(cfg.get("process_name") or "").lower()
            cmdline_contains = str(cfg.get("cmdline_contains") or "").lower()
            matches = [
                p
                for p in procs
                if p["pid"] is not None
                and process_name in p["name"]
                and (not cmdline_contains or cmdline_contains in p["cmdline"].lower())
            ]
            match = min(matches, key=lambda p: p["pid"]) if matches else None
            services[name] = {
                "status": "running" if match else "stopped",
                "pid": match["pid"] if match else None,
                "source": "configured-process-watch",
                "details": {
                    "lab_process_watch": bool(cfg.get("synthetic_lab", False)),
                    "description": cfg.get("description", ""),
                    "match_rule": {"process_name_contains": process_name, "cmdline_contains": cmdline_contains},
                    "matched_process": match,
                },
            }
        return services

    def collect(self, db: Session) -> CollectorResult:
        result = CollectorResult(name=self.name)
        values = get_all_settings(db)
        monitored = [str(name) for name in values.get("monitored_services", [])]
        process_service_configs = values.get("process_services", []) or []
        services: dict[str, dict[str, Any]] = {}
        capability_notes: list[str] = []

        if platform.system() == "Linux":
            os_services, note = self._linux_systemd_services(monitored)
            services.update(os_services)
            if note:
                capability_notes.append(note)
        elif platform.system() == "Windows":
            os_services, note = self._windows_services(monitored)
            services.update(os_services)
            if note:
                capability_notes.append(note)
        else:
            capability_notes.append(f"OS service enumeration is not implemented for {platform.system()}")

        process_services = self._process_services(process_service_configs)
        services.update(process_services)

        now = datetime.now(timezone.utc)
        states = {row.service_name: row for row in db.scalars(select(ServiceState)).all()}
        for name, observed in services.items():
            status = observed["status"]
            pid = observed.get("pid")
            details = observed.get("details") or {}
            db.add(
                ServiceObservation(
                    service_name=name,
                    status=status,
                    pid=pid,
                    source=observed["source"],
                    details=details,
                    captured_at=now,
                )
            )
            state = states.get(name)
            previous_status = state.status if state else None
            previous_pid = state.pid if state else None
            if state is None:
                state = ServiceState(service_name=name, status=status, pid=pid, source=observed["source"], details=details, updated_at=now)
                db.add(state)
                # First observation of a configured service is recorded silently.
                continue

            event_type: str | None = None
            severity = "informational"
            title = ""
            description = ""
            if previous_status == status:
                if status == "running" and previous_pid is not None and pid is not None and previous_pid != pid:
                    event_type = "service_restarted"
                    severity = "medium"
                    title = f"Service restarted: {name}"
                    description = f"{name} is running under a new PID ({previous_pid} -> {pid})."
                elif status == "running" and previous_pid is not None and pid is None:
                    event_type = "service_restarted"
                    severity = "medium"
                    title = f"Service restarted: {name}"
                    description = f"{name} was observed running again; the previous PID was {previous_pid}."
                else:
                    state.updated_at = now
                    state.details = details
                    continue
            elif status == "failed":
                event_type = "service_failed"
                severity = "high"
                title = f"Service failed: {name}"
                description = f"{name} transitioned from {previous_status} to failed."
            elif status == "stopped":
                event_type = "service_stopped"
                severity = "high" if previous_status == "running" else "low"
                title = f"Service stopped: {name}"
                description = f"{name} transitioned from {previous_status} to stopped."
            elif status == "running":
                event_type = "service_started"
                severity = "informational"
                title = f"Service started: {name}"
                description = f"{name} transitioned from {previous_status} to running (PID {pid})."
            else:
                event_type = "service_status_changed"
                severity = "medium"
                title = f"Service status changed: {name}"
                description = f"{name} transitioned from {previous_status} to {status}."

            event = add_event(
                db,
                timestamp=now,
                category="service",
                event_type=event_type,
                source=observed["source"],
                resource_type="service",
                resource=name,
                title=title,
                description=description,
                severity=severity,
                payload={
                    "service_name": name,
                    "previous_status": previous_status,
                    "current_status": status,
                    "previous_pid": previous_pid,
                    "current_pid": pid,
                    "observation_source": observed["source"],
                    "lab_process_watch": bool(details.get("lab_process_watch", False)),
                    "details": details,
                },
            )
            result.events_created += 1
            state.status = status
            state.pid = pid
            state.source = observed["source"]
            state.details = details
            state.updated_at = now

        result.details = {
            "services_observed": len(services),
            "capability_notes": capability_notes,
            "platform": platform.system(),
        }
        return result
