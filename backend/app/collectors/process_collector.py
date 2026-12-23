from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import psutil
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import CollectorState, ProcessState
from ..services.event_service import add_event
from .common import CollectorResult, redact_cmdline

STATE_KEY = "process_collector_state"
MAX_NEW_EVENTS = 40


class ProcessCollector:
    name = "process_collector"

    def collect(self, db: Session) -> CollectorResult:
        result = CollectorResult(name=self.name)
        now = datetime.now(timezone.utc)
        current: dict[tuple[int, float], dict[str, Any]] = {}
        access_errors = 0
        for proc in psutil.process_iter(["pid", "name", "username", "cmdline", "create_time"]):
            info = proc.info
            pid = info.get("pid")
            create_time = info.get("create_time")
            if pid is None or create_time is None:
                continue
            current[(int(pid), float(create_time))] = {
                "pid": int(pid),
                "create_time": float(create_time),
                "name": (info.get("name") or "unknown")[:256],
                "username": (info.get("username") or "")[:128],
                "cmdline": redact_cmdline(info.get("cmdline")),
            }

        state_row = db.get(CollectorState, STATE_KEY)
        initialized = bool(state_row and state_row.value.get("initialized"))
        known = {(row.pid, row.create_time): row for row in db.scalars(select(ProcessState).where(ProcessState.running.is_(True))).all()}

        new_events = 0
        for identity, info in current.items():
            row = known.get(identity)
            if row is not None:
                row.last_seen = now
                row.name = info["name"]
                continue
            row = db.scalar(select(ProcessState).where(ProcessState.pid == info["pid"], ProcessState.create_time == info["create_time"]))
            if row is not None:
                row.running = True
                row.last_seen = now
                row.name = info["name"]
                row.cmdline = info["cmdline"]
            else:
                row = ProcessState(
                    pid=info["pid"],
                    create_time=info["create_time"],
                    name=info["name"],
                    cmdline=info["cmdline"],
                    username=info["username"],
                    running=True,
                    first_seen=now,
                    last_seen=now,
                )
                db.add(row)
            if initialized and new_events < MAX_NEW_EVENTS:
                add_event(
                    db,
                    timestamp=now,
                    category="process",
                    event_type="process_started",
                    source="procfs" if psutil.LINUX else "psutil",
                    resource_type="process",
                    resource=f"pid:{info['pid']}:{info['name']}",
                    title=f"Process started: {info['name']} (PID {info['pid']})",
                    description=f"New process observed. Command line: {info['cmdline'] or '[unavailable]'}",
                    severity="informational",
                    payload=info,
                )
                new_events += 1
                result.events_created += 1

        stopped_events = 0
        for identity, row in known.items():
            if identity in current:
                continue
            row.running = False
            if initialized and stopped_events < MAX_NEW_EVENTS:
                add_event(
                    db,
                    timestamp=now,
                    category="process",
                    event_type="process_terminated",
                    source="procfs" if psutil.LINUX else "psutil",
                    resource_type="process",
                    resource=f"pid:{row.pid}:{row.name}",
                    title=f"Process ended: {row.name} (PID {row.pid})",
                    description=f"Previously observed process is no longer running. Command line: {row.cmdline or '[unavailable]'}",
                    severity="informational",
                    payload={"pid": row.pid, "name": row.name, "cmdline": row.cmdline, "first_seen": row.first_seen.isoformat()},
                )
                stopped_events += 1
                result.events_created += 1

        if state_row is None:
            state_row = CollectorState(key=STATE_KEY, value={"initialized": True}, updated_at=now)
            db.add(state_row)
        else:
            state_row.value = {"initialized": True}
            state_row.updated_at = now

        initial_baseline = not initialized
        result.details = {
            "processes_observed": len(current),
            "started_events": new_events,
            "terminated_events": stopped_events,
            "initial_silent_baseline": initial_baseline,
            "truncated": max(0, len(current) - new_events) if initialized and new_events >= MAX_NEW_EVENTS else 0,
        }
        return result
