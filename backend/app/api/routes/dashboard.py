from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...auth import require_admin
from ...database import get_db
from ...engine.evidence_store import EvidenceStore
from ...integrations.openclaw import OpenClawAdapter
from ...integrations.openshell import OpenShellAdapter
from ...models import Anomaly, Event, FileChange, FileState, Investigation, Report
from ...services.serializers import anomaly_dict, event_dict, investigation_dict
from ...services.settings_service import get_all_settings

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"], dependencies=[Depends(require_admin)])


@router.get("/overview")
def overview(db: Session = Depends(get_db)) -> dict[str, Any]:
    store = EvidenceStore(db, actor="admin", tool_prefix="api")
    status = store.get_system_status()
    values = get_all_settings(db)
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=24)

    # Hourly event volume for the last 24 hours, from stored event timestamps only.
    bucket_starts = [(now - timedelta(hours=23 - i)).replace(minute=0, second=0, microsecond=0) for i in range(24)]
    buckets = {start: {"hour": start.isoformat(), "total": 0, "file": 0, "service": 0, "log": 0, "security": 0, "process": 0, "network": 0} for start in bucket_starts}
    recent_timestamps = db.scalars(select(Event.timestamp).where(Event.timestamp >= bucket_starts[0])).all()
    for ts in recent_timestamps:
        bucket = ts.replace(minute=0, second=0, microsecond=0)
        if bucket in buckets:
            buckets[bucket]["total"] += 1

    category_rows = db.execute(select(Event.category, func.count(Event.id)).where(Event.timestamp >= since).group_by(Event.category)).all()
    category_counts = {row[0]: row[1] for row in category_rows}
    # Fill per-category counts per hour (the last bucket may be a partial hour).
    for event in db.scalars(select(Event).where(Event.timestamp >= bucket_starts[0])).all():
        bucket = event.timestamp.replace(minute=0, second=0, microsecond=0)
        if bucket in buckets and event.category in buckets[bucket]:
            buckets[bucket][event.category] += 1

    recent_changes_rows = db.execute(
        select(FileChange, Event).join(Event, Event.id == FileChange.event_id, isouter=True).order_by(FileChange.detected_at.desc()).limit(6)
    ).all()
    recent_changes = [
        {
            "id": change.id,
            "file_path": change.file_path,
            "change_type": change.change_type,
            "detected_at": change.detected_at.isoformat(),
            "summary": change.summary,
            "event_id": change.event_id,
            "severity": event.severity if event else "informational",
        }
        for change, event in recent_changes_rows
    ]
    open_anomalies = db.scalars(select(Anomaly).where(Anomaly.status == "open").order_by(Anomaly.created_at.desc()).limit(5)).all()
    recent_investigations = db.scalars(select(Investigation).order_by(Investigation.created_at.desc()).limit(5)).all()
    recent_security = db.scalars(select(Event).where(Event.category == "security").order_by(Event.timestamp.desc()).limit(5)).all()
    severity_rows = db.execute(select(Event.severity, func.count(Event.id)).where(Event.timestamp >= since).group_by(Event.severity)).all()
    severity_counts = {key: 0 for key in ("informational", "low", "medium", "high", "critical")}
    severity_counts.update({row[0]: row[1] for row in severity_rows})

    file_states = db.scalars(select(FileState)).all()
    coverage_dirs = []
    for directory in values.get("monitored_directories", []):
        root = os.path.normcase(os.path.abspath(str(directory)))
        present = 0
        for state in file_states:
            if state.status != "present":
                continue
            target = os.path.normcase(os.path.abspath(state.file_path))
            try:
                if os.path.commonpath([root, target]) == root and target != root:
                    present += 1
            except ValueError:
                # Different drives on Windows: not inside this directory.
                continue
        coverage_dirs.append({"path": directory, "files_present": present})

    last_collection = status.get("last_collection") or {}
    collectors = {item["name"]: item for item in last_collection.get("collectors", [])}
    return {
        "system": status,
        "openclaw": OpenClawAdapter().detect().as_dict(),
        "openshell": OpenShellAdapter().detect().as_dict(),
        "hourly_events": list(buckets.values()),
        "category_counts_24h": category_counts,
        "severity_counts_24h": severity_counts,
        "recent_changes": recent_changes,
        "open_anomalies": [anomaly_dict(item) for item in open_anomalies],
        "recent_investigations": [investigation_dict(item, include_report=False) for item in recent_investigations],
        "recent_security_events": [event_dict(item) for item in recent_security],
        "reports_total": db.scalar(select(func.count(Report.id))) or 0,
        "coverage": {"directories": coverage_dirs, "services": status["monitoring"]["services"], "log_sources": status["monitoring"]["log_files"], "process_services": status["monitoring"]["process_services"]},
        "collector_health": {
            "status": last_collection.get("status", "not_run"),
            "at": last_collection.get("at"),
            "duration_ms": last_collection.get("duration_ms"),
            "errors": last_collection.get("errors", []),
            "collectors": [
                {"name": name, "status": item.get("status"), "events_created": item.get("events_created", 0)}
                for name, item in collectors.items()
            ],
        },
        "generated_at": now.isoformat(),
    }
