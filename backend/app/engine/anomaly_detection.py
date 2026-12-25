from __future__ import annotations

from datetime import datetime, timedelta, timezone
from fnmatch import fnmatch
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import Anomaly, Event
from ..services.event_service import add_event
from ..services.settings_service import get_all_settings


def _mapped_paths(values: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    for service_paths in (values.get("service_file_map") or {}).values():
        paths.extend(str(p) for p in service_paths)
    return paths


def _is_mapped_config(path: str, mapped_paths: list[str]) -> bool:
    return any(fnmatch(path, pattern) for pattern in mapped_paths)


def _is_executable_event(event: Event) -> bool:
    payload = event.payload or {}
    metadata = payload.get("current_metadata") or {}
    mode = str(metadata.get("mode") or "")
    try:
        mode_bits = int(mode, 8)
    except ValueError:
        mode_bits = 0
    executable_mode = bool(mode_bits & 0o111)
    lower = event.resource.lower()
    executable_ext = lower.endswith((".exe", ".dll", ".sh", ".bat", ".cmd", ".ps1", ".com", ".scr", ".so", ".bin"))
    return executable_mode or executable_ext


def detect_anomalies(db: Session, *, lookback_hours: int = 2) -> int:
    """Apply explainable rules to recent events. Does not present events as confirmed incidents."""
    values = get_all_settings(db)
    thresholds = values.get("anomaly_thresholds") or {}
    failure_threshold = int(thresholds.get("repeated_service_failures", 3))
    log_threshold = int(thresholds.get("repeated_log_errors", 5))
    failure_window = int(thresholds.get("failure_window_seconds", 300))
    world_writable_high = bool(thresholds.get("world_writable_is_high", True))
    mapped_paths = _mapped_paths(values)

    since = datetime.now(timezone.utc) - timedelta(hours=lookback_hours)
    events = db.scalars(
        select(Event)
        .where(Event.timestamp >= since, Event.category.in_(["file", "service", "log"]))
        .order_by(Event.timestamp.asc())
        .limit(2000)
    ).all()
    if not events:
        return 0
    existing_anomalies = db.scalars(select(Anomaly)).all()
    already: set[str] = set()
    for anomaly in existing_anomalies:
        if anomaly.event_id:
            already.add(anomaly.event_id)
        source_event_id = (anomaly.evidence or {}).get("source_event_id")
        if isinstance(source_event_id, str):
            already.add(source_event_id)

    def create_anomaly(
        source: Event,
        *,
        rule_id: str,
        title: str,
        explanation: str,
        severity: str,
        confidence: str = "moderate",
        evidence: dict[str, Any] | None = None,
    ) -> None:
        payload = {
            "rule_id": rule_id,
            "source_event_id": source.id,
            "source_event_type": source.event_type,
            "explanation": explanation,
            "confidence": confidence,
            "evidence": evidence or {},
            "notice": "Rule-based observation. Verify with the linked evidence before treating it as a security incident.",
        }
        anomaly_event = add_event(
            db,
            timestamp=source.timestamp,
            category="security",
            event_type="anomaly_detected",
            source="anomaly_engine",
            resource_type=source.resource_type,
            resource=source.resource,
            title=title,
            description=explanation,
            severity=severity,
            payload=payload,
        )
        db.add(
            Anomaly(
                event_id=anomaly_event.id,
                rule_id=rule_id,
                title=title,
                description=explanation,
                severity=severity,
                confidence=confidence,
                evidence={**payload, "detected_at": datetime.now(timezone.utc).isoformat()},
                status="open",
            )
        )

    created = 0
    for event in events:
        if event.id in already:
            continue
        payload = event.payload or {}
        rule: dict[str, Any] | None = None
        if event.category == "file" and event.event_type == "file_modified":
            if _is_mapped_config(event.resource, mapped_paths):
                rule = {
                    "rule_id": "mapped_configuration_modified",
                    "title": f"Monitored configuration changed: {event.resource.split('/')[-1].split(chr(92))[-1]}",
                    "explanation": "A file associated with a monitored service changed. The hash, time and redacted diff are stored as evidence. A change to a mapped configuration file is not proof of unauthorized activity.",
                    "severity": "medium",
                    "evidence": {
                        "file_path": event.resource,
                        "previous_hash": payload.get("previous_hash"),
                        "current_hash": payload.get("current_hash"),
                        "diff_excerpt": payload.get("diff_excerpt"),
                        "modified_at": payload.get("modified_at"),
                    },
                }
            else:
                rule = {
                    "rule_id": "monitored_file_modified",
                    "title": f"Monitored file changed: {event.resource.split('/')[-1].split(chr(92))[-1]}",
                    "explanation": "A file in a monitored directory changed content. Review the diff and the responsible administrator activity.",
                    "severity": "low",
                    "evidence": {"file_path": event.resource, "previous_hash": payload.get("previous_hash"), "current_hash": payload.get("current_hash"), "diff_excerpt": payload.get("diff_excerpt")},
                }
        elif event.category == "file" and event.event_type == "file_created":
            if _is_executable_event(event):
                rule = {
                    "rule_id": "new_executable_observed",
                    "title": f"New executable file observed: {event.resource.split('/')[-1].split(chr(92))[-1]}",
                    "explanation": "A new file with an executable mode or executable extension appeared in a monitored directory. This rule flags the file for review; it does not prove malicious intent.",
                    "severity": "high",
                    "evidence": {"file_path": event.resource, "sha256": payload.get("current_hash"), "metadata": payload.get("current_metadata")},
                }
        elif event.category == "file" and event.event_type in {"permission_change", "ownership_change"}:
            current_mode = str(payload.get("current_mode") or "")
            try:
                world_writable = bool(int(current_mode, 8) & 0o002)
            except ValueError:
                world_writable = False
            rule = {
                "rule_id": "permission_or_ownership_modified",
                "title": f"File permissions changed: {event.resource.split('/')[-1].split(chr(92))[-1]}",
                "explanation": f"File access metadata changed from {payload.get('previous_mode')} ({payload.get('previous_uid')}:{payload.get('previous_gid')}) to {payload.get('current_mode')} ({payload.get('current_uid')}:{payload.get('current_gid')}).",
                "severity": "high" if (world_writable and world_writable_high) else "medium",
                "evidence": {key: payload.get(key) for key in ("previous_mode", "current_mode", "previous_uid", "current_uid", "previous_gid", "current_gid")},
            }
        elif event.category == "file" and event.event_type == "file_deleted":
            rule = {
                "rule_id": "monitored_file_deleted",
                "title": f"Monitored file deleted: {event.resource.split('/')[-1].split(chr(92))[-1]}",
                "explanation": "A previously monitored file is no longer present. Confirm whether this was an approved removal.",
                "severity": "medium",
                "evidence": {"file_path": event.resource, "previous_hash": payload.get("previous_hash"), "previous_metadata": payload.get("previous_metadata")},
            }
        elif event.category == "service" and event.event_type == "service_stopped":
            rule = {
                "rule_id": "service_unexpectedly_stopped",
                "title": f"Monitored service stopped: {event.resource}",
                "explanation": f"The observed status of service {event.resource} changed from {payload.get('previous_status')} to stopped. Check correlated file changes and logs before assigning a cause.",
                "severity": "high",
                "evidence": {"service_name": event.resource, "previous_status": payload.get("previous_status"), "current_status": payload.get("current_status"), "lab_process_watch": payload.get("lab_process_watch")},
            }
        elif event.category == "service" and event.event_type == "service_failed":
            count = db.scalar(
                select(func.count(Event.id)).where(
                    Event.category == "service",
                    Event.event_type == "service_failed",
                    Event.resource == event.resource,
                    Event.timestamp >= event.timestamp - timedelta(seconds=failure_window),
                    Event.timestamp <= event.timestamp,
                )
            ) or 0
            if count >= failure_threshold:
                rule = {
                    "rule_id": "repeated_service_failures",
                    "title": f"Repeated service failures: {event.resource}",
                    "explanation": f"Service {event.resource} produced {count} failure events within {failure_window} seconds (threshold: {failure_threshold}). Repeated failures often have a shared cause, but this rule does not identify it.",
                    "severity": "high",
                    "evidence": {"service_name": event.resource, "failure_count": count, "window_seconds": failure_window, "threshold": failure_threshold},
                }
            else:
                rule = {
                    "rule_id": "service_failed",
                    "title": f"Monitored service failed: {event.resource}",
                    "explanation": f"Service {event.resource} entered the failed state. Review service logs and recent configuration changes.",
                    "severity": "high",
                    "evidence": {"service_name": event.resource, "previous_status": payload.get("previous_status")},
                }
        elif event.category == "log" and event.event_type == "log_error":
            count = db.scalar(
                select(func.count(Event.id)).where(
                    Event.category == "log",
                    Event.event_type == "log_error",
                    Event.resource == event.resource,
                    Event.timestamp >= event.timestamp - timedelta(seconds=failure_window),
                    Event.timestamp <= event.timestamp,
                )
            ) or 0
            if count >= log_threshold:
                rule = {
                    "rule_id": "repeated_log_errors",
                    "title": f"Repeated errors in log: {event.resource.split('/')[-1].split(chr(92))[-1]}",
                    "explanation": f"{count} error entries were collected from {event.resource} within {failure_window} seconds (threshold: {log_threshold}). Log content is untrusted; review the source.",
                    "severity": "high",
                    "evidence": {"log_source": event.resource, "error_count": count, "window_seconds": failure_window, "threshold": log_threshold, "latest_line": payload.get("line")},
                }

        if rule is not None:
            create_anomaly(event, **rule)
            created += 1
    return created
