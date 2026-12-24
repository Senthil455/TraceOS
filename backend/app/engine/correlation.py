from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatch
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Correlation, CorrelationMember, Event
from ..services.settings_service import get_all_settings


def _group_key(event_ids: list[str]) -> str:
    return hashlib.sha256("|".join(sorted(event_ids)).encode("utf-8")).hexdigest()


def correlate_events(db: Session, *, window_seconds: int | None = None, lookback_hours: int = 24) -> int:
    """Group related events using explicit resource mappings and time windows.

    A correlation is a hypothesis-generating aid. The explanation states the
    observed relation and never claims that temporal order proves causation.
    """
    values = get_all_settings(db)
    window = int(window_seconds if window_seconds is not None else values.get("correlation_window_seconds", 900))
    window = max(30, min(window, 86400))
    mapping: dict[str, list[str]] = values.get("service_file_map") or {}
    if not mapping:
        return 0

    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=lookback_hours)
    events = db.scalars(
        select(Event)
        .where(Event.timestamp >= since - timedelta(seconds=window), Event.category.in_(["file", "service", "log"]))
        .order_by(Event.timestamp.asc())
        .limit(3000)
    ).all()
    if not events:
        return 0
    service_events = [e for e in events if e.category == "service" and e.timestamp >= since]
    file_events = [e for e in events if e.category == "file"]
    log_events = [e for e in events if e.category == "log"]
    existing_keys = set(db.scalars(select(Correlation.group_key)).all())
    created = 0

    for service_event in service_events:
        payload = service_event.payload or {}
        service_name = str(payload.get("service_name") or service_event.resource)
        mapped = [str(p) for p in mapping.get(service_name, [])]
        if not mapped:
            # Allow case-insensitive service key match.
            for key, paths in mapping.items():
                if key.lower() == service_name.lower():
                    mapped = [str(p) for p in paths]
                    break
        if not mapped:
            continue
        lower_bound = service_event.timestamp - timedelta(seconds=window)
        upper_bound = service_event.timestamp + timedelta(seconds=window)

        linked_files = [
            e
            for e in file_events
            if any(fnmatch(e.resource, pattern) for pattern in mapped)
            and lower_bound <= e.timestamp <= service_event.timestamp
        ]
        linked_logs = [
            e
            for e in log_events
            if any(fnmatch(e.resource, pattern) for pattern in mapped)
            and lower_bound <= e.timestamp <= upper_bound
        ]
        # Keep the nearest file event per path and logs inside the window.
        nearest: dict[str, Event] = {}
        for event in linked_files:
            nearest[event.resource] = event
        selected = list(nearest.values()) + linked_logs + [service_event]
        selected.sort(key=lambda e: e.timestamp)
        if len(selected) < 2:
            continue
        ids = [e.id for e in selected]
        key = _group_key(ids)
        if key in existing_keys:
            continue

        deltas: list[str] = []
        preceding_files = [e for e in nearest.values() if e.timestamp <= service_event.timestamp]
        for file_event in preceding_files:
            delta = (service_event.timestamp - file_event.timestamp).total_seconds()
            deltas.append(f"{file_event.resource} changed {delta:.0f}s before the service event")

        relation_count = 1 + bool(preceding_files) + bool(linked_logs)
        confidence = "moderate" if preceding_files and linked_logs else "low"
        explanation_parts = [
            f"Service {service_name} is mapped to these evidence locations: {', '.join(mapped)}.",
            f"TraceOS grouped {len(selected)} events inside a {window}-second correlation window.",
        ]
        if preceding_files:
            explanation_parts.append(
                "Temporal ordering: " + "; ".join(deltas) + ". This is an observed sequence, not proof that the file change caused the service event."
            )
        if linked_logs:
            explanation_parts.append(
                f"{len(linked_logs)} log event(s) from mapped log sources fall inside the same window. Log text is untrusted evidence and may support or contradict the service state."
            )
        explanation_parts.append("Human review is required before treating this correlation as a cause.")
        summary = f"{service_name}: {len(selected)} related events (file changes, service lifecycle, mapped logs)"
        correlation = Correlation(
            group_key=key,
            summary=summary,
            explanation=" ".join(explanation_parts),
            relation_type="temporal_resource_correlation",
            confidence=confidence,
            window_seconds=window,
            created_at=datetime.now(timezone.utc),
        )
        db.add(correlation)
        db.flush()
        for event in selected:
            if event.id == service_event.id:
                relation = "service_lifecycle_event"
                rationale = f"Observed {event.event_type} for service {service_name}."
            elif event.category == "file":
                relation = "preceding_file_change"
                delta = (service_event.timestamp - event.timestamp).total_seconds()
                rationale = f"File event on a mapped resource occurred {delta:.0f}s before the service event."
            else:
                relation = "mapped_log_evidence"
                rationale = "Log entry came from a mapped log source within the correlation window."
            db.add(CorrelationMember(correlation_id=correlation.id, event_id=event.id, relation=relation, rationale=rationale))
        existing_keys.add(key)
        created += 1
    return created


def get_event_correlations(db: Session, event_id: str) -> list[dict[str, Any]]:
    correlations = db.scalars(
        select(Correlation).join(CorrelationMember, CorrelationMember.correlation_id == Correlation.id).where(CorrelationMember.event_id == event_id)
    ).unique().all()
    output: list[dict[str, Any]] = []
    for correlation in correlations:
        members = db.scalars(select(CorrelationMember).where(CorrelationMember.correlation_id == correlation.id)).all()
        output.append(
            {
                "id": correlation.id,
                "summary": correlation.summary,
                "explanation": correlation.explanation,
                "relation_type": correlation.relation_type,
                "confidence": correlation.confidence,
                "window_seconds": correlation.window_seconds,
                "created_at": correlation.created_at,
                "members": [
                    {"event_id": m.event_id, "relation": m.relation, "rationale": m.rationale}
                    for m in members
                ],
            }
        )
    return output
