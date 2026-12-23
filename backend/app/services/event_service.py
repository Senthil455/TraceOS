from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from ..models import Event, new_id

SEVERITY_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
VALID_SEVERITIES = set(SEVERITY_ORDER.keys())


def compute_event_hash(
    event_id: str,
    timestamp: datetime,
    category: str,
    event_type: str,
    source: str,
    resource: str,
    payload: dict[str, Any],
) -> str:
    body = json.dumps(
        {
            "id": event_id,
            "timestamp": timestamp.isoformat(),
            "category": category,
            "event_type": event_type,
            "source": source,
            "resource": resource,
            "payload": payload,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def add_event(
    db: Session,
    *,
    timestamp: datetime | None = None,
    category: str,
    event_type: str,
    source: str,
    resource_type: str,
    resource: str,
    title: str,
    description: str = "",
    severity: str = "informational",
    payload: dict[str, Any] | None = None,
    investigation_id: str | None = None,
) -> Event:
    """Create a hash-sealed event and flush it so its ID is available."""
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"Invalid severity: {severity}")
    now = datetime.now(timezone.utc)
    ts = timestamp or now
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    ts = ts.astimezone(timezone.utc)
    event_id = new_id("evt_")
    safe_payload = json.loads(json.dumps(payload or {}, default=str))
    evidence_hash = compute_event_hash(event_id, ts, category, event_type, source, resource, safe_payload)
    event = Event(
        id=event_id,
        timestamp=ts,
        detected_at=now,
        category=category,
        event_type=event_type,
        severity=severity,
        source=source,
        resource_type=resource_type,
        resource=resource,
        title=title,
        description=description,
        payload=safe_payload,
        evidence_hash=evidence_hash,
        investigation_id=investigation_id,
        status="recorded",
    )
    db.add(event)
    db.flush()
    return event
