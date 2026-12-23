from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import AuditLog, SecurityEvent


def _hash_security_fields(
    timestamp: str,
    event_type: str,
    actor: str,
    tool: str | None,
    resource: str | None,
    decision: str,
    reason: str,
    details: dict[str, Any],
    previous_hash: str,
) -> str:
    body = json.dumps(
        {
            "timestamp": timestamp,
            "event_type": event_type,
            "actor": actor,
            "tool": tool,
            "resource": resource,
            "decision": decision,
            "reason": reason,
            "details": details,
            "previous_hash": previous_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def record_security_event(
    db: Session,
    *,
    event_type: str,
    actor: str = "system",
    tool: str | None = None,
    resource: str | None = None,
    decision: str = "allowed",
    reason: str = "",
    details: dict[str, Any] | None = None,
) -> SecurityEvent:
    """Append a hash-chained security record. Caller commits."""
    last = db.scalar(select(SecurityEvent).order_by(SecurityEvent.id.desc()).limit(1))
    previous_hash = last.record_hash if last else ""
    now = datetime.now(timezone.utc)
    safe_details = details or {}
    # Store JSON-safe data only.
    safe_details = json.loads(json.dumps(safe_details, default=str))
    record_hash = _hash_security_fields(
        now.isoformat(),
        event_type,
        actor,
        tool,
        resource,
        decision,
        reason,
        safe_details,
        previous_hash,
    )
    record = SecurityEvent(
        timestamp=now,
        event_type=event_type,
        actor=actor,
        tool=tool,
        resource=resource,
        decision=decision,
        reason=reason,
        details=safe_details,
        previous_hash=previous_hash,
        record_hash=record_hash,
    )
    db.add(record)
    db.flush()
    return record


def verify_security_chain(db: Session) -> dict[str, Any]:
    records = db.scalars(select(SecurityEvent).order_by(SecurityEvent.id.asc())).all()
    previous = ""
    broken_at: int | None = None
    for record in records:
        expected = _hash_security_fields(
            record.timestamp.isoformat(),
            record.event_type,
            record.actor,
            record.tool,
            record.resource,
            record.decision,
            record.reason,
            record.details,
            previous,
        )
        if record.previous_hash != previous or record.record_hash != expected:
            broken_at = record.id
            break
        previous = record.record_hash
    return {
        "valid": broken_at is None,
        "records": len(records),
        "broken_at": broken_at,
        "head_hash": previous or None,
    }


def audit(
    db: Session,
    action: str,
    *,
    actor: str = "admin",
    resource: str | None = None,
    status: str = "ok",
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    record = AuditLog(
        actor=actor,
        action=action,
        resource=resource,
        status=status,
        ip_address=ip_address,
        details=json.loads(json.dumps(details or {}, default=str)),
    )
    db.add(record)
    db.flush()
    return record
