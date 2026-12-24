from __future__ import annotations

import math
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ...auth import require_admin
from ...database import get_db
from ...engine.evidence_store import EvidenceStore
from ...models import Event
from ...services.event_service import SEVERITY_ORDER
from ...services.serializers import event_dict

router = APIRouter(prefix="/api/events", tags=["events"], dependencies=[Depends(require_admin)])


@router.get("")
def list_events(
    q: str | None = Query(default=None, max_length=200),
    category: str | None = Query(default=None, max_length=32),
    severity: str | None = Query(default=None, max_length=16),
    resource: str | None = Query(default=None, max_length=300),
    service: str | None = Query(default=None, max_length=200),
    event_type: str | None = Query(default=None, max_length=64),
    investigation_id: str | None = Query(default=None, max_length=40),
    status: str | None = Query(default=None, max_length=24),
    start: datetime | None = None,
    end: datetime | None = None,
    sort: str = Query(default="timestamp", pattern="^(timestamp|severity|category)$"),
    order: str = Query(default="desc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    conditions = []
    if q:
        needle = f"%{q.strip()}%"
        conditions.append(or_(Event.title.ilike(needle), Event.description.ilike(needle), Event.resource.ilike(needle), Event.event_type.ilike(needle), Event.source.ilike(needle)))
    if category:
        conditions.append(Event.category == category)
    if severity:
        conditions.append(Event.severity == severity)
    if resource:
        conditions.append(Event.resource.ilike(f"%{resource.strip()}%"))
    if service:
        conditions.append(or_(Event.resource == service, Event.resource.ilike(f"%{service.strip()}%")))
    if event_type:
        conditions.append(Event.event_type == event_type)
    if investigation_id:
        conditions.append(Event.investigation_id == investigation_id)
    if status:
        conditions.append(Event.status == status)
    if start:
        conditions.append(Event.timestamp >= start)
    if end:
        conditions.append(Event.timestamp <= end)

    count_stmt = select(func.count(Event.id))
    query = select(Event)
    for condition in conditions:
        count_stmt = count_stmt.where(condition)
        query = query.where(condition)
    total = db.scalar(count_stmt) or 0
    if sort == "severity":
        # Severity is an enum-like string; sort in Python-compatible case order via CASE.
        from sqlalchemy import case

        rank = case(SEVERITY_ORDER, value=Event.severity, else_=0)
        query = query.order_by(rank.asc() if order == "asc" else rank.desc(), Event.timestamp.desc())
    else:
        column = Event.timestamp if sort == "timestamp" else Event.category
        query = query.order_by(column.asc() if order == "asc" else column.desc(), Event.id.desc())
    rows = db.scalars(query.limit(page_size).offset((page - 1) * page_size)).all()
    return {
        "items": [event_dict(item) for item in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": max(1, math.ceil(total / page_size)),
        "sort": sort,
        "order": order,
    }


@router.get("/{event_id}")
def get_event(event_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    store = EvidenceStore(db, actor="admin", tool_prefix="api")
    try:
        return store.get_event_details(event_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
