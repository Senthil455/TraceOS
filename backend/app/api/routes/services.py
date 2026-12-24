from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...auth import require_admin
from ...database import get_db
from ...engine.evidence_store import EvidenceStore
from ...models import Event, ServiceObservation, ServiceState
from ...services.settings_service import get_all_settings

router = APIRouter(prefix="/api/services", tags=["services"], dependencies=[Depends(require_admin)])


@router.get("")
def list_services(db: Session = Depends(get_db)) -> dict[str, Any]:
    values = get_all_settings(db)
    states = db.scalars(select(ServiceState).order_by(ServiceState.service_name.asc())).all()
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    rows = db.execute(
        select(Event.resource, func.count(Event.id), func.max(Event.timestamp))
        .where(Event.category == "service", Event.timestamp >= since)
        .group_by(Event.resource)
    ).all()
    counts = {row[0]: row[1] for row in rows}
    latest = {row[0]: row[2] for row in rows}
    observation_counts = dict(db.execute(select(ServiceObservation.service_name, func.count(ServiceObservation.id)).group_by(ServiceObservation.service_name)).all())
    mapping = values.get("service_file_map") or {}
    items = []
    for state in states:
        items.append(
            {
                "service_name": state.service_name,
                "status": state.status,
                "pid": state.pid,
                "source": state.source,
                "details": state.details,
                "updated_at": state.updated_at.isoformat(),
                "events_24h": counts.get(state.service_name, 0),
                "last_event_at": latest[state.service_name].isoformat() if latest.get(state.service_name) else None,
                "observation_count": observation_counts.get(state.service_name, 0),
                "mapped_paths": mapping.get(state.service_name, []),
            }
        )
    return {
        "items": items,
        "total": len(items),
        "configured_services": values.get("monitored_services", []),
        "process_service_watch": values.get("process_services", []),
        "notice": "Service status is derived from the host service manager and explicitly configured process watches. Lab process watches are labelled in the details.",
    }


@router.get("/{service_name}/history")
def service_history(
    service_name: str,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    store = EvidenceStore(db, actor="admin", tool_prefix="api")
    try:
        return store.get_service_history(service_name, since=since, until=until, limit=limit)
    except ValueError as exc:
        from fastapi import HTTPException

        raise HTTPException(status_code=400, detail=str(exc)) from exc
