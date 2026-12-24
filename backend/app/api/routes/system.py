from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...auth import require_admin
from ...collectors.manager import collector_manager
from ...database import get_db
from ...engine.baseline import create_baseline
from ...engine.correlation import correlate_events
from ...engine.evidence_store import EvidenceStore
from ...integrations.openclaw import OpenClawAdapter
from ...integrations.openshell import OpenShellAdapter
from ...models import Baseline
from ...schemas import BaselineCreate
from ...services.audit import audit
from ...services.serializers import baseline_dict

router = APIRouter(prefix="/api/system", tags=["system"], dependencies=[Depends(require_admin)])


@router.get("/status")
def system_status(db: Session = Depends(get_db)) -> dict[str, Any]:
    store = EvidenceStore(db, actor="admin", tool_prefix="api")
    return {
        "status": store.get_system_status(),
        "integrations": {
            "openclaw": OpenClawAdapter().detect().as_dict(),
            "openshell": OpenShellAdapter().detect().as_dict(),
        },
        "api": {"name": "TraceOS", "version": "1.0.0", "time_utc": datetime.now(timezone.utc).isoformat()},
    }


@router.post("/collect")
def collect_now(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    summary = collector_manager.run_cycle(db, trigger="manual")
    audit(db, "system.collect", resource="collector", ip_address=request.client.host if request.client else None, details={"status": summary.get("status"), "events_created": summary.get("events_created", 0)})
    db.commit()
    return summary


@router.post("/baselines", status_code=201)
def new_baseline(payload: BaselineCreate, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        baseline = create_baseline(db, name=payload.name, note=payload.note, created_by="admin")
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit(db, "baseline.created", resource=baseline.id, ip_address=request.client.host if request.client else None, details={"name": baseline.name, "file_count": baseline.file_count})
    db.commit()
    return baseline_dict(baseline)


@router.get("/baselines")
def list_baselines(db: Session = Depends(get_db)) -> dict[str, Any]:
    baselines = db.scalars(select(Baseline).order_by(Baseline.created_at.desc())).all()
    return {"items": [baseline_dict(item) for item in baselines], "total": len(baselines)}


@router.post("/correlate")
def correlate_now(request: Request, lookback_hours: int = 168, db: Session = Depends(get_db)) -> dict[str, Any]:
    lookback_hours = max(1, min(lookback_hours, 24 * 365))
    created = correlate_events(db, lookback_hours=lookback_hours)
    audit(db, "events.correlate", resource="correlations", ip_address=request.client.host if request.client else None, details={"created": created, "lookback_hours": lookback_hours})
    db.commit()
    return {"created": created, "lookback_hours": lookback_hours}
