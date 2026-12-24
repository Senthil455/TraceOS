from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...auth import require_admin
from ...database import SessionLocal, get_db
from ...engine.investigation import run_investigation
from ...models import EvidenceRef, Investigation, InvestigationFinding, Report
from ...schemas import InvestigationCreate
from ...services.audit import audit
from ...services.serializers import finding_dict, investigation_dict, report_dict, security_event_dict

logger = logging.getLogger("traceos.api.investigations")
router = APIRouter(prefix="/api/investigations", tags=["investigations"], dependencies=[Depends(require_admin)])


def _run_in_background(investigation_id: str) -> None:
    db = SessionLocal()
    try:
        inv = db.get(Investigation, investigation_id)
        if inv is None:
            return
        run_investigation(db, investigation_id, question=inv.question, mode=inv.requested_mode, time_start=inv.time_start, time_end=inv.time_end, scope=inv.scope)
    except Exception:
        logger.exception("Background investigation %s failed", investigation_id)
    finally:
        db.close()


def _detail(db: Session, inv: Investigation) -> dict[str, Any]:
    findings = db.scalars(select(InvestigationFinding).where(InvestigationFinding.investigation_id == inv.id).order_by(InvestigationFinding.id.asc())).all()
    refs = db.scalars(select(EvidenceRef).where(EvidenceRef.investigation_id == inv.id).order_by(EvidenceRef.id.asc())).all()
    reports = db.scalars(select(Report).where(Report.investigation_id == inv.id).order_by(Report.created_at.desc())).all()
    data = investigation_dict(inv)
    data["findings"] = [finding_dict(item) for item in findings]
    data["evidence_refs"] = [
        {
            "id": ref.id,
            "ref_type": ref.ref_type,
            "ref_id": ref.ref_id,
            "label": ref.label,
            "description": ref.description,
            "sha256": ref.sha256,
            "observed_at": ref.observed_at.isoformat() if ref.observed_at else None,
        }
        for ref in refs
    ]
    data["reports"] = [report_dict(item) for item in reports]
    return data


@router.post("", status_code=202)
def create_investigation(
    payload: InvestigationCreate,
    request: Request,
    response: Response,
    background_tasks: BackgroundTasks,
    wait: bool = Query(default=False),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inv = Investigation(
        question=payload.question,
        requested_mode=payload.mode,
        engine="pending",
        status="queued",
        time_start=payload.time_start,
        time_end=payload.time_end,
        scope=payload.scope,
        progress=[{"step": "Queued", "status": "done", "detail": "Investigation request accepted and waiting for the engine.", "at": None}],
    )
    db.add(inv)
    db.flush()
    audit(
        db,
        "investigation.created",
        resource=inv.id,
        ip_address=request.client.host if request.client else None,
        details={"mode": payload.mode, "question_length": len(payload.question)},
    )
    db.commit()
    if wait:
        response.status_code = 200
        try:
            run_investigation(db, inv.id, question=payload.question, mode=payload.mode, time_start=payload.time_start, time_end=payload.time_end, scope=payload.scope)
        except Exception as exc:
            db.rollback()
            # run_investigation records the failed state before re-raising.
            failed = db.get(Investigation, inv.id)
            if failed is None:
                raise HTTPException(status_code=500, detail="Investigation failed.") from exc
        refreshed = db.get(Investigation, inv.id)
        db.refresh(refreshed)
        return _detail(db, refreshed)
    background_tasks.add_task(_run_in_background, inv.id)
    return _detail(db, inv)


@router.get("")
def list_investigations(
    status: str | None = Query(default=None, max_length=24),
    limit: int = Query(default=30, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    count_stmt = select(func.count(Investigation.id))
    query = select(Investigation)
    if status:
        count_stmt = count_stmt.where(Investigation.status == status)
        query = query.where(Investigation.status == status)
    total = db.scalar(count_stmt) or 0
    rows = db.scalars(query.order_by(Investigation.created_at.desc()).limit(limit).offset(offset)).all()
    return {"items": [investigation_dict(item, include_report=False) for item in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/{investigation_id}")
def get_investigation(investigation_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    return _detail(db, inv)
