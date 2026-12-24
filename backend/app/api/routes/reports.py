from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...auth import require_admin
from ...config import get_settings
from ...database import get_db
from ...engine.reports import generate_report
from ...models import Investigation, Report
from ...schemas import ReportCreate
from ...services.audit import audit
from ...services.serializers import report_dict

router = APIRouter(prefix="/api/reports", tags=["reports"], dependencies=[Depends(require_admin)])

MEDIA_TYPES = {
    "html": "text/html; charset=utf-8",
    "markdown": "text/markdown; charset=utf-8",
    "json": "application/json; charset=utf-8",
    "pdf": "application/pdf",
}


@router.post("/{investigation_id}", status_code=201)
def create_report(investigation_id: str, payload: ReportCreate, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    if inv.report_json is None or inv.status not in {"completed", "failed"}:
        raise HTTPException(status_code=409, detail="The investigation does not have a finished report to export.")
    try:
        report = generate_report(db, inv, payload.format)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit(db, "report.created", resource=report.id, ip_address=request.client.host if request.client else None, details={"investigation_id": inv.id, "format": payload.format, "content_hash": report.content_hash})
    db.commit()
    return report_dict(report)


@router.get("")
def list_reports(
    investigation_id: str | None = Query(default=None, max_length=40),
    format: str | None = Query(default=None, max_length=12),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    query = select(Report)
    if investigation_id:
        query = query.where(Report.investigation_id == investigation_id)
    if format:
        query = query.where(Report.format == format)
    rows = db.scalars(query.order_by(Report.created_at.desc()).limit(200)).all()
    return {"items": [report_dict(item) for item in rows], "total": len(rows)}


@router.get("/{report_id}")
def get_report(report_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    report = db.get(Report, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    data = report_dict(report, include_content=True)
    data["download_url"] = f"/api/reports/{report.id}/download"
    data["verify_url"] = f"/api/reports/{report.id}/verify"
    return data


def _report_bytes(report: Report) -> bytes:
    if report.file_path:
        settings = get_settings()
        path = Path(report.file_path).resolve(strict=False)
        reports_dir = settings.reports_dir.resolve(strict=False)
        if reports_dir not in path.parents:
            raise HTTPException(status_code=500, detail="Stored report path is outside the reports directory.")
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Report file is missing from storage.")
        return path.read_bytes()
    if report.content is not None:
        return report.content.encode("utf-8")
    raise HTTPException(status_code=404, detail="Report content is unavailable.")


@router.get("/{report_id}/download")
def download_report(report_id: str, db: Session = Depends(get_db)) -> Response:
    report = db.get(Report, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    raw = _report_bytes(report)
    headers = {
        "Content-Disposition": f'attachment; filename="{report.filename}"',
        "X-Content-SHA256": report.content_hash,
        "Cache-Control": "no-store",
    }
    return Response(content=raw, media_type=MEDIA_TYPES.get(report.format, "application/octet-stream"), headers=headers)


@router.get("/{report_id}/verify")
def verify_report(report_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    report = db.get(Report, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    raw = _report_bytes(report)
    actual = hashlib.sha256(raw).hexdigest()
    return {
        "report_id": report.id,
        "valid": actual == report.content_hash,
        "expected_sha256": report.content_hash,
        "actual_sha256": actual,
        "algorithm": "SHA-256",
        "bytes": len(raw),
        "note": "A matching hash shows the stored report bytes were not changed after generation. It does not validate the truth of the report content.",
    }
