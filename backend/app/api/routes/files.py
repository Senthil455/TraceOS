from __future__ import annotations

import math
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...auth import require_admin
from ...core.security import ToolAccessDenied
from ...database import get_db
from ...engine.comparison import snapshot_dict
from ...engine.evidence_store import EvidenceStore
from ...models import FileChange, FileSnapshot, FileState
from ...services.audit import audit

router = APIRouter(prefix="/api/files", tags=["files"], dependencies=[Depends(require_admin)])


@router.get("")
def list_files(
    q: str | None = Query(default=None, max_length=300),
    status: str | None = Query(default=None, pattern="^(present|missing)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    count_stmt = select(func.count(FileState.file_path))
    query = select(FileState)
    if q:
        count_stmt = count_stmt.where(FileState.file_path.ilike(f"%{q.strip()}%"))
        query = query.where(FileState.file_path.ilike(f"%{q.strip()}%"))
    if status:
        count_stmt = count_stmt.where(FileState.status == status)
        query = query.where(FileState.status == status)
    total = db.scalar(count_stmt) or 0
    states = db.scalars(query.order_by(FileState.last_seen.desc()).limit(page_size).offset((page - 1) * page_size)).all()
    change_rows = db.execute(
        select(FileChange.file_path, func.count(FileChange.id), func.max(FileChange.detected_at)).group_by(FileChange.file_path)
    ).all()
    change_counts = {row[0]: row[1] for row in change_rows}
    last_changes = {row[0]: row[2] for row in change_rows}
    items = []
    for state in states:
        snapshot = db.get(FileSnapshot, state.snapshot_id) if state.snapshot_id else None
        items.append(
            {
                "file_path": state.file_path,
                "status": state.status,
                "snapshot": snapshot_dict(snapshot, include_excerpt=False) if snapshot else None,
                "first_seen": state.first_seen.isoformat(),
                "last_seen": state.last_seen.isoformat(),
                "change_count": change_counts.get(state.file_path, 0),
                "last_change_at": last_changes[state.file_path].isoformat() if last_changes.get(state.file_path) else None,
            }
        )
    return {"items": items, "total": total, "page": page, "page_size": page_size, "pages": max(1, math.ceil(total / page_size))}


@router.get("/history")
def file_history(path: str = Query(min_length=1, max_length=1000), limit: int = Query(default=100, ge=1, le=200), db: Session = Depends(get_db)) -> dict[str, Any]:
    store = EvidenceStore(db, actor="admin", tool_prefix="api")
    try:
        return store.get_file_history(path, limit=limit)
    except ToolAccessDenied as exc:
        db.commit()  # persist the denial record
        raise HTTPException(status_code=403, detail=f"Access denied: {exc.reason}") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/compare")
def compare_file(
    request: Request,
    path: str = Query(min_length=1, max_length=1000),
    from_snapshot_id: int | None = None,
    to_snapshot_id: int | None = None,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    store = EvidenceStore(db, actor="admin", tool_prefix="api")
    try:
        result = store.compare_file_versions(path, from_snapshot_id=from_snapshot_id, to_snapshot_id=to_snapshot_id)
    except ToolAccessDenied as exc:
        db.commit()
        raise HTTPException(status_code=403, detail=f"Access denied: {exc.reason}") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit(db, "file.compare", resource=path, ip_address=request.client.host if request.client else None, details={"from_snapshot_id": from_snapshot_id, "to_snapshot_id": to_snapshot_id})
    db.commit()
    return result
