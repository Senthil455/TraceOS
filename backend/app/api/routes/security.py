from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...auth import require_admin
from ...core.security import ToolAccessDenied
from ...database import get_db
from ...engine.evidence_store import EvidenceStore, evidence_roots
from ...integrations.openshell import OpenShellAdapter
from ...models import Anomaly, AuditLog, SecurityEvent
from ...schemas import AnomalyUpdate, BoundaryProbe
from ...services.audit import audit, verify_security_chain
from ...services.serializers import anomaly_dict, security_event_dict
from ...services.settings_service import get_all_settings

router = APIRouter(prefix="/api/security", tags=["security"], dependencies=[Depends(require_admin)])


@router.get("/overview")
def security_overview(db: Session = Depends(get_db)) -> dict[str, Any]:
    values = get_all_settings(db)
    openshell = OpenShellAdapter().detect().as_dict()
    anomalies = db.scalars(select(Anomaly).order_by(Anomaly.created_at.desc()).limit(100)).all()
    severity_rows = db.execute(select(Anomaly.severity, func.count(Anomaly.id)).group_by(Anomaly.severity)).all()
    status_rows = db.execute(select(Anomaly.status, func.count(Anomaly.id)).group_by(Anomaly.status)).all()
    security_events = db.scalars(select(SecurityEvent).order_by(SecurityEvent.id.desc()).limit(30)).all()
    audit_rows = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(30)).all()
    roots = evidence_roots(values)
    suggested = r"C:\Windows\System32\config\SAM" if os.name == "nt" else "/etc/shadow"
    return {
        "summary": {
            "anomalies_total": db.scalar(select(func.count(Anomaly.id))) or 0,
            "open": db.scalar(select(func.count(Anomaly.id)).where(Anomaly.status == "open")) or 0,
            "by_severity": {row[0]: row[1] for row in severity_rows},
            "by_status": {row[0]: row[1] for row in status_rows},
        },
        "anomalies": [anomaly_dict(item) for item in anomalies],
        "policy": {
            "evidence_roots": [str(root) for root in roots],
            "enforcement": {
                "mode": "development_tool_guard",
                "label": "TraceOS application tool guard (development fallback)",
                "description": "Every TraceOS evidence tool resolves paths and checks them against authorized read-only roots. Allowed and denied tool calls are appended to a hash-chained security log.",
                "limits": "This is application-level enforcement inside TraceOS tools, not kernel sandboxing. It does not restrict any other process or tool on the host.",
            },
            "openshell": openshell,
            "protected_basename_patterns": ["*.pem", "*.key", "*.p12", "*.pfx", "*admin_token*", "traceos.db*", ".env", "id_rsa", "id_ed25519"],
            "agent_tools": EvidenceStore.TOOL_NAMES,
            "write_delete_remediation_tools": [],
        },
        "security_chain": verify_security_chain(db),
        "security_events": [security_event_dict(item) for item in security_events],
        "audit_logs": [
            {
                "id": row.id,
                "timestamp": row.timestamp.isoformat(),
                "actor": row.actor,
                "action": row.action,
                "resource": row.resource,
                "status": row.status,
                "ip_address": row.ip_address,
                "details": row.details,
            }
            for row in audit_rows
        ],
        "suggested_probe_path": suggested,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


@router.patch("/anomalies/{anomaly_id}")
def update_anomaly(anomaly_id: str, payload: AnomalyUpdate, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    anomaly = db.get(Anomaly, anomaly_id)
    if anomaly is None:
        raise HTTPException(status_code=404, detail="Anomaly not found.")
    previous = anomaly.status
    anomaly.status = payload.status
    anomaly.updated_at = datetime.now(timezone.utc)
    audit(db, "anomaly.status_changed", resource=anomaly.id, ip_address=request.client.host if request.client else None, details={"from": previous, "to": payload.status})
    db.commit()
    return anomaly_dict(anomaly)


@router.post("/boundary-probe")
def boundary_probe(payload: BoundaryProbe, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Exercise the real TraceOS tool guard with a chosen path. Does not invoke OpenShell."""
    store = EvidenceStore(db, actor="admin", tool_prefix="boundary-probe", record_allowed=True)
    ip = request.client.host if request.client else None
    base = {
        "requested_path": payload.path,
        "tool": payload.tool,
        "enforcement": "TraceOS development tool guard",
        "openshell_enforced": False,
        "note": "This probe tests the real TraceOS evidence-tool authorization function. It is not an OpenShell sandbox test.",
    }
    try:
        if payload.tool == "get_file_history":
            result = store.get_file_history(payload.path, limit=5)
            summary = {"file_path": result["file_path"], "current_state": result["current_state"], "snapshots_returned": len(result["snapshots"])}
        else:
            result = store.compare_file_versions(payload.path)
            summary = {"file_path": result["file_path"], "any_change": result["any_change"]}
        db.commit()
        latest = db.scalar(select(SecurityEvent).where(SecurityEvent.event_type == "tool_access_allowed").order_by(SecurityEvent.id.desc()).limit(1))
        audit(db, "security.boundary_probe", resource=payload.path, ip_address=ip, details={"decision": "allowed", "tool": payload.tool})
        db.commit()
        return {**base, "decision": "allowed", "allowed": True, "reason": "The requested path is inside an authorized evidence root.", "result_summary": summary, "recorded": latest is not None, "record": security_event_dict(latest) if latest else None}
    except ToolAccessDenied as exc:
        db.commit()  # the denial was already recorded and committed by the guard
        latest = db.scalar(select(SecurityEvent).where(SecurityEvent.event_type == "tool_access_denied").order_by(SecurityEvent.id.desc()).limit(1))
        audit(db, "security.boundary_probe", resource=payload.path, ip_address=ip, status="denied", details={"decision": "denied", "tool": payload.tool, "reason": exc.reason})
        db.commit()
        return {
            **base,
            "decision": "denied",
            "allowed": False,
            "reason": exc.reason,
            "explanation": f"The TraceOS tool guard refused the request: {exc.reason}. The denial was recorded in the hash-chained security log. No evidence from that path was returned.",
            "recorded": latest is not None,
            "record": security_event_dict(latest) if latest else None,
        }


@router.get("/security-events")
def list_security_events(limit: int = Query(default=100, ge=1, le=500), decision: str | None = Query(default=None, max_length=16), db: Session = Depends(get_db)) -> dict[str, Any]:
    query = select(SecurityEvent)
    if decision:
        query = query.where(SecurityEvent.decision == decision)
    rows = db.scalars(query.order_by(SecurityEvent.id.desc()).limit(limit)).all()
    return {"items": [security_event_dict(item) for item in rows], "total": len(rows), "chain": verify_security_chain(db)}
