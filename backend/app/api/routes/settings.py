from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ...auth import require_admin
from ...config import get_settings
from ...database import get_db
from ...integrations.openclaw import OpenClawAdapter
from ...integrations.openshell import OpenShellAdapter
from ...schemas import SettingsUpdate
from ...services.audit import audit
from ...services.settings_service import (
    default_settings,
    get_all_settings,
    update_settings,
    validate_log_files,
    validate_monitored_directories,
    validate_service_file_map,
)

router = APIRouter(prefix="/api/settings", tags=["settings"], dependencies=[Depends(require_admin)])


def _settings_response(db: Session) -> dict[str, Any]:
    settings = get_settings()
    values = get_all_settings(db)
    return {
        "settings": values,
        "meta": {
            "editable_fields": sorted(default_settings().keys()),
            "allowed_roots": [str(root) for root in settings.allowed_root_list],
            "secret_management": "The administrator token is read from TRACEOS_ADMIN_TOKEN or generated at backend/data/admin_token. It is never returned by this API or stored in the settings table.",
            "environment_controls": "Host, port, database URL, CORS origins, allowed roots and integration binary paths come from TRACEOS_* environment variables and need a restart.",
            "retention_note": "Retention cleanup is disabled by default and no automatic deletion runs in this release. Evidence is never silently deleted.",
            "integrations": {"openclaw": OpenClawAdapter().detect().as_dict(), "openshell": OpenShellAdapter().detect().as_dict()},
        },
    }


@router.get("")
def read_settings(db: Session = Depends(get_db)) -> dict[str, Any]:
    return _settings_response(db)


@router.put("")
def write_settings(payload: SettingsUpdate, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    updates = payload.model_dump(exclude_unset=True, exclude_none=True)
    if not updates:
        raise HTTPException(status_code=422, detail="No settings were provided.")
    current = get_all_settings(db)
    try:
        if "monitored_directories" in updates:
            validated = validate_monitored_directories(db, updates["monitored_directories"])
            if not validated:
                raise ValueError("At least one monitored directory is required for the evidence boundary.")
            updates["monitored_directories"] = validated
        if "monitored_log_files" in updates:
            updates["monitored_log_files"] = validate_log_files(db, updates["monitored_log_files"])
        if "service_file_map" in updates:
            updates["service_file_map"] = validate_service_file_map(updates["service_file_map"])
        if "process_services" in updates:
            updates["process_services"] = [item.model_dump() if hasattr(item, "model_dump") else item for item in updates["process_services"]]
        if "anomaly_thresholds" in updates:
            merged = {**(current.get("anomaly_thresholds") or {}), **updates["anomaly_thresholds"]}
            updates["anomaly_thresholds"] = merged
        update_settings(db, updates)
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    audit(db, "settings.updated", resource="app_settings", ip_address=request.client.host if request.client else None, details={"changed_keys": sorted(updates.keys())})
    db.commit()
    return _settings_response(db)
