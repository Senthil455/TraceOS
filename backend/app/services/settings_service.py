from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings, get_settings
from ..models import AppSetting

SECRET_SETTING_KEYS: set[str] = set()


def default_settings(settings: Settings | None = None) -> dict[str, Any]:
    settings = settings or get_settings()
    lab = settings.demo_lab_dir
    return {
        "monitored_directories": [str(lab)],
        "monitored_log_files": [str(lab / "logs" / "apache_error.log")],
        "monitored_services": ["apache2-lab"],
        "process_services": [
            {
                "name": "apache2-lab",
                "process_name": "python",
                "cmdline_contains": "apache_lab_service.py",
                "description": "Isolated lab process used by the demonstration scenario.",
                "synthetic_lab": True,
            }
        ],
        "service_file_map": {
            "apache2-lab": [
                str(lab / "etc" / "apache2" / "apache2.conf"),
                str(lab / "logs" / "apache_error.log"),
            ]
        },
        "collection_interval_seconds": 5,
        "correlation_window_seconds": 900,
        "retention_days": 30,
        "retention_cleanup_enabled": False,
        "timezone": "UTC",
        "capture_excerpts": True,
        "max_hash_file_bytes": 20 * 1024 * 1024,
        "max_excerpt_bytes": 16384,
        "max_files_per_scan": 5000,
        "anomaly_thresholds": {
            "repeated_service_failures": 3,
            "repeated_log_errors": 5,
            "failure_window_seconds": 300,
            "world_writable_is_high": True,
            "config_change_severity": "medium",
        },
        "openclaw_enabled": True,
        "openclaw_prefer_for_investigations": True,
        "openclaw_agent": settings.openclaw_agent,
        "openclaw_timeout_seconds": settings.openclaw_timeout_seconds,
        "openclaw_local": settings.openclaw_local,
        "served_timezone_label": settings.timezone if hasattr(settings, "timezone") else "UTC",
    }


def get_all_settings(db: Session, settings: Settings | None = None) -> dict[str, Any]:
    values = default_settings(settings)
    rows = db.scalars(select(AppSetting)).all()
    for row in rows:
        if row.key in values:
            values[row.key] = row.value
    return values


def get_setting(db: Session, key: str, default: Any = None) -> Any:
    row = db.get(AppSetting, key)
    if row is not None:
        return row.value
    defaults = default_settings()
    return defaults.get(key, default)


def get_settings_bundle(db: Session) -> dict[str, Any]:
    return get_all_settings(db)


def update_settings(db: Session, updates: dict[str, Any]) -> dict[str, Any]:
    defaults = default_settings()
    now = datetime.now(timezone.utc)
    for key, value in updates.items():
        if key not in defaults:
            raise ValueError(f"Unknown setting: {key}")
        row = db.get(AppSetting, key)
        clean = deepcopy(value)
        if row is None:
            db.add(AppSetting(key=key, value=clean, updated_at=now))
        else:
            row.value = clean
            row.updated_at = now
    db.flush()
    return get_all_settings(db)


def authorized_roots(db: Session, settings: Settings | None = None) -> list[Path]:
    settings = settings or get_settings()
    values = get_all_settings(db, settings)
    roots = [Path(p) for p in values["monitored_directories"]]
    # Admin-write operations also need the report directory.
    roots.append(settings.reports_dir)
    return roots


def validate_monitored_directories(db: Session, directories: list[str], settings: Settings | None = None) -> list[str]:
    settings = settings or get_settings()
    allowed = settings.allowed_root_list
    result: list[str] = []
    for raw in directories:
        path = Path(raw).expanduser()
        if not path.is_absolute():
            raise ValueError("Monitored directories must be absolute paths.")
        resolved = path.resolve(strict=False)
        if not any(resolved == root or root in resolved.parents for root in allowed):
            raise ValueError(f"Directory is outside TRACEOS_ALLOWED_ROOTS: {raw}")
        if resolved == Path(resolved.anchor):
            raise ValueError("Monitoring a filesystem root is not allowed.")
        result.append(str(resolved))
    return result


def validate_log_files(db: Session, files: list[str], settings: Settings | None = None) -> list[str]:
    settings = settings or get_settings()
    allowed = settings.allowed_root_list
    result: list[str] = []
    for raw in files:
        path = Path(raw).expanduser()
        if not path.is_absolute():
            raise ValueError("Log sources must be absolute paths.")
        resolved = path.resolve(strict=False)
        if not any(resolved == root or root in resolved.parents for root in allowed):
            raise ValueError(f"Log source is outside TRACEOS_ALLOWED_ROOTS: {raw}")
        result.append(str(resolved))
    return result


def validate_service_file_map(mapping: dict[str, list[str]], settings: Settings | None = None) -> dict[str, list[str]]:
    settings = settings or get_settings()
    allowed = settings.allowed_root_list
    result: dict[str, list[str]] = {}
    for service, paths in mapping.items():
        if not service or len(service) > 128:
            raise ValueError("Service names must be 1-128 characters.")
        clean: list[str] = []
        for raw in paths:
            path = Path(raw).expanduser()
            if not path.is_absolute():
                raise ValueError("Service-to-file paths must be absolute.")
            resolved = path.resolve(strict=False)
            if not any(resolved == root or root in resolved.parents for root in allowed):
                raise ValueError(f"Service file mapping is outside TRACEOS_ALLOWED_ROOTS: {raw}")
            clean.append(str(resolved))
        result[service] = clean
    return result
