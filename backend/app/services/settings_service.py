from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings, get_settings
from ..core.security import is_protected_path
from ..models import AppSetting

SECRET_SETTING_KEYS: set[str] = set()


def _reject_unsafe_scope_path(resolved: Path, raw: str, settings: Settings, *, label: str) -> None:
    if is_protected_path(resolved):
        raise ValueError(f"Protected credential or database path cannot be used as a {label}: {raw}")
    data_dir = settings.resolved_data_dir.resolve(strict=False)
    demo_dir = settings.demo_lab_dir.resolve(strict=False)
    is_data_path = resolved == data_dir or data_dir in resolved.parents
    is_demo_path = resolved == demo_dir or demo_dir in resolved.parents
    if is_data_path and not is_demo_path:
        raise ValueError(f"Paths inside the TraceOS application data directory cannot be used as a {label}: {raw}")


def default_settings(settings: Settings | None = None) -> dict[str, Any]:
    settings = settings or get_settings()
    lab = settings.demo_lab_dir
    production = settings.env.strip().lower() == "production"
    return {
        # Production starts with an empty monitoring scope. An administrator must
        # configure approved paths explicitly before collection begins.
        "monitored_directories": [] if production else [str(lab)],
        "monitored_log_files": [] if production else [str(lab / "logs" / "apache_error.log")],
        "monitored_services": [] if production else ["apache2-lab"],
        "process_services": []
        if production
        else [
            {
                "name": "apache2-lab",
                "process_name": "python",
                "cmdline_contains": "apache_lab_service.py",
                "description": "Isolated lab process used by the demonstration scenario.",
                "synthetic_lab": True,
            }
        ],
        "service_file_map": {}
        if production
        else {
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
    if len(directories) > 50:
        raise ValueError("At most 50 monitored directories are allowed.")
    for raw in directories:
        if not isinstance(raw, str) or len(raw) > 1000:
            raise ValueError("Monitored directory paths must be strings of at most 1000 characters.")
        path = Path(raw).expanduser()
        if not path.is_absolute():
            raise ValueError("Monitored directories must be absolute paths.")
        resolved = path.resolve(strict=False)
        if not any(resolved == root or root in resolved.parents for root in allowed):
            raise ValueError(f"Directory is outside TRACEOS_ALLOWED_ROOTS: {raw}")
        if resolved == Path(resolved.anchor):
            raise ValueError("Monitoring a filesystem root is not allowed.")
        _reject_unsafe_scope_path(resolved, raw, settings, label="monitored directory")
        if resolved.exists() and not resolved.is_dir():
            raise ValueError(f"Monitored directory is not a directory: {raw}")
        result.append(str(resolved))
    return result


def validate_log_files(db: Session, files: list[str], settings: Settings | None = None) -> list[str]:
    settings = settings or get_settings()
    allowed = settings.allowed_root_list
    result: list[str] = []
    if len(files) > 100:
        raise ValueError("At most 100 log sources are allowed.")
    for raw in files:
        if not isinstance(raw, str) or len(raw) > 1000:
            raise ValueError("Log source paths must be strings of at most 1000 characters.")
        path = Path(raw).expanduser()
        if not path.is_absolute():
            raise ValueError("Log sources must be absolute paths.")
        resolved = path.resolve(strict=False)
        if not any(resolved == root or root in resolved.parents for root in allowed):
            raise ValueError(f"Log source is outside TRACEOS_ALLOWED_ROOTS: {raw}")
        if resolved == Path(resolved.anchor):
            raise ValueError("A filesystem root cannot be a log source.")
        _reject_unsafe_scope_path(resolved, raw, settings, label="log source")
        if resolved.exists() and resolved.is_dir():
            raise ValueError(f"Log source is a directory, not a file: {raw}")
        result.append(str(resolved))
    return result


def validate_service_file_map(mapping: dict[str, list[str]], settings: Settings | None = None) -> dict[str, list[str]]:
    settings = settings or get_settings()
    allowed = settings.allowed_root_list
    result: dict[str, list[str]] = {}
    if len(mapping) > 200:
        raise ValueError("At most 200 services may be mapped.")
    for service, paths in mapping.items():
        if not service or len(service) > 128:
            raise ValueError("Service names must be 1-128 characters.")
        if not isinstance(paths, list) or len(paths) > 200:
            raise ValueError("Each service mapping may contain at most 200 paths.")
        clean: list[str] = []
        for raw in paths:
            if not isinstance(raw, str) or len(raw) > 1000:
                raise ValueError("Service-to-file paths must be strings of at most 1000 characters.")
            path = Path(raw).expanduser()
            if not path.is_absolute():
                raise ValueError("Service-to-file paths must be absolute.")
            resolved = path.resolve(strict=False)
            if not any(resolved == root or root in resolved.parents for root in allowed):
                raise ValueError(f"Service file mapping is outside TRACEOS_ALLOWED_ROOTS: {raw}")
            if resolved == Path(resolved.anchor):
                raise ValueError("A filesystem root cannot be mapped to a service.")
            _reject_unsafe_scope_path(resolved, raw, settings, label="service file mapping")
            if resolved.exists() and resolved.is_dir():
                raise ValueError(f"Service file mapping must be a file path: {raw}")
            clean.append(str(resolved))
        result[service] = clean
    return result
