from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest
from sqlalchemy import select

import app.main as main_module
from app.config import Settings, validate_production_settings
from app.engine.baseline import create_baseline
from app.models import BaselineEntry, FileSnapshot
from app.services.settings_service import default_settings


def test_production_configuration_requires_token_roots_and_safe_cors(tmp_path):
    bad = Settings(
        _env_file=None,
        env="production",
        admin_token="",
        allowed_roots="",
        cors_origins="*",
    )
    with pytest.raises(RuntimeError) as excinfo:
        validate_production_settings(bad)
    message = str(excinfo.value)
    assert "TRACEOS_ADMIN_TOKEN" in message
    assert "TRACEOS_ALLOWED_ROOTS" in message
    assert "wildcard" in message

    short = Settings(_env_file=None, env="production", admin_token="too-short", allowed_roots=str(tmp_path))
    with pytest.raises(RuntimeError, match="at least 32"):
        validate_production_settings(short)

    root = Settings(_env_file=None, env="production", admin_token="x" * 48, allowed_roots=str(Path(tmp_path).anchor))
    with pytest.raises(RuntimeError, match="filesystem root"):
        validate_production_settings(root)

    good = Settings(
        _env_file=None,
        env="production",
        admin_token="x" * 48,
        allowed_roots=str(tmp_path),
        cors_origins="",
        data_dir=tmp_path / "data",
    )
    validate_production_settings(good)
    production_defaults = default_settings(good)
    assert production_defaults["monitored_directories"] == []
    assert production_defaults["monitored_log_files"] == []
    assert production_defaults["service_file_map"] == {}


def test_settings_reject_runtime_data_dir_and_protected_files(client, auth_headers, lab_dir):
    data_dir = lab_dir.parent
    bad_dir = client.put("/api/settings", headers=auth_headers, json={"monitored_directories": [str(data_dir)]})
    assert bad_dir.status_code == 422
    assert "application data directory" in bad_dir.json()["detail"]

    bad_log = client.put("/api/settings", headers=auth_headers, json={"monitored_log_files": [str(lab_dir / ".env")]})
    assert bad_log.status_code == 422
    assert "Protected credential" in bad_log.json()["detail"]

    bad_map = client.put("/api/settings", headers=auth_headers, json={"service_file_map": {"apache2-lab": [str(lab_dir / "server.key")]}})
    assert bad_map.status_code == 422
    assert "Protected credential" in bad_map.json()["detail"]

    bad_agent = client.put("/api/settings", headers=auth_headers, json={"openclaw_agent": "--config evil"})
    assert bad_agent.status_code == 422


def test_baseline_and_scan_skip_protected_files(db, lab_dir):
    conf = lab_dir / "etc" / "apache2" / "apache2.conf"
    conf.write_text("Listen 80\n", encoding="utf-8")
    secret = lab_dir / ".env"
    secret.write_text("ADMIN_TOKEN=do-not-store-this-secret\n", encoding="utf-8")
    key = lab_dir / "private.key"
    key.write_text("-----BEGIN PRIVATE KEY-----\nsecret\n", encoding="utf-8")

    baseline = create_baseline(db, name="Protected skip baseline")
    db.commit()
    entries = db.scalars(select(BaselineEntry).where(BaselineEntry.baseline_id == baseline.id)).all()
    paths = {Path(entry.file_path).name for entry in entries}
    assert paths == {"apache2.conf"}
    assert baseline.file_count == 1
    snapshots = db.scalars(select(FileSnapshot)).all()
    assert all("do-not-store-this-secret" not in (snapshot.content_excerpt or "") for snapshot in snapshots)
    assert all("BEGIN PRIVATE KEY" not in (snapshot.content_excerpt or "") for snapshot in snapshots)


def test_scheduler_cancellation_waits_for_running_cycle_before_closing_session(monkeypatch):
    state: dict[str, float | bool] = {"finished": 0.0, "closed": 0.0, "closed_early": False}

    class FakeSession:
        def close(self) -> None:
            state["closed"] = time.monotonic()
            if not state["finished"]:
                state["closed_early"] = True

    def slow_cycle(db, *, trigger: str = "scheduled"):
        time.sleep(0.2)
        state["finished"] = time.monotonic()
        return {"status": "ok"}

    monkeypatch.setattr(main_module, "SessionLocal", lambda: FakeSession())
    monkeypatch.setattr(main_module.collector_manager, "run_cycle", slow_cycle)
    monkeypatch.setattr(main_module, "get_setting", lambda db, key, default=None: 60)

    async def scenario() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(main_module._scheduler_loop(stop))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())
    assert state["finished"] > 0 and state["closed"] >= state["finished"]
    assert state["closed_early"] is False


def test_security_headers_and_boundary_probe_schema(client, auth_headers):
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.headers["Cache-Control"] == "no-store"
    assert "default-src 'none'" in health.headers["Content-Security-Policy"]
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["X-Frame-Options"] == "DENY"

    spa = client.get("/overview")
    assert spa.status_code == 200
    assert "script-src 'self'" in spa.headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in spa.headers["Content-Security-Policy"]

    unsupported_probe = client.post(
        "/api/security/boundary-probe",
        headers=auth_headers,
        json={"path": "/etc/hosts", "tool": "search_authorized_logs"},
    )
    assert unsupported_probe.status_code == 422
