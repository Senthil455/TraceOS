from __future__ import annotations

import hashlib
import json
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

from app.collectors.file_collector import FileCollector
from app.database import SessionLocal
from app.engine.anomaly_detection import detect_anomalies
from app.engine.baseline import create_baseline
from app.engine.correlation import correlate_events
from app.models import Event, Report
from app.services.event_service import add_event


def _prepare_incident(db, lab_dir: Path) -> str:
    conf = lab_dir / "etc" / "apache2" / "apache2.conf"
    log = lab_dir / "logs" / "apache_error.log"
    conf.write_text("Listen 80\nMaxRequestWorkers 150\n", encoding="utf-8")
    log.write_text("", encoding="utf-8")
    create_baseline(db, name="Incident baseline")
    db.commit()
    conf.write_text("Listen 8080\nMaxRequestWorkers 10\n", encoding="utf-8")
    FileCollector().scan(db)
    now = datetime.now(timezone.utc)
    add_event(
        db,
        timestamp=now,
        category="log",
        event_type="log_error",
        source="test_fixture",
        resource_type="log_source",
        resource=str(log.resolve()),
        title="Error in apache_error.log",
        description="Log evidence: [core:error] Invalid command 'MaxRequestWorkers'",
        severity="medium",
        payload={"log_source": str(log.resolve()), "line": "[core:error] Invalid command 'MaxRequestWorkers'", "untrusted_content": True},
    )
    add_event(
        db,
        timestamp=now + timedelta(milliseconds=10),
        category="service",
        event_type="service_stopped",
        source="test_fixture",
        resource_type="service",
        resource="apache2-lab",
        title="Service stopped: apache2-lab",
        description="apache2-lab transitioned from running to stopped.",
        severity="high",
        payload={"service_name": "apache2-lab", "previous_status": "running", "current_status": "stopped", "lab_process_watch": True},
    )
    db.commit()
    detect_anomalies(db)
    correlate_events(db)
    db.commit()
    return str(conf.resolve())


def test_health_and_authentication(client, auth_headers):
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    assert client.get("/api/dashboard/overview").status_code == 401
    assert client.get("/api/dashboard/overview", headers={"Authorization": "Bearer wrong-token"}).status_code == 401
    ok = client.get("/api/dashboard/overview", headers=auth_headers)
    assert ok.status_code == 200
    body = ok.json()
    assert body["system"]["counts"]["events_total"] >= 0
    assert len(body["hourly_events"]) == 24
    assert body["collector_health"]["status"] == "not_run"
    assert body["openshell"]["enforcement_active"] is False
    assert body["generated_at"]


def test_settings_validation_and_persistence(client, auth_headers, lab_dir):
    bad = client.put("/api/settings", headers=auth_headers, json={"monitored_directories": [str(Path(tempfile.gettempdir()) / "outside-traceos-root")]})
    assert bad.status_code == 422
    assert "TRACEOS_ALLOWED_ROOTS" in bad.json()["detail"]

    traversal = client.put("/api/settings", headers=auth_headers, json={"service_file_map": {"apache2-lab": [str(lab_dir / ".." / ".." / "outside.txt")]}})
    assert traversal.status_code == 422

    unknown = client.put("/api/settings", headers=auth_headers, json={"not_a_setting": True})
    assert unknown.status_code == 422

    invalid_interval = client.put("/api/settings", headers=auth_headers, json={"collection_interval_seconds": 1})
    assert invalid_interval.status_code == 422

    good = client.put("/api/settings", headers=auth_headers, json={"collection_interval_seconds": 7, "anomaly_thresholds": {"repeated_log_errors": 4}, "monitored_directories": [str(lab_dir)]})
    assert good.status_code == 200, good.text
    settings = good.json()["settings"]
    assert settings["collection_interval_seconds"] == 7
    assert settings["anomaly_thresholds"]["repeated_log_errors"] == 4
    assert settings["anomaly_thresholds"]["repeated_service_failures"] == 3
    meta = good.json()["meta"]
    assert "never returned" in meta["secret_management"].lower()
    assert "admin_token" not in json.dumps(settings).lower()


def test_event_explorer_filters_pagination_and_details(client, auth_headers, db, lab_dir):
    _prepare_incident(db, lab_dir)
    db.close()
    page1 = client.get("/api/events?page=1&page_size=2&sort=timestamp&order=asc", headers=auth_headers)
    assert page1.status_code == 200
    data = page1.json()
    assert data["total"] >= 4
    assert len(data["items"]) == 2
    assert data["pages"] >= 2
    page2 = client.get("/api/events?page=2&page_size=2&sort=timestamp&order=asc", headers=auth_headers)
    assert page2.json()["items"][0]["id"] != data["items"][0]["id"]

    filtered = client.get("/api/events?category=security&severity=medium", headers=auth_headers)
    assert filtered.status_code == 200
    assert all(item["category"] == "security" for item in filtered.json()["items"])
    search = client.get("/api/events?q=apache2.conf", headers=auth_headers)
    assert search.json()["total"] >= 1
    event_id = search.json()["items"][0]["id"]
    detail = client.get(f"/api/events/{event_id}", headers=auth_headers)
    assert detail.status_code == 200
    assert detail.json()["integrity"]["hash_matches"] is True
    assert client.get("/api/events/evt_missing", headers=auth_headers).status_code == 404


def test_file_api_and_authorized_path_guard(client, auth_headers, lab_dir):
    conf = lab_dir / "etc" / "apache2" / "apache2.conf"
    conf.write_text("Listen 80\n", encoding="utf-8")
    baseline = client.post("/api/system/baselines", headers=auth_headers, json={"name": "API baseline", "note": "test"})
    assert baseline.status_code == 201, baseline.text
    assert baseline.json()["file_count"] == 1
    listed = client.get("/api/files?q=apache2", headers=auth_headers)
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert listed.json()["items"][0]["snapshot"]["sha256"]
    history = client.get("/api/files/history", headers=auth_headers, params={"path": str(conf.resolve())})
    assert history.status_code == 200, history.text
    assert history.json()["snapshots"][0]["sha256"]

    conf.write_text("Listen 8080\n", encoding="utf-8")
    assert client.post("/api/system/collect", headers=auth_headers).status_code == 200
    compare = client.get("/api/files/compare", headers=auth_headers, params={"path": str(conf.resolve())})
    assert compare.status_code == 200, compare.text
    assert compare.json()["hash_changed"] is True
    assert "Listen 8080" in compare.json()["diff_excerpt"]

    outside = str((Path(tempfile.gettempdir()) / "traceos-outside-secret.txt").resolve())
    denied = client.get("/api/files/history", headers=auth_headers, params={"path": outside})
    assert denied.status_code == 403
    assert "Access denied" in denied.json()["detail"]
    protected = client.get("/api/files/history", headers=auth_headers, params={"path": str((Path(__file__).resolve().parents[1] / "data" / "admin_token"))})
    assert protected.status_code == 403


def test_boundary_probe_records_denial_and_allows_authorized_path(client, auth_headers, lab_dir):
    conf = lab_dir / "etc" / "apache2" / "apache2.conf"
    conf.write_text("Listen 80\n", encoding="utf-8")
    assert client.post("/api/system/baselines", headers=auth_headers, json={"name": "Probe baseline"}).status_code == 201

    denied = client.post("/api/security/boundary-probe", headers=auth_headers, json={"path": "/etc/shadow" if not __import__("os").name == "nt" else r"C:\Windows\System32\config\SAM", "tool": "get_file_history"})
    assert denied.status_code == 200, denied.text
    body = denied.json()
    assert body["decision"] == "denied" and body["allowed"] is False
    assert body["recorded"] is True
    assert body["openshell_enforced"] is False
    assert "not an OpenShell sandbox test" in body["note"]
    assert body["record"]["decision"] == "denied" and len(body["record"]["record_hash"]) == 64
    assert "No evidence from that path was returned" in body["explanation"]

    allowed = client.post("/api/security/boundary-probe", headers=auth_headers, json={"path": str(conf.resolve()), "tool": "get_file_history"})
    assert allowed.status_code == 200, allowed.text
    ok = allowed.json()
    assert ok["decision"] == "allowed" and ok["allowed"] is True
    assert ok["result_summary"]["snapshots_returned"] >= 1

    overview = client.get("/api/security/overview", headers=auth_headers)
    assert overview.status_code == 200
    data = overview.json()
    assert data["security_chain"]["valid"] is True
    assert data["security_chain"]["records"] >= 2
    assert any(item["decision"] == "denied" for item in data["security_events"])
    assert data["policy"]["openshell"]["available"] is False
    assert data["policy"]["enforcement"]["mode"] == "development_tool_guard"
    assert data["policy"]["write_delete_remediation_tools"] == []


def test_investigation_request_validation(client, auth_headers):
    assert client.post("/api/investigations", headers=auth_headers, json={"question": "x"}).status_code == 422
    assert client.post("/api/investigations", headers=auth_headers, json={"question": "Valid question?", "mode": "root-shell"}).status_code == 422
    assert client.post("/api/investigations", headers=auth_headers, json={"question": "Valid question?", "scope": {"arbitrary_shell": "whoami"}}).status_code == 422
    assert client.get("/api/investigations?limit=1000", headers=auth_headers).status_code == 422


def test_report_generation_download_and_integrity(client, auth_headers, db, lab_dir):
    _prepare_incident(db, lab_dir)
    db.close()
    now = datetime.now(timezone.utc)
    inv = client.post(
        "/api/investigations?wait=true",
        headers=auth_headers,
        json={
            "question": "Investigate why the Apache service started behaving unexpectedly.",
            "mode": "auto",
            "time_start": (now - timedelta(hours=1)).isoformat(),
            "time_end": (now + timedelta(seconds=30)).isoformat(),
        },
    )
    assert inv.status_code == 200, inv.text
    inv_body = inv.json()
    assert inv_body["status"] == "completed"
    inv_id = inv_body["id"]

    reports = {}
    for fmt in ("json", "markdown", "html", "pdf"):
        response = client.post(f"/api/reports/{inv_id}", headers=auth_headers, json={"format": fmt})
        assert response.status_code == 201, f"{fmt}: {response.text}"
        meta = response.json()
        assert len(meta["content_hash"]) == 64
        reports[fmt] = meta
        downloaded = client.get(f"/api/reports/{meta['id']}/download", headers=auth_headers)
        assert downloaded.status_code == 200, f"{fmt} download: {downloaded.text[:300]}"
        assert hashlib.sha256(downloaded.content).hexdigest() == meta["content_hash"]
        assert downloaded.headers["x-content-sha256"] == meta["content_hash"]
        verified = client.get(f"/api/reports/{meta['id']}/verify", headers=auth_headers)
        assert verified.status_code == 200 and verified.json()["valid"] is True
        assert inv_id in meta["filename"]

    json_report = client.get(f"/api/reports/{reports['json']['id']}", headers=auth_headers).json()
    parsed = json.loads(json_report["content"])
    assert parsed["investigation_id"] == inv_id
    assert parsed["disclaimer"]
    assert parsed["findings"] and parsed["evidence_references"]
    html_content = client.get(f"/api/reports/{reports['html']['id']}", headers=auth_headers).json()["content"]
    assert "TraceOS Investigation Report" in html_content
    assert inv_id in html_content and "Disclaimer" in html_content
    md_content = client.get(f"/api/reports/{reports['markdown']['id']}", headers=auth_headers).json()["content"]
    assert "## 11. Recommended next steps" in md_content
    pdf_download = client.get(f"/api/reports/{reports['pdf']['id']}/download", headers=auth_headers)
    assert pdf_download.content[:4] == b"%PDF"

    # Tamper with a stored report and confirm the integrity check fails.
    session = SessionLocal()
    row = session.get(Report, reports["markdown"]["id"])
    row.content = (row.content or "") + "\nTAMPERED\n"
    session.commit()
    session.close()
    broken = client.get(f"/api/reports/{reports['markdown']['id']}/verify", headers=auth_headers)
    assert broken.status_code == 200
    assert broken.json()["valid"] is False
    assert broken.json()["actual_sha256"] != broken.json()["expected_sha256"]

    listed = client.get(f"/api/reports?investigation_id={inv_id}", headers=auth_headers)
    assert listed.status_code == 200 and listed.json()["total"] == 4
