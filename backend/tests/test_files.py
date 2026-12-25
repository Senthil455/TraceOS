from __future__ import annotations

import os
from pathlib import Path

import pytest
from sqlalchemy import select

from app.collectors.file_collector import FileCollector
from app.engine.anomaly_detection import detect_anomalies
from app.engine.baseline import create_baseline
from app.engine.comparison import compare_snapshots
from app.engine.evidence_store import EvidenceStore
from app.models import Anomaly, Baseline, BaselineEntry, Event, FileSnapshot, FileState


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_baseline_modification_deletion_history_and_comparison(db, lab_dir):
    conf = lab_dir / "etc" / "apache2" / "apache2.conf"
    _write(conf, "Listen 80\nMaxRequestWorkers 150\n")
    baseline = create_baseline(db, name="Unit baseline", note="test")
    db.commit()
    assert baseline.active is True
    assert baseline.file_count == 1
    resolved = str(conf.resolve())

    state = db.get(FileState, resolved)
    assert state is not None and state.status == "present"
    first = db.get(FileSnapshot, state.snapshot_id)
    assert first.sha256 and first.content_excerpt and "Listen 80" in first.content_excerpt

    # No change -> no events.
    result = FileCollector().scan(db)
    db.commit()
    assert result.events_created == 0

    # Modification is detected by content hash and recorded with a snapshot.
    _write(conf, "Listen 8080\nMaxRequestWorkers 10\n")
    result = FileCollector().scan(db)
    db.commit()
    assert result.events_created == 1
    modified = db.scalars(select(Event).where(Event.event_type == "file_modified")).one()
    payload = modified.payload
    assert payload["previous_hash"] == first.sha256
    assert payload["current_hash"] != first.sha256
    assert "Listen 8080" in payload["diff_excerpt"] and "Listen 80" in payload["diff_excerpt"]

    db.refresh(state)
    second = db.get(FileSnapshot, state.snapshot_id)
    comparison = compare_snapshots(db, resolved)
    assert comparison["hash_changed"] is True
    assert comparison["from_snapshot"]["sha256"] == first.sha256
    assert comparison["to_snapshot"]["sha256"] == second.sha256
    assert "Listen 8080" in comparison["diff_excerpt"]

    # Event integrity check recomputes the stored hash.
    detail = EvidenceStore(db).get_event_details(modified.id)
    assert detail["integrity"]["hash_matches"] is True

    # A new baseline is additive and never overwrites the earlier baseline.
    newer = create_baseline(db, name="Second baseline", note="after change")
    db.commit()
    old_entries = db.scalars(select(BaselineEntry).where(BaselineEntry.baseline_id == baseline.id)).all()
    assert len(old_entries) == 1
    assert db.get(Baseline, baseline.id) is not None
    assert newer.file_count == 1

    # Deletion is detected; the previous snapshot remains stored.
    conf.unlink()
    result = FileCollector().scan(db)
    db.commit()
    deleted = db.scalars(select(Event).where(Event.event_type == "file_deleted")).one()
    assert deleted.payload["previous_hash"] == second.sha256
    db.refresh(state)
    assert state.status == "missing"
    assert state.snapshot_id is None
    assert db.get(FileSnapshot, second.id) is not None


def test_new_file_and_new_executable_anomaly(db, lab_dir):
    _write(lab_dir / "README.txt", "clean baseline\n")
    create_baseline(db, name="baseline")
    db.commit()
    evil = lab_dir / "tools" / "payload.exe"
    evil.parent.mkdir(parents=True, exist_ok=True)
    evil.write_bytes(b"MZ-not-real-but-observed-as-a-file")
    result = FileCollector().scan(db)
    db.commit()
    assert result.events_created == 1
    created = db.scalars(select(Event).where(Event.event_type == "file_created")).one()
    assert created.resource == str(evil.resolve())
    assert detect_anomalies(db) == 1
    db.commit()
    # Running the same rule pass again must not create duplicate anomalies.
    assert detect_anomalies(db) == 0
    anomaly = db.scalars(select(Anomaly)).one()
    assert anomaly.rule_id == "new_executable_observed"
    assert anomaly.severity == "high"


def test_log_collector_handles_append_and_same_size_rewrite(db, lab_dir):
    import time

    from app.collectors.log_collector import LogCollector

    log = lab_dir / "logs" / "apache_error.log"
    log.write_text("", encoding="utf-8")
    assert LogCollector().collect(db).events_created == 0
    db.commit()

    first = "[core:error] first failure in apache lab\n"
    log.write_text(first, encoding="utf-8")
    result = LogCollector().collect(db)
    db.commit()
    assert result.events_created == 1

    # Truncate and rewrite with a line of the same byte length. The old offset equals
    # the new file size, so the collector must detect the rewrite using mtime.
    time.sleep(0.02)
    log.write_text("", encoding="utf-8")
    assert LogCollector().collect(db).events_created == 0
    db.commit()
    time.sleep(0.02)
    second = "[core:error] other failure in apache lab\n"
    assert len(second.encode()) == len(first.encode())
    log.write_text(second, encoding="utf-8")
    result = LogCollector().collect(db)
    db.commit()
    assert result.events_created == 1
    lines = [event.payload["line"] for event in db.scalars(select(Event).where(Event.category == "log").order_by(Event.timestamp.asc())).all()]
    assert any("first failure" in line for line in lines)
    assert any("other failure" in line for line in lines)
    assert len(lines) == 2


@pytest.mark.skipif(os.name == "nt", reason="POSIX chmod bits are not fully represented on Windows")
def test_permission_change_detection_posix(db, lab_dir):
    conf = lab_dir / "etc" / "apache2" / "apache2.conf"
    _write(conf, "Listen 80\n")
    create_baseline(db, name="baseline")
    db.commit()
    conf.chmod(0o777)
    result = FileCollector().scan(db)
    db.commit()
    assert result.events_created == 1
    event = db.scalars(select(Event).where(Event.event_type == "permission_change")).one()
    assert event.payload["mode_changed"] is True
    assert event.payload["previous_mode"] != event.payload["current_mode"]
    assert detect_anomalies(db) == 1
    db.commit()
    anomaly = db.scalars(select(Anomaly)).one()
    assert anomaly.rule_id == "permission_or_ownership_modified"
    assert anomaly.severity == "high"  # world-writable


def test_snapshot_comparison_detects_metadata_only_change(db, lab_dir):
    path = str((lab_dir / "etc" / "apache2" / "apache2.conf").resolve())
    _write(Path(path), "Listen 80\n")
    now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    from app.models import FileSnapshot as Snapshot

    def snap(mode: str, uid: int) -> Snapshot:
        item = Snapshot(file_path=path, sha256="a" * 64, size=10, mode=mode, uid=uid, gid=0, mtime_ns=1, mtime=now, captured_at=now, metadata_json={}, content_excerpt="Listen 80\n")
        db.add(item)
        db.flush()
        return item

    first = snap("0644", 0)
    second = snap("0600", 1000)
    db.commit()
    comparison = compare_snapshots(db, path)
    assert comparison["hash_changed"] is False
    assert comparison["mode_changed"] is True
    assert comparison["owner_changed"] is True
    assert comparison["any_change"] is True
