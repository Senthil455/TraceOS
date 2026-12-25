from __future__ import annotations

import difflib
import os
import stat as stat_module
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..core.security import is_protected_path, sha256_file
from ..models import Baseline, BaselineEntry, FileChange, FileSnapshot, FileState
from ..services.event_service import add_event
from ..services.settings_service import get_all_settings, validate_monitored_directories
from .common import CollectorResult, redact_text

SKIP_DIRECTORY_NAMES = {".git", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache"}
MAX_SNAPSHOT_EXCERPT_FILES = 2000


def mode_string(st_mode: int) -> str:
    return f"{stat_module.S_IMODE(st_mode):04o}"


def is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def read_text_excerpt(path: Path, max_bytes: int) -> str | None:
    """Read a small redacted excerpt. Returns None for binary or unreadable files."""
    try:
        with path.open("rb") as handle:
            raw = handle.read(max_bytes + 1)
    except OSError:
        return None
    if not raw:
        return ""
    if b"\x00" in raw[:4096]:
        return None
    text = raw[:max_bytes].decode("utf-8", errors="replace")
    return redact_text(text)


def build_diff(previous_excerpt: str | None, current_excerpt: str | None, previous_label: str, current_label: str, max_bytes: int) -> str | None:
    if previous_excerpt is None or current_excerpt is None:
        return None
    lines = list(
        difflib.unified_diff(
            previous_excerpt.splitlines(),
            current_excerpt.splitlines(),
            fromfile=previous_label,
            tofile=current_label,
            lineterm="",
            n=2,
        )
    )
    if not lines:
        return None
    diff = redact_text("\n".join(lines))
    encoded = diff.encode("utf-8")
    if len(encoded) > max_bytes:
        diff = encoded[:max_bytes].decode("utf-8", errors="ignore") + "\n... [diff truncated]"
    return diff


class FileCollector:
    name = "file_collector"

    def __init__(self) -> None:
        self.settings = get_settings()

    def _scan_disk(self, directories: list[str], max_files: int) -> tuple[dict[str, os.stat_result], list[Path], list[str]]:
        found: dict[str, os.stat_result] = {}
        scanned_roots: list[Path] = []
        errors: list[str] = []
        for raw_dir in directories:
            root = Path(raw_dir).expanduser().resolve(strict=False)
            if not root.is_dir():
                errors.append(f"Monitored directory is unavailable: {root}")
                continue
            scanned_roots.append(root)
            for current, dirnames, filenames in os.walk(root, followlinks=False):
                current_path = Path(current)
                # Never follow symlinked directories or enter dependency/cache trees.
                dirnames[:] = [
                    d
                    for d in dirnames
                    if d not in SKIP_DIRECTORY_NAMES and not (current_path / d).is_symlink() and not is_protected_path(current_path / d)
                ]
                for filename in filenames:
                    path = current_path / filename
                    if path.is_symlink() or is_protected_path(path):
                        continue
                    try:
                        resolved = path.resolve(strict=True)
                        if not is_within(resolved, root) or is_protected_path(resolved):
                            continue
                        st = path.stat()
                    except OSError:
                        continue
                    if not stat_module.S_ISREG(st.st_mode):
                        continue
                    if len(found) >= max_files:
                        errors.append(f"File scan limit reached ({max_files}). Narrow the monitored directories.")
                        return found, scanned_roots, errors
                    found[str(resolved)] = st
        return found, scanned_roots, errors

    def scan(self, db: Session) -> CollectorResult:
        result = CollectorResult(name=self.name)
        values = get_all_settings(db)
        directories = validate_monitored_directories(db, values["monitored_directories"], self.settings)
        max_files = int(values.get("max_files_per_scan", 5000))
        max_hash = int(values.get("max_hash_file_bytes", 20 * 1024 * 1024))
        max_excerpt = int(values.get("max_excerpt_bytes", 16384))
        capture_excerpts = bool(values.get("capture_excerpts", True))
        severity_config = (values.get("anomaly_thresholds") or {}).get("config_change_severity", "medium")
        if severity_config not in {"informational", "low", "medium", "high", "critical"}:
            severity_config = "medium"

        found, scanned_roots, errors = self._scan_disk(directories, max_files)
        result.errors.extend(errors)
        states = {state.file_path: state for state in db.scalars(select(FileState)).all()}
        snapshot_cache: dict[int, FileSnapshot] = {}

        def snapshot_by_id(snapshot_id: int | None) -> FileSnapshot | None:
            if snapshot_id is None:
                return None
            if snapshot_id not in snapshot_cache:
                snap = db.get(FileSnapshot, snapshot_id)
                if snap is not None:
                    snapshot_cache[snapshot_id] = snap
            return snapshot_cache.get(snapshot_id)

        def make_snapshot(path: str, st: os.stat_result, digest: str, complete: bool, captured_at: datetime, excerpt: str | None) -> FileSnapshot:
            mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)
            snap = FileSnapshot(
                file_path=path,
                sha256=digest,
                size=int(st.st_size),
                mode=mode_string(st.st_mode),
                uid=int(getattr(st, "st_uid", 0)),
                gid=int(getattr(st, "st_gid", 0)),
                mtime_ns=int(st.st_mtime_ns),
                mtime=mtime,
                captured_at=captured_at,
                metadata_json={
                    "complete_hash": complete,
                    "inode": int(getattr(st, "st_ino", 0)),
                    "device": int(getattr(st, "st_dev", 0)),
                    "extension": Path(path).suffix.lower(),
                },
                content_excerpt=excerpt,
            )
            db.add(snap)
            db.flush()
            snapshot_cache[snap.id] = snap
            return snap

        def record_change(
            *,
            path: str,
            change_type: str,
            previous: FileSnapshot | None,
            current: FileSnapshot | None,
            detected_at: datetime,
            modified_at: datetime | None,
            event_type: str,
            title: str,
            description: str,
            severity: str,
            payload_extra: dict[str, Any] | None = None,
            diff_excerpt: str | None = None,
        ) -> None:
            payload: dict[str, Any] = {
                "file_path": path,
                "change_type": change_type,
                "previous_snapshot_id": previous.id if previous else None,
                "current_snapshot_id": current.id if current else None,
                "previous_hash": previous.sha256 if previous else None,
                "current_hash": current.sha256 if current else None,
                "previous_metadata": _snapshot_meta(previous),
                "current_metadata": _snapshot_meta(current),
                "modified_at": modified_at.isoformat() if modified_at else None,
                "detected_at": detected_at.isoformat(),
            }
            if diff_excerpt:
                payload["diff_excerpt"] = diff_excerpt
            if payload_extra:
                payload.update(payload_extra)
            event = add_event(
                db,
                timestamp=detected_at,
                category="file",
                event_type=event_type,
                source="file_collector",
                resource_type="file",
                resource=path,
                title=title,
                description=description,
                severity=severity,
                payload=payload,
            )
            db.add(
                FileChange(
                    file_path=path,
                    change_type=change_type,
                    previous_snapshot_id=previous.id if previous else None,
                    current_snapshot_id=current.id if current else None,
                    event_id=event.id,
                    detected_at=detected_at,
                    modified_at=modified_at,
                    summary=description,
                    diff_excerpt=diff_excerpt,
                )
            )
            result.events_created += 1

        now = datetime.now(timezone.utc)
        baseline_mode = False  # capture_baseline uses its own method

        for path in sorted(found.keys()):
            st = found[path]
            state = states.get(path)
            current_mode = mode_string(st.st_mode)
            file_path = Path(path)
            stat_changed = False
            previous_snapshot = snapshot_by_id(state.snapshot_id) if state and state.status == "present" else None

            if state is not None and state.status == "present" and previous_snapshot is not None:
                stat_changed = (
                    int(st.st_size) != previous_snapshot.size
                    or int(st.st_mtime_ns) != previous_snapshot.mtime_ns
                    or current_mode != previous_snapshot.mode
                    or int(getattr(st, "st_uid", 0)) != previous_snapshot.uid
                    or int(getattr(st, "st_gid", 0)) != previous_snapshot.gid
                )
            if previous_snapshot is not None and not stat_changed:
                state.last_seen = now
                continue

            try:
                digest, complete = sha256_file(file_path, max_hash)
            except OSError as exc:
                result.errors.append(f"Cannot hash {path}: {exc}")
                continue
            excerpt = read_text_excerpt(file_path, max_excerpt) if capture_excerpts else None
            current_snapshot = make_snapshot(path, st, digest, complete, now, excerpt)
            modified_at = current_snapshot.mtime

            if state is None:
                db.add(FileState(file_path=path, snapshot_id=current_snapshot.id, status="present", first_seen=now, last_seen=now))
                add_event(
                    db,
                    timestamp=now,
                    category="file",
                    event_type="file_created",
                    source="file_collector",
                    resource_type="file",
                    resource=path,
                    title=f"New file observed: {file_path.name}",
                    description=f"New file observed at {path} with SHA-256 {digest}.",
                    severity="low",
                    payload={
                        "file_path": path,
                        "change_type": "created",
                        "current_snapshot_id": current_snapshot.id,
                        "current_hash": digest,
                        "current_metadata": _snapshot_meta(current_snapshot),
                        "size": current_snapshot.size,
                    },
                )
                db.add(FileChange(file_path=path, change_type="created", previous_snapshot_id=None, current_snapshot_id=current_snapshot.id, event_id=None, detected_at=now, modified_at=modified_at, summary="New file observed"))
                result.events_created += 1
                continue

            if state.status == "missing":
                state.status = "present"
                state.snapshot_id = current_snapshot.id
                state.last_seen = now
                record_change(
                    path=path,
                    change_type="reappeared",
                    previous=None,
                    current=current_snapshot,
                    detected_at=now,
                    modified_at=modified_at,
                    event_type="file_created",
                    title=f"File reappeared: {file_path.name}",
                    description=f"Previously missing file was observed again at {path}.",
                    severity="low",
                )
                continue

            assert previous_snapshot is not None
            state.snapshot_id = current_snapshot.id
            state.last_seen = now

            hash_changed = digest != previous_snapshot.sha256
            mode_changed = current_snapshot.mode != previous_snapshot.mode
            owner_changed = (current_snapshot.uid, current_snapshot.gid) != (previous_snapshot.uid, previous_snapshot.gid)

            if hash_changed:
                diff_excerpt = None
                if capture_excerpts:
                    prev_excerpt = previous_snapshot.content_excerpt
                    if prev_excerpt is None and previous_snapshot.size <= max_hash:
                        # Older snapshots may have no stored excerpt. We never persist previous raw content now.
                        prev_excerpt = None
                    diff_excerpt = build_diff(prev_excerpt, excerpt, f"snapshot:{previous_snapshot.id}", f"snapshot:{current_snapshot.id}", max_excerpt)
                description = (
                    f"Monitored file changed. SHA-256 changed from {previous_snapshot.sha256[:12]}... to {digest[:12]}... "
                    f"(size {previous_snapshot.size} -> {current_snapshot.size} bytes)."
                )
                record_change(
                    path=path,
                    change_type="modified",
                    previous=previous_snapshot,
                    current=current_snapshot,
                    detected_at=now,
                    modified_at=modified_at,
                    event_type="file_modified",
                    title=f"File modified: {file_path.name}",
                    description=description,
                    severity=severity_config,
                    diff_excerpt=diff_excerpt,
                )
            if mode_changed or owner_changed:
                classification = "ownership_change" if owner_changed and not mode_changed else "permission_change"
                detail = f"mode {previous_snapshot.mode} -> {current_snapshot.mode}; owner {previous_snapshot.uid}:{previous_snapshot.gid} -> {current_snapshot.uid}:{current_snapshot.gid}"
                record_change(
                    path=path,
                    change_type=classification,
                    previous=previous_snapshot,
                    current=current_snapshot,
                    detected_at=now,
                    modified_at=modified_at,
                    event_type=classification,
                    title=f"File {classification.replace('_', ' ')}: {file_path.name}",
                    description=f"File metadata changed ({detail}).",
                    severity="medium",
                    payload_extra={
                        "previous_mode": previous_snapshot.mode,
                        "current_mode": current_snapshot.mode,
                        "previous_uid": previous_snapshot.uid,
                        "current_uid": current_snapshot.uid,
                        "previous_gid": previous_snapshot.gid,
                        "current_gid": current_snapshot.gid,
                        "ownership_changed": owner_changed,
                        "mode_changed": mode_changed,
                    },
                )
            if not hash_changed and not mode_changed and not owner_changed:
                record_change(
                    path=path,
                    change_type="metadata_change",
                    previous=previous_snapshot,
                    current=current_snapshot,
                    detected_at=now,
                    modified_at=modified_at,
                    event_type="file_metadata_changed",
                    title=f"File metadata changed: {file_path.name}",
                    description=f"File timestamp or size metadata changed without a content hash change (size {previous_snapshot.size} -> {current_snapshot.size}).",
                    severity="informational",
                )

        # Deletions: only for files under roots that were actually scanned this cycle.
        scanned_root_strings = [str(root) for root in scanned_roots]
        for path, state in states.items():
            if state.status != "present" or path in found:
                continue
            if not any(is_within(Path(path), root) for root in scanned_roots):
                continue
            previous_snapshot = snapshot_by_id(state.snapshot_id)
            state.status = "missing"
            state.snapshot_id = None
            state.last_seen = now
            record_change(
                path=path,
                change_type="deleted",
                previous=previous_snapshot,
                current=None,
                detected_at=now,
                modified_at=None,
                event_type="file_deleted",
                title=f"File deleted: {Path(path).name}",
                description=f"Previously monitored file is no longer present at {path}.",
                severity="medium",
            )

        result.details = {
            "directories_scanned": len(scanned_roots),
            "files_observed": len(found),
            "files_tracked": len(states),
            "baseline_mode": baseline_mode,
        }
        return result

    def collect(self, db: Session) -> CollectorResult:
        return self.scan(db)

    def capture_baseline(self, db: Session, *, name: str, note: str, created_by: str, allow_unavailable: bool = False) -> Baseline:
        """Capture an immutable baseline of current files. Explicitly requested by an administrator or first start."""
        values = get_all_settings(db)
        directories = validate_monitored_directories(db, values["monitored_directories"], self.settings)
        max_files = int(values.get("max_files_per_scan", 5000))
        max_hash = int(values.get("max_hash_file_bytes", 20 * 1024 * 1024))
        max_excerpt = int(values.get("max_excerpt_bytes", 16384))
        capture_excerpts = bool(values.get("capture_excerpts", True))
        found, scanned_roots, errors = self._scan_disk(directories, max_files)
        if errors and not found and not scanned_roots and not allow_unavailable:
            raise ValueError("; ".join(errors))

        now = datetime.now(timezone.utc)
        for existing in db.scalars(select(Baseline).where(Baseline.active.is_(True))).all():
            existing.active = False
        baseline = Baseline(name=name[:200], note=note[:2000], created_by=created_by, created_at=now, active=True)
        db.add(baseline)
        db.flush()

        states = {state.file_path: state for state in db.scalars(select(FileState)).all()}
        count = 0
        for path in sorted(found.keys()):
            st = found[path]
            file_path = Path(path)
            try:
                digest, complete = sha256_file(file_path, max_hash)
            except OSError as exc:
                continue
            state = states.get(path)
            current = db.get(FileSnapshot, state.snapshot_id) if state and state.snapshot_id else None
            current_mode = mode_string(st.st_mode)
            if (
                current is not None
                and state is not None
                and state.status == "present"
                and current.sha256 == digest
                and current.size == int(st.st_size)
                and current.mode == current_mode
                and current.uid == int(getattr(st, "st_uid", 0))
                and current.gid == int(getattr(st, "st_gid", 0))
            ):
                snapshot = current
            else:
                snapshot = FileSnapshot(
                    file_path=path,
                    sha256=digest,
                    size=int(st.st_size),
                    mode=current_mode,
                    uid=int(getattr(st, "st_uid", 0)),
                    gid=int(getattr(st, "st_gid", 0)),
                    mtime_ns=int(st.st_mtime_ns),
                    mtime=datetime.fromtimestamp(st.st_mtime, tz=timezone.utc),
                    captured_at=now,
                    metadata_json={
                        "complete_hash": complete,
                        "inode": int(getattr(st, "st_ino", 0)),
                        "device": int(getattr(st, "st_dev", 0)),
                        "extension": file_path.suffix.lower(),
                    },
                    content_excerpt=read_text_excerpt(file_path, max_excerpt) if capture_excerpts else None,
                    is_baseline=True,
                )
                db.add(snapshot)
                db.flush()
            baseline_entry = BaselineEntry(baseline_id=baseline.id, file_path=path, snapshot_id=snapshot.id)
            db.add(baseline_entry)
            if state is None:
                db.add(FileState(file_path=path, snapshot_id=snapshot.id, status="present", first_seen=now, last_seen=now))
            else:
                state.snapshot_id = snapshot.id
                state.status = "present"
                state.last_seen = now
            count += 1
        baseline.file_count = count
        db.flush()
        return baseline


def _snapshot_meta(snapshot: FileSnapshot | None) -> dict[str, Any] | None:
    if snapshot is None:
        return None
    return {
        "id": snapshot.id,
        "sha256": snapshot.sha256,
        "size": snapshot.size,
        "mode": snapshot.mode,
        "uid": snapshot.uid,
        "gid": snapshot.gid,
        "mtime": snapshot.mtime.isoformat(),
        "mtime_ns": snapshot.mtime_ns,
        "captured_at": snapshot.captured_at.isoformat(),
    }
