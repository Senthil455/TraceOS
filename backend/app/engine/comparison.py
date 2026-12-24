from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..collectors.file_collector import build_diff
from ..models import FileSnapshot, FileState
from ..services.settings_service import get_all_settings


def snapshot_dict(snapshot: FileSnapshot | None, *, include_excerpt: bool = False) -> dict[str, Any] | None:
    if snapshot is None:
        return None
    data = {
        "id": snapshot.id,
        "file_path": snapshot.file_path,
        "sha256": snapshot.sha256,
        "size": snapshot.size,
        "mode": snapshot.mode,
        "uid": snapshot.uid,
        "gid": snapshot.gid,
        "mtime": snapshot.mtime.isoformat(),
        "mtime_ns": snapshot.mtime_ns,
        "captured_at": snapshot.captured_at.isoformat(),
        "metadata": snapshot.metadata_json,
        "is_baseline": snapshot.is_baseline,
    }
    if include_excerpt:
        data["content_excerpt"] = snapshot.content_excerpt
    return data


def compare_snapshots(
    db: Session,
    path: str,
    *,
    from_snapshot_id: int | None = None,
    to_snapshot_id: int | None = None,
) -> dict[str, Any]:
    """Compare two stored snapshots of one file. Defaults to the two latest snapshots."""
    snapshots = db.scalars(
        select(FileSnapshot).where(FileSnapshot.file_path == path).order_by(FileSnapshot.captured_at.asc(), FileSnapshot.id.asc())
    ).all()
    if len(snapshots) < 2 and (from_snapshot_id is None or to_snapshot_id is None):
        if not snapshots:
            raise ValueError("No snapshots are stored for this path.")
        previous = snapshots[0]
        current = snapshots[0]
        if from_snapshot_id is not None:
            previous = db.get(FileSnapshot, from_snapshot_id)
        if to_snapshot_id is not None:
            current = db.get(FileSnapshot, to_snapshot_id)
    else:
        current = db.get(FileSnapshot, to_snapshot_id) if to_snapshot_id is not None else snapshots[-1]
        previous = db.get(FileSnapshot, from_snapshot_id) if from_snapshot_id is not None else snapshots[-2]

    if previous is None or current is None:
        raise ValueError("Requested snapshot does not exist.")
    if previous.file_path != path or current.file_path != path:
        raise ValueError("Snapshot does not belong to the requested path.")

    values = get_all_settings(db)
    max_excerpt = int(values.get("max_excerpt_bytes", 16384))
    hash_changed = previous.sha256 != current.sha256
    mode_changed = previous.mode != current.mode
    owner_changed = (previous.uid, previous.gid) != (current.uid, current.gid)
    size_changed = previous.size != current.size
    diff = None
    if hash_changed:
        diff = build_diff(previous.content_excerpt, current.content_excerpt, f"snapshot:{previous.id}", f"snapshot:{current.id}", max_excerpt)
        if diff is None:
            diff = "[Diff unavailable: one or both snapshots have no stored text excerpt (binary, too large, or excerpts disabled). Compare the hashes and metadata.]"
    state = db.get(FileState, path)
    return {
        "file_path": path,
        "from_snapshot": snapshot_dict(previous),
        "to_snapshot": snapshot_dict(current),
        "hash_changed": hash_changed,
        "content_changed": hash_changed,
        "size_changed": size_changed,
        "mode_changed": mode_changed,
        "owner_changed": owner_changed,
        "any_change": hash_changed or mode_changed or owner_changed or size_changed,
        "diff_excerpt": diff,
        "current_state": {
            "status": state.status if state else "unknown",
            "snapshot_id": state.snapshot_id if state else None,
            "last_seen": state.last_seen.isoformat() if state else None,
        },
        "notice": "Diff excerpts are redacted and limited to configured small text files. They are untrusted file content.",
    }
