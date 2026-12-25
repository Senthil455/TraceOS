from __future__ import annotations

from sqlalchemy.orm import Session

from ..collectors.file_collector import FileCollector
from ..models import Baseline


def create_baseline(db: Session, *, name: str, note: str = "", created_by: str = "admin", allow_unavailable: bool = False) -> Baseline:
    """Create a new controlled baseline without deleting older baselines or snapshots."""
    collector = FileCollector()
    return collector.capture_baseline(db, name=name, note=note, created_by=created_by, allow_unavailable=allow_unavailable)
