from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from ..models import LogOffset
from ..services.event_service import add_event
from ..services.settings_service import get_all_settings, validate_log_files
from .common import CollectorResult, redact_text

ERROR_PATTERN = re.compile(r"(?i)\b(error|fatal|crit|critical|panic|segfault|exception|failed|failure|denied|refused)\b")
WARN_PATTERN = re.compile(r"(?i)\b(warn|warning)\b")
MAX_READ_BYTES = 262144
MAX_EVENTS_PER_FILE = 150
MAX_LINE_LENGTH = 1000


class LogCollector:
    name = "log_collector"

    def collect(self, db: Session) -> CollectorResult:
        result = CollectorResult(name=self.name)
        values = get_all_settings(db)
        log_files = validate_log_files(db, values.get("monitored_log_files", []))
        now = datetime.now(timezone.utc)
        files_read = 0
        lines_inspected = 0
        errors: list[str] = []

        for raw_path in log_files:
            path = Path(raw_path)
            if not path.is_file():
                continue
            try:
                st = path.stat()
                if st.st_size == 0:
                    continue
                with path.open("rb") as handle:
                    file_id = str(getattr(st, "st_ino", 0))
                    state = db.get(LogOffset, raw_path)
                    if state is None:
                        start = max(0, st.st_size - MAX_READ_BYTES) if st.st_size > MAX_READ_BYTES else 0
                        state = LogOffset(path=raw_path, file_id=file_id, offset=start, mtime_ns=int(st.st_mtime_ns), updated_at=now)
                        db.add(state)
                    elif state.file_id != file_id or st.st_size < state.offset or (state.offset > 0 and st.st_size == state.offset and state.mtime_ns != int(st.st_mtime_ns)):
                        # Rotated, truncated, or rewritten to the same size: reset to the beginning.
                        state.file_id = file_id
                        state.offset = 0
                    start = state.offset
                    state.mtime_ns = int(st.st_mtime_ns)
                    handle.seek(start)
                    chunk = handle.read(MAX_READ_BYTES)
                    if not chunk:
                        continue
                    last_newline = chunk.rfind(b"\n")
                    if last_newline == -1:
                        if len(chunk) >= MAX_READ_BYTES:
                            # Extremely long line; skip it safely to avoid stalling.
                            state.offset = start + len(chunk)
                            state.updated_at = now
                        continue
                    complete = chunk[: last_newline + 1]
                    state.offset = start + last_newline + 1
                    state.updated_at = now
            except OSError as exc:
                errors.append(f"Cannot read log source {raw_path}: {exc}")
                continue

            files_read += 1
            emitted = 0
            for raw_line in complete.splitlines():
                lines_inspected += 1
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                error_match = ERROR_PATTERN.search(line)
                warn_match = WARN_PATTERN.search(line)
                if not error_match and not warn_match:
                    continue
                if emitted >= MAX_EVENTS_PER_FILE:
                    result.details.setdefault("truncated_sources", []).append(raw_path)
                    break
                is_error = bool(error_match)
                severity = "medium" if is_error else "low"
                event_type = "log_error" if is_error else "log_warning"
                safe_line = redact_text(line)[:MAX_LINE_LENGTH]
                add_event(
                    db,
                    timestamp=now,
                    category="log",
                    event_type=event_type,
                    source="log_collector",
                    resource_type="log_source",
                    resource=raw_path,
                    title=f"{'Error' if is_error else 'Warning'} in {Path(raw_path).name}",
                    description=f"Log evidence: {safe_line}",
                    severity=severity,
                    payload={
                        "log_source": raw_path,
                        "line": safe_line,
                        "matched_terms": [m.group(0).lower() for m in (error_match, warn_match) if m],
                        "collection_time": now.isoformat(),
                        "untrusted_content": True,
                    },
                )
                emitted += 1
                result.events_created += 1

        result.errors.extend(errors)
        result.details.update({"files_read": files_read, "lines_inspected": lines_inspected, "log_sources_configured": len(log_files)})
        return result
