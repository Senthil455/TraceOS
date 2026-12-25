from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..engine.anomaly_detection import detect_anomalies
from ..engine.baseline import create_baseline
from ..engine.correlation import correlate_events
from ..models import Baseline, CollectorState
from ..services.audit import record_security_event
from .common import CollectorResult
from .file_collector import FileCollector
from .log_collector import LogCollector
from .network_collector import NetworkCollector
from .process_collector import ProcessCollector
from .service_collector import ServiceCollector
from .system_collector import SystemCollector

logger = logging.getLogger("traceos.collector")


class CollectorManager:
    """Runs one serialized collection cycle across all collectors."""

    _lock = threading.Lock()

    def run_cycle(self, db: Session, *, trigger: str = "scheduled") -> dict[str, Any]:
        started = time.perf_counter()
        if not self._lock.acquire(blocking=False):
            return {"status": "skipped", "reason": "A collection cycle is already running.", "timestamp": datetime.now(timezone.utc).isoformat()}
        try:
            results: list[CollectorResult] = []
            now = datetime.now(timezone.utc)
            baseline = db.scalar(select(Baseline).where(Baseline.active.is_(True)).limit(1))
            if baseline is None:
                baseline = create_baseline(db, name="Initial automated baseline", note="Created automatically on first collection.", created_by="system", allow_unavailable=True)
                db.flush()
                results.append(CollectorResult(name="baseline", status="ok", details={"created": baseline.id, "files": baseline.file_count}))

            for collector in (FileCollector(), ProcessCollector(), ServiceCollector(), LogCollector(), NetworkCollector(), SystemCollector()):
                try:
                    result = collector.collect(db)
                except Exception as exc:  # one failed collector must not discard others
                    logger.exception("Collector %s failed", collector.name)
                    result = CollectorResult(name=collector.name, status="error", errors=[f"{type(exc).__name__}: {exc}"])
                results.append(result)

            anomalies_created = 0
            correlations_created = 0
            try:
                anomalies_created = detect_anomalies(db)
            except Exception as exc:
                logger.exception("Anomaly detection failed")
                results.append(CollectorResult(name="anomaly_detection", status="error", errors=[f"{type(exc).__name__}: {exc}"]))
            try:
                correlations_created = correlate_events(db)
            except Exception as exc:
                logger.exception("Event correlation failed")
                results.append(CollectorResult(name="event_correlation", status="error", errors=[f"{type(exc).__name__}: {exc}"]))

            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            errors = [error for result in results for error in result.errors]
            status = "ok" if not any(result.status == "error" for result in results) else "partial"
            summary = {
                "at": now.isoformat(),
                "status": status,
                "trigger": trigger,
                "duration_ms": duration_ms,
                "events_created": sum(result.events_created for result in results),
                "anomalies_created": anomalies_created,
                "correlations_created": correlations_created,
                "collectors": [
                    {"name": result.name, "status": result.status, "events_created": result.events_created, "details": result.details, "errors": result.errors}
                    for result in results
                ],
                "errors": errors,
            }
            state = db.get(CollectorState, "last_collection")
            if state is None:
                db.add(CollectorState(key="last_collection", value=summary, updated_at=now))
            else:
                state.value = summary
                state.updated_at = now
            if errors:
                record_security_event(
                    db,
                    event_type="collection_partial_failure",
                    actor="system",
                    tool="collector_manager",
                    decision="error",
                    reason="; ".join(errors)[:1500],
                    details={"status": status, "trigger": trigger},
                )
            db.commit()
            logger.info("Collection cycle finished", extra={"event": "collection.cycle", "status": status, "duration_ms": duration_ms})
            return summary
        except Exception as exc:
            db.rollback()
            logger.exception("Collection cycle failed")
            failure = {
                "at": datetime.now(timezone.utc).isoformat(),
                "status": "error",
                "trigger": trigger,
                "duration_ms": round((time.perf_counter() - started) * 1000, 2),
                "events_created": 0,
                "anomalies_created": 0,
                "correlations_created": 0,
                "collectors": [],
                "errors": [f"{type(exc).__name__}: {exc}"],
            }
            try:
                state = db.get(CollectorState, "last_collection")
                if state is None:
                    db.add(CollectorState(key="last_collection", value=failure, updated_at=datetime.now(timezone.utc)))
                else:
                    state.value = failure
                    state.updated_at = datetime.now(timezone.utc)
                record_security_event(
                    db,
                    event_type="collection_failed",
                    actor="system",
                    tool="collector_manager",
                    decision="error",
                    reason=failure["errors"][0][:1500],
                )
                db.commit()
            except Exception:
                db.rollback()
            return failure
        finally:
            self._lock.release()


collector_manager = CollectorManager()
