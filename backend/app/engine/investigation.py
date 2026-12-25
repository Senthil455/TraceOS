from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from pydantic import ValidationError
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..integrations.openclaw import OpenClawAdapter, OpenClawError, OpenClawUnavailable, extract_json_object
from ..integrations.openclaw.prompts import build_investigation_prompt
from ..models import (
    Anomaly,
    Baseline,
    Correlation,
    EvidenceRef,
    FileSnapshot,
    Investigation,
    InvestigationFinding,
)
from ..schemas import AIReportDraft
from ..services.audit import record_security_event
from ..services.serializers import event_dict
from .evidence_store import EvidenceStore

logger = logging.getLogger("traceos.investigation")

DISCLAIMER = (
    "AI-generated causal explanations and correlations are hypotheses that require human verification. "
    "Confirmed changes are observations from stored evidence. TraceOS does not prove who caused a change or why without sufficient evidence."
)
MAX_EVIDENCE_EVENTS = 300


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _progress(db: Session, inv: Investigation, step: str, detail: str, status: str = "done") -> None:
    entry = {"step": step, "status": status, "detail": detail[:1000], "at": datetime.now(timezone.utc).isoformat()}
    inv.progress = [*(inv.progress or []), entry]
    db.add(inv)
    db.commit()


def resolve_time_window(question: str, time_start: datetime | None, time_end: datetime | None) -> tuple[datetime, datetime]:
    now = datetime.now(timezone.utc)
    end = time_end or now
    if end.tzinfo is None:
        end = end.replace(tzinfo=timezone.utc)
    end = end.astimezone(timezone.utc)
    if time_start is not None:
        start = time_start
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        start = start.astimezone(timezone.utc)
    else:
        q = question.lower()
        midnight = end.replace(hour=0, minute=0, second=0, microsecond=0)
        if "yesterday" in q:
            start = midnight - timedelta(days=1)
            end = min(end, midnight)
        elif "today" in q:
            start = midnight
        elif "last hour" in q or "past hour" in q:
            start = end - timedelta(hours=1)
        elif "last week" in q or "past week" in q:
            start = end - timedelta(days=7)
        elif "last 15 minutes" in q:
            start = end - timedelta(minutes=15)
        else:
            start = end - timedelta(hours=24)
    if start >= end:
        raise ValueError("time_start must be earlier than time_end.")
    if end - start > timedelta(days=366):
        raise ValueError("Investigation window is limited to 366 days.")
    return start, end


def detect_services(question: str, values: dict[str, Any], scope: dict[str, Any]) -> list[str]:
    scope_service = scope.get("service")
    if isinstance(scope_service, str) and scope_service.strip():
        return [scope_service.strip()]
    candidates: list[str] = []
    for item in values.get("monitored_services", []) + [item.get("name") for item in values.get("process_services", [])] + list((values.get("service_file_map") or {}).keys()):
        if item and str(item) not in candidates and str(item) != "*":
            candidates.append(str(item))
    q = question.lower()
    found: list[str] = []
    for candidate in candidates:
        lower = candidate.lower()
        tokens = [t for t in re.split(r"[^a-z0-9]+", lower) if len(t) >= 4 and t not in {"service", "server", "daemon", "lab"}]
        match = lower in q or any(token[:6] in q for token in tokens if len(token) >= 5)
        if match:
            found.append(candidate)
    return found


def _empty_report(question: str, start: datetime, end: datetime, scope: dict[str, Any]) -> dict[str, Any]:
    return {
        "summary": "",
        "question": question,
        "time_range": {"start": _iso(start), "end": _iso(end)},
        "scope": scope,
        "evidence_sources": [],
        "confirmed_changes": [],
        "timeline": [],
        "related_events": [],
        "correlations": [],
        "potential_explanations": [],
        "confidence": {"level": "low", "rationale": "No evidence was examined."},
        "missing_evidence": [],
        "recommended_next_steps": [],
        "unresolved_questions": [],
        "disclaimer": DISCLAIMER,
        "provenance": {},
    }


def _confirmed_from_event(event: dict[str, Any]) -> dict[str, Any] | None:
    category, event_type = event["category"], event["event_type"]
    payload = event.get("payload") or {}
    refs: list[dict[str, Any]] = [{"type": "event", "id": event["id"], "label": event["title"]}]
    if category == "file" and event_type in {"file_modified", "file_created", "file_deleted", "permission_change", "ownership_change", "file_metadata_changed"}:
        for key in ("previous_snapshot_id", "current_snapshot_id"):
            snapshot_id = payload.get(key)
            if snapshot_id is not None:
                refs.append({"type": "file_snapshot", "id": str(snapshot_id), "label": f"File snapshot {snapshot_id}", "file_path": payload.get("file_path")})
        description = event["description"]
        diff = payload.get("diff_excerpt")
        if diff:
            description += f"\n\nRedacted diff excerpt:\n{diff}"
        return {
            "finding_type": "confirmed_change",
            "event_type": event_type,
            "title": event["title"],
            "description": description,
            "confidence": "confirmed",
            "severity": event["severity"],
            "event_ids": [event["id"]],
            "evidence_refs": refs,
        }
    if category == "service" and event_type in {"service_started", "service_stopped", "service_failed", "service_restarted", "service_status_changed"}:
        return {
            "finding_type": "confirmed_change",
            "title": event["title"],
            "description": event["description"] + " This is an observed status transition, not an inferred cause.",
            "confidence": "confirmed",
            "severity": event["severity"],
            "event_ids": [event["id"]],
            "evidence_refs": refs,
        }
    return None


def _timeline_item(event: dict[str, Any]) -> dict[str, Any]:
    return {
        "timestamp": event["timestamp"],
        "event_id": event["id"],
        "category": event["category"],
        "event_type": event["event_type"],
        "resource": event["resource"],
        "title": event["title"],
        "description": event["description"],
        "source": event["source"],
        "severity": event["severity"],
        "evidence_hash": event["evidence_hash"],
        "investigation_status": "observed",
    }


def _build_deterministic_report(
    db: Session,
    store: EvidenceStore,
    *,
    question: str,
    start: datetime,
    end: datetime,
    scope: dict[str, Any],
    values: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    report = _empty_report(question, start, end, scope)
    services = detect_services(question, values, scope)
    primary_service = services[0] if len(services) == 1 else None
    base_scope = dict(scope)
    if services:
        base_scope["services_detected"] = services
    report["scope"] = base_scope

    category_filter = scope.get("category")
    severity_filter = scope.get("severity")
    resource_filter = scope.get("resource")

    timeline_result = store.build_event_timeline(since=start, until=end, service=primary_service, category=category_filter, resource=resource_filter, limit=MAX_EVIDENCE_EVENTS)
    events: list[dict[str, Any]] = timeline_result["items"]
    if primary_service and not events:
        # Mapping may not exist yet. Fall back to all events so the window is still examined.
        events = store.list_recent_events(since=start, until=end, category=category_filter, resource=resource_filter, limit=MAX_EVIDENCE_EVENTS, ascending=True)["items"]
    if severity_filter:
        events = [event for event in events if event["severity"] == severity_filter]
    events.sort(key=lambda item: (item["timestamp"], item["id"]))

    event_ids = {event["id"] for event in events}
    event_by_id = {event["id"]: event for event in events}

    # File evidence: history and snapshot comparison for changed files.
    file_events = [event for event in events if event["category"] == "file"]
    changed_paths: list[str] = []
    for event in file_events:
        path = event["resource"]
        if path not in changed_paths:
            changed_paths.append(path)
    file_histories: list[dict[str, Any]] = []
    for path in changed_paths[:20]:
        try:
            history = store.get_file_history(path, limit=50)
        except Exception as exc:
            logger.warning("File history retrieval failed for %s: %s", path, exc)
            continue
        comparisons: list[dict[str, Any]] = []
        if len(history.get("snapshots", [])) >= 2:
            try:
                comparisons.append(store.compare_file_versions(path))
            except Exception as exc:
                logger.warning("Snapshot comparison failed for %s: %s", path, exc)
        file_histories.append({"history": history, "comparisons": comparisons})

    # Service evidence.
    service_names: list[str] = list(services)
    for event in events:
        if event["category"] == "service":
            name = str((event.get("payload") or {}).get("service_name") or event["resource"])
            if name and name not in service_names:
                service_names.append(name)
    service_histories: list[dict[str, Any]] = []
    for name in service_names[:10]:
        try:
            service_histories.append(store.get_service_history(name, since=start, until=end, limit=100))
        except Exception as exc:
            logger.warning("Service history retrieval failed for %s: %s", name, exc)

    # Log evidence.
    log_result = store.search_authorized_logs("", since=start, until=end, service=primary_service, limit=60)
    if primary_service and not log_result["items"]:
        log_result = store.search_authorized_logs("", since=start, until=end, service=None, limit=60)
    log_items = log_result["items"]
    log_event_ids = {item["event_id"] for item in log_items}
    # Attach log events that were not in the service-filtered timeline but are in range.
    missing_log_ids = log_event_ids - event_ids
    if missing_log_ids:
        extra = store.list_recent_events(since=start, until=end, category="log", limit=MAX_EVIDENCE_EVENTS, ascending=True)["items"]
        for event in extra:
            if event["id"] in missing_log_ids:
                events.append(event)
                event_ids.add(event["id"])
                event_by_id[event["id"]] = event
        events.sort(key=lambda item: (item["timestamp"], item["id"]))

    correlations_result = store.get_correlations(since=start, until=end, service=primary_service, limit=40)
    correlations = correlations_result["items"]

    anomalies = db.scalars(select(Anomaly).order_by(Anomaly.created_at.desc()).limit(200)).all()
    anomaly_items: list[dict[str, Any]] = []
    for anomaly in anomalies:
        evidence = anomaly.evidence or {}
        source_id = evidence.get("source_event_id")
        if source_id in event_ids or (anomaly.event_id in event_ids):
            anomaly_items.append(
                {
                    "id": anomaly.id,
                    "rule_id": anomaly.rule_id,
                    "title": anomaly.title,
                    "description": anomaly.description,
                    "severity": anomaly.severity,
                    "confidence": anomaly.confidence,
                    "status": anomaly.status,
                    "source_event_id": source_id,
                    "anomaly_event_id": anomaly.event_id,
                }
            )

    # Confirmed changes and related events.
    confirmed_changes: list[dict[str, Any]] = []
    confirmed_event_ids: set[str] = set()
    related_events: list[dict[str, Any]] = []
    for event in events:
        finding = _confirmed_from_event(event)
        if finding is not None:
            confirmed_changes.append(finding)
            confirmed_event_ids.update(finding["event_ids"])
        elif event["category"] in {"log", "security"}:
            related_events.append(
                {
                    "finding_type": "related_event",
                    "title": event["title"],
                    "description": event["description"],
                    "confidence": "confirmed" if event["category"] == "log" else "likely",
                    "severity": event["severity"],
                    "event_ids": [event["id"]],
                    "evidence_refs": [{"type": "event", "id": event["id"], "label": event["title"]}],
                }
            )
        elif event["category"] == "process":
            related_events.append(
                {
                    "finding_type": "related_event",
                    "title": event["title"],
                    "description": event["description"],
                    "confidence": "confirmed",
                    "severity": event["severity"],
                    "event_ids": [event["id"]],
                    "evidence_refs": [{"type": "event", "id": event["id"], "label": event["title"]}],
                }
            )

    for anomaly in anomaly_items:
        if anomaly["anomaly_event_id"] in confirmed_event_ids:
            continue
        linked_ids = [anomaly["anomaly_event_id"]] if anomaly["anomaly_event_id"] else []
        if anomaly["source_event_id"] and anomaly["source_event_id"] not in linked_ids:
            linked_ids.append(anomaly["source_event_id"])
        refs = [{"type": "event", "id": eid, "label": f"Event {eid}"} for eid in linked_ids if eid]
        related_events.append(
            {
                "finding_type": "anomaly",
                "title": anomaly["title"],
                "description": anomaly["description"],
                "confidence": "likely",
                "severity": anomaly["severity"],
                "event_ids": [eid for eid in linked_ids if eid],
                "evidence_refs": refs + [{"type": "anomaly", "id": anomaly["id"], "label": anomaly["title"]}],
            }
        )

    # Correlations as structured evidence.
    correlation_items: list[dict[str, Any]] = []
    for correlation in correlations:
        member_ids = [member["event_id"] for member in correlation["members"]]
        correlation_items.append(
            {
                "id": correlation["id"],
                "summary": correlation["summary"],
                "explanation": correlation["explanation"],
                "confidence": correlation["confidence"],
                "relation_type": correlation["relation_type"],
                "window_seconds": correlation["window_seconds"],
                "event_ids": member_ids,
                "members": correlation["members"],
            }
        )

    # Potential explanations grounded in correlations.
    explanations: list[dict[str, Any]] = []
    seen_explanations: set[str] = set()
    for correlation in correlation_items:
        members = correlation["members"]
        file_members = [m for m in members if m["category"] == "file"]
        service_members = [m for m in members if m["category"] == "service"]
        log_members = [m for m in members if m["category"] == "log"]
        if file_members and service_members:
            service_label = service_members[0]["resource"]
            explanation = (
                f"A monitored file mapped to service {service_label} changed before the observed service event ({service_members[0]['event_type']}). "
                "This sequence is consistent with the file change contributing to the service behavior. It is a possible explanation, not a confirmed cause."
            )
            supporting = [m["event_id"] for m in file_members + service_members]
            if log_members:
                explanation += " Mapped log errors occur in the same window, which may support further investigation."
                supporting += [m["event_id"] for m in log_members]
            confidence = correlation["confidence"]
        elif log_members and service_members:
            explanation = f"Mapped log entries coincide with a service event on {service_members[0]['resource']}. The evidence shows co-occurrence, not cause."
            supporting = [m["event_id"] for m in service_members + log_members]
            confidence = "low"
        else:
            explanation = correlation["explanation"]
            supporting = [m["event_id"] for m in members]
            confidence = "low"
        key = explanation.casefold()
        if key in seen_explanations:
            continue
        seen_explanations.add(key)
        explanations.append(
            {
                "explanation": explanation,
                "confidence": confidence,
                "supporting_event_ids": supporting,
                "reasoning": correlation["explanation"],
                "is_hypothesis": True,
                "correlation_id": correlation["id"],
            }
        )

    if not explanations:
        if confirmed_changes or related_events:
            explanations.append(
                {
                    "explanation": "The available evidence shows observed changes or events, but no supported causal link was found. The evidence does not identify a cause.",
                    "confidence": "low",
                    "supporting_event_ids": [],
                    "reasoning": "No configured resource-mapping correlation with a preceding change was found in the examined window.",
                    "is_hypothesis": True,
                }
            )
        else:
            explanations.append(
                {
                    "explanation": "No recorded evidence in the examined window supports a causal explanation.",
                    "confidence": "low",
                    "supporting_event_ids": [],
                    "reasoning": "The evidence query returned no matching events.",
                    "is_hypothesis": True,
                }
            )

    # Confidence and gaps.
    has_file_change = bool(confirmed_changes and any(f["evidence_refs"] and any(r["type"] == "file_snapshot" for r in f["evidence_refs"]) for f in confirmed_changes))
    has_service_event = any(event["category"] == "service" for event in events)
    has_log = bool(log_items)
    strong_correlation = any(any(m["category"] == "file" for m in c["members"]) and any(m["category"] == "service" for m in c["members"]) for c in correlation_items)
    if has_file_change and has_service_event and strong_correlation and has_log:
        confidence_level = "high"
        confidence_rationale = "A changed file, service event, mapped log evidence and a resource-mapped temporal correlation are all present. Correlation still does not prove causation."
    elif (has_file_change and has_service_event) or strong_correlation:
        confidence_level = "moderate"
        confidence_rationale = "Confirmed changes and related service or file evidence are present, but the causal link is not proven."
    else:
        confidence_level = "low"
        confidence_rationale = "Evidence is limited or no resource-mapped relationship was found."

    missing: list[str] = []
    if not confirmed_changes and not related_events:
        missing.append("No matching file, service, log, or process events were recorded in the examined time window.")
    if has_file_change:
        for item in confirmed_changes:
            if item.get("event_type") != "file_modified":
                continue
            snapshot_refs = [r for r in item.get("evidence_refs", []) if r.get("type") == "file_snapshot" and r.get("file_path")]
            if "Redacted diff excerpt" not in item["description"] and snapshot_refs:
                missing.append(f"Content diff is unavailable for {snapshot_refs[0].get('file_path')} (binary, oversized, or excerpts disabled). Compare hashes and metadata instead.")
    if services and not has_service_event:
        missing.append(f"No service lifecycle events were observed for {', '.join(services)} in the examined window.")
    if not has_log:
        missing.append("No matching log events were collected from configured log sources in the examined window.")
    if not any(event["category"] == "process" for event in events) and services:
        missing.append("No process creation/termination events were linked to the investigation window.")
    if not any(event["category"] == "security" for event in events) and not anomaly_items:
        missing.append("No anomaly rule matched the events in this window.")
    baseline = db.scalar(select(Baseline).where(Baseline.active.is_(True)).order_by(Baseline.created_at.desc()).limit(1))
    if baseline is None:
        missing.append("No active baseline exists for comparison.")

    next_steps: list[str] = []
    if confirmed_changes:
        next_steps.append("Open each confirmed change and verify its hashes and timestamps in File History.")
    if has_service_event:
        next_steps.append("Check the service's own logs and host journal around the service event time.")
    if strong_correlation:
        next_steps.append("Confirm with the system owner whether the preceding mapped file change was authorized and whether the service was restarted as part of that work.")
    if log_items:
        next_steps.append("Review the original log source outside TraceOS because stored log excerpts are limited and untrusted.")
    if not confirmed_changes:
        next_steps.append("Widen the time range or add the relevant service mapping and log sources, then run the investigation again.")
    if not next_steps:
        next_steps.append("Collect more evidence in the affected time window before drawing a conclusion.")

    unresolved: list[str] = []
    if confirmed_changes:
        unresolved.append("Was the observed change authorized by the system owner? TraceOS has no identity attribution for file writers.")
    if strong_correlation:
        unresolved.append("Would the service have behaved the same way without the preceding file change? Proving causation needs a controlled test or additional evidence.")
    if has_log:
        unresolved.append("Do log entries outside the configured sources show the same failure pattern?")

    evidence_sources = [
        {"type": "event_store", "reference": "events", "description": f"{len(events)} events in the examined window"},
        {"type": "file_snapshots", "reference": "file_snapshots", "description": f"{len(file_histories)} changed files with stored snapshot history"},
        {"type": "service_observations", "reference": "service_observations", "description": f"{len(service_histories)} services examined"},
        {"type": "log_events", "reference": "events?category=log", "description": f"{len(log_items)} stored log events matched"},
        {"type": "correlations", "reference": "correlations", "description": f"{len(correlation_items)} correlations inside the window"},
    ]
    if baseline is not None:
        evidence_sources.append({"type": "baseline", "reference": f"baseline:{baseline.id}", "description": f"{baseline.name} ({baseline.file_count} files, {baseline.created_at.isoformat()})"})

    # Deterministic summary.
    if confirmed_changes and strong_correlation:
        file_titles = "; ".join(item["title"] for item in confirmed_changes[:3])
        summary = (
            f"TraceOS examined {len(events)} recorded events from {start.isoformat()} to {end.isoformat()}. "
            f"Confirmed observations include: {file_titles}. A resource-mapped temporal correlation links an earlier file change to a subsequent service event. "
            "This is a possible explanation, not a proven cause; see the timeline, evidence references and uncertainty notes."
        )
    elif confirmed_changes:
        summary = (
            f"TraceOS examined {len(events)} recorded events from {start.isoformat()} to {end.isoformat()}. "
            f"Confirmed changes: {'; '.join(item['title'] for item in confirmed_changes[:4])}. "
            "No evidence-backed causal link was established, so no cause is claimed."
        )
    elif related_events:
        summary = (
            f"TraceOS examined {len(events)} recorded events from {start.isoformat()} to {end.isoformat()}. "
            "No confirmed file or service state changes were found. Related events are listed without a causal claim."
        )
    else:
        summary = (
            f"TraceOS examined {len(events)} recorded events from {start.isoformat()} to {end.isoformat()}. "
            "No matching evidence was found. Widen the time window or add the relevant monitored resources."
        )

    report.update(
        {
            "summary": summary,
            "evidence_sources": evidence_sources,
            "confirmed_changes": confirmed_changes,
            "timeline": [_timeline_item(event) for event in events],
            "related_events": related_events,
            "correlations": correlation_items,
            "potential_explanations": explanations,
            "confidence": {"level": confidence_level, "rationale": confidence_rationale},
            "missing_evidence": missing,
            "recommended_next_steps": next_steps,
            "unresolved_questions": unresolved,
        }
    )

    # Compact bundle used by the OpenClaw prompt (no secrets; diff excerpts truncated).
    brief = {
        "time_start": _iso(start),
        "time_end": _iso(end),
        "services_detected": services,
        "primary_service": primary_service,
        "baseline": {"id": baseline.id, "name": baseline.name, "created_at": baseline.created_at.isoformat(), "file_count": baseline.file_count} if baseline else None,
        "event_count": len(events),
        "events": [
            {
                "id": event["id"],
                "timestamp": event["timestamp"],
                "category": event["category"],
                "event_type": event["event_type"],
                "severity": event["severity"],
                "resource": event["resource"],
                "title": event["title"],
                "description": event["description"][:600],
                "evidence_hash": event["evidence_hash"],
            }
            for event in events[:80]
        ],
        "file_changes": [
            {
                "file_path": item["history"]["file_path"],
                "current_state": item["history"]["current_state"],
                "latest_changes": item["history"]["changes"][:5],
                "comparison": (item["comparisons"][0] if item["comparisons"] else None),
            }
            for item in file_histories
        ],
        "correlations": [
            {"id": c["id"], "summary": c["summary"], "confidence": c["confidence"], "explanation": c["explanation"], "event_ids": c["event_ids"]}
            for c in correlation_items
        ],
        "anomalies": anomaly_items,
        "logs": log_items[:25],
        "file_histories": [
            {
                "file_path": h["history"]["file_path"],
                "current_state": h["history"]["current_state"],
                "snapshots": h["history"]["snapshots"][:10],
                "changes": h["history"]["changes"][:10],
                "comparisons": h.get("comparisons", []),
            }
            for h in file_histories
        ],
        "service_histories": [
            {"service_name": h["service_name"], "current": h["current"], "events": h["events"][:15], "observations": h["observations"][:10]}
            for h in service_histories
        ],
    }
    return report, brief


def _merge_openclaw_draft(base_report: dict[str, Any], draft: AIReportDraft, known_event_ids: set[str], provenance: dict[str, Any]) -> dict[str, Any]:
    report = dict(base_report)
    accepted_ids = lambda ids: [eid for eid in ids if eid in known_event_ids]  # noqa: E731
    notes: list[str] = []

    confirmed = list(base_report.get("confirmed_changes", []))
    existing_titles = {item["title"].casefold() for item in confirmed}
    rejected_findings = 0
    for finding in draft.confirmed_changes:
        ids = accepted_ids(finding.event_ids)
        if not ids:
            rejected_findings += 1
            continue
        if finding.title.casefold() in existing_titles:
            continue
        refs = [{"type": "event", "id": eid, "label": f"Event {eid}"} for eid in ids]
        confirmed.append(
            {
                "finding_type": "confirmed_change",
                "title": finding.title,
                "description": finding.description,
                "confidence": finding.confidence,
                "severity": finding.severity,
                "event_ids": ids,
                "evidence_refs": refs,
            }
        )
        existing_titles.add(finding.title.casefold())
    report["confirmed_changes"] = confirmed

    explanations: list[dict[str, Any]] = []
    rejected_explanations = 0
    for explanation in draft.potential_explanations:
        ids = accepted_ids(explanation.supporting_event_ids)
        if not ids:
            rejected_explanations += 1
            continue
        explanations.append(
            {
                "explanation": explanation.explanation,
                "confidence": explanation.confidence,
                "supporting_event_ids": ids,
                "reasoning": explanation.reasoning,
                "is_hypothesis": True,
                "source": "openclaw",
            }
        )
    if explanations:
        report["potential_explanations"] = explanations
    else:
        notes.append("OpenClaw proposed no explanation with valid supporting event IDs; the deterministic evidence-grounded explanations are kept.")

    # Clamp model confidence to what the collected evidence can support.
    base_level = base_report["confidence"]["level"]
    order = {"low": 0, "moderate": 1, "high": 2}
    allowed_level = "low" if base_level == "low" else ("moderate" if base_level == "moderate" else "high")
    final_level = draft.confidence_level if order[draft.confidence_level] <= order[allowed_level] else allowed_level
    report["confidence"] = {
        "level": final_level,
        "rationale": (draft.confidence_rationale or base_report["confidence"]["rationale"])
        + (f" Confidence was clamped to '{allowed_level}' by the deterministic evidence grade." if final_level != draft.confidence_level else ""),
    }

    def merge_unique(existing: list[str], incoming: list[str]) -> list[str]:
        output = list(existing)
        seen = {item.casefold() for item in output}
        for item in incoming:
            clean = item.strip()
            if clean and clean.casefold() not in seen:
                output.append(clean)
                seen.add(clean.casefold())
        return output

    report["missing_evidence"] = merge_unique(base_report.get("missing_evidence", []), draft.missing_evidence)
    report["recommended_next_steps"] = merge_unique(base_report.get("recommended_next_steps", []), draft.recommended_next_steps)
    report["unresolved_questions"] = merge_unique(base_report.get("unresolved_questions", []), draft.unresolved_questions)
    if rejected_findings:
        notes.append(f"{rejected_findings} OpenClaw finding(s) were rejected because they cited no valid stored event ID.")
    if rejected_explanations:
        notes.append(f"{rejected_explanations} OpenClaw explanation(s) were rejected because they cited no valid stored event ID.")
    report["summary"] = draft.summary
    report["provenance"] = {
        **provenance,
        "ai_summary": True,
        "evidence_ids_validated": True,
        "validation_notes": notes,
        "notice": "AI-generated summary and hypotheses require human verification. Confirmed changes, timeline, hashes and correlations come from TraceOS evidence storage.",
    }
    return report


def _persist_findings_and_refs(db: Session, inv: Investigation, report: dict[str, Any]) -> int:
    db.execute(delete(InvestigationFinding).where(InvestigationFinding.investigation_id == inv.id))
    db.execute(delete(EvidenceRef).where(EvidenceRef.investigation_id == inv.id))
    for item in report.get("confirmed_changes", []):
        db.add(
            InvestigationFinding(
                investigation_id=inv.id,
                finding_type="confirmed_change",
                title=item["title"][:300],
                description=item.get("description", ""),
                confidence=item.get("confidence", "confirmed"),
                severity=item.get("severity", "informational"),
                evidence_event_ids=item.get("event_ids", []),
                evidence_refs=item.get("evidence_refs", []),
            )
        )
    for item in report.get("related_events", []):
        db.add(
            InvestigationFinding(
                investigation_id=inv.id,
                finding_type=item.get("finding_type", "related_event"),
                title=item["title"][:300],
                description=item.get("description", ""),
                confidence=item.get("confidence", "likely"),
                severity=item.get("severity", "informational"),
                evidence_event_ids=item.get("event_ids", []),
                evidence_refs=item.get("evidence_refs", []),
            )
        )
    for item in report.get("potential_explanations", []):
        db.add(
            InvestigationFinding(
                investigation_id=inv.id,
                finding_type="hypothesis",
                title="Possible explanation (hypothesis)" if item.get("is_hypothesis", True) else "Explanation",
                description=item["explanation"] + (f"\n\nReasoning: {item['reasoning']}" if item.get("reasoning") else ""),
                confidence=item.get("confidence", "low"),
                severity="informational",
                evidence_event_ids=item.get("supporting_event_ids", []),
                evidence_refs=[{"type": "correlation", "id": item["correlation_id"], "label": "Correlation"}] if item.get("correlation_id") else [],
            )
        )

    seen: set[tuple[str, str]] = set()

    def add_ref(ref_type: str, ref_id: str, label: str, description: str, sha256: str | None, observed_at: datetime | None) -> None:
        key = (ref_type, ref_id)
        if key in seen or len(seen) >= 500:
            return
        seen.add(key)
        db.add(
            EvidenceRef(
                investigation_id=inv.id,
                ref_type=ref_type,
                ref_id=ref_id[:128],
                label=label[:300],
                description=description[:2000],
                sha256=sha256,
                observed_at=observed_at,
            )
        )

    for event in report.get("timeline", []):
        observed = None
        try:
            observed = datetime.fromisoformat(event["timestamp"])
        except (ValueError, KeyError):
            pass
        add_ref(
            "event",
            event["event_id"],
            event["title"],
            f"{event['category']} / {event['event_type']} at {event['resource']}",
            event.get("evidence_hash"),
            observed,
        )
    for correlation in report.get("correlations", []):
        add_ref("correlation", correlation["id"], correlation["summary"], correlation["explanation"], None, None)
    for item in report.get("confirmed_changes", []):
        for ref in item.get("evidence_refs", []):
            if ref.get("type") != "file_snapshot":
                continue
            try:
                snapshot_pk = int(ref["id"])
            except (KeyError, ValueError):
                continue
            snapshot = db.get(FileSnapshot, snapshot_pk)
            if snapshot is not None:
                add_ref("file_snapshot", str(snapshot.id), f"File snapshot: {snapshot.file_path}", f"SHA-256 {snapshot.sha256}; mode {snapshot.mode}; size {snapshot.size}", snapshot.sha256, snapshot.captured_at)
    for item in report.get("related_events", []):
        for ref in item.get("evidence_refs", []):
            if ref.get("type") == "anomaly":
                add_ref("anomaly", str(ref.get("id")), ref.get("label", "Anomaly"), "Explainable rule-based anomaly finding", None, None)
    for item in report.get("evidence_sources", []):
        if item.get("type") == "baseline":
            add_ref("baseline", item["reference"].split(":", 1)[-1], "Active baseline", item.get("description", ""), None, None)
    db.flush()
    return len(seen)


def _failure_summary(base_report: dict[str, Any], inv: Investigation, error: str) -> None:
    inv.summary = base_report.get("summary") or f"Investigation failed: {error}"
    inv.confidence = base_report.get("confidence", {}).get("level", "low")
    inv.report_json = {**base_report, "provenance": {**base_report.get("provenance", {}), "error": error}}


def run_investigation(
    db: Session,
    investigation_id: str,
    *,
    question: str,
    mode: str = "auto",
    time_start: datetime | None = None,
    time_end: datetime | None = None,
    scope: dict[str, Any] | None = None,
) -> Investigation:
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise ValueError("Investigation not found")
    scope = scope or {}
    now = datetime.now(timezone.utc)
    inv.status = "running"
    inv.started_at = now
    inv.progress = []
    inv.error = None
    db.commit()
    try:
        start, end = resolve_time_window(question, time_start, time_end)
        inv.time_start, inv.time_end = start, end
        _progress(db, inv, "Scope selected", f"Examined {start.isoformat()} to {end.isoformat()} (UTC).")

        store = EvidenceStore(db, actor="investigation", tool_prefix="traceos", record_allowed=True)
        values = store.values
        _progress(db, inv, "Retrieving events and evidence", "Queried stored events, file snapshots, service observations, log evidence and correlations.")
        base_report, brief = _build_deterministic_report(db, store, question=question, start=start, end=end, scope=scope, values=values)
        base_report["provenance"] = {"engine": "local-deterministic", "openclaw_used": False}
        _progress(
            db,
            inv,
            "Evidence bundle built",
            f"{len(base_report['timeline'])} timeline events, {len(base_report['confirmed_changes'])} confirmed changes, {len(base_report['correlations'])} correlations.",
        )

        wanted_openclaw = mode == "openclaw" or (mode == "auto" and bool(values.get("openclaw_enabled")) and bool(values.get("openclaw_prefer_for_investigations")))
        report = base_report
        engine_label = "local-deterministic"
        used_openclaw = False
        failure: str | None = None

        if wanted_openclaw:
            adapter = OpenClawAdapter()
            status = adapter.detect()
            if not status.available:
                failure = status.error or "OpenClaw is unavailable."
                engine_label = "openclaw-unavailable" if mode == "openclaw" else "local-fallback"
                _progress(db, inv, "OpenClaw unavailable", failure, status="failed" if mode == "openclaw" else "warning")
            else:
                _progress(db, inv, "OpenClaw investigation started", f"Agent '{values.get('openclaw_agent')}' via {status.binary} ({status.version}).")
                prompt = build_investigation_prompt(
                    investigation_id=inv.id,
                    question=question,
                    time_start=_iso(start),
                    time_end=_iso(end),
                    deterministic_brief=brief,
                )
                try:
                    result = adapter.investigate(
                        prompt,
                        agent=str(values.get("openclaw_agent") or "traceos"),
                        timeout=int(values.get("openclaw_timeout_seconds") or 120),
                        local=bool(values.get("openclaw_local", True)),
                    )
                    draft_payload = extract_json_object(result["final"])
                    draft = AIReportDraft.model_validate(draft_payload)
                    known_ids = {event["event_id"] for event in base_report["timeline"]}
                    provenance = {
                        "engine": "openclaw",
                        "openclaw_used": True,
                        "agent": str(values.get("openclaw_agent") or "traceos"),
                        "openclaw_version": status.version,
                        "model": result.get("model"),
                        "provider": result.get("provider"),
                        "session_id": result.get("session_id"),
                        "via": "local" if bool(values.get("openclaw_local", True)) else "gateway",
                    }
                    report = _merge_openclaw_draft(base_report, draft, known_ids, provenance)
                    engine_label = "openclaw"
                    used_openclaw = True
                    _progress(db, inv, "OpenClaw report validated", "AI draft parsed. Cited event IDs were checked against stored evidence and report fields were merged.")
                except (OpenClawUnavailable, OpenClawError, ValueError, ValidationError) as exc:
                    failure = f"{type(exc).__name__}: {exc}"
                    if mode == "openclaw":
                        engine_label = "openclaw-failed"
                        _progress(db, inv, "OpenClaw investigation failed", failure, status="failed")
                    else:
                        engine_label = "local-fallback"
                        _progress(db, inv, "OpenClaw fallback", f"OpenClaw did not produce a valid report: {failure[:500]}. Continued with the local deterministic engine.", status="warning")

        if mode == "openclaw" and not used_openclaw:
            report = base_report
            report["provenance"] = {
                "engine": engine_label,
                "openclaw_used": False,
                "failure": failure,
                "notice": "OpenClaw was requested explicitly and did not complete. No OpenClaw report is claimed.",
            }
            inv.evidence_count = _persist_findings_and_refs(db, inv, report)
            inv.engine = engine_label
            inv.summary = base_report["summary"]
            inv.confidence = base_report["confidence"]["level"]
            inv.report_json = report
            inv.error = failure or "OpenClaw did not complete."
            inv.status = "failed"
            inv.completed_at = datetime.now(timezone.utc)
            db.commit()
            return inv

        _progress(db, inv, "Findings and evidence references stored", "Confirmed changes, hypotheses and evidence references are ready to open.")
        if not used_openclaw:
            engine_label = "local-fallback" if (wanted_openclaw and failure) else "local-deterministic"
            report["provenance"] = {
                "engine": engine_label,
                "openclaw_used": False,
                "fallback_reason": failure if engine_label == "local-fallback" else None,
                "notice": "This report was produced by the local deterministic evidence engine, not by OpenClaw.",
            }
        evidence_count = _persist_findings_and_refs(db, inv, report)
        inv.engine = engine_label
        inv.evidence_count = evidence_count
        inv.summary = report["summary"]
        inv.confidence = report["confidence"]["level"]
        inv.report_json = report
        inv.error = None
        inv.status = "completed"
        inv.completed_at = datetime.now(timezone.utc)
        _progress(db, inv, "Investigation complete", f"Report generated from {evidence_count} evidence references. Human verification is required for causal explanations.")
        record_security_event(
            db,
            event_type="investigation_completed",
            actor="system",
            tool=f"investigation:{engine_label}",
            resource=inv.id,
            decision="allowed",
            reason="Investigation completed and evidence references stored.",
            details={"mode": mode, "engine": engine_label, "evidence_count": evidence_count},
        )
        db.commit()
        logger.info("Investigation completed", extra={"event": "investigation.completed", "status": inv.status})
        return inv
    except Exception as exc:
        db.rollback()
        logger.exception("Investigation failed")
        inv = db.get(Investigation, investigation_id)
        if inv is not None:
            inv.status = "failed"
            inv.engine = inv.engine if inv.engine not in {"pending", ""} else "local-deterministic"
            inv.error = f"{type(exc).__name__}: {exc}"[:1500]
            inv.completed_at = datetime.now(timezone.utc)
            inv.progress = [*(inv.progress or []), {"step": "Investigation failed", "status": "failed", "detail": inv.error, "at": datetime.now(timezone.utc).isoformat()}]
            db.commit()
        raise
