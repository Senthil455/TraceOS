from __future__ import annotations

from typing import Any

from ..models import Anomaly, Baseline, Correlation, Event, Investigation, InvestigationFinding, Report, Report as ReportModel, SecurityEvent


def event_dict(event: Event) -> dict[str, Any]:
    return {
        "id": event.id,
        "timestamp": event.timestamp.isoformat(),
        "detected_at": event.detected_at.isoformat(),
        "category": event.category,
        "event_type": event.event_type,
        "severity": event.severity,
        "source": event.source,
        "resource_type": event.resource_type,
        "resource": event.resource,
        "title": event.title,
        "description": event.description,
        "payload": event.payload,
        "evidence_hash": event.evidence_hash,
        "investigation_id": event.investigation_id,
        "status": event.status,
    }


def anomaly_dict(anomaly: Anomaly) -> dict[str, Any]:
    return {
        "id": anomaly.id,
        "event_id": anomaly.event_id,
        "rule_id": anomaly.rule_id,
        "title": anomaly.title,
        "description": anomaly.description,
        "severity": anomaly.severity,
        "confidence": anomaly.confidence,
        "evidence": anomaly.evidence,
        "status": anomaly.status,
        "created_at": anomaly.created_at.isoformat(),
        "updated_at": anomaly.updated_at.isoformat(),
    }


def baseline_dict(baseline: Baseline) -> dict[str, Any]:
    return {
        "id": baseline.id,
        "name": baseline.name,
        "note": baseline.note,
        "created_by": baseline.created_by,
        "created_at": baseline.created_at.isoformat(),
        "active": baseline.active,
        "file_count": baseline.file_count,
    }


def finding_dict(finding: InvestigationFinding) -> dict[str, Any]:
    return {
        "id": finding.id,
        "finding_type": finding.finding_type,
        "title": finding.title,
        "description": finding.description,
        "confidence": finding.confidence,
        "severity": finding.severity,
        "evidence_event_ids": finding.evidence_event_ids,
        "evidence_refs": finding.evidence_refs,
        "created_at": finding.created_at.isoformat(),
    }


def investigation_dict(inv: Investigation, *, include_report: bool = True) -> dict[str, Any]:
    data = {
        "id": inv.id,
        "question": inv.question,
        "requested_mode": inv.requested_mode,
        "engine": inv.engine,
        "status": inv.status,
        "time_start": inv.time_start.isoformat() if inv.time_start else None,
        "time_end": inv.time_end.isoformat() if inv.time_end else None,
        "scope": inv.scope,
        "progress": inv.progress,
        "summary": inv.summary,
        "confidence": inv.confidence,
        "evidence_count": inv.evidence_count,
        "error": inv.error,
        "created_at": inv.created_at.isoformat(),
        "started_at": inv.started_at.isoformat() if inv.started_at else None,
        "completed_at": inv.completed_at.isoformat() if inv.completed_at else None,
    }
    if include_report:
        data["report"] = inv.report_json
    return data


def correlation_dict(correlation: Correlation, members: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "id": correlation.id,
        "summary": correlation.summary,
        "explanation": correlation.explanation,
        "relation_type": correlation.relation_type,
        "confidence": correlation.confidence,
        "window_seconds": correlation.window_seconds,
        "created_at": correlation.created_at.isoformat(),
        "members": members or [],
    }


def security_event_dict(record: SecurityEvent) -> dict[str, Any]:
    return {
        "id": record.id,
        "timestamp": record.timestamp.isoformat(),
        "event_type": record.event_type,
        "actor": record.actor,
        "tool": record.tool,
        "resource": record.resource,
        "decision": record.decision,
        "reason": record.reason,
        "details": record.details,
        "previous_hash": record.previous_hash,
        "record_hash": record.record_hash,
    }


def report_dict(report: Report, *, include_content: bool = False) -> dict[str, Any]:
    data = {
        "id": report.id,
        "investigation_id": report.investigation_id,
        "format": report.format,
        "filename": report.filename,
        "content_hash": report.content_hash,
        "metadata": report.report_metadata,
        "created_at": report.created_at.isoformat(),
    }
    if include_content:
        data["content"] = report.content
    return data
