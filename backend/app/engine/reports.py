from __future__ import annotations

import hashlib
import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import EvidenceRef, Investigation, InvestigationFinding, Report, new_id


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _report_bundle(db: Session, inv: Investigation) -> dict[str, Any]:
    if inv.report_json is None:
        raise ValueError("Investigation has no report yet.")
    findings = db.scalars(select(InvestigationFinding).where(InvestigationFinding.investigation_id == inv.id).order_by(InvestigationFinding.id.asc())).all()
    refs = db.scalars(select(EvidenceRef).where(EvidenceRef.investigation_id == inv.id).order_by(EvidenceRef.id.asc())).all()
    report = dict(inv.report_json)
    report["investigation_id"] = inv.id
    report["engine"] = inv.engine
    report["status_at_generation"] = inv.status
    report["created_at"] = inv.created_at.isoformat()
    report["generated_at"] = datetime.now(timezone.utc).isoformat()
    report["findings"] = [
        {
            "id": f.id,
            "finding_type": f.finding_type,
            "title": f.title,
            "description": f.description,
            "confidence": f.confidence,
            "severity": f.severity,
            "evidence_event_ids": f.evidence_event_ids,
            "evidence_refs": f.evidence_refs,
        }
        for f in findings
    ]
    report["evidence_references"] = [
        {
            "ref_type": r.ref_type,
            "ref_id": r.ref_id,
            "label": r.label,
            "description": r.description,
            "sha256": r.sha256,
            "observed_at": r.observed_at.isoformat() if r.observed_at else None,
        }
        for r in refs
    ]
    return report


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines += [
        "# TraceOS Investigation Report",
        "",
        f"**Investigation ID:** `{report['investigation_id']}`  ",
        f"**Generated at (UTC):** {report['generated_at']}  ",
        f"**Engine:** {report.get('engine')}  ",
        f"**Status:** {report.get('status_at_generation')}  ",
        f"**Confidence:** {report.get('confidence', {}).get('level', 'low')}",
        "",
        "> **Disclaimer:** " + report.get("disclaimer", ""),
        "",
        "## 1. Investigation summary",
        "",
        report.get("summary") or "",
        "",
        "## 2. Original question",
        "",
        report.get("question") or "",
        "",
        "## 3. Time range examined (UTC)",
        "",
        f"- Start: {report.get('time_range', {}).get('start')}",
        f"- End: {report.get('time_range', {}).get('end')}",
        "",
        "## 4. Evidence sources examined",
        "",
    ]
    for source in report.get("evidence_sources", []):
        lines.append(f"- **{source.get('type')}** (`{source.get('reference')}`): {source.get('description')}")
    if not report.get("evidence_sources"):
        lines.append("- None recorded.")
    lines += ["", "## 5. Confirmed changes", ""]
    confirmed = [f for f in report.get("findings", []) if f.get("finding_type") == "confirmed_change"]
    if not confirmed:
        lines.append("No confirmed file or service state changes were found in the examined window.")
    for finding in confirmed:
        lines += [
            f"### {finding['title']}",
            "",
            f"- Confidence: **{finding['confidence']}**",
            f"- Severity: **{finding['severity']}**",
            f"- Linked events: {', '.join('`' + e + '`' for e in finding.get('evidence_event_ids', [])) or 'none'}",
            "",
            finding.get("description", "").replace("\n", "  \n"),
            "",
        ]
    lines += ["## 6. Chronological event timeline", "", "| Time (UTC) | Category | Resource | Event | Source | Evidence hash |", "| --- | --- | --- | --- | --- | --- |"]
    for item in report.get("timeline", []):
        lines.append(
            "| {ts} | {cat} | {res} | {title} | {src} | `{h}` |".format(
                ts=item.get("timestamp", ""),
                cat=item.get("category", ""),
                res=str(item.get("resource", "")).replace("|", "\\|"),
                title=str(item.get("title", "")).replace("|", "\\|"),
                src=item.get("source", ""),
                h=item.get("evidence_hash", ""),
            )
        )
    if not report.get("timeline"):
        lines.append("| - | - | - | No events | - | - |")
    lines += ["", "## 7. Related events", ""]
    related = [f for f in report.get("findings", []) if f.get("finding_type") in {"related_event", "anomaly"}]
    if not related:
        lines.append("No additional related events are recorded.")
    for finding in related:
        lines.append(f"- **{finding['title']}** ({finding['severity']}, {finding['confidence']}): {finding['description']}")
    lines += ["", "## 8. Correlations and potential explanations", "", "> These are hypotheses. Temporal order and co-occurrence do not prove causation.", ""]
    for correlation in report.get("correlations", []):
        lines += [f"### Correlation `{correlation['id']}` ({correlation['confidence']})", "", f"**{correlation['summary']}**", "", correlation.get("explanation", ""), ""]
    for idx, explanation in enumerate(report.get("potential_explanations", []), start=1):
        lines += [
            f"### Hypothesis {idx} ({explanation.get('confidence')})",
            "",
            explanation.get("explanation", ""),
            "",
            f"- Supporting event IDs: {', '.join('`' + e + '`' for e in explanation.get('supporting_event_ids', [])) or 'none'}",
            f"- Reasoning: {explanation.get('reasoning', 'not provided')}",
            "",
        ]
    lines += ["## 9. Confidence and uncertainty", "", f"- Level: **{report.get('confidence', {}).get('level')}**", f"- Rationale: {report.get('confidence', {}).get('rationale', '')}", ""]
    lines += ["## 10. Missing evidence and unresolved questions", ""]
    for item in report.get("missing_evidence", []):
        lines.append(f"- Missing: {item}")
    for item in report.get("unresolved_questions", []):
        lines.append(f"- Unresolved: {item}")
    if not report.get("missing_evidence") and not report.get("unresolved_questions"):
        lines.append("- None recorded.")
    lines += ["", "## 11. Recommended next steps", ""]
    for item in report.get("recommended_next_steps", []):
        lines.append(f"- {item}")
    lines += ["", "## Evidence references", ""]
    for ref in report.get("evidence_references", []):
        lines.append(f"- `{ref['ref_type']}:{ref['ref_id']}` — **{ref['label']}**. {ref['description']}" + (f" SHA-256: `{ref['sha256']}`" if ref.get("sha256") else ""))
    lines += ["", "## Integrity seal", "", "The SHA-256 hash of this report file is stored with the report record. Recompute it to detect later modification.", ""]
    return "\n".join(lines)


def render_html(report: dict[str, Any], content_hash: str | None = None) -> str:
    css = """
    body{font-family:ui-sans-serif,system-ui,-apple-system,'Segoe UI',sans-serif;background:#f4f6fa;color:#142033;margin:0;padding:32px;line-height:1.5}
    main{max-width:1000px;margin:0 auto;background:#fff;border:1px solid #d9e1ec;border-radius:12px;overflow:hidden}
    header{background:#07111f;color:#e7f5ff;padding:28px 36px;border-bottom:3px solid #22d3ee}
    header h1{margin:0 0 8px;font-size:26px;letter-spacing:.02em} header p{margin:2px 0;color:#9fc4d8;font-size:13px}
    section{padding:22px 36px;border-bottom:1px solid #e5eaf1} h2{font-size:16px;text-transform:uppercase;letter-spacing:.08em;color:#0e4a66;margin:0 0 12px}
    .muted{color:#5a6b80;font-size:13px}.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;background:#e6f6fb;color:#0b5773}
    .warn{background:#fff5e6;border-left:4px solid #d97706;padding:12px 16px;margin:12px 0;color:#6b3b00}
    pre{white-space:pre-wrap;word-break:break-word;background:#f6f8fb;border:1px solid #dfe6ef;border-radius:6px;padding:10px;font:12px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace}
    table{width:100%;border-collapse:collapse;font-size:12px} th,td{border:1px solid #dfe6ef;padding:7px 8px;text-align:left;vertical-align:top} th{background:#eef3f8}
    code{font:12px ui-monospace,Consolas,monospace;background:#eef3f8;padding:1px 4px;border-radius:4px;word-break:break-all}
    .finding{border:1px solid #dfe6ef;border-left:4px solid #0891b2;border-radius:6px;padding:12px 16px;margin:10px 0}
    .hyp{border-left-color:#d97706} footer{padding:18px 36px;color:#5a6b80;font-size:12px}
    @media print{body{background:#fff;padding:0}main{border:0;border-radius:0}}
    """
    parts: list[str] = []
    r = report
    parts.append("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>TraceOS Report " + _esc(r["investigation_id"]) + "</title><style>" + css + "</style></head><body><main>")
    parts.append("<header><h1>TraceOS Investigation Report</h1>")
    parts.append(f"<p>Investigation ID: <code>{_esc(r['investigation_id'])}</code></p>")
    parts.append(f"<p>Generated at (UTC): {_esc(r['generated_at'])} &middot; Engine: {_esc(r.get('engine'))} &middot; Status: {_esc(r.get('status_at_generation'))}</p></header>")
    parts.append("<section><div class='warn'><strong>Disclaimer.</strong> " + _esc(r.get("disclaimer", "")) + "</div>")
    parts.append(f"<h2>1. Investigation summary</h2><p>{_esc(r.get('summary', ''))}</p>")
    parts.append(f"<h2>2. Original question</h2><p>{_esc(r.get('question', ''))}</p>")
    parts.append(f"<h2>3. Time range examined (UTC)</h2><p class='muted'>{_esc(r.get('time_range', {}).get('start'))} &rarr; {_esc(r.get('time_range', {}).get('end'))}</p></section>")

    parts.append("<section><h2>4. Evidence sources examined</h2><ul>")
    for source in r.get("evidence_sources", []):
        parts.append(f"<li><strong>{_esc(source.get('type'))}</strong> (<code>{_esc(source.get('reference'))}</code>): {_esc(source.get('description'))}</li>")
    if not r.get("evidence_sources"):
        parts.append("<li>None recorded.</li>")
    parts.append("</ul></section>")

    parts.append("<section><h2>5. Confirmed changes</h2>")
    confirmed = [f for f in r.get("findings", []) if f.get("finding_type") == "confirmed_change"]
    if not confirmed:
        parts.append("<p>No confirmed file or service state changes were found in the examined window.</p>")
    for finding in confirmed:
        parts.append("<div class='finding'>")
        parts.append(f"<strong>{_esc(finding['title'])}</strong> <span class='badge'>{_esc(finding['confidence'])}</span> <span class='badge'>{_esc(finding['severity'])}</span>")
        parts.append("<p>" + _esc(finding.get("description", "")).replace("\n", "<br>") + "</p>")
        ids = ", ".join(f"<code>{_esc(e)}</code>" for e in finding.get("evidence_event_ids", [])) or "none"
        parts.append(f"<p class='muted'>Linked events: {ids}</p></div>")
    parts.append("</section>")

    parts.append("<section><h2>6. Chronological event timeline</h2><table><thead><tr><th>Time (UTC)</th><th>Category</th><th>Resource</th><th>Event</th><th>Source</th><th>Evidence hash</th></tr></thead><tbody>")
    for item in r.get("timeline", []):
        parts.append(
            "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>".format(
                _esc(item.get("timestamp")), _esc(item.get("category")), _esc(item.get("resource")), _esc(item.get("title")), _esc(item.get("source")), _esc(item.get("evidence_hash"))
            )
        )
    if not r.get("timeline"):
        parts.append("<tr><td colspan='6'>No events.</td></tr>")
    parts.append("</tbody></table></section>")

    parts.append("<section><h2>7. Related events</h2>")
    related = [f for f in r.get("findings", []) if f.get("finding_type") in {"related_event", "anomaly"}]
    if not related:
        parts.append("<p>No additional related events are recorded.</p>")
    for finding in related:
        parts.append(f"<div class='finding'><strong>{_esc(finding['title'])}</strong> <span class='badge'>{_esc(finding['severity'])}</span><p>{_esc(finding.get('description', ''))}</p></div>")
    parts.append("</section>")

    parts.append("<section><h2>8. Correlations and potential explanations</h2><div class='warn'>These are hypotheses. Temporal order and co-occurrence do not prove causation.</div>")
    for correlation in r.get("correlations", []):
        parts.append(f"<div class='finding'><strong>{_esc(correlation['summary'])}</strong> <span class='badge'>{_esc(correlation['confidence'])}</span><p>{_esc(correlation.get('explanation', ''))}</p><p class='muted'>Correlation <code>{_esc(correlation['id'])}</code></p></div>")
    for idx, explanation in enumerate(r.get("potential_explanations", []), start=1):
        ids = ", ".join(f"<code>{_esc(e)}</code>" for e in explanation.get("supporting_event_ids", [])) or "none"
        parts.append(
            f"<div class='finding hyp'><strong>Hypothesis {idx}</strong> <span class='badge'>{_esc(explanation.get('confidence'))}</span><p>{_esc(explanation.get('explanation', ''))}</p><p class='muted'>Supporting events: {ids}. Reasoning: {_esc(explanation.get('reasoning', 'not provided'))}</p></div>"
        )
    parts.append("</section>")

    conf = r.get("confidence", {})
    parts.append(f"<section><h2>9. Confidence and uncertainty</h2><p><strong>{_esc(conf.get('level'))}</strong> &mdash; {_esc(conf.get('rationale', ''))}</p></section>")
    parts.append("<section><h2>10. Missing evidence and unresolved questions</h2><ul>")
    for item in r.get("missing_evidence", []):
        parts.append(f"<li><strong>Missing:</strong> {_esc(item)}</li>")
    for item in r.get("unresolved_questions", []):
        parts.append(f"<li><strong>Unresolved:</strong> {_esc(item)}</li>")
    if not r.get("missing_evidence") and not r.get("unresolved_questions"):
        parts.append("<li>None recorded.</li>")
    parts.append("</ul></section>")
    parts.append("<section><h2>11. Recommended next steps</h2><ul>")
    for item in r.get("recommended_next_steps", []):
        parts.append(f"<li>{_esc(item)}</li>")
    parts.append("</ul></section>")

    parts.append("<section><h2>Evidence references</h2><ul>")
    for ref in r.get("evidence_references", []):
        sha = f" &middot; SHA-256 <code>{_esc(ref['sha256'])}</code>" if ref.get("sha256") else ""
        parts.append(f"<li><code>{_esc(ref['ref_type'])}:{_esc(ref['ref_id'])}</code> &mdash; <strong>{_esc(ref['label'])}</strong>. {_esc(ref['description'])}{sha}</li>")
    parts.append("</ul></section>")
    parts.append("<footer>Report file SHA-256: <code>" + _esc(content_hash or "computed after rendering and stored in the report record") + "</code><br>TraceOS &mdash; Every Change Has a Story. Uncover It.</footer>")
    parts.append("</main></body></html>")
    return "".join(parts)


def render_pdf(report: dict[str, Any], target: Path) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.lib import colors
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    styles = getSampleStyleSheet()
    title = ParagraphStyle("TraceTitle", parent=styles["Title"], textColor=colors.HexColor("#0b2a3f"), fontSize=20, leading=24, spaceAfter=8)
    heading = ParagraphStyle("TraceHeading", parent=styles["Heading2"], textColor=colors.HexColor("#0e4a66"), fontSize=12, leading=15, spaceBefore=10, spaceAfter=5)
    body = ParagraphStyle("TraceBody", parent=styles["BodyText"], fontSize=8.5, leading=12, spaceAfter=4)
    small = ParagraphStyle("TraceSmall", parent=body, fontSize=7, leading=9.5, textColor=colors.HexColor("#4b5c70"))
    doc = SimpleDocTemplate(str(target), pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=14 * mm, bottomMargin=14 * mm, title=f"TraceOS Report {report['investigation_id']}", author="TraceOS")

    def p(text: Any, style=body) -> Paragraph:
        return Paragraph(_esc(text).replace("\n", "<br/>"), style)

    story: list[Any] = [
        p("TraceOS Investigation Report", title),
        p(f"Investigation ID: {report['investigation_id']}  |  Generated at (UTC): {report['generated_at']}  |  Engine: {report.get('engine')}  |  Status: {report.get('status_at_generation')}", small),
        Spacer(1, 6),
        p("Disclaimer: " + str(report.get("disclaimer", "")), small),
        p("1. Investigation summary", heading),
        p(report.get("summary", "")),
        p("2. Original question", heading),
        p(report.get("question", "")),
        p("3. Time range examined (UTC)", heading),
        p(f"{report.get('time_range', {}).get('start')} to {report.get('time_range', {}).get('end')}"),
        p("4. Evidence sources examined", heading),
    ]
    for source in report.get("evidence_sources", []):
        story.append(p(f"- {source.get('type')} ({source.get('reference')}): {source.get('description')}", small))
    story.append(p("5. Confirmed changes", heading))
    confirmed = [f for f in report.get("findings", []) if f.get("finding_type") == "confirmed_change"]
    if not confirmed:
        story.append(p("No confirmed file or service state changes were found in the examined window."))
    for finding in confirmed:
        story.append(p(f"{finding['title']} [{finding['confidence']} / {finding['severity']}]", body))
        story.append(p(finding.get("description", ""), small))
        story.append(p("Linked events: " + (", ".join(finding.get("evidence_event_ids", [])) or "none"), small))
    story.append(p("6. Chronological event timeline", heading))
    for item in report.get("timeline", []):
        story.append(p(f"{item.get('timestamp')} | {item.get('category')} | {item.get('resource')} | {item.get('title')} | {item.get('source')} | SHA-256 {item.get('evidence_hash')}", small))
    if not report.get("timeline"):
        story.append(p("No events recorded."))
    story.append(p("7. Related events", heading))
    related = [f for f in report.get("findings", []) if f.get("finding_type") in {"related_event", "anomaly"}]
    if not related:
        story.append(p("No additional related events are recorded."))
    for finding in related:
        story.append(p(f"{finding['title']} [{finding['severity']} / {finding['confidence']}]: {finding.get('description', '')}", small))
    story.append(p("8. Correlations and potential explanations (hypotheses)", heading))
    story.append(p("Temporal order and co-occurrence do not prove causation. Human verification is required.", small))
    for correlation in report.get("correlations", []):
        story.append(p(f"Correlation {correlation['id']} [{correlation['confidence']}]: {correlation.get('explanation', '')}", small))
    for idx, explanation in enumerate(report.get("potential_explanations", []), start=1):
        story.append(p(f"Hypothesis {idx} [{explanation.get('confidence')}]: {explanation.get('explanation', '')} Supporting events: {', '.join(explanation.get('supporting_event_ids', [])) or 'none'}. Reasoning: {explanation.get('reasoning', 'not provided')}", small))
    conf = report.get("confidence", {})
    story.append(p("9. Confidence and uncertainty", heading))
    story.append(p(f"{conf.get('level')}: {conf.get('rationale', '')}"))
    story.append(p("10. Missing evidence and unresolved questions", heading))
    for item in report.get("missing_evidence", []):
        story.append(p(f"Missing: {item}", small))
    for item in report.get("unresolved_questions", []):
        story.append(p(f"Unresolved: {item}", small))
    if not report.get("missing_evidence") and not report.get("unresolved_questions"):
        story.append(p("None recorded."))
    story.append(p("11. Recommended next steps", heading))
    for item in report.get("recommended_next_steps", []):
        story.append(p(f"- {item}", small))
    story.append(p("Evidence references", heading))
    for ref in report.get("evidence_references", []):
        sha = f" | SHA-256 {ref['sha256']}" if ref.get("sha256") else ""
        story.append(p(f"{ref['ref_type']}:{ref['ref_id']} - {ref['label']}: {ref['description']}{sha}", small))
    story.append(Spacer(1, 8))
    story.append(p("Report integrity: the SHA-256 hash of this PDF is stored in the TraceOS report record and must be recomputed to detect later modification.", small))
    doc.build(story)
    return target.read_bytes()


def generate_report(db: Session, inv: Investigation, fmt: str = "html") -> Report:
    settings = get_settings()
    fmt = fmt.lower()
    if fmt not in {"html", "markdown", "json", "pdf"}:
        raise ValueError("Unsupported report format.")
    bundle = _report_bundle(db, inv)
    generated = datetime.now(timezone.utc)
    stamp = generated.strftime("%Y%m%dT%H%M%SZ")
    ext = {"html": "html", "markdown": "md", "json": "json", "pdf": "pdf"}[fmt]
    filename = f"traceos-{inv.id}-{stamp}.{ext}"
    content: str | None
    file_path: str | None = None
    if fmt == "json":
        content = json.dumps(bundle, indent=2, ensure_ascii=False, default=str)
        raw = content.encode("utf-8")
    elif fmt == "markdown":
        content = render_markdown(bundle)
        raw = content.encode("utf-8")
    elif fmt == "html":
        # Render once to compute the seal, then embed the seal in the footer.
        preliminary = render_html(bundle)
        seal = hashlib.sha256(preliminary.encode("utf-8")).hexdigest()
        content = render_html(bundle, seal)
        raw = content.encode("utf-8")
        # The footer seal refers to the preliminary body; store both clearly.
        bundle["integrity"] = {"seal_scope": "report HTML body before footer seal embedding", "body_sha256": seal, "file_sha256": hashlib.sha256(raw).hexdigest()}
    else:
        settings.reports_dir.mkdir(parents=True, exist_ok=True)
        target = settings.reports_dir / filename
        raw = render_pdf(bundle, target)
        file_path = str(target)
        content = None
    content_hash = hashlib.sha256(raw).hexdigest()
    metadata = {
        "investigation_id": inv.id,
        "engine": inv.engine,
        "generated_at": generated.isoformat(),
        "hash_algorithm": "SHA-256",
        "content_hash": content_hash,
        "integrity_note": "Recompute SHA-256 over the downloaded report bytes and compare with content_hash.",
        "disclaimer": bundle.get("disclaimer", ""),
    }
    if fmt == "html":
        metadata["integrity"] = bundle.get("integrity")
    report = Report(
        investigation_id=inv.id,
        format=fmt,
        filename=filename,
        content_hash=content_hash,
        content=content,
        file_path=file_path,
        report_metadata=metadata,
        created_at=generated,
    )
    db.add(report)
    db.commit()
    return report
