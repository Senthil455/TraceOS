import { useCallback, useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowDownToLine,
  CheckCircle2,
  ChevronRight,
  CircleDashed,
  Clock,
  FileSearch,
  GitBranch,
  History,
  Loader2,
  Play,
  Radar,
  ShieldQuestion,
  Sparkles,
  XCircle,
} from 'lucide-react';
import { api, ApiError } from '../services/api';
import type { FileComparison, InvestigationDetail, InvestigationSummary, Paginated, ReportMeta } from '../types';
import EventDetailDrawer from '../components/EventDetailDrawer';
import { ConfidenceBadge, EmptyState, ErrorBanner, Notice, PageHeader, Panel, SeverityBadge, Spinner, StatusBadge, baseName, cx, formatDate, formatFullDate, shortHash } from '../components/ui';

const EXAMPLES = [
  'Investigate why the Apache service started behaving unexpectedly. Identify configuration changes and examine related service events.',
  'Which configuration files changed yesterday?',
  'Show me all permission changes in my monitored directories.',
  'What happened before this service restarted?',
];

const EXPORTS: { format: 'html' | 'markdown' | 'json' | 'pdf'; label: string }[] = [
  { format: 'html', label: 'HTML' },
  { format: 'markdown', label: 'Markdown' },
  { format: 'json', label: 'JSON' },
  { format: 'pdf', label: 'PDF' },
];

function toIso(localValue: string): string | undefined {
  if (!localValue) return undefined;
  const date = new Date(localValue);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

export default function Investigations() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [list, setList] = useState<InvestigationSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(searchParams.get('id'));
  const [detail, setDetail] = useState<InvestigationDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [question, setQuestion] = useState('');
  const [mode, setMode] = useState<'auto' | 'openclaw' | 'local'>('auto');
  const [start, setStart] = useState('');
  const [end, setEnd] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<string | null>(null);
  const [exporting, setExporting] = useState<string | null>(null);
  const [exportNote, setExportNote] = useState<string | null>(null);
  const pollRef = useRef<number | null>(null);

  const loadList = useCallback(async () => {
    try {
      const result = await api.get<Paginated<InvestigationSummary>>('/api/investigations?limit=40');
      setList(result.items);
      setListError(null);
    } catch (err) {
      setListError(err instanceof ApiError ? err.message : 'Could not load investigations.');
    }
  }, []);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  const selectInvestigation = useCallback(
    (id: string | null) => {
      setSelectedId(id);
      setExportNote(null);
      setExporting(null);
      setSearchParams(id ? { id } : {}, { replace: true });
    },
    [setSearchParams],
  );

  useEffect(() => {
    if (pollRef.current) window.clearTimeout(pollRef.current);
    if (!selectedId) {
      setDetail(null);
      return;
    }
    let active = true;
    setDetailLoading(true);
    const load = async () => {
      try {
        const result = await api.get<InvestigationDetail>(`/api/investigations/${encodeURIComponent(selectedId)}`);
        if (!active) return;
        setDetail(result);
        setError(null);
        if (result.status === 'queued' || result.status === 'running') {
          pollRef.current = window.setTimeout(() => void load(), 1200);
        } else {
          void loadList();
        }
      } catch (err) {
        if (active) setError(err instanceof ApiError ? err.message : 'Could not load the investigation.');
      } finally {
        if (active) setDetailLoading(false);
      }
    };
    void load();
    return () => {
      active = false;
      if (pollRef.current) window.clearTimeout(pollRef.current);
    };
  }, [selectedId, loadList]);

  useEffect(() => {
    if (!selectedId && list.length > 0) {
      setSelectedId(list[0].id);
      setSearchParams({ id: list[0].id }, { replace: true });
    }
  }, [list, selectedId, setSearchParams]);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    const clean = question.trim();
    if (clean.length < 3) {
      setError('Enter an investigation question of at least 3 characters.');
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const created = await api.post<InvestigationDetail>('/api/investigations', {
        question: clean,
        mode,
        ...(start ? { time_start: toIso(start) } : {}),
        ...(end ? { time_end: toIso(end) } : {}),
      });
      setQuestion('');
      selectInvestigation(created.id);
      await loadList();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not start the investigation.');
    } finally {
      setSubmitting(false);
    }
  }

  async function exportReport(format: string) {
    if (!detail) return;
    setExporting(format);
    setExportNote(null);
    setError(null);
    try {
      const report = await api.post<ReportMeta>(`/api/reports/${detail.id}`, { format });
      await api.downloadReport(report.id, report.filename);
      setExportNote(`${format.toUpperCase()} report generated and downloaded. SHA-256 ${report.content_hash.slice(0, 16)}…`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Report export failed.');
    } finally {
      setExporting(null);
    }
  }

  const report = detail?.report;
  const confirmed = detail?.findings.filter((finding) => finding.finding_type === 'confirmed_change') || [];
  const related = detail?.findings.filter((finding) => finding.finding_type === 'related_event' || finding.finding_type === 'anomaly') || [];
  const hypotheses = report?.potential_explanations || [];
  const provenance = report?.provenance;
  const running = detail?.status === 'queued' || detail?.status === 'running';

  return (
    <>
      <PageHeader
        eyebrow="Autonomous investigation"
        title="Investigation Centre"
        description="Ask a question about system changes. TraceOS retrieves stored evidence, builds a timeline, and separates confirmed observations from hypotheses. Causal explanations need human verification."
      />

      {error && <ErrorBanner message={error} />}

      <div className="grid gap-5 xl:grid-cols-[380px_minmax(0,1fr)]">
        <div className="space-y-5">
          <Panel title="New investigation" subtitle="The local evidence engine always runs. OpenClaw is used when available and selected.">
            <form onSubmit={submit} className="space-y-4">
              <div>
                <label htmlFor="investigation-question" className="label">
                  Investigation question
                </label>
                <textarea id="investigation-question" className="input min-h-[104px] resize-y leading-relaxed" placeholder="Why did the Apache service stop working?" value={question} onChange={(event) => setQuestion(event.target.value)} maxLength={2000} />
              </div>
              <div>
                <p className="label">Example questions</p>
                <div className="flex flex-wrap gap-1.5">
                  {EXAMPLES.map((example, index) => (
                    <button key={example} type="button" onClick={() => setQuestion(example)} className="rounded-md border border-edge bg-ink-800/70 px-2 py-1.5 text-left text-[11px] leading-snug text-slate-400 hover:border-cyan-500/40 hover:text-cyan-200">
                      {index === 0 ? 'Apache stopped working' : index === 1 ? 'Config files changed yesterday' : index === 2 ? 'Permission changes' : 'Before a service restart'}
                    </button>
                  ))}
                </div>
              </div>
              <div>
                <label className="label" htmlFor="investigation-mode">
                  Investigation engine
                </label>
                <select id="investigation-mode" className="input" value={mode} onChange={(event) => setMode(event.target.value as 'auto' | 'openclaw' | 'local')}>
                  <option value="auto">Auto — OpenClaw when available, otherwise local evidence engine</option>
                  <option value="openclaw">OpenClaw only — fail if OpenClaw is unavailable</option>
                  <option value="local">Local deterministic engine only</option>
                </select>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <label>
                  <span className="label">From (optional)</span>
                  <input type="datetime-local" className="input text-xs" value={start} onChange={(event) => setStart(event.target.value)} />
                </label>
                <label>
                  <span className="label">To (optional)</span>
                  <input type="datetime-local" className="input text-xs" value={end} onChange={(event) => setEnd(event.target.value)} />
                </label>
              </div>
              <p className="text-[11px] leading-relaxed text-slate-500">If both are empty, TraceOS chooses a window from the wording: 24 hours by default, or yesterday, today, last hour, last week. Times are converted from your browser timezone to UTC.</p>
              <button type="submit" className="btn-primary w-full" disabled={submitting || question.trim().length < 3}>
                {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
                {submitting ? 'Starting investigation…' : 'Start evidence-based investigation'}
              </button>
            </form>
          </Panel>

          <Panel title="Investigation history" subtitle="Stored questions and their completion status." bodyClassName="p-0">
            {listError && <div className="p-4"><ErrorBanner message={listError} onRetry={() => void loadList()} /></div>}
            {list.length === 0 ? (
              <div className="p-4">
                <EmptyState title="No investigations yet" description="Your first question will appear here with its evidence references." icon={<Radar className="h-6 w-6" />} />
              </div>
            ) : (
              <div className="max-h-[560px] divide-y divide-edge/60 overflow-y-auto">
                {list.map((item) => (
                  <button key={item.id} onClick={() => selectInvestigation(item.id)} className={cx('flex w-full items-start gap-3 px-4 py-3.5 text-left hover:bg-ink-800/50', selectedId === item.id && 'bg-cyan-500/[0.07]')}>
                    <div className={cx('mt-0.5 h-2 w-2 shrink-0 rounded-full', item.status === 'completed' ? 'bg-emerald-400' : item.status === 'failed' ? 'bg-rose-400' : 'animate-pulse bg-cyan-400')} />
                    <div className="min-w-0 flex-1">
                      <p className="line-clamp-2 text-[13px] font-medium leading-snug text-slate-200">{item.question}</p>
                      <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[10.5px] text-slate-500">
                        <StatusBadge status={item.status} />
                        <span className="font-mono">{item.engine}</span>
                        <span>{formatDate(item.created_at)}</span>
                      </div>
                    </div>
                    <ChevronRight className="mt-1 h-4 w-4 shrink-0 text-slate-600" />
                  </button>
                ))}
              </div>
            )}
          </Panel>
        </div>

        <div className="min-w-0 space-y-5">
          {!selectedId ? (
            <Panel>
              <EmptyState title="Select or start an investigation" description="The Investigation Centre shows actual progress steps, confirmed changes, a chronological timeline, evidence references and uncertainty notes." icon={<FileSearch className="h-7 w-7" />} />
            </Panel>
          ) : detailLoading && !detail ? (
            <Panel><Spinner label="Loading investigation evidence…" /></Panel>
          ) : detail ? (
            <>
              <Panel>
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge status={detail.status} />
                      <span className="rounded-md border border-cyan-500/20 bg-cyan-500/[0.07] px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider text-cyan-200">engine: {detail.engine}</span>
                      {detail.confidence && <ConfidenceBadge value={detail.confidence} />}
                      {(detail.evidence_count || 0) > 0 && <span className="text-[11px] text-slate-500">{detail.evidence_count} evidence refs</span>}
                    </div>
                    <h2 className="mt-3 text-lg font-semibold leading-snug tracking-tight text-white">{detail.question}</h2>
                    <p className="mt-1.5 font-mono text-[11px] text-slate-500">
                      {detail.id} · created {formatFullDate(detail.created_at)}
                      {detail.time_start && detail.time_end ? ` · window ${formatDate(detail.time_start)} → ${formatDate(detail.time_end)}` : ''}
                    </p>
                  </div>
                  {!running && (
                    <div className="flex flex-wrap gap-1.5">
                      {EXPORTS.map((item) => (
                        <button key={item.format} className="btn-ghost px-2.5 py-1.5 text-[11px]" onClick={() => void exportReport(item.format)} disabled={exporting !== null}>
                          {exporting === item.format ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ArrowDownToLine className="h-3.5 w-3.5" />}
                          {item.label}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
                {exportNote && <p className="mt-3 rounded-md border border-emerald-500/20 bg-emerald-500/[0.06] px-3 py-2 font-mono text-[11px] text-emerald-200">{exportNote}</p>}
                {detail.error && (
                  <div className="mt-4">
                    <Notice tone="warn">
                      <strong>Investigation did not complete with the requested engine.</strong> {detail.error}
                    </Notice>
                  </div>
                )}
                {running && (
                  <div className="mt-4 flex items-center gap-2 rounded-lg border border-cyan-500/20 bg-cyan-500/[0.05] px-3.5 py-2.5 text-xs text-cyan-100">
                    <Loader2 className="h-4 w-4 animate-spin" /> Evidence engine is working. This panel refreshes automatically.
                  </div>
                )}
                <div className="mt-4 space-y-2">
                  {(detail.progress || []).map((step, index) => (
                    <div key={`${step.step}-${index}`} className="flex items-start gap-2.5 text-xs">
                      {step.status === 'failed' ? <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" /> : step.status === 'warning' ? <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" /> : step.status === 'done' ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" /> : <CircleDashed className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-500" />}
                      <div className="min-w-0 flex-1">
                        <span className="font-medium text-slate-200">{step.step}</span>
                        {step.detail && <span className="text-slate-400"> — {step.detail}</span>}
                      </div>
                    </div>
                  ))}
                </div>
              </Panel>

              {report && (
                <>
                  {provenance && (
                    <Notice tone={provenance.openclaw_used ? 'success' : 'info'}>
                      {provenance.openclaw_used ? (
                        <>
                          <strong>OpenClaw investigation.</strong> Agent {provenance.agent} · {provenance.openclaw_version || 'version unknown'} · model {provenance.model || 'unknown'} · provider {provenance.provider || 'unknown'}. AI summary and hypotheses were validated against stored event IDs.
                        </>
                      ) : (
                        <>
                          <strong>Report produced by the local deterministic evidence engine.</strong> OpenClaw was not used for this run. {provenance.fallback_reason ? `Reason: ${provenance.fallback_reason}` : ''}
                        </>
                      )}
                    </Notice>
                  )}

                  <Panel title="Investigation summary">
                    <p className="whitespace-pre-wrap text-sm leading-relaxed text-slate-200">{report.summary}</p>
                    <div className="mt-4 rounded-lg border border-edge bg-ink-900/60 p-3.5">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-semibold text-slate-300">Overall confidence</span>
                        <ConfidenceBadge value={report.confidence.level} />
                      </div>
                      <p className="mt-1.5 text-xs leading-relaxed text-slate-400">{report.confidence.rationale}</p>
                    </div>
                    <p className="mt-3 text-[11px] leading-relaxed text-slate-500">{report.disclaimer}</p>
                  </Panel>

                  <div className="grid gap-5 lg:grid-cols-2">
                    <Panel title={`Confirmed changes (${confirmed.length})`} subtitle="Direct observations from stored file snapshots and service state transitions.">
                      {confirmed.length === 0 ? (
                        <EmptyState title="No confirmed state changes" description="No monitored file or service transition was recorded in the examined window." icon={<Clock className="h-5 w-5" />} />
                      ) : (
                        <div className="space-y-3">
                          {confirmed.map((finding) => (
                            <article key={finding.id} className="rounded-lg border border-edge border-l-2 border-l-emerald-400/70 bg-ink-900/50 p-3.5">
                              <div className="flex flex-wrap items-start justify-between gap-2">
                                <h3 className="text-[13px] font-semibold leading-snug text-slate-100">{finding.title}</h3>
                                <div className="flex shrink-0 gap-1.5">
                                  <ConfidenceBadge value={finding.confidence} />
                                  <SeverityBadge severity={finding.severity} />
                                </div>
                              </div>
                              <p className="mt-2 whitespace-pre-wrap break-words text-xs leading-relaxed text-slate-300">{finding.description}</p>
                              {finding.evidence_event_ids.length > 0 && (
                                <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                                  {finding.evidence_event_ids.map((eventId) => (
                                    <button key={eventId} onClick={() => setSelectedEvent(eventId)} className="rounded border border-edge bg-ink-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300 hover:border-cyan-500/40" title="Open stored event">
                                      {shortHash(eventId, 16)}
                                    </button>
                                  ))}
                                </div>
                              )}
                            </article>
                          ))}
                        </div>
                      )}
                    </Panel>

                    <Panel title={`Potential explanations (${hypotheses.length})`} subtitle="Hypotheses only. Temporal order and co-occurrence do not prove causation.">
                      <div className="space-y-3">
                        {hypotheses.map((hypothesis, index) => (
                          <article key={index} className="rounded-lg border border-amber-500/20 border-l-2 border-l-amber-400/80 bg-amber-500/[0.035] p-3.5">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <h3 className="flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-[0.1em] text-amber-200">
                                <Sparkles className="h-3.5 w-3.5" /> Hypothesis {index + 1}
                              </h3>
                              <ConfidenceBadge value={hypothesis.confidence} />
                            </div>
                            <p className="mt-2 text-xs leading-relaxed text-slate-200">{hypothesis.explanation}</p>
                            {hypothesis.reasoning && (
                              <p className="mt-2 text-[11px] leading-relaxed text-slate-400">
                                <span className="font-semibold text-slate-300">Reasoning:</span> {hypothesis.reasoning}
                              </p>
                            )}
                            <p className="mt-2 text-[11px] text-slate-500">Human verification required before treating this as a cause.</p>
                          </article>
                        ))}
                      </div>
                    </Panel>
                  </div>

                  <Panel
                    title={`Chronological timeline (${report.timeline.length})`}
                    subtitle="Observed order from stored evidence. Click a row to open its event, payload and hash integrity check."
                    bodyClassName="p-0"
                  >
                    {report.timeline.length === 0 ? (
                      <div className="p-5">
                        <EmptyState title="No events in this window" description="Try a wider time range or check the monitored scope in Settings." icon={<History className="h-5 w-5" />} />
                      </div>
                    ) : (
                      <div className="max-h-[520px] overflow-auto">
                        <table className="w-full min-w-[860px] border-collapse text-left">
                          <thead className="sticky top-0 z-10 bg-ink-900">
                            <tr className="border-b border-edge/80">
                              <th className="table-head px-5 py-3">Time</th>
                              <th className="table-head px-3 py-3">Event</th>
                              <th className="table-head px-3 py-3">Category</th>
                              <th className="table-head px-3 py-3">Resource</th>
                              <th className="table-head px-3 py-3">Source</th>
                              <th className="table-head px-5 py-3">Evidence hash</th>
                            </tr>
                          </thead>
                          <tbody>
                            {report.timeline.map((item) => (
                              <tr key={item.event_id} onClick={() => setSelectedEvent(item.event_id)} className="cursor-pointer border-b border-edge/40 last:border-0 hover:bg-ink-800/50">
                                <td className="whitespace-nowrap px-5 py-3 align-top text-[11px] text-slate-400" title={formatFullDate(item.timestamp)}>
                                  {formatDate(item.timestamp, true)}
                                </td>
                                <td className="max-w-[300px] px-3 py-3 align-top">
                                  <p className="text-xs font-medium text-slate-100">{item.title}</p>
                                  <p className="mt-0.5 font-mono text-[10px] text-slate-500">{item.event_type}</p>
                                </td>
                                <td className="px-3 py-3 align-top">
                                  <span className="rounded border border-edge bg-ink-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-300">{item.category}</span>
                                </td>
                                <td className="max-w-[220px] px-3 py-3 align-top font-mono text-[10.5px] text-slate-400" title={item.resource}>
                                  <span className="line-clamp-2 break-all">{baseName(item.resource)}</span>
                                </td>
                                <td className="whitespace-nowrap px-3 py-3 align-top font-mono text-[10px] text-slate-500">{item.source}</td>
                                <td className="whitespace-nowrap px-5 py-3 align-top font-mono text-[10px] text-slate-500" title={item.evidence_hash}>
                                  {shortHash(item.evidence_hash, 12)}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </Panel>

                  {report.correlations.length > 0 && (
                    <Panel title={`Correlations (${report.correlations.length})`} subtitle="Resource-mapped associations inside a configured time window.">
                      <div className="space-y-3">
                        {report.correlations.map((correlation) => (
                          <article key={correlation.id} className="rounded-lg border border-edge bg-ink-900/50 p-3.5">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <h3 className="flex items-center gap-2 text-[13px] font-semibold text-slate-100">
                                <GitBranch className="h-4 w-4 text-cyan-300" /> {correlation.summary}
                              </h3>
                              <ConfidenceBadge value={correlation.confidence} />
                            </div>
                            <p className="mt-2 text-xs leading-relaxed text-slate-300">{correlation.explanation}</p>
                            <div className="mt-3 space-y-1.5">
                              {correlation.members.map((member) => (
                                <button key={member.event_id} onClick={() => setSelectedEvent(member.event_id)} className="flex w-full items-start gap-2 rounded-md border border-edge/70 bg-ink-850/60 px-2.5 py-2 text-left hover:border-cyan-500/30">
                                  <span className="mt-0.5 shrink-0 rounded border border-edge px-1.5 py-0.5 font-mono text-[9.5px] uppercase text-cyan-300">{member.relation.replace(/_/g, ' ')}</span>
                                  <span className="min-w-0 flex-1 text-[11px] leading-relaxed text-slate-400">{member.rationale}</span>
                                </button>
                              ))}
                            </div>
                          </article>
                        ))}
                      </div>
                    </Panel>
                  )}

                  <div className="grid gap-5 lg:grid-cols-2">
                    <Panel title="Missing evidence and unresolved questions">
                      <div className="space-y-3 text-xs leading-relaxed">
                        {report.missing_evidence.map((item, index) => (
                          <div key={`missing-${index}`} className="flex items-start gap-2">
                            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                            <p className="text-slate-300">{item}</p>
                          </div>
                        ))}
                        {report.unresolved_questions.map((item, index) => (
                          <div key={`unresolved-${index}`} className="flex items-start gap-2">
                            <ShieldQuestion className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-400" />
                            <p className="text-slate-400">{item}</p>
                          </div>
                        ))}
                        {report.missing_evidence.length === 0 && report.unresolved_questions.length === 0 && <p className="text-slate-500">No gaps or unresolved questions were recorded.</p>}
                      </div>
                    </Panel>
                    <Panel title="Recommended next steps">
                      <ol className="space-y-2.5 text-xs leading-relaxed text-slate-300">
                        {report.recommended_next_steps.map((item, index) => (
                          <li key={index} className="flex items-start gap-2.5">
                            <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-md border border-cyan-500/25 bg-cyan-500/10 font-mono text-[10px] text-cyan-300">{index + 1}</span>
                            <span>{item}</span>
                          </li>
                        ))}
                      </ol>
                    </Panel>
                  </div>

                  {related.length > 0 && (
                    <Panel title={`Related events and anomaly findings (${related.length})`}>
                      <div className="grid gap-3 md:grid-cols-2">
                        {related.map((finding) => (
                          <article key={finding.id} className="rounded-lg border border-edge bg-ink-900/50 p-3.5">
                            <div className="flex items-start justify-between gap-2">
                              <h3 className="text-xs font-semibold leading-snug text-slate-100">{finding.title}</h3>
                              <SeverityBadge severity={finding.severity} />
                            </div>
                            <p className="mt-1.5 text-[11px] leading-relaxed text-slate-400">{finding.description}</p>
                            <div className="mt-2 flex flex-wrap gap-1.5">
                              {finding.evidence_event_ids.map((eventId) => (
                                <button key={eventId} onClick={() => setSelectedEvent(eventId)} className="rounded border border-edge bg-ink-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300 hover:border-cyan-500/40">
                                  {shortHash(eventId, 16)}
                                </button>
                              ))}
                            </div>
                          </article>
                        ))}
                      </div>
                    </Panel>
                  )}

                  <Panel title="Evidence sources and references" subtitle="Every finding links to stored evidence that can be opened in the application.">
                    <div className="mb-4 grid gap-2 sm:grid-cols-2">
                      {report.evidence_sources.map((source) => (
                        <div key={`${source.type}-${source.reference}`} className="rounded-lg border border-edge bg-ink-900/50 px-3 py-2.5 text-[11px]">
                          <p className="font-mono font-semibold text-cyan-300">{source.type}</p>
                          <p className="mt-0.5 leading-relaxed text-slate-400">{source.description}</p>
                        </div>
                      ))}
                    </div>
                    <details className="group">
                      <summary className="cursor-pointer text-xs font-semibold text-cyan-300 hover:text-cyan-200">Show {detail.evidence_refs.length} evidence references</summary>
                      <div className="mt-3 max-h-80 space-y-2 overflow-y-auto pr-1">
                        {detail.evidence_refs.map((ref) => (
                          <div key={ref.id} className="rounded-md border border-edge/70 bg-ink-900/40 px-3 py-2 text-[11px]">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-mono text-slate-300">
                                {ref.ref_type}:{shortHash(ref.ref_id, 20)}
                              </span>
                              {ref.ref_type === 'event' && (
                                <button onClick={() => setSelectedEvent(ref.ref_id)} className="font-semibold text-cyan-300 hover:text-cyan-200">
                                  Open event
                                </button>
                              )}
                            </div>
                            <p className="mt-1 text-slate-300">{ref.label}</p>
                            {ref.description && <p className="mt-0.5 leading-relaxed text-slate-500">{ref.description}</p>}
                            {ref.sha256 && <p className="mt-1 break-all font-mono text-[10px] text-slate-500">SHA-256 {ref.sha256}</p>}
                          </div>
                        ))}
                      </div>
                    </details>
                  </Panel>
                </>
              )}
            </>
          ) : (
            <Panel><EmptyState title="Investigation unavailable" description="Select another investigation or start a new one." /></Panel>
          )}
        </div>
      </div>

      <EventDetailDrawer eventId={selectedEvent} onClose={() => setSelectedEvent(null)} />
    </>
  );
}
