import { useCallback, useEffect, useState } from 'react';
import { Activity, CheckCircle2, Fingerprint, KeyRound, Loader2, LockKeyhole, Play, RefreshCw, ShieldAlert, ShieldCheck, ShieldOff, TerminalSquare, XCircle } from 'lucide-react';
import { api, ApiError } from '../services/api';
import type { Anomaly, BoundaryProbeResult, SecurityOverview } from '../types';
import EventDetailDrawer from '../components/EventDetailDrawer';
import { ConfidenceBadge, Dot, EmptyState, ErrorBanner, Notice, PageHeader, Panel, SeverityBadge, Spinner, StatCard, StatusBadge, cx, formatDate, formatFullDate, shortHash } from '../components/ui';

const ANOMALY_STATUSES = ['open', 'investigating', 'resolved', 'false_positive'];

export default function Security() {
  const [data, setData] = useState<SecurityOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [probePath, setProbePath] = useState('');
  const [probeTool, setProbeTool] = useState<'get_file_history' | 'compare_file_versions'>('get_file_history');
  const [probeBusy, setProbeBusy] = useState(false);
  const [probeResult, setProbeResult] = useState<BoundaryProbeResult | null>(null);
  const [probeError, setProbeError] = useState<string | null>(null);
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<string | null>(null);

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    try {
      const next = await api.get<SecurityOverview>('/api/security/overview');
      setData(next);
      setProbePath((current) => current || next.suggested_probe_path);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not load security overview.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(true), 7000);
    return () => window.clearInterval(timer);
  }, [load]);

  async function runProbe(event: React.FormEvent) {
    event.preventDefault();
    if (!probePath.trim()) return;
    setProbeBusy(true);
    setProbeError(null);
    try {
      const result = await api.post<BoundaryProbeResult>('/api/security/boundary-probe', { path: probePath.trim(), tool: probeTool });
      setProbeResult(result);
      await load(true);
    } catch (err) {
      setProbeError(err instanceof ApiError ? err.message : 'Boundary probe failed.');
    } finally {
      setProbeBusy(false);
    }
  }

  async function updateStatus(anomaly: Anomaly, status: string) {
    setUpdatingId(anomaly.id);
    try {
      await api.patch<Anomaly>(`/api/security/anomalies/${encodeURIComponent(anomaly.id)}`, { status });
      await load(true);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not update anomaly status.');
    } finally {
      setUpdatingId(null);
    }
  }

  if (loading && !data) {
    return (
      <div className="panel">
        <Spinner label="Loading security policy and findings…" />
      </div>
    );
  }
  if (!data) {
    return (
      <>
        <PageHeader eyebrow="Detection and boundaries" title="Security Centre" />
        <ErrorBanner message={error || 'Security overview unavailable.'} onRetry={() => void load()} />
      </>
    );
  }

  const openshell = data.policy.openshell;
  const chain = data.security_chain;

  return (
    <>
      <PageHeader
        eyebrow="Detection and boundaries"
        title="Security Centre"
        description="Explainable anomaly rules, the hash-chained tool-decision ledger and the actual execution boundaries. A rule match is a finding to review, not a confirmed incident."
        actions={<button className="btn-ghost" onClick={() => void load()}><RefreshCw className="h-4 w-4" /> Refresh</button>}
      />

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}

      <div className="mb-6 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <StatCard label="Open anomalies" value={data.summary.open} sub={`${data.summary.anomalies_total} total rule findings`} icon={<ShieldAlert className="h-5 w-5" />} tone={data.summary.open > 0 ? 'amber' : 'emerald'} />
        <StatCard label="Security ledger" value={chain.valid ? 'Verified' : 'Broken'} sub={`${chain.records} hash-chained records`} icon={<Fingerprint className="h-5 w-5" />} tone={chain.valid ? 'emerald' : 'rose'} />
        <StatCard label="Active boundary" value="Tool guard" sub="Application-level read-only checks" icon={<LockKeyhole className="h-5 w-5" />} tone="cyan" />
        <StatCard label="OpenShell enforcement" value={openshell.enforcement_active ? 'Active' : 'Not claimed'} sub={openshell.available ? 'CLI detected; sandbox not started here' : 'CLI not installed on this host'} icon={<TerminalSquare className="h-5 w-5" />} tone={openshell.enforcement_active ? 'emerald' : 'amber'} />
      </div>

      <div className="mb-5 grid gap-5 xl:grid-cols-2">
        <Panel title="Execution boundary and policy" subtitle="What the investigation agent can and cannot call.">
          <div className="space-y-4">
            <div className={cx('rounded-lg border p-4', chain.valid ? 'border-emerald-500/25 bg-emerald-500/[0.05]' : 'border-rose-500/35 bg-rose-500/[0.08]')}>
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                {chain.valid ? <CheckCircle2 className="h-4 w-4 text-emerald-400" /> : <XCircle className="h-4 w-4 text-rose-400" />}
                Security ledger chain {chain.valid ? 'is intact' : `is broken at record ${chain.broken_at}`}
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-400">Each allowed or denied tool decision includes the previous record hash. Editing an older record invalidates the chain from that point. Head: <span className="font-mono text-slate-300">{shortHash(chain.head_hash, 20)}</span></p>
            </div>

            <div className="rounded-lg border border-cyan-500/20 bg-cyan-500/[0.04] p-4">
              <div className="flex items-center gap-2 text-sm font-semibold text-cyan-100"><ShieldCheck className="h-4 w-4" /> {data.policy.enforcement.label}</div>
              <p className="mt-2 text-xs leading-relaxed text-slate-300">{data.policy.enforcement.description}</p>
              <p className="mt-2 rounded-md border border-amber-500/20 bg-amber-500/[0.06] px-3 py-2 text-[11px] leading-relaxed text-amber-100"><strong>Limit:</strong> {data.policy.enforcement.limits}</p>
              <div className="mt-3">
                <p className="label">Authorized evidence roots</p>
                <div className="space-y-1">
                  {data.policy.evidence_roots.map((root) => (
                    <p key={root} className="break-all font-mono text-[11px] text-slate-300">{root}</p>
                  ))}
                </div>
              </div>
              <div className="mt-3">
                <p className="label">Protected credential and database names</p>
                <div className="flex flex-wrap gap-1.5">
                  {data.policy.protected_basename_patterns.map((pattern) => (
                    <span key={pattern} className="rounded border border-edge bg-ink-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">{pattern}</span>
                  ))}
                </div>
              </div>
            </div>

            <div>
              <p className="label">Read-only agent tools ({data.policy.agent_tools.length})</p>
              <div className="flex flex-wrap gap-1.5">
                {data.policy.agent_tools.map((tool) => (
                  <span key={tool} className="rounded-md border border-emerald-500/20 bg-emerald-500/[0.05] px-2 py-1 font-mono text-[10.5px] text-emerald-200">{tool}</span>
                ))}
              </div>
              <p className="mt-2 text-[11px] text-slate-500">Write, delete, shell, service restart and network tools exposed to the agent: <span className="font-semibold text-slate-300">{data.policy.write_delete_remediation_tools.length === 0 ? 'none' : data.policy.write_delete_remediation_tools.join(', ')}</span>.</p>
            </div>

            <div className="rounded-lg border border-edge bg-ink-900/60 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="flex items-center gap-2 text-sm font-semibold text-slate-100"><TerminalSquare className="h-4 w-4 text-cyan-300" /> NVIDIA OpenShell</p>
                <span className="flex items-center gap-1.5 text-[11px] text-slate-400"><Dot tone={openshell.available ? 'cyan' : 'amber'} /> {openshell.available ? 'CLI detected' : 'not installed'}</span>
              </div>
              <p className="mt-2 text-xs leading-relaxed text-slate-400">{openshell.explanation}</p>
              <dl className="mt-3 grid gap-x-4 gap-y-2 text-[11px] sm:grid-cols-2">
                <div><dt className="text-slate-500">Version</dt><dd className="font-mono text-slate-300">{openshell.version || '—'}</dd></div>
                <div><dt className="text-slate-500">Policy file present</dt><dd className="text-slate-300">{openshell.policy_present ? 'Yes' : 'No'}</dd></div>
                <div><dt className="text-slate-500">Policy lint</dt><dd className="text-slate-300">{openshell.policy_lint || 'not run'}</dd></div>
                <div><dt className="text-slate-500">Enforcement mode</dt><dd className="font-mono text-slate-300">{openshell.enforcement_mode || '—'}</dd></div>
              </dl>
              {openshell.policy_lint_output && <pre className="mt-2 max-h-24 overflow-auto rounded border border-edge bg-ink-950 p-2 font-mono text-[10px] text-slate-400">{openshell.policy_lint_output}</pre>}
            </div>
          </div>
        </Panel>

        <Panel title="Boundary probe" subtitle="Test the real TraceOS evidence-tool guard with any path.">
          <Notice tone="warn">
            This probe is <strong>not an OpenShell sandbox test</strong>. It calls the same TraceOS tool authorization function used by the MCP server and API. Use a path outside authorized roots to see a real denial, and a path inside the evidence scope to see an allowed read.
          </Notice>
          <form onSubmit={runProbe} className="mt-4 space-y-3">
            <label>
              <span className="label">Path to request</span>
              <input className="input font-mono text-xs" value={probePath} onChange={(event) => setProbePath(event.target.value)} placeholder={data.suggested_probe_path} spellCheck={false} />
            </label>
            <label>
              <span className="label">Evidence tool</span>
              <select className="input" value={probeTool} onChange={(event) => setProbeTool(event.target.value as 'get_file_history' | 'compare_file_versions')}>
                <option value="get_file_history">get_file_history — read stored history for the path</option>
                <option value="compare_file_versions">compare_file_versions — compare snapshots for the path</option>
              </select>
            </label>
            <div className="flex flex-wrap gap-2">
              <button type="submit" className="btn-primary" disabled={probeBusy || !probePath.trim()}>
                {probeBusy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />} {probeBusy ? 'Running probe…' : 'Run boundary probe'}
              </button>
              <button type="button" className="btn-ghost" onClick={() => setProbePath(data.suggested_probe_path)}>Use protected host path</button>
              <button type="button" className="btn-ghost" onClick={() => setProbePath(data.policy.evidence_roots[0] || '')}>Use authorized evidence root</button>
            </div>
          </form>
          {probeError && <div className="mt-4"><ErrorBanner message={probeError} /></div>}
          {probeResult && (
            <div className={cx('mt-4 rounded-lg border p-4', probeResult.decision === 'denied' ? 'border-rose-500/35 bg-rose-500/[0.06]' : 'border-emerald-500/30 bg-emerald-500/[0.05]')}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                  {probeResult.decision === 'denied' ? <ShieldOff className="h-4 w-4 text-rose-400" /> : <ShieldCheck className="h-4 w-4 text-emerald-400" />}
                  {probeResult.decision === 'denied' ? 'Request denied by TraceOS tool guard' : 'Request allowed inside evidence scope'}
                </p>
                <StatusBadge status={probeResult.decision} />
              </div>
              <p className="mt-2 text-xs leading-relaxed text-slate-300">{probeResult.explanation || probeResult.reason}</p>
              <dl className="mt-3 space-y-2 text-[11px]">
                <div><dt className="text-slate-500">Requested path</dt><dd className="break-all font-mono text-slate-300">{probeResult.requested_path}</dd></div>
                <div><dt className="text-slate-500">Tool</dt><dd className="font-mono text-slate-300">{probeResult.tool}</dd></div>
                <div><dt className="text-slate-500">Enforcement</dt><dd className="text-slate-300">{probeResult.enforcement} · OpenShell enforced: {probeResult.openshell_enforced ? 'yes' : 'no'}</dd></div>
                <div><dt className="text-slate-500">Recorded</dt><dd className="text-slate-300">{probeResult.recorded ? 'Yes, in the hash-chained security ledger' : 'No'}</dd></div>
                {probeResult.record && (
                  <div><dt className="text-slate-500">Decision record hash</dt><dd className="break-all font-mono text-slate-300">{probeResult.record.record_hash}</dd></div>
                )}
                {probeResult.result_summary && (
                  <div><dt className="text-slate-500">Returned summary</dt><dd className="font-mono text-slate-300">{JSON.stringify(probeResult.result_summary)}</dd></div>
                )}
              </dl>
            </div>
          )}
          <p className="mt-3 text-[11px] leading-relaxed text-slate-500">The agent cannot request remediation. No API route restarts services, edits configuration, deletes evidence or executes shell commands.</p>
        </Panel>
      </div>

      <Panel className="mb-5" title={`Detected anomalies (${data.anomalies.length})`} subtitle="Rule-based, explainable findings with links to source evidence and human triage status." bodyClassName="p-0">
        {data.anomalies.length === 0 ? (
          <div className="p-5"><EmptyState title="No anomalies detected" description="Rules flag mapped configuration changes, new executables, permission changes, unexpected service stops and repeated failures or log errors." icon={<ShieldAlert className="h-6 w-6" />} /></div>
        ) : (
          <div className="divide-y divide-edge/50">
            {data.anomalies.map((anomaly) => (
              <article key={anomaly.id} className="px-5 py-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={anomaly.severity} />
                      <StatusBadge status={anomaly.status} />
                      <ConfidenceBadge value={anomaly.confidence} />
                      <span className="font-mono text-[10.5px] text-slate-500">{anomaly.rule_id}</span>
                    </div>
                    <h3 className="mt-2 text-sm font-semibold text-slate-100">{anomaly.title}</h3>
                    <p className="mt-1.5 text-xs leading-relaxed text-slate-400">{anomaly.description}</p>
                    <p className="mt-2 font-mono text-[10.5px] text-slate-500">{anomaly.id} · detected {formatFullDate(anomaly.created_at)}</p>
                    {anomaly.evidence?.evidence && Object.keys(anomaly.evidence.evidence).length > 0 && (
                      <details className="mt-2">
                        <summary className="cursor-pointer text-[11px] font-semibold text-cyan-300">Show supporting evidence</summary>
                        <pre className="mt-2 max-h-64 overflow-auto rounded-lg border border-edge bg-ink-950 p-3.5 font-mono text-[11px] leading-relaxed text-slate-300">{JSON.stringify(anomaly.evidence.evidence, null, 2)}</pre>
                      </details>
                    )}
                  </div>
                  <div className="flex shrink-0 flex-wrap items-center gap-2">
                    {anomaly.event_id && <button className="btn-ghost px-2.5 py-1.5 text-[11px]" onClick={() => setSelectedEvent(anomaly.event_id)}>Open event</button>}
                    <label className="sr-only" htmlFor={`status-${anomaly.id}`}>Anomaly status</label>
                    <select id={`status-${anomaly.id}`} className="input w-auto py-1.5 text-xs" value={anomaly.status} disabled={updatingId === anomaly.id} onChange={(event) => void updateStatus(anomaly, event.target.value)}>
                      {ANOMALY_STATUSES.map((status) => (
                        <option key={status} value={status}>{status.replace('_', ' ')}</option>
                      ))}
                    </select>
                  </div>
                </div>
              </article>
            ))}
          </div>
        )}
      </Panel>

      <div className="grid gap-5 xl:grid-cols-2">
        <Panel title="Tool decision ledger" subtitle="Latest hash-chained security records (allowed and denied tool access, investigations, collection status)." bodyClassName="p-0">
          {data.security_events.length === 0 ? (
            <div className="p-5"><EmptyState title="No security records yet" description="Run a boundary probe or an investigation to generate tool decision records." icon={<KeyRound className="h-6 w-6" />} /></div>
          ) : (
            <div className="max-h-[520px] overflow-auto">
              <table className="w-full min-w-[700px] border-collapse text-left">
                <thead className="sticky top-0 bg-ink-900">
                  <tr className="border-b border-edge/80">
                    <th className="table-head px-5 py-3">Time</th>
                    <th className="table-head px-3 py-3">Decision</th>
                    <th className="table-head px-3 py-3">Event / tool</th>
                    <th className="table-head px-3 py-3">Resource and reason</th>
                    <th className="table-head px-5 py-3">Record hash</th>
                  </tr>
                </thead>
                <tbody>
                  {data.security_events.map((record) => (
                    <tr key={record.id} className="border-b border-edge/40 align-top last:border-0">
                      <td className="whitespace-nowrap px-5 py-3 text-[11px] text-slate-400">{formatDate(record.timestamp, true)}</td>
                      <td className="px-3 py-3"><StatusBadge status={record.decision} /></td>
                      <td className="px-3 py-3">
                        <p className="font-mono text-[11px] text-slate-200">{record.event_type}</p>
                        <p className="mt-0.5 font-mono text-[10px] text-slate-500">{record.tool || record.actor}</p>
                      </td>
                      <td className="max-w-[300px] px-3 py-3">
                        {record.resource && <p className="break-all font-mono text-[10.5px] text-slate-300">{record.resource}</p>}
                        <p className="mt-1 text-[11px] leading-relaxed text-slate-500">{record.reason}</p>
                      </td>
                      <td className="whitespace-nowrap px-5 py-3 font-mono text-[10.5px] text-slate-500" title={record.record_hash}>{shortHash(record.record_hash, 12)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <Panel title="Administrator audit trail" subtitle="Configuration and operational actions recorded by the API." bodyClassName="p-0">
          {data.audit_logs.length === 0 ? (
            <div className="p-5"><EmptyState title="No administrator actions recorded yet." icon={<Activity className="h-6 w-6" />} /></div>
          ) : (
            <div className="max-h-[520px] divide-y divide-edge/50 overflow-auto">
              {data.audit_logs.map((entry) => (
                <div key={entry.id} className="flex items-start gap-3 px-5 py-3">
                  <StatusBadge status={entry.status} />
                  <div className="min-w-0 flex-1">
                    <p className="font-mono text-[11.5px] font-medium text-slate-200">{entry.action}</p>
                    {entry.resource && <p className="mt-0.5 break-all font-mono text-[10.5px] text-slate-500">{entry.resource}</p>}
                    <p className="mt-1 text-[11px] text-slate-500">{entry.actor}{entry.ip_address ? ` · ${entry.ip_address}` : ''} · {formatDate(entry.timestamp, true)}</p>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>

      <EventDetailDrawer eventId={selectedEvent} onClose={() => setSelectedEvent(null)} />
    </>
  );
}
