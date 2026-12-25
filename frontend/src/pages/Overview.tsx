import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Activity, AlertTriangle, ArrowRight, FileClock, FileText, FolderSearch, Radar, RefreshCw, ScrollText, ServerCog, ShieldAlert } from 'lucide-react';
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api, ApiError } from '../services/api';
import type { OverviewData } from '../types';
import EventDetailDrawer from '../components/EventDetailDrawer';
import { ConfidenceBadge, Dot, EmptyState, ErrorBanner, Notice, PageHeader, Panel, SeverityBadge, Spinner, StatCard, StatusBadge, baseName, cx, formatDate, formatNumber, timeAgo } from '../components/ui';

const SEVERITY_COLORS: Record<string, string> = {
  informational: '#64748b',
  low: '#38bdf8',
  medium: '#f59e0b',
  high: '#fb923c',
  critical: '#fb7185',
};

const CHART_TOOLTIP = { backgroundColor: '#0b1627', border: '1px solid #1c3049', borderRadius: '10px', color: '#e2e8f0', fontSize: '12px' };

export default function Overview() {
  const [data, setData] = useState<OverviewData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [collecting, setCollecting] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<string | null>(null);

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    try {
      const next = await api.get<OverviewData>('/api/dashboard/overview');
      setData(next);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not load the overview.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(true), 6000);
    return () => window.clearInterval(timer);
  }, [load]);

  async function collectNow() {
    setCollecting(true);
    try {
      await api.post('/api/system/collect');
      await load(true);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Manual collection failed.');
    } finally {
      setCollecting(false);
    }
  }

  if (loading && !data) {
    return (
      <div className="panel">
        <Spinner label="Loading observation state and evidence counters…" />
      </div>
    );
  }

  if (!data) {
    return (
      <>
        <PageHeader eyebrow="Command overview" title="Investigation command centre" />
        <ErrorBanner message={error || 'Overview data is unavailable.'} onRetry={() => void load()} />
      </>
    );
  }

  const status = data.system;
  const counts = status.counts;
  const last = status.last_collection;
  const engineOk = data.collector_health.status === 'ok';
  const severityData = ['informational', 'low', 'medium', 'high', 'critical'].map((key) => ({ name: key, count: data.severity_counts_24h[key] || 0 }));
  const volumeData = data.hourly_events.map((bucket) => ({
    ...bucket,
    label: new Date(bucket.hour).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
  }));

  return (
    <>
      <PageHeader
        eyebrow="Command overview"
        title="Investigation command centre"
        description="Live state from the observation engine and stored evidence. Counters show only recorded data; no synthetic activity is added."
        actions={
          <>
            <button className="btn-ghost" onClick={() => void load()} disabled={loading}>
              <RefreshCw className={cx('h-3.5 w-3.5', loading && 'animate-spin')} /> Refresh
            </button>
            <button className="btn-primary" onClick={() => void collectNow()} disabled={collecting}>
              <Activity className="h-4 w-4" /> {collecting ? 'Collecting…' : 'Collect now'}
            </button>
          </>
        }
      />

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}

      {!data.openclaw.available && (
        <div className="mb-5">
          <Notice tone="warn">
            <strong>OpenClaw is not detected on this host.</strong> Investigations fall back to the local deterministic evidence engine and say so in the report. {data.openclaw.error}
          </Notice>
        </div>
      )}

      <div className="mb-6 grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
        <StatCard label="Observation engine" value={<StatusBadge status={last?.status || 'not_run'} />} sub={last?.at ? `Last cycle ${timeAgo(last.at)} · ${last.duration_ms ?? 0} ms` : 'No collection cycle yet'} icon={<Activity className="h-5 w-5" />} tone={engineOk ? 'emerald' : 'amber'} />
        <StatCard label="Recorded events" value={formatNumber(counts.events_total)} sub={`${formatNumber(counts.events_last_24h)} in the last 24h`} icon={<ScrollText className="h-5 w-5" />} />
        <StatCard label="Open findings" value={formatNumber(counts.open_anomalies)} sub={`${data.open_anomalies.length} latest shown below`} icon={<ShieldAlert className="h-5 w-5" />} tone={counts.open_anomalies > 0 ? 'amber' : 'emerald'} />
        <StatCard label="Active investigations" value={formatNumber(counts.active_investigations)} sub={`${data.recent_investigations.length} recent investigations`} icon={<Radar className="h-5 w-5" />} tone="cyan" />
        <StatCard label="Monitored files" value={formatNumber(counts.files_present)} sub={counts.files_missing > 0 ? `${counts.files_missing} missing since baseline` : `${status.monitoring.directories.length} approved directories`} icon={<FileClock className="h-5 w-5" />} tone={counts.files_missing > 0 ? 'amber' : 'slate'} />
        <StatCard label="Sealed reports" value={formatNumber(data.reports_total)} sub={`${counts.services_monitored} monitored services`} icon={<FileText className="h-5 w-5" />} tone="slate" />
      </div>

      <div className="grid gap-5 xl:grid-cols-3">
        <div className="space-y-5 xl:col-span-2">
          <div className="grid gap-5 lg:grid-cols-5">
            <Panel className="lg:col-span-3" title="Event volume · last 24 hours" subtitle="Stored event timestamps, grouped by hour in your local timezone.">
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={volumeData} margin={{ top: 8, right: 8, left: -22, bottom: 0 }}>
                    <defs>
                      <linearGradient id="volumeFill" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#22d3ee" stopOpacity={0.35} />
                        <stop offset="100%" stopColor="#22d3ee" stopOpacity={0.02} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid stroke="#1c3049" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="label" tick={{ fill: '#64748b', fontSize: 10 }} tickLine={false} axisLine={false} interval={3} />
                    <YAxis allowDecimals={false} tick={{ fill: '#64748b', fontSize: 10 }} tickLine={false} axisLine={false} />
                    <Tooltip contentStyle={CHART_TOOLTIP} labelStyle={{ color: '#94a3b8' }} />
                    <Area type="monotone" dataKey="total" name="Events" stroke="#22d3ee" strokeWidth={2} fill="url(#volumeFill)" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </Panel>
            <Panel className="lg:col-span-2" title="Severity mix · last 24 hours" subtitle="Anomaly and event severity distribution.">
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={severityData} layout="vertical" margin={{ top: 4, right: 16, left: 10, bottom: 0 }}>
                    <CartesianGrid stroke="#1c3049" strokeDasharray="3 3" horizontal={false} />
                    <XAxis type="number" allowDecimals={false} tick={{ fill: '#64748b', fontSize: 10 }} tickLine={false} axisLine={false} />
                    <YAxis type="category" dataKey="name" width={82} tick={{ fill: '#94a3b8', fontSize: 10 }} tickLine={false} axisLine={false} />
                    <Tooltip contentStyle={CHART_TOOLTIP} cursor={{ fill: 'rgba(34,211,238,0.05)' }} />
                    <Bar dataKey="count" name="Events" radius={[0, 4, 4, 0]} barSize={14}>
                      {severityData.map((entry) => (
                        <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name]} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Panel>
          </div>

          <Panel
            title="Recent changes"
            subtitle="Newest file state transitions captured by the historical state engine."
            actions={
              <Link to="/files" className="inline-flex items-center gap-1 text-xs font-semibold text-cyan-300 hover:text-cyan-200">
                Open File History <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            }
            bodyClassName="p-0"
          >
            {data.recent_changes.length === 0 ? (
              <div className="p-5">
                <EmptyState title="No file changes recorded" description="Create a baseline, then change a file in a monitored directory. The next collection cycle records the hash transition here." icon={<FileClock className="h-6 w-6" />} />
              </div>
            ) : (
              <div className="divide-y divide-edge/60">
                {data.recent_changes.map((change) => (
                  <button key={change.id} onClick={() => change.event_id && setSelectedEvent(change.event_id)} className="flex w-full items-start gap-3 px-5 py-3.5 text-left hover:bg-ink-800/50" disabled={!change.event_id}>
                    <div className="mt-0.5 rounded-md border border-edge bg-ink-800 p-1.5 text-slate-400">
                      <FileClock className="h-3.5 w-3.5" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <p className="truncate text-sm font-medium text-slate-100">{baseName(change.file_path)}</p>
                        <span className="rounded border border-edge px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-400">{change.change_type.replace(/_/g, ' ')}</span>
                        <SeverityBadge severity={change.severity} />
                      </div>
                      <p className="mt-1 truncate font-mono text-[11px] text-slate-500">{change.file_path}</p>
                      <p className="mt-1 line-clamp-2 text-xs leading-relaxed text-slate-400">{change.summary}</p>
                    </div>
                    <span className="shrink-0 text-[11px] text-slate-500" title={formatDate(change.detected_at, true)}>
                      {timeAgo(change.detected_at)}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </Panel>

          <Panel
            title="Recent investigations"
            subtitle="Latest questions sent to the investigation engine."
            actions={
              <Link to="/investigations" className="inline-flex items-center gap-1 text-xs font-semibold text-cyan-300 hover:text-cyan-200">
                Open Investigation Centre <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            }
            bodyClassName="p-0"
          >
            {data.recent_investigations.length === 0 ? (
              <div className="p-5">
                <EmptyState title="No investigations yet" description="Ask why a service changed, which configuration files changed, or what happened before a restart." icon={<Radar className="h-6 w-6" />} />
              </div>
            ) : (
              <div className="divide-y divide-edge/60">
                {data.recent_investigations.map((inv) => (
                  <Link key={inv.id} to={`/investigations?id=${inv.id}`} className="flex items-start gap-3 px-5 py-3.5 hover:bg-ink-800/50">
                    <div className="mt-0.5 rounded-md border border-edge bg-ink-800 p-1.5 text-cyan-300">
                      <Radar className="h-3.5 w-3.5" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <p className="line-clamp-1 text-sm font-medium text-slate-100">{inv.question}</p>
                      <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                        <StatusBadge status={inv.status} />
                        <span className="font-mono">{inv.engine}</span>
                        {inv.confidence && <ConfidenceBadge value={inv.confidence} />}
                        <span>{timeAgo(inv.created_at)}</span>
                      </div>
                    </div>
                  </Link>
                ))}
              </div>
            )}
          </Panel>
        </div>

        <div className="space-y-5">
          <Panel title="Observation coverage" subtitle="Explicit monitoring scope and last resource sample.">
            <div className="space-y-4">
              <div className="rounded-lg border border-edge bg-ink-900/70 p-3.5">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-300">Active baseline</span>
                  {status.monitoring.baseline && <StatusBadge status="present" />}
                </div>
                {status.monitoring.baseline ? (
                  <>
                    <p className="mt-1.5 text-sm text-slate-200">{status.monitoring.baseline.name}</p>
                    <p className="mt-1 text-[11px] text-slate-500">
                      {status.monitoring.baseline.file_count} files · {formatDate(status.monitoring.baseline.created_at)}
                    </p>
                  </>
                ) : (
                  <p className="mt-1.5 text-xs text-slate-500">No active baseline yet. The first collection creates one.</p>
                )}
              </div>

              <div>
                <p className="label">Monitored directories</p>
                <div className="space-y-2">
                  {data.coverage.directories.map((dir) => (
                    <div key={dir.path} className="flex items-start gap-2 text-xs">
                      <FolderSearch className="mt-0.5 h-3.5 w-3.5 shrink-0 text-cyan-400" />
                      <span className="min-w-0 flex-1 break-all font-mono text-[11px] text-slate-300">{dir.path}</span>
                      <span className="shrink-0 text-slate-500">{dir.files_present} files</span>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <p className="label">Services in scope</p>
                <div className="flex flex-wrap gap-1.5">
                  {[...new Set([...data.coverage.services, ...data.coverage.process_services.filter(Boolean)])].map((service) => (
                    <span key={service} className="rounded-md border border-edge bg-ink-800 px-2 py-1 font-mono text-[11px] text-slate-300">
                      {service}
                    </span>
                  ))}
                  {data.coverage.services.length === 0 && data.coverage.process_services.length === 0 && <span className="text-xs text-slate-500">No services configured.</span>}
                </div>
              </div>

              <div>
                <p className="label">Log sources</p>
                {data.coverage.log_sources.length === 0 ? (
                  <p className="text-xs text-slate-500">No log sources configured.</p>
                ) : (
                  <div className="space-y-1.5">
                    {data.coverage.log_sources.map((source) => (
                      <p key={source} className="break-all font-mono text-[11px] text-slate-300">
                        {source}
                      </p>
                    ))}
                  </div>
                )}
              </div>

              <div className="grid grid-cols-3 gap-2 border-t border-edge/70 pt-3">
                {[
                  { label: 'CPU', value: status.resources.cpu_percent },
                  { label: 'Memory', value: status.resources.memory_percent },
                  { label: 'Disk', value: status.resources.disk_percent },
                ].map((metric) => (
                  <div key={metric.label}>
                    <p className="text-[10px] uppercase tracking-wider text-slate-500">{metric.label}</p>
                    <p className="mt-0.5 text-sm font-semibold text-slate-200">{metric.value === null ? '—' : `${metric.value.toFixed(1)}%`}</p>
                    <div className="mt-1.5 h-1 overflow-hidden rounded-full bg-ink-700">
                      <div className="h-full rounded-full bg-cyan-400/80" style={{ width: `${Math.min(100, Math.max(0, metric.value ?? 0))}%` }} />
                    </div>
                  </div>
                ))}
              </div>
              <p className="text-[11px] text-slate-500">Resource sample: {status.resources.captured_at ? timeAgo(status.resources.captured_at) : 'not available'}.</p>
            </div>
          </Panel>

          <Panel
            title="Recent security events"
            subtitle="Rule-based detections and policy records."
            actions={
              <Link to="/security" className="inline-flex items-center gap-1 text-xs font-semibold text-cyan-300 hover:text-cyan-200">
                Security Centre <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            }
          >
            {data.recent_security_events.length === 0 ? (
              <EmptyState title="No security events recorded" description="Anomaly rules and tool-boundary decisions will appear here." icon={<ShieldAlert className="h-6 w-6" />} />
            ) : (
              <div className="space-y-2.5">
                {data.recent_security_events.map((event) => (
                  <button key={event.id} onClick={() => setSelectedEvent(event.id)} className="w-full rounded-lg border border-edge bg-ink-900/60 p-3 text-left hover:border-cyan-500/30">
                    <div className="flex items-start justify-between gap-2">
                      <p className="text-xs font-medium leading-snug text-slate-200">{event.title}</p>
                      <SeverityBadge severity={event.severity} />
                    </div>
                    <p className="mt-1.5 text-[11px] text-slate-500">
                      <span className="font-mono">{event.event_type}</span> · {timeAgo(event.timestamp)}
                    </p>
                  </button>
                ))}
              </div>
            )}
          </Panel>

          <Panel title="Engine boundaries">
            <div className="space-y-3 text-xs">
              <div className="flex items-start gap-2.5">
                <Dot tone={data.openclaw.available ? 'green' : 'amber'} />
                <div>
                  <p className="font-semibold text-slate-200">OpenClaw orchestrator</p>
                  <p className="mt-0.5 leading-relaxed text-slate-400">{data.openclaw.available ? `Detected: ${data.openclaw.version || 'version unknown'}. Used when an investigation requests it.` : 'Not detected. Auto mode uses the local deterministic engine.'}</p>
                </div>
              </div>
              <div className="flex items-start gap-2.5">
                <Dot tone={data.openshell.enforcement_active ? 'green' : 'amber'} />
                <div>
                  <p className="font-semibold text-slate-200">NVIDIA OpenShell</p>
                  <p className="mt-0.5 leading-relaxed text-slate-400">{data.openshell.explanation || 'Status unavailable.'}</p>
                </div>
              </div>
              <Link to="/security" className="inline-flex items-center gap-1 font-semibold text-cyan-300 hover:text-cyan-200">
                Inspect security boundaries <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </div>
          </Panel>
        </div>
      </div>

      <EventDetailDrawer eventId={selectedEvent} onClose={() => setSelectedEvent(null)} />
    </>
  );
}
