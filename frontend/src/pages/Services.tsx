import { useCallback, useEffect, useState } from 'react';
import { Activity, History, RefreshCw, ServerCog } from 'lucide-react';
import { api, ApiError } from '../services/api';
import type { EventItem, ServiceHistory, ServiceItem } from '../types';
import EventDetailDrawer from '../components/EventDetailDrawer';
import { Dot, EmptyState, ErrorBanner, Notice, PageHeader, Panel, SeverityBadge, StatusBadge, cx, formatDate, formatFullDate, shortHash } from '../components/ui';

interface ServiceListResponse {
  items: ServiceItem[];
  total: number;
  configured_services: string[];
  process_service_watch: { name: string; description?: string; synthetic_lab?: boolean }[];
  notice: string;
}

export default function Services() {
  const [list, setList] = useState<ServiceListResponse | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [history, setHistory] = useState<ServiceHistory | null>(null);
  const [loading, setLoading] = useState(true);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [collecting, setCollecting] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<string | null>(null);

  const loadList = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    try {
      const result = await api.get<ServiceListResponse>('/api/services');
      setList(result);
      setError(null);
      setSelected((current) => current || result.items[0]?.service_name || null);
      return result;
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not load services.');
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  const loadHistory = useCallback(async (name: string, quiet = false) => {
    if (!quiet) setHistoryLoading(true);
    try {
      const result = await api.get<ServiceHistory>(`/api/services/${encodeURIComponent(name)}/history?limit=100`);
      setHistory(result);
    } catch (err) {
      if (!quiet) setError(err instanceof ApiError ? err.message : 'Could not load service history.');
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadList();
    const timer = window.setInterval(() => void loadList(true), 6000);
    return () => window.clearInterval(timer);
  }, [loadList]);

  useEffect(() => {
    if (!selected) {
      setHistory(null);
      return;
    }
    void loadHistory(selected);
    const timer = window.setInterval(() => void loadHistory(selected, true), 6000);
    return () => window.clearInterval(timer);
  }, [selected, loadHistory]);

  async function collectNow() {
    setCollecting(true);
    try {
      await api.post('/api/system/collect');
      await loadList(true);
      if (selected) await loadHistory(selected);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Manual collection failed.');
    } finally {
      setCollecting(false);
    }
  }

  const selectedItem = list?.items.find((item) => item.service_name === selected) || null;

  return (
    <>
      <PageHeader
        eyebrow="Service intelligence"
        title="Service Intelligence"
        description="Current service status, status transitions, restart evidence and associated log or configuration sources. Lab process watches are explicitly labelled."
        actions={
          <>
            <button className="btn-ghost" onClick={() => { void loadList(true); if (selected) void loadHistory(selected); }}><RefreshCw className="h-4 w-4" /> Refresh</button>
            <button className="btn-primary" onClick={() => void collectNow()} disabled={collecting}><Activity className="h-4 w-4" /> {collecting ? 'Collecting…' : 'Collect now'}</button>
          </>
        }
      />

      {error && <ErrorBanner message={error} onRetry={() => void loadList()} />}

      {list && list.process_service_watch.some((item) => item.synthetic_lab) && (
        <div className="mb-5">
          <Notice tone="warn">
            This instance includes a <strong>synthetic lab service watch</strong>. TraceOS observes the real state of a local demo process (see the label on the service), not a real Apache installation. Do not present lab findings as production incidents.
          </Notice>
        </div>
      )}

      {loading && !list ? (
        <Panel><EmptyState title="Loading service intelligence…" /></Panel>
      ) : !list || list.items.length === 0 ? (
        <Panel>
          <EmptyState title="No monitored services observed" description="Add service names in Settings → Monitored services, or configure a process service watch for the isolated lab. On Linux, systemd units are enumerated with systemctl; on Windows, the Service Control Manager is queried through psutil." icon={<ServerCog className="h-7 w-7" />} />
        </Panel>
      ) : (
        <div className="grid gap-5 xl:grid-cols-[380px_minmax(0,1fr)]">
          <Panel title={`Services in scope (${list.items.length})`} subtitle="Configured services and process watches found on this host." bodyClassName="p-0">
            <div className="divide-y divide-edge/50">
              {list.items.map((service) => (
                <button key={service.service_name} onClick={() => setSelected(service.service_name)} className={cx('w-full px-4 py-4 text-left hover:bg-ink-800/50', selected === service.service_name && 'bg-cyan-500/[0.07]')}>
                  <div className="flex items-start justify-between gap-2">
                    <p className="font-mono text-[13px] font-semibold text-slate-100">{service.service_name}</p>
                    <StatusBadge status={service.status} />
                  </div>
                  <p className="mt-1.5 text-[11px] text-slate-400">{service.source.replace(/-/g, ' ')}{service.pid ? ` · PID ${service.pid}` : ''}</p>
                  <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                    {service.details?.lab_process_watch && <span className="rounded border border-amber-500/25 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-300">lab process watch</span>}
                    <span>{service.events_24h} events in 24h</span>
                    <span>{service.observation_count} observations</span>
                  </div>
                </button>
              ))}
            </div>
            <div className="border-t border-edge/70 px-4 py-3 text-[11px] leading-relaxed text-slate-500">{list.notice}</div>
          </Panel>

          <div className="min-w-0 space-y-5">
            {!selected || historyLoading && !history ? (
              <Panel><EmptyState title="Select a service" description="Its status history and related events will appear here." icon={<ServerCog className="h-6 w-6" />} /></Panel>
            ) : history ? (
              <>
                <Panel
                  title={history.service_name}
                  subtitle={`Observed by ${history.current?.source.replace(/-/g, ' ') || 'collector'}${history.current?.pid ? ` · PID ${history.current.pid}` : ''}`}
                  actions={<StatusBadge status={history.current?.status || 'unknown'} />}
                >
                  <div className="grid gap-3 sm:grid-cols-3">
                    <div className="rounded-lg border border-edge bg-ink-900/60 p-3.5">
                      <p className="label">Current status</p>
                      <p className="mt-1 flex items-center gap-2 text-sm font-semibold text-slate-100"><Dot tone={history.current?.status === 'running' ? 'green' : 'amber'} /> {history.current?.status || 'not observed'}</p>
                      <p className="mt-1 text-[11px] text-slate-500">Updated {formatDate(history.current?.updated_at)}</p>
                    </div>
                    <div className="rounded-lg border border-edge bg-ink-900/60 p-3.5">
                      <p className="label">Stored observations</p>
                      <p className="mt-1 text-xl font-semibold text-white">{history.observations.length}</p>
                      <p className="mt-1 text-[11px] text-slate-500">Latest first</p>
                    </div>
                    <div className="rounded-lg border border-edge bg-ink-900/60 p-3.5">
                      <p className="label">Lifecycle events</p>
                      <p className="mt-1 text-xl font-semibold text-white">{history.events.length}</p>
                      <p className="mt-1 text-[11px] text-slate-500">In the stored window</p>
                    </div>
                  </div>
                  {history.current?.details && Object.keys(history.current.details).length > 0 && (
                    <div className="mt-4">
                      <p className="label">Observation details</p>
                      <pre className="max-h-56 overflow-auto rounded-lg border border-edge bg-ink-950 p-3.5 font-mono text-[11px] leading-relaxed text-slate-300">{JSON.stringify(history.current.details, null, 2)}</pre>
                    </div>
                  )}
                  {history.mapped_paths.length > 0 && (
                    <div className="mt-4">
                      <p className="label">Mapped evidence locations</p>
                      <div className="space-y-1.5">
                        {history.mapped_paths.map((path) => (
                          <p key={path} className="break-all font-mono text-[11px] text-slate-300">{path}</p>
                        ))}
                      </div>
                      <p className="mt-2 text-[11px] text-slate-500">These mappings let TraceOS correlate file changes and logs with this service. They do not prove that the service reads these paths.</p>
                    </div>
                  )}
                </Panel>

                <Panel title={`Status history (${history.observations.length})`} subtitle="Stored observations from the collector." bodyClassName="p-0">
                  {history.observations.length === 0 ? (
                    <div className="p-5"><EmptyState title="No status observations stored" /></div>
                  ) : (
                    <div className="max-h-[320px] overflow-auto">
                      <table className="w-full min-w-[620px] border-collapse text-left">
                        <thead className="sticky top-0 bg-ink-900">
                          <tr className="border-b border-edge/80">
                            <th className="table-head px-5 py-3">Observed at</th>
                            <th className="table-head px-3 py-3">Status</th>
                            <th className="table-head px-3 py-3">PID</th>
                            <th className="table-head px-5 py-3">Source</th>
                          </tr>
                        </thead>
                        <tbody>
                          {history.observations.map((observation, index) => (
                            <tr key={`${observation.captured_at}-${index}`} className="border-b border-edge/40 last:border-0">
                              <td className="whitespace-nowrap px-5 py-3 text-xs text-slate-300">{formatFullDate(observation.captured_at)}</td>
                              <td className="px-3 py-3"><StatusBadge status={observation.status} /></td>
                              <td className="px-3 py-3 font-mono text-xs text-slate-400">{observation.pid ?? '—'}</td>
                              <td className="px-5 py-3 font-mono text-[11px] text-slate-400">{observation.source}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </Panel>

                <Panel title={`Lifecycle and failure events (${history.events.length})`} subtitle="Click an event to open its payload, evidence hash and correlations." bodyClassName="p-0">
                  {history.events.length === 0 ? (
                    <div className="p-5"><EmptyState title="No lifecycle events recorded" description="Start, stop, restart and failure transitions appear here once observed." icon={<History className="h-6 w-6" />} /></div>
                  ) : (
                    <div className="divide-y divide-edge/50">
                      {history.events.map((event: EventItem) => (
                        <button key={event.id} onClick={() => setSelectedEvent(event.id)} className="flex w-full items-start gap-3 px-5 py-3.5 text-left hover:bg-ink-800/50">
                          <SeverityBadge severity={event.severity} />
                          <div className="min-w-0 flex-1">
                            <p className="text-[13px] font-medium text-slate-100">{event.title}</p>
                            <p className="mt-1 text-xs leading-relaxed text-slate-400">{event.description}</p>
                            <p className="mt-1.5 font-mono text-[10px] text-slate-500">{event.event_type} · {shortHash(event.evidence_hash, 14)}</p>
                          </div>
                          <span className="shrink-0 text-[11px] text-slate-500" title={formatFullDate(event.timestamp)}>{formatDate(event.timestamp, true)}</span>
                        </button>
                      ))}
                    </div>
                  )}
                </Panel>
              </>
            ) : (
              <Panel><EmptyState title="Service history unavailable" description="Select another service or refresh." /></Panel>
            )}
          </div>
        </div>
      )}

      <EventDetailDrawer eventId={selectedEvent} onClose={() => setSelectedEvent(null)} />
    </>
  );
}
