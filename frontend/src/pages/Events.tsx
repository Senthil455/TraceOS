import { useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight, FilterX, Search, ScrollText } from 'lucide-react';
import { api, ApiError } from '../services/api';
import type { EventItem, Paginated } from '../types';
import EventDetailDrawer from '../components/EventDetailDrawer';
import { EmptyState, ErrorBanner, PageHeader, Panel, SeverityBadge, Spinner, baseName, cx, formatDate, formatFullDate, shortHash } from '../components/ui';

const CATEGORIES = ['file', 'service', 'process', 'log', 'network', 'security'];
const SEVERITIES = ['informational', 'low', 'medium', 'high', 'critical'];

interface Filters {
  q: string;
  category: string;
  severity: string;
  resource: string;
  investigation_id: string;
  start: string;
  end: string;
}

const EMPTY: Filters = { q: '', category: '', severity: '', resource: '', investigation_id: '', start: '', end: '' };

export default function Events() {
  const [filters, setFilters] = useState<Filters>(() => {
    const params = new URLSearchParams(window.location.search);
    return { ...EMPTY, q: params.get('q') || '', category: params.get('category') || '', severity: params.get('severity') || '', investigation_id: params.get('investigation_id') || '', resource: params.get('resource') || '' };
  });
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState('timestamp');
  const [order, setOrder] = useState('desc');
  const [data, setData] = useState<Paginated<EventItem> | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const timer = window.setTimeout(async () => {
      setLoading(true);
      const params = new URLSearchParams({ page: String(page), page_size: '25', sort, order });
      for (const [key, value] of Object.entries(filters)) {
        if (!value) continue;
        if (key === 'start' || key === 'end') {
          const date = new Date(value);
          if (!Number.isNaN(date.getTime())) params.set(key, date.toISOString());
        } else {
          params.set(key, value.trim());
        }
      }
      try {
        const result = await api.get<Paginated<EventItem>>(`/api/events?${params.toString()}`);
        if (active) {
          setData(result);
          setError(null);
        }
      } catch (err) {
        if (active) setError(err instanceof ApiError ? err.message : 'Could not load events.');
      } finally {
        if (active) setLoading(false);
      }
    }, 220);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [filters, page, sort, order]);

  function update<K extends keyof Filters>(key: K, value: Filters[K]) {
    setFilters((current) => ({ ...current, [key]: value }));
    setPage(1);
  }

  function reset() {
    setFilters(EMPTY);
    setSort('timestamp');
    setOrder('desc');
    setPage(1);
  }

  const activeFilters = Object.values(filters).filter(Boolean).length;
  const total = data?.total ?? 0;
  const pages = data?.pages ?? 1;

  return (
    <>
      <PageHeader
        eyebrow="Evidence explorer"
        title="Event Explorer"
        description="Search the complete stored event record. Every row opens its payload, evidence hash and correlation context."
        actions={
          <div className="rounded-lg border border-edge bg-ink-900/80 px-3.5 py-2 text-xs text-slate-400">
            <span className="font-semibold text-slate-200">{total.toLocaleString()}</span> matching events
          </div>
        }
      />

      <Panel className="mb-5" bodyClassName="p-4">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-12">
          <div className="relative xl:col-span-4">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
            <input className="input pl-9" placeholder="Search title, description, resource, event type…" value={filters.q} onChange={(event) => update('q', event.target.value)} aria-label="Search events" />
          </div>
          <select className="input xl:col-span-2" value={filters.category} onChange={(event) => update('category', event.target.value)} aria-label="Category filter">
            <option value="">All categories</option>
            {CATEGORIES.map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>
          <select className="input xl:col-span-2" value={filters.severity} onChange={(event) => update('severity', event.target.value)} aria-label="Severity filter">
            <option value="">All severities</option>
            {SEVERITIES.map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>
          <input className="input xl:col-span-2" placeholder="Resource contains…" value={filters.resource} onChange={(event) => update('resource', event.target.value)} aria-label="Resource filter" />
          <input className="input xl:col-span-2" placeholder="Investigation ID" value={filters.investigation_id} onChange={(event) => update('investigation_id', event.target.value)} aria-label="Investigation ID filter" />
          <label className="xl:col-span-2">
            <span className="label">From</span>
            <input type="datetime-local" className="input" value={filters.start} onChange={(event) => update('start', event.target.value)} />
          </label>
          <label className="xl:col-span-2">
            <span className="label">To</span>
            <input type="datetime-local" className="input" value={filters.end} onChange={(event) => update('end', event.target.value)} />
          </label>
          <div className="flex items-end gap-2 xl:col-span-3">
            <select className="input flex-1" value={`${sort}:${order}`} onChange={(event) => { const [nextSort, nextOrder] = event.target.value.split(':'); setSort(nextSort); setOrder(nextOrder); setPage(1); }} aria-label="Sort order">
              <option value="timestamp:desc">Newest first</option>
              <option value="timestamp:asc">Oldest first</option>
              <option value="severity:desc">Highest severity</option>
              <option value="category:asc">Category A–Z</option>
            </select>
            <button className="btn-ghost shrink-0" onClick={reset} disabled={activeFilters === 0} title="Clear all filters">
              <FilterX className="h-4 w-4" /> Clear
            </button>
          </div>
        </div>
      </Panel>

      {error && <ErrorBanner message={error} />}

      <Panel bodyClassName="p-0">
        {loading && !data ? (
          <Spinner label="Querying stored events…" />
        ) : !data || data.items.length === 0 ? (
          <div className="p-5">
            <EmptyState title="No events match these filters" description="Widen the time range, clear filters, or run a collection cycle after changing a monitored resource." icon={<ScrollText className="h-6 w-6" />} />
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[980px] border-collapse text-left">
                <thead>
                  <tr className="border-b border-edge/80 bg-ink-900/70">
                    <th className="table-head px-5 py-3">Observed time</th>
                    <th className="table-head px-3 py-3">Severity</th>
                    <th className="table-head px-3 py-3">Category</th>
                    <th className="table-head px-3 py-3">Event</th>
                    <th className="table-head px-3 py-3">Resource</th>
                    <th className="table-head px-3 py-3">Source</th>
                    <th className="table-head px-5 py-3">Evidence hash</th>
                  </tr>
                </thead>
                <tbody className={cx(loading && 'opacity-60')}>
                  {data.items.map((event) => (
                    <tr key={event.id} onClick={() => setSelected(event.id)} className="cursor-pointer border-b border-edge/50 last:border-0 hover:bg-ink-800/50" tabIndex={0} onKeyDown={(keyEvent) => keyEvent.key === 'Enter' && setSelected(event.id)}>
                      <td className="whitespace-nowrap px-5 py-3.5 align-top text-xs text-slate-400" title={formatFullDate(event.timestamp)}>
                        {formatDate(event.timestamp, true)}
                      </td>
                      <td className="px-3 py-3.5 align-top">
                        <SeverityBadge severity={event.severity} />
                      </td>
                      <td className="px-3 py-3.5 align-top">
                        <span className="rounded-md border border-edge bg-ink-800 px-2 py-0.5 font-mono text-[10px] uppercase text-slate-300">{event.category}</span>
                      </td>
                      <td className="max-w-[330px] px-3 py-3.5 align-top">
                        <p className="text-[13px] font-medium text-slate-100">{event.title}</p>
                        <p className="mt-0.5 font-mono text-[10.5px] text-slate-500">{event.event_type}</p>
                      </td>
                      <td className="max-w-[250px] px-3 py-3.5 align-top">
                        <p className="truncate font-mono text-[11px] text-slate-300" title={event.resource}>
                          {baseName(event.resource)}
                        </p>
                        <p className="mt-0.5 truncate font-mono text-[10px] text-slate-500" title={event.resource}>
                          {event.resource}
                        </p>
                      </td>
                      <td className="whitespace-nowrap px-3 py-3.5 align-top font-mono text-[11px] text-slate-400">{event.source}</td>
                      <td className="whitespace-nowrap px-5 py-3.5 align-top font-mono text-[11px] text-slate-500" title={event.evidence_hash}>
                        {shortHash(event.evidence_hash, 14)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-edge/70 px-5 py-3.5">
              <p className="text-xs text-slate-500">
                Showing <span className="text-slate-300">{(page - 1) * 25 + 1}</span>–<span className="text-slate-300">{Math.min(page * 25, total)}</span> of <span className="text-slate-300">{total.toLocaleString()}</span>
              </p>
              <div className="flex items-center gap-2">
                <button className="btn-ghost px-2.5 py-1.5" disabled={page <= 1} onClick={() => setPage((value) => Math.max(1, value - 1))} aria-label="Previous page">
                  <ChevronLeft className="h-4 w-4" />
                </button>
                <span className="min-w-[84px] text-center text-xs text-slate-400">
                  Page {page} / {pages}
                </span>
                <button className="btn-ghost px-2.5 py-1.5" disabled={page >= pages} onClick={() => setPage((value) => Math.min(pages, value + 1))} aria-label="Next page">
                  <ChevronRight className="h-4 w-4" />
                </button>
              </div>
            </div>
          </>
        )}
      </Panel>

      <EventDetailDrawer eventId={selected} onClose={() => setSelected(null)} />
    </>
  );
}
