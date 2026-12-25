import { useCallback, useEffect, useState } from 'react';
import { BookmarkPlus, ChevronLeft, ChevronRight, FileClock, FileDiff, GitCompareArrows, History, Search } from 'lucide-react';
import { api, ApiError } from '../services/api';
import type { BaselineInfo, FileComparison, FileHistory, FileItem, Paginated } from '../types';
import EventDetailDrawer from '../components/EventDetailDrawer';
import { EmptyState, ErrorBanner, Notice, PageHeader, Panel, StatusBadge, cx, formatBytes, formatDate, formatFullDate, shortHash } from '../components/ui';

function DiffView({ diff }: { diff: string | null }) {
  if (!diff) return <p className="text-xs text-slate-500">No diff excerpt is available for this pair. This is expected for binary files, oversized files, metadata-only changes, or when excerpts are disabled.</p>;
  return (
    <pre className="max-h-[420px] overflow-auto rounded-lg border border-edge bg-ink-950 p-4 font-mono text-[12px] leading-relaxed">
      {diff.split('\n').map((line, index) => (
        <div key={index} className={cx('whitespace-pre-wrap break-words px-1', line.startsWith('+') && !line.startsWith('+++') ? 'bg-emerald-500/10 text-emerald-300' : line.startsWith('-') && !line.startsWith('---') ? 'bg-rose-500/10 text-rose-300' : line.startsWith('@@') ? 'text-cyan-300' : 'text-slate-400')}>
          {line || ' '}
        </div>
      ))}
    </pre>
  );
}

export default function Files() {
  const [data, setData] = useState<Paginated<FileItem> | null>(null);
  const [q, setQ] = useState('');
  const [status, setStatus] = useState('');
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [history, setHistory] = useState<FileHistory | null>(null);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [comparison, setComparison] = useState<FileComparison | null>(null);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [fromId, setFromId] = useState<number | null>(null);
  const [toId, setToId] = useState<number | null>(null);
  const [baselines, setBaselines] = useState<BaselineInfo[]>([]);
  const [showBaselineForm, setShowBaselineForm] = useState(false);
  const [baselineName, setBaselineName] = useState('');
  const [baselineNote, setBaselineNote] = useState('');
  const [baselineBusy, setBaselineBusy] = useState(false);
  const [baselineNoteMessage, setBaselineNoteMessage] = useState<string | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<string | null>(null);

  const loadList = useCallback(async () => {
    setLoading(true);
    const params = new URLSearchParams({ page: String(page), page_size: '25' });
    if (q.trim()) params.set('q', q.trim());
    if (status) params.set('status', status);
    try {
      const result = await api.get<Paginated<FileItem>>(`/api/files?${params.toString()}`);
      setData(result);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not load monitored files.');
    } finally {
      setLoading(false);
    }
  }, [q, status, page]);

  const loadBaselines = useCallback(async () => {
    try {
      const result = await api.get<Paginated<BaselineInfo>>('/api/system/baselines');
      setBaselines(result.items);
    } catch {
      // The file list remains usable if baselines cannot be loaded.
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => void loadList(), 220);
    return () => window.clearTimeout(timer);
  }, [loadList]);

  useEffect(() => {
    void loadBaselines();
  }, [loadBaselines]);

  const runCompare = useCallback(async (path: string, from: number | null, to: number | null) => {
    setCompareError(null);
    try {
      const params = new URLSearchParams({ path });
      if (from !== null) params.set('from_snapshot_id', String(from));
      if (to !== null) params.set('to_snapshot_id', String(to));
      const result = await api.get<FileComparison>(`/api/files/compare?${params.toString()}`);
      setComparison(result);
    } catch (err) {
      setComparison(null);
      setCompareError(err instanceof ApiError ? err.message : 'Could not compare snapshots.');
    }
  }, []);

  const selectFile = useCallback(
    async (path: string) => {
      setSelectedPath(path);
      setHistory(null);
      setHistoryLoading(true);
      setComparison(null);
      setCompareError(null);
      setFromId(null);
      setToId(null);
      try {
        const result = await api.get<FileHistory>(`/api/files/history?${new URLSearchParams({ path, limit: '100' }).toString()}`);
        setHistory(result);
        if (result.snapshots.length >= 2) {
          const to = result.snapshots[0];
          const from = result.snapshots[1];
          setFromId(from.id);
          setToId(to.id);
          await runCompare(path, from.id, to.id);
        }
      } catch (err) {
        setError(err instanceof ApiError ? err.message : 'Could not load file history.');
      } finally {
        setHistoryLoading(false);
      }
    },
    [runCompare],
  );

  async function createBaseline(event: React.FormEvent) {
    event.preventDefault();
    if (!baselineName.trim()) return;
    setBaselineBusy(true);
    setBaselineNoteMessage(null);
    try {
      const created = await api.post<BaselineInfo>('/api/system/baselines', { name: baselineName.trim(), note: baselineNote.trim() });
      setBaselineNoteMessage(`Baseline “${created.name}” captured ${created.file_count} files. Earlier baselines and snapshots were kept.`);
      setBaselineName('');
      setBaselineNote('');
      setShowBaselineForm(false);
      await Promise.all([loadBaselines(), loadList()]);
      if (selectedPath) await selectFile(selectedPath);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not create baseline.');
    } finally {
      setBaselineBusy(false);
    }
  }

  const baselineBySnapshot = new Map<number, string[]>();
  history?.baselines.forEach((baseline) => {
    const names = baselineBySnapshot.get(baseline.snapshot_id) || [];
    names.push(baseline.name);
    baselineBySnapshot.set(baseline.snapshot_id, names);
  });

  return (
    <>
      <PageHeader
        eyebrow="Historical state engine"
        title="File History"
        description="Stored snapshots keep SHA-256 hashes, metadata and redacted excerpts of changed files. Compare any two snapshots to inspect the transition."
        actions={
          <>
            <button className="btn-ghost" onClick={() => setShowBaselineForm((value) => !value)}>
              <BookmarkPlus className="h-4 w-4" /> New baseline
            </button>
            <button className="btn-primary" onClick={() => void api.post('/api/system/collect').then(() => loadList()).catch((err) => setError(err.message))}>
              <FileClock className="h-4 w-4" /> Collect now
            </button>
          </>
        }
      />

      {error && <ErrorBanner message={error} />}
      {baselineNoteMessage && (
        <div className="mb-5">
          <Notice tone="success">{baselineNoteMessage}</Notice>
        </div>
      )}

      {showBaselineForm && (
        <Panel className="mb-5" title="Create a controlled baseline" subtitle="A new baseline captures current state as a new version. Existing baselines, entries and snapshots are never overwritten.">
          <form onSubmit={createBaseline} className="grid gap-3 md:grid-cols-[1fr_1.5fr_auto] md:items-end">
            <label>
              <span className="label">Baseline name</span>
              <input className="input" value={baselineName} onChange={(event) => setBaselineName(event.target.value)} placeholder="Before Apache maintenance" maxLength={200} required />
            </label>
            <label>
              <span className="label">Note (optional)</span>
              <input className="input" value={baselineNote} onChange={(event) => setBaselineNote(event.target.value)} placeholder="Why this state is a trusted reference" maxLength={2000} />
            </label>
            <button type="submit" className="btn-primary" disabled={baselineBusy || !baselineName.trim()}>
              {baselineBusy ? 'Capturing…' : 'Capture baseline'}
            </button>
          </form>
          <p className="mt-3 text-[11px] text-slate-500">
            {baselines.length > 0 ? `Latest baseline: ${baselines[0].name} · ${baselines[0].file_count} files · ${formatDate(baselines[0].created_at)}. Total stored baselines: ${baselines.length}.` : 'No baseline exists yet.'}
          </p>
        </Panel>
      )}

      <div className="grid gap-5 xl:grid-cols-[430px_minmax(0,1fr)]">
        <Panel title="Monitored files" subtitle="Current state from the latest snapshot." bodyClassName="p-0">
          <div className="space-y-3 border-b border-edge/70 p-4">
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
              <input className="input pl-9" placeholder="Filter by path…" value={q} onChange={(event) => { setQ(event.target.value); setPage(1); }} aria-label="Filter files by path" />
            </div>
            <div className="flex gap-2">
              {['', 'present', 'missing'].map((item) => (
                <button key={item || 'all'} onClick={() => { setStatus(item); setPage(1); }} className={cx('rounded-md border px-2.5 py-1 text-[11px] font-semibold capitalize', status === item ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200' : 'border-edge bg-ink-800/60 text-slate-400 hover:text-slate-200')}>
                  {item || 'All'} {data && item === '' ? `(${data.total})` : ''}
                </button>
              ))}
            </div>
          </div>
          {loading && !data ? (
            <div className="p-5"><EmptyState title="Loading monitored files…" /></div>
          ) : !data || data.items.length === 0 ? (
            <div className="p-5">
              <EmptyState title="No monitored files" description="Create a baseline or check that monitored directories in Settings contain files." icon={<FileClock className="h-6 w-6" />} />
            </div>
          ) : (
            <>
              <div className="max-h-[700px] divide-y divide-edge/50 overflow-y-auto">
                {data.items.map((file) => (
                  <button key={file.file_path} onClick={() => void selectFile(file.file_path)} className={cx('w-full px-4 py-3.5 text-left hover:bg-ink-800/50', selectedPath === file.file_path && 'bg-cyan-500/[0.07]')}>
                    <div className="flex items-start justify-between gap-2">
                      <p className="truncate text-[13px] font-semibold text-slate-100">{file.file_path.split(/[\\/]/).pop()}</p>
                      <StatusBadge status={file.status} />
                    </div>
                    <p className="mt-1 truncate font-mono text-[10.5px] text-slate-500" title={file.file_path}>{file.file_path}</p>
                    <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500">
                      <span>{file.change_count} recorded changes</span>
                      {file.snapshot && <span className="font-mono">{shortHash(file.snapshot.sha256, 10)}</span>}
                      {file.snapshot && <span>{formatBytes(file.snapshot.size)}</span>}
                    </div>
                  </button>
                ))}
              </div>
              {data.pages && data.pages > 1 && (
                <div className="flex items-center justify-between border-t border-edge/70 px-4 py-3">
                  <button className="btn-ghost px-2.5 py-1.5" disabled={page <= 1} onClick={() => setPage((value) => value - 1)} aria-label="Previous page"><ChevronLeft className="h-4 w-4" /></button>
                  <span className="text-xs text-slate-500">Page {page} / {data.pages}</span>
                  <button className="btn-ghost px-2.5 py-1.5" disabled={page >= data.pages} onClick={() => setPage((value) => value + 1)} aria-label="Next page"><ChevronRight className="h-4 w-4" /></button>
                </div>
              )}
            </>
          )}
        </Panel>

        <div className="min-w-0">
          {!selectedPath ? (
            <Panel>
              <EmptyState title="Select a monitored file" description="Inspect its snapshot history, baseline membership, metadata transitions, linked change events and snapshot comparison." icon={<History className="h-7 w-7" />} />
            </Panel>
          ) : historyLoading ? (
            <Panel><EmptyState title="Loading snapshot history…" /></Panel>
          ) : history ? (
            <div className="space-y-5">
              <Panel
                title={history.file_path.split(/[\\/]/).pop()}
                subtitle={history.file_path}
                actions={<StatusBadge status={history.current_state.status} />}
              >
                <div className="grid gap-3 sm:grid-cols-3">
                  <div className="rounded-lg border border-edge bg-ink-900/60 p-3">
                    <p className="label">Snapshots</p>
                    <p className="text-xl font-semibold text-white">{history.snapshots.length}</p>
                  </div>
                  <div className="rounded-lg border border-edge bg-ink-900/60 p-3">
                    <p className="label">Recorded changes</p>
                    <p className="text-xl font-semibold text-white">{history.changes.length}</p>
                  </div>
                  <div className="rounded-lg border border-edge bg-ink-900/60 p-3">
                    <p className="label">First seen</p>
                    <p className="mt-1 text-xs text-slate-300">{formatDate(history.current_state.first_seen)}</p>
                  </div>
                </div>
                <p className="mt-3 text-[11px] leading-relaxed text-slate-500">Snapshots store hashes, metadata and a redacted excerpt of small text files. Full raw file contents are not stored.</p>
              </Panel>

              <Panel title="Snapshot comparison" subtitle="Choose any two stored snapshots. Defaults to the two latest.">
                <div className="grid gap-3 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
                  <label>
                    <span className="label">From snapshot (older)</span>
                    <select className="input" value={fromId ?? ''} onChange={(event) => setFromId(event.target.value ? Number(event.target.value) : null)}>
                      <option value="">Select snapshot…</option>
                      {history.snapshots.map((snapshot) => (
                        <option key={snapshot.id} value={snapshot.id}>#{snapshot.id} · {formatDate(snapshot.captured_at, true)} · {snapshot.sha256.slice(0, 10)}</option>
                      ))}
                    </select>
                  </label>
                  <label>
                    <span className="label">To snapshot (newer)</span>
                    <select className="input" value={toId ?? ''} onChange={(event) => setToId(event.target.value ? Number(event.target.value) : null)}>
                      <option value="">Select snapshot…</option>
                      {history.snapshots.map((snapshot) => (
                        <option key={snapshot.id} value={snapshot.id}>#{snapshot.id} · {formatDate(snapshot.captured_at, true)} · {snapshot.sha256.slice(0, 10)}</option>
                      ))}
                    </select>
                  </label>
                  <button className="btn-primary" disabled={fromId === null || toId === null} onClick={() => void runCompare(history.file_path, fromId, toId)}>
                    <GitCompareArrows className="h-4 w-4" /> Compare
                  </button>
                </div>
                {compareError && <div className="mt-4"><ErrorBanner message={compareError} /></div>}
                <div className="mt-4">
                  {!comparison ? (
                    <p className="rounded-lg border border-dashed border-edge px-4 py-6 text-center text-xs text-slate-500">Select two snapshots and compare. With fewer than two snapshots, only metadata comparison is possible.</p>
                  ) : (
                    <div className="space-y-4">
                      <div className="flex flex-wrap gap-2">
                        <span className={cx('rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider', comparison.hash_changed ? 'border-amber-500/30 bg-amber-500/10 text-amber-300' : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300')}>{comparison.hash_changed ? 'Hash changed' : 'Hash unchanged'}</span>
                        {comparison.size_changed && <span className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-amber-300">Size changed</span>}
                        {comparison.mode_changed && <span className="rounded-md border border-orange-500/30 bg-orange-500/10 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-orange-300">Mode changed</span>}
                        {comparison.owner_changed && <span className="rounded-md border border-orange-500/30 bg-orange-500/10 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-orange-300">Owner changed</span>}
                        <span className="rounded-md border border-edge px-2 py-0.5 font-mono text-[10px] text-slate-400">#{comparison.from_snapshot.id} → #{comparison.to_snapshot.id}</span>
                      </div>
                      <div className="grid gap-3 md:grid-cols-2">
                        {[comparison.from_snapshot, comparison.to_snapshot].map((snap, index) => (
                          <div key={snap.id} className="rounded-lg border border-edge bg-ink-900/60 p-3.5 text-xs">
                            <p className="mb-2 text-[10px] font-bold uppercase tracking-[0.14em] text-slate-500">{index === 0 ? 'From' : 'To'} · snapshot #{snap.id}</p>
                            <dl className="space-y-1.5">
                              <div className="flex justify-between gap-3"><dt className="text-slate-500">SHA-256</dt><dd className="font-mono text-[11px] text-slate-200" title={snap.sha256}>{shortHash(snap.sha256, 22)}</dd></div>
                              <div className="flex justify-between gap-3"><dt className="text-slate-500">Size</dt><dd className="text-slate-200">{formatBytes(snap.size)}</dd></div>
                              <div className="flex justify-between gap-3"><dt className="text-slate-500">Mode</dt><dd className="font-mono text-slate-200">{snap.mode}</dd></div>
                              <div className="flex justify-between gap-3"><dt className="text-slate-500">Owner</dt><dd className="font-mono text-slate-200">{snap.uid}:{snap.gid}</dd></div>
                              <div className="flex justify-between gap-3"><dt className="text-slate-500">File mtime</dt><dd className="text-slate-300">{formatFullDate(snap.mtime)}</dd></div>
                              <div className="flex justify-between gap-3"><dt className="text-slate-500">Captured</dt><dd className="text-slate-300">{formatFullDate(snap.captured_at)}</dd></div>
                            </dl>
                          </div>
                        ))}
                      </div>
                      <div>
                        <p className="label">Redacted diff excerpt (untrusted file content)</p>
                        <DiffView diff={comparison.diff_excerpt} />
                      </div>
                      <p className="text-[11px] text-slate-500">{comparison.notice}</p>
                    </div>
                  )}
                </div>
              </Panel>

              <Panel title={`Snapshot history (${history.snapshots.length})`} bodyClassName="p-0">
                <div className="max-h-[380px] overflow-auto">
                  <table className="w-full min-w-[760px] border-collapse text-left">
                    <thead className="sticky top-0 bg-ink-900">
                      <tr className="border-b border-edge/80">
                        <th className="table-head px-5 py-3">Snapshot</th>
                        <th className="table-head px-3 py-3">Captured</th>
                        <th className="table-head px-3 py-3">SHA-256</th>
                        <th className="table-head px-3 py-3">Size / mode</th>
                        <th className="table-head px-5 py-3">Reference</th>
                      </tr>
                    </thead>
                    <tbody>
                      {history.snapshots.map((snapshot) => (
                        <tr key={snapshot.id} className="border-b border-edge/40 last:border-0">
                          <td className="whitespace-nowrap px-5 py-3 font-mono text-xs text-cyan-300">#{snapshot.id}</td>
                          <td className="whitespace-nowrap px-3 py-3 text-xs text-slate-300">{formatDate(snapshot.captured_at, true)}</td>
                          <td className="whitespace-nowrap px-3 py-3 font-mono text-[11px] text-slate-300" title={snapshot.sha256}>{shortHash(snapshot.sha256, 20)}</td>
                          <td className="whitespace-nowrap px-3 py-3 text-xs text-slate-400">{formatBytes(snapshot.size)} · {snapshot.mode}</td>
                          <td className="px-5 py-3 text-[11px] text-slate-400">
                            {baselineBySnapshot.get(snapshot.id)?.map((name) => (
                              <span key={name} className="mr-1 rounded border border-cyan-500/25 bg-cyan-500/10 px-1.5 py-0.5 text-cyan-200">{name}</span>
                            ))}
                            {snapshot.is_baseline && !baselineBySnapshot.get(snapshot.id)?.length && <span className="rounded border border-cyan-500/25 bg-cyan-500/10 px-1.5 py-0.5 text-cyan-200">baseline</span>}
                            {!snapshot.is_baseline && !baselineBySnapshot.get(snapshot.id)?.length && <span className="text-slate-600">change snapshot</span>}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Panel>

              <Panel title={`Change history (${history.changes.length})`} subtitle="Each change is linked to a hash-sealed event." bodyClassName="p-0">
                {history.changes.length === 0 ? (
                  <div className="p-5"><EmptyState title="No change events for this file" description="Snapshots exist, but no modification, permission, ownership or deletion event has been recorded yet." icon={<FileDiff className="h-6 w-6" />} /></div>
                ) : (
                  <div className="divide-y divide-edge/50">
                    {history.changes.map((change) => (
                      <div key={change.id} className="px-5 py-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="rounded-md border border-edge bg-ink-800 px-2 py-0.5 font-mono text-[10px] uppercase text-slate-300">{change.change_type.replace(/_/g, ' ')}</span>
                            <span className="text-xs text-slate-400">{formatFullDate(change.detected_at)}</span>
                            {change.previous_snapshot_id && change.current_snapshot_id && (
                              <span className="font-mono text-[10px] text-slate-500">#{change.previous_snapshot_id} → #{change.current_snapshot_id}</span>
                            )}
                          </div>
                          {change.event_id && (
                            <button onClick={() => setSelectedEvent(change.event_id)} className="text-[11px] font-semibold text-cyan-300 hover:text-cyan-200">Open evidence event</button>
                          )}
                        </div>
                        <p className="mt-2 text-xs leading-relaxed text-slate-300">{change.summary}</p>
                        {change.diff_excerpt && (
                          <details className="mt-2.5">
                            <summary className="cursor-pointer text-[11px] font-semibold text-cyan-300">Show diff excerpt</summary>
                            <div className="mt-2"><DiffView diff={change.diff_excerpt} /></div>
                          </details>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </Panel>
            </div>
          ) : (
            <Panel><EmptyState title="File history unavailable" description="Select another file or refresh the list." /></Panel>
          )}
        </div>
      </div>

      <EventDetailDrawer eventId={selectedEvent} onClose={() => setSelectedEvent(null)} />
    </>
  );
}
