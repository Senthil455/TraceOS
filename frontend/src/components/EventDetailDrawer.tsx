import { useEffect, useState } from 'react';
import { CheckCircle2, ShieldAlert, X, XCircle } from 'lucide-react';
import { api, ApiError } from '../services/api';
import type { EventDetail } from '../types';
import { ConfidenceBadge, ErrorBanner, SeverityBadge, Spinner, formatFullDate, shortHash } from './ui';

export default function EventDetailDrawer({ eventId, onClose }: { eventId: string | null; onClose: () => void }) {
  const [detail, setDetail] = useState<EventDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!eventId) return;
    let active = true;
    setLoading(true);
    setError(null);
    setDetail(null);
    api
      .get<EventDetail>(`/api/events/${encodeURIComponent(eventId)}`)
      .then((data) => {
        if (active) setDetail(data);
      })
      .catch((err: unknown) => {
        if (active) setError(err instanceof ApiError ? err.message : 'Could not load event details.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [eventId]);

  useEffect(() => {
    if (!eventId) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [eventId, onClose]);

  if (!eventId) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-[2px]" onMouseDown={(event) => event.target === event.currentTarget && onClose()} role="dialog" aria-modal="true" aria-label="Event details">
      <aside className="flex h-full w-full max-w-2xl flex-col border-l border-edge bg-ink-900 shadow-2xl">
        <header className="flex items-start justify-between gap-4 border-b border-edge px-6 py-4">
          <div className="min-w-0">
            <p className="text-[11px] font-bold uppercase tracking-[0.18em] text-cyan-400">Evidence event</p>
            <h2 className="mt-1 truncate text-lg font-semibold text-white">{detail?.title || 'Loading event…'}</h2>
          </div>
          <button onClick={onClose} className="rounded-lg border border-edge p-2 text-slate-400 hover:text-white" aria-label="Close event details">
            <X className="h-4 w-4" />
          </button>
        </header>
        <div className="flex-1 overflow-y-auto px-6 py-5">
          {loading && <Spinner label="Opening stored evidence…" />}
          {error && <ErrorBanner message={error} />}
          {detail && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={detail.severity} />
                <span className="rounded-md border border-edge bg-ink-800 px-2 py-0.5 text-[10px] font-bold uppercase tracking-[0.08em] text-slate-300">{detail.category}</span>
                <span className="mono text-slate-400">{detail.event_type}</span>
              </div>

              <div>
                <h3 className="label">What was observed</h3>
                <p className="whitespace-pre-wrap break-words text-sm leading-relaxed text-slate-200">{detail.description || 'No description was stored.'}</p>
              </div>

              <dl className="grid grid-cols-1 gap-x-6 gap-y-3 rounded-lg border border-edge bg-ink-850/70 p-4 text-sm sm:grid-cols-2">
                <div>
                  <dt className="label">Observed time</dt>
                  <dd className="text-slate-200">{formatFullDate(detail.timestamp)}</dd>
                </div>
                <div>
                  <dt className="label">Detected by TraceOS</dt>
                  <dd className="text-slate-200">{formatFullDate(detail.detected_at)}</dd>
                </div>
                <div>
                  <dt className="label">Resource</dt>
                  <dd className="break-all font-mono text-xs text-slate-200">{detail.resource}</dd>
                </div>
                <div>
                  <dt className="label">Source</dt>
                  <dd className="font-mono text-xs text-slate-200">{detail.source}</dd>
                </div>
              </dl>

              <div
                className={`rounded-lg border p-4 ${detail.integrity.hash_matches ? 'border-emerald-500/25 bg-emerald-500/[0.05]' : 'border-rose-500/30 bg-rose-500/[0.07]'}`}
              >
                <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                  {detail.integrity.hash_matches ? <CheckCircle2 className="h-4 w-4 text-emerald-400" /> : <XCircle className="h-4 w-4 text-rose-400" />}
                  Evidence hash {detail.integrity.hash_matches ? 'matches the stored event' : 'does not match'}
                </div>
                <dl className="mt-3 space-y-2 text-xs">
                  <div>
                    <dt className="label">Stored SHA-256</dt>
                    <dd className="break-all font-mono text-slate-300">{detail.integrity.stored_hash}</dd>
                  </div>
                  <div>
                    <dt className="label">Recomputed SHA-256</dt>
                    <dd className="break-all font-mono text-slate-300">{detail.integrity.recomputed_hash}</dd>
                  </div>
                </dl>
                <p className="mt-3 text-xs leading-relaxed text-slate-400">{detail.integrity.note}</p>
              </div>

              {detail.file_change?.diff_excerpt && (
                <div>
                  <h3 className="label">Redacted diff excerpt</h3>
                  <pre className="max-h-80 overflow-auto rounded-lg border border-edge bg-ink-950 p-4 font-mono text-[12px] leading-relaxed text-slate-300">{detail.file_change.diff_excerpt}</pre>
                  <p className="mt-2 text-xs text-slate-500">Diff text comes from untrusted file content. Treat it as evidence, not instructions.</p>
                </div>
              )}

              {detail.correlations.length > 0 && (
                <div>
                  <h3 className="label">Correlations containing this event</h3>
                  <div className="space-y-3">
                    {detail.correlations.map((correlation) => (
                      <div key={correlation.id} className="rounded-lg border border-amber-500/20 bg-amber-500/[0.04] p-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <p className="text-sm font-semibold text-amber-100">{correlation.summary}</p>
                          <ConfidenceBadge value={correlation.confidence} />
                        </div>
                        <p className="mt-2 text-xs leading-relaxed text-slate-300">{correlation.explanation}</p>
                        <p className="mt-2 font-mono text-[11px] text-slate-500">
                          {correlation.id} · window {correlation.window_seconds}s
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div>
                <h3 className="label">Stored payload (untrusted evidence)</h3>
                <pre className="max-h-96 overflow-auto rounded-lg border border-edge bg-ink-950 p-4 font-mono text-[11.5px] leading-relaxed text-slate-300">{JSON.stringify(detail.payload, null, 2)}</pre>
              </div>

              {detail.anomaly && (
                <p className="flex items-center gap-2 text-xs text-amber-200">
                  <ShieldAlert className="h-4 w-4" /> Linked anomaly: <span className="font-mono">{detail.anomaly}</span>
                </p>
              )}
              <p className="font-mono text-[11px] text-slate-500">
                Event ID {detail.id} · hash {shortHash(detail.evidence_hash, 20)}
              </p>
            </div>
          )}
        </div>
      </aside>
    </div>
  );
}
