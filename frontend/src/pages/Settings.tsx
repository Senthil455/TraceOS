import { useCallback, useEffect, useState } from 'react';
import { BookmarkPlus, Save, Settings2, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '../services/api';
import type { BaselineInfo, IntegrationStatus, Paginated, SettingsBundle } from '../types';
import { Dot, EmptyState, ErrorBanner, Notice, PageHeader, Panel, Spinner, formatDate } from '../components/ui';

interface FormState {
  directories: string;
  logFiles: string;
  services: string;
  processServices: string;
  serviceFileMap: string;
  interval: string;
  window: string;
  retentionDays: string;
  timezone: string;
  captureExcerpts: boolean;
  maxHashMb: string;
  maxExcerptBytes: string;
  maxFiles: string;
  thresholds: string;
  openclawEnabled: boolean;
  openclawPrefer: boolean;
  openclawAgent: string;
  openclawTimeout: string;
  openclawLocal: boolean;
}

function toForm(settings: Record<string, any>): FormState {
  return {
    directories: (settings.monitored_directories || []).join('\n'),
    logFiles: (settings.monitored_log_files || []).join('\n'),
    services: (settings.monitored_services || []).join('\n'),
    processServices: JSON.stringify(settings.process_services || [], null, 2),
    serviceFileMap: JSON.stringify(settings.service_file_map || {}, null, 2),
    interval: String(settings.collection_interval_seconds ?? 5),
    window: String(settings.correlation_window_seconds ?? 900),
    retentionDays: String(settings.retention_days ?? 30),
    timezone: String(settings.timezone ?? 'UTC'),
    captureExcerpts: Boolean(settings.capture_excerpts),
    maxHashMb: String(Math.round((settings.max_hash_file_bytes ?? 20971520) / (1024 * 1024))),
    maxExcerptBytes: String(settings.max_excerpt_bytes ?? 16384),
    maxFiles: String(settings.max_files_per_scan ?? 5000),
    thresholds: JSON.stringify(settings.anomaly_thresholds || {}, null, 2),
    openclawEnabled: Boolean(settings.openclaw_enabled),
    openclawPrefer: Boolean(settings.openclaw_prefer_for_investigations),
    openclawAgent: String(settings.openclaw_agent ?? 'traceos'),
    openclawTimeout: String(settings.openclaw_timeout_seconds ?? 120),
    openclawLocal: Boolean(settings.openclaw_local),
  };
}

function lines(value: string): string[] {
  return value.split('\n').map((item) => item.trim()).filter(Boolean);
}

function parseJson<T>(label: string, value: string): T {
  try {
    return JSON.parse(value) as T;
  } catch {
    throw new Error(`${label} is not valid JSON. Fix the syntax before saving.`);
  }
}

export default function SettingsPage() {
  const [bundle, setBundle] = useState<SettingsBundle | null>(null);
  const [form, setForm] = useState<FormState | null>(null);
  const [baselines, setBaselines] = useState<BaselineInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [baselineName, setBaselineName] = useState('');
  const [baselineNote, setBaselineNote] = useState('');
  const [baselineBusy, setBaselineBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [settingsBundle, baselineList] = await Promise.all([api.get<SettingsBundle>('/api/settings'), api.get<Paginated<BaselineInfo>>('/api/system/baselines')]);
      setBundle(settingsBundle);
      setForm(toForm(settingsBundle.settings));
      setBaselines(baselineList.items);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not load settings.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  function update<K extends keyof FormState>(key: K, value: FormState[K]) {
    setForm((current) => (current ? { ...current, [key]: value } : current));
    setMessage(null);
  }

  async function save(event: React.FormEvent) {
    event.preventDefault();
    if (!form) return;
    setSaving(true);
    setError(null);
    setMessage(null);
    try {
      const payload = {
        monitored_directories: lines(form.directories),
        monitored_log_files: lines(form.logFiles),
        monitored_services: lines(form.services),
        process_services: parseJson<any[]>('Process service watches', form.processServices),
        service_file_map: parseJson<Record<string, string[]>>('Service-to-file mapping', form.serviceFileMap),
        collection_interval_seconds: Number(form.interval),
        correlation_window_seconds: Number(form.window),
        retention_days: Number(form.retentionDays),
        retention_cleanup_enabled: false,
        timezone: form.timezone.trim(),
        capture_excerpts: form.captureExcerpts,
        max_hash_file_bytes: Math.round(Number(form.maxHashMb) * 1024 * 1024),
        max_excerpt_bytes: Number(form.maxExcerptBytes),
        max_files_per_scan: Number(form.maxFiles),
        anomaly_thresholds: parseJson<Record<string, any>>('Anomaly thresholds', form.thresholds),
        openclaw_enabled: form.openclawEnabled,
        openclaw_prefer_for_investigations: form.openclawPrefer,
        openclaw_agent: form.openclawAgent.trim(),
        openclaw_timeout_seconds: Number(form.openclawTimeout),
        openclaw_local: form.openclawLocal,
      };
      const updated = await api.put<SettingsBundle>('/api/settings', payload);
      setBundle(updated);
      setForm(toForm(updated.settings));
      setMessage('Settings saved. New collection cycles and investigations use the updated scope immediately.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : err instanceof Error ? err.message : 'Could not save settings.');
    } finally {
      setSaving(false);
    }
  }

  async function createBaseline(event: React.FormEvent) {
    event.preventDefault();
    if (!baselineName.trim()) return;
    setBaselineBusy(true);
    setError(null);
    try {
      const created = await api.post<BaselineInfo>('/api/system/baselines', { name: baselineName.trim(), note: baselineNote.trim() });
      setBaselines((current) => [created, ...current.map((item) => ({ ...item, active: false }))]);
      setBaselineName('');
      setBaselineNote('');
      setMessage(`Baseline “${created.name}” captured ${created.file_count} files. Older baselines were preserved.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not create baseline.');
    } finally {
      setBaselineBusy(false);
    }
  }

  if (loading && !bundle) {
    return (
      <div className="panel">
        <Spinner label="Loading monitoring and security configuration…" />
      </div>
    );
  }
  if (!bundle || !form) {
    return (
      <>
        <PageHeader eyebrow="Platform configuration" title="Settings" />
        <ErrorBanner message={error || 'Settings are unavailable.'} onRetry={() => void load()} />
      </>
    );
  }

  const meta = bundle.meta;

  return (
    <>
      <PageHeader eyebrow="Platform configuration" title="Settings" description="Configure what TraceOS observes, how it correlates events, which anomalies it flags and how OpenClaw is used. Secrets and host-level roots stay outside this form." />

      {error && <ErrorBanner message={error} />}
      {message && (
        <div className="mb-5">
          <Notice tone="success">{message}</Notice>
        </div>
      )}

      <form onSubmit={save} className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_360px]">
        <div className="space-y-5">
          <Panel title="Monitoring scope" subtitle="Only paths inside the host-approved roots can be saved. TraceOS never monitors the whole filesystem by default.">
            <div className="grid gap-4 lg:grid-cols-2">
              <label>
                <span className="label">Monitored directories · one absolute path per line</span>
                <textarea className="input min-h-[110px] font-mono text-xs leading-relaxed" value={form.directories} onChange={(event) => update('directories', event.target.value)} spellCheck={false} />
                <span className="mt-1.5 block text-[11px] leading-relaxed text-slate-500">At least one directory is required. Each must be inside an allowed root listed on the right.</span>
              </label>
              <label>
                <span className="label">Log sources · one absolute path per line</span>
                <textarea className="input min-h-[110px] font-mono text-xs leading-relaxed" value={form.logFiles} onChange={(event) => update('logFiles', event.target.value)} spellCheck={false} />
                <span className="mt-1.5 block text-[11px] leading-relaxed text-slate-500">Only new lines that match error or warning terms are parsed into stored log events. Log content is untrusted.</span>
              </label>
              <label>
                <span className="label">Monitored services · one name per line</span>
                <textarea className="input min-h-[88px] font-mono text-xs leading-relaxed" value={form.services} onChange={(event) => update('services', event.target.value)} spellCheck={false} />
                <span className="mt-1.5 block text-[11px] leading-relaxed text-slate-500">Exact systemd unit or Windows service names. Use <code className="font-mono text-slate-400">*</code> to observe all services on the host.</span>
              </label>
              <label>
                <span className="label">Process service watches · JSON array</span>
                <textarea className="input min-h-[88px] font-mono text-xs leading-relaxed" value={form.processServices} onChange={(event) => update('processServices', event.target.value)} spellCheck={false} />
                <span className="mt-1.5 block text-[11px] leading-relaxed text-slate-500">Each item: <code className="font-mono text-slate-400">name</code>, <code className="font-mono text-slate-400">process_name</code>, <code className="font-mono text-slate-400">cmdline_contains</code>, optional <code className="font-mono text-slate-400">synthetic_lab</code>.</span>
              </label>
              <label className="lg:col-span-2">
                <span className="label">Service-to-file mapping · JSON object</span>
                <textarea className="input min-h-[130px] font-mono text-xs leading-relaxed" value={form.serviceFileMap} onChange={(event) => update('serviceFileMap', event.target.value)} spellCheck={false} />
                <span className="mt-1.5 block text-[11px] leading-relaxed text-slate-500">Maps a service name to absolute configuration and log paths. Correlation uses these mappings and explains that they are associations, not proof of causation.</span>
              </label>
            </div>
          </Panel>

          <Panel title="Collection, retention and correlation" subtitle="Collection is read-only. Retention cleanup is configurable for planning, but no automatic deletion runs in this release.">
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <label><span className="label">Collection interval (seconds)</span><input type="number" min={2} max={3600} className="input" value={form.interval} onChange={(event) => update('interval', event.target.value)} /></label>
              <label><span className="label">Correlation window (seconds)</span><input type="number" min={30} max={86400} className="input" value={form.window} onChange={(event) => update('window', event.target.value)} /></label>
              <label><span className="label">Retention days</span><input type="number" min={1} max={3650} className="input" value={form.retentionDays} onChange={(event) => update('retentionDays', event.target.value)} /></label>
              <label>
                <span className="label">Display timezone (IANA)</span>
                <input className="input" list="timezone-options" value={form.timezone} onChange={(event) => update('timezone', event.target.value)} placeholder="UTC" />
                <datalist id="timezone-options">{['UTC', 'Europe/London', 'Europe/Berlin', 'America/New_York', 'America/Los_Angeles', 'Asia/Kolkata', 'Asia/Singapore', 'Asia/Tokyo', 'Australia/Sydney'].map((zone) => <option key={zone} value={zone} />)}</datalist>
                <span className="mt-1 block text-[11px] text-slate-500">Stored evidence timestamps stay in UTC.</span>
              </label>
              <label><span className="label">Max hash file size (MB)</span><input type="number" min={1} max={500} className="input" value={form.maxHashMb} onChange={(event) => update('maxHashMb', event.target.value)} /></label>
              <label><span className="label">Max diff/excerpt bytes</span><input type="number" min={512} max={262144} className="input" value={form.maxExcerptBytes} onChange={(event) => update('maxExcerptBytes', event.target.value)} /></label>
              <label><span className="label">Max files per scan</span><input type="number" min={1} max={50000} className="input" value={form.maxFiles} onChange={(event) => update('maxFiles', event.target.value)} /></label>
              <label className="flex items-start gap-2.5 rounded-lg border border-edge bg-ink-900/50 p-3">
                <input type="checkbox" className="mt-0.5 accent-cyan-400" checked={form.captureExcerpts} onChange={(event) => update('captureExcerpts', event.target.checked)} />
                <span><span className="block text-xs font-semibold text-slate-200">Capture redacted text excerpts</span><span className="mt-0.5 block text-[11px] leading-relaxed text-slate-500">Stores up to the excerpt limit for small text files. Secret-like values are redacted before storage. Binary files are never excerpted.</span></span>
              </label>
              <div className="rounded-lg border border-edge bg-ink-900/50 p-3 text-[11px] leading-relaxed text-slate-500">
                <span className="mb-1 block text-xs font-semibold text-slate-300">Retention cleanup</span>
                Disabled in this release. No evidence is deleted automatically. {meta.retention_note}
              </div>
              <label className="sm:col-span-2 lg:col-span-3">
                <span className="label">Anomaly thresholds · JSON object</span>
                <textarea className="input min-h-[112px] font-mono text-xs leading-relaxed" value={form.thresholds} onChange={(event) => update('thresholds', event.target.value)} spellCheck={false} />
                <span className="mt-1.5 block text-[11px] leading-relaxed text-slate-500">Keys: repeated_service_failures, repeated_log_errors, failure_window_seconds, world_writable_is_high, config_change_severity.</span>
              </label>
            </div>
          </Panel>

          <Panel title="OpenClaw integration" subtitle="OpenClaw is optional. When unavailable or disabled, auto mode falls back to the local deterministic engine and labels the report.">
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <label className="flex items-start gap-2.5 rounded-lg border border-edge bg-ink-900/50 p-3">
                <input type="checkbox" className="mt-0.5 accent-cyan-400" checked={form.openclawEnabled} onChange={(event) => update('openclawEnabled', event.target.checked)} />
                <span><span className="block text-xs font-semibold text-slate-200">Enable OpenClaw</span><span className="mt-0.5 block text-[11px] leading-relaxed text-slate-500">Allow openclaw mode and auto selection when the CLI is detected.</span></span>
              </label>
              <label className="flex items-start gap-2.5 rounded-lg border border-edge bg-ink-900/50 p-3">
                <input type="checkbox" className="mt-0.5 accent-cyan-400" checked={form.openclawPrefer} onChange={(event) => update('openclawPrefer', event.target.checked)} />
                <span><span className="block text-xs font-semibold text-slate-200">Prefer OpenClaw in auto mode</span><span className="mt-0.5 block text-[11px] leading-relaxed text-slate-500">When off, auto mode uses the local deterministic engine only.</span></span>
              </label>
              <label className="flex items-start gap-2.5 rounded-lg border border-edge bg-ink-900/50 p-3">
                <input type="checkbox" className="mt-0.5 accent-cyan-400" checked={form.openclawLocal} onChange={(event) => update('openclawLocal', event.target.checked)} />
                <span><span className="block text-xs font-semibold text-slate-200">Use local agent runtime</span><span className="mt-0.5 block text-[11px] leading-relaxed text-slate-500">Adds <code className="font-mono text-slate-400">--local</code> to <code className="font-mono text-slate-400">openclaw agent</code>. Disable to route through the OpenClaw Gateway.</span></span>
              </label>
              <label><span className="label">Agent ID</span><input className="input font-mono" value={form.openclawAgent} onChange={(event) => update('openclawAgent', event.target.value)} maxLength={64} /></label>
              <label><span className="label">Timeout (seconds)</span><input type="number" min={10} max={900} className="input" value={form.openclawTimeout} onChange={(event) => update('openclawTimeout', event.target.value)} /></label>
            </div>
            <p className="mt-3 text-[11px] leading-relaxed text-slate-500">The agent receives only the read-only TraceOS MCP tools. It must cite stored event IDs; unknown IDs are rejected during report validation. No shell tool is exposed.</p>
          </Panel>

          <div className="flex flex-wrap items-center justify-end gap-2">
            <button type="button" className="btn-ghost" onClick={() => { if (bundle) setForm(toForm(bundle.settings)); setMessage(null); }}>Reset unsaved changes</button>
            <button type="submit" className="btn-primary" disabled={saving}><Save className="h-4 w-4" /> {saving ? 'Saving…' : 'Save settings'}</button>
          </div>
        </div>

        <div className="space-y-5">
          <Panel title="Host security boundary" subtitle="Read-only values from environment variables.">
            <div className="space-y-3 text-xs">
              <div className="flex items-center gap-2 font-semibold text-slate-200"><ShieldCheck className="h-4 w-4 text-cyan-300" /> Allowed roots</div>
              <div className="space-y-1.5">
                {meta.allowed_roots.map((root) => <p key={root} className="break-all rounded-md border border-edge bg-ink-900/60 px-2.5 py-2 font-mono text-[11px] text-slate-300">{root}</p>)}
              </div>
              <p className="leading-relaxed text-slate-500">{meta.environment_controls}</p>
              <div className="border-t border-edge/70 pt-3 leading-relaxed text-slate-400">
                <span className="mb-1 block font-semibold text-slate-200">Secret management</span>
                {meta.secret_management}
              </div>
            </div>
          </Panel>

          <Panel title="Integrations" subtitle="Detected on this host at request time.">
            <div className="space-y-3">
              {([
                ['OpenClaw', meta.integrations.openclaw, 'Orchestrates OpenClaw-mode investigations through documented CLI and MCP tools.'],
                ['NVIDIA OpenShell', meta.integrations.openshell, 'Optional sandbox boundary. Detection does not start a sandbox or claim enforcement.'],
              ] as [string, IntegrationStatus, string][]).map(([name, item, description]) => (
                <div key={name} className="rounded-lg border border-edge bg-ink-900/60 p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-xs font-semibold text-slate-200">{name}</p>
                    <span className="flex items-center gap-1.5 text-[11px] text-slate-400"><Dot tone={item.available ? 'green' : 'amber'} /> {item.available ? 'detected' : 'not available'}</span>
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-slate-400">{item.available ? item.version || description : item.error || description}</p>
                  {item.explanation && <p className="mt-1.5 text-[11px] leading-relaxed text-slate-500">{item.explanation}</p>}
                </div>
              ))}
            </div>
            <p className="mt-3 text-[11px] leading-relaxed text-slate-500">Integration binary paths come from <code className="font-mono text-slate-400">TRACEOS_OPENCLAW_BIN</code> and <code className="font-mono text-slate-400">TRACEOS_OPENSHELL_BIN</code>.</p>
          </Panel>

          <Panel title="Baselines" subtitle="Controlled reference points. Creating a baseline never deletes older evidence.">
            <form onSubmit={createBaseline} className="space-y-3">
              <label><span className="label">New baseline name</span><input className="input" value={baselineName} onChange={(event) => setBaselineName(event.target.value)} placeholder="After approved maintenance" maxLength={200} /></label>
              <label><span className="label">Note (optional)</span><input className="input" value={baselineNote} onChange={(event) => setBaselineNote(event.target.value)} placeholder="Approval reference or change ticket" maxLength={2000} /></label>
              <button className="btn-ghost w-full" type="submit" disabled={baselineBusy || !baselineName.trim()}><BookmarkPlus className="h-4 w-4" /> {baselineBusy ? 'Capturing…' : 'Capture new baseline'}</button>
            </form>
            <div className="mt-4 space-y-2">
              {baselines.length === 0 && <EmptyState title="No baselines yet" icon={<Settings2 className="h-5 w-5" />} />}
              {baselines.slice(0, 8).map((baseline) => (
                <div key={baseline.id} className="rounded-lg border border-edge bg-ink-900/60 px-3 py-2.5 text-[11px]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-200">{baseline.name}</span>
                    {baseline.active && <span className="rounded border border-emerald-500/25 bg-emerald-500/10 px-1.5 py-0.5 text-[9.5px] font-bold uppercase tracking-wider text-emerald-300">active</span>}
                  </div>
                  <p className="mt-1 text-slate-500">{baseline.file_count} files · {formatDate(baseline.created_at)} · by {baseline.created_by}</p>
                  {baseline.note && <p className="mt-1 text-slate-500">{baseline.note}</p>}
                </div>
              ))}
            </div>
          </Panel>
        </div>
      </form>
    </>
  );
}
