import { AlertTriangle, CheckCircle2, Info, Loader2, XCircle } from 'lucide-react';
import type { ReactNode } from 'react';

export function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(' ');
}

const SEVERITY_STYLES: Record<string, string> = {
  informational: 'border-slate-500/30 bg-slate-500/10 text-slate-300',
  low: 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  medium: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  high: 'border-orange-500/35 bg-orange-500/10 text-orange-300',
  critical: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
};

export function SeverityBadge({ severity }: { severity?: string | null }) {
  const value = (severity || 'informational').toLowerCase();
  return <span className={cx('inline-flex items-center rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-[0.08em]', SEVERITY_STYLES[value] || SEVERITY_STYLES.informational)}>{value}</span>;
}

const CONFIDENCE_STYLES: Record<string, string> = {
  confirmed: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  likely: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  uncertain: 'border-slate-500/30 bg-slate-500/10 text-slate-300',
  high: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  moderate: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  low: 'border-slate-500/30 bg-slate-500/10 text-slate-300',
};

export function ConfidenceBadge({ value }: { value?: string | null }) {
  const key = (value || 'low').toLowerCase();
  return <span className={cx('inline-flex items-center rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-[0.08em]', CONFIDENCE_STYLES[key] || CONFIDENCE_STYLES.low)}>{key}</span>;
}

const STATUS_STYLES: Record<string, string> = {
  ok: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  completed: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  running: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
  queued: 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  partial: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  failed: 'border-rose-500/35 bg-rose-500/10 text-rose-300',
  error: 'border-rose-500/35 bg-rose-500/10 text-rose-300',
  missing: 'border-rose-500/35 bg-rose-500/10 text-rose-300',
  present: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  open: 'border-orange-500/35 bg-orange-500/10 text-orange-300',
  resolved: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  false_positive: 'border-slate-500/30 bg-slate-500/10 text-slate-300',
  investigating: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
  stopped: 'border-slate-500/30 bg-slate-500/10 text-slate-300',
  denied: 'border-rose-500/35 bg-rose-500/10 text-rose-300',
  allowed: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  not_run: 'border-slate-500/30 bg-slate-500/10 text-slate-300',
  limited: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
};

export function StatusBadge({ status }: { status?: string | null }) {
  const raw = (status || 'unknown').toLowerCase();
  const label = raw.replace(/_/g, ' ');
  const style = STATUS_STYLES[raw] || 'border-edge bg-ink-800 text-slate-300';
  return <span className={cx('inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-[0.08em]', style)}>{label}</span>;
}

export function Dot({ tone = 'slate' }: { tone?: 'cyan' | 'green' | 'amber' | 'rose' | 'slate' }) {
  const tones: Record<string, string> = {
    cyan: 'bg-cyan-400 shadow-[0_0_8px_rgba(34,211,238,0.7)]',
    green: 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.6)]',
    amber: 'bg-amber-400 shadow-[0_0_8px_rgba(251,191,36,0.6)]',
    rose: 'bg-rose-400 shadow-[0_0_8px_rgba(251,113,133,0.6)]',
    slate: 'bg-slate-500',
  };
  return <span className={cx('inline-block h-2 w-2 shrink-0 rounded-full', tones[tone])} />;
}

export function Panel({ title, subtitle, actions, children, className, bodyClassName }: { title?: ReactNode; subtitle?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; bodyClassName?: string }) {
  return (
    <section className={cx('panel', className)}>
      {(title || actions) && (
        <header className="flex flex-wrap items-start justify-between gap-3 border-b border-edge/70 px-5 py-4">
          <div>
            {title && <h2 className="text-sm font-semibold tracking-wide text-slate-100">{title}</h2>}
            {subtitle && <p className="mt-1 text-xs leading-relaxed text-slate-400">{subtitle}</p>}
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={cx('px-5 py-4', bodyClassName)}>{children}</div>
    </section>
  );
}

export function PageHeader({ eyebrow, title, description, actions }: { eyebrow: string; title: string; description?: string; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <p className="mb-1.5 text-[11px] font-bold uppercase tracking-[0.2em] text-cyan-400">{eyebrow}</p>
        <h1 className="text-2xl font-semibold tracking-tight text-white md:text-[28px]">{title}</h1>
        {description && <p className="mt-1.5 max-w-3xl text-sm leading-relaxed text-slate-400">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function StatCard({ label, value, sub, icon, tone = 'cyan' }: { label: string; value: ReactNode; sub?: ReactNode; icon?: ReactNode; tone?: 'cyan' | 'amber' | 'rose' | 'emerald' | 'slate' }) {
  const tones: Record<string, string> = {
    cyan: 'border-cyan-500/20 bg-cyan-500/[0.06] text-cyan-300',
    amber: 'border-amber-500/20 bg-amber-500/[0.06] text-amber-300',
    rose: 'border-rose-500/20 bg-rose-500/[0.06] text-rose-300',
    emerald: 'border-emerald-500/20 bg-emerald-500/[0.06] text-emerald-300',
    slate: 'border-edge bg-ink-800/60 text-slate-300',
  };
  return (
    <div className="panel flex items-start gap-3.5 p-4">
      {icon && <div className={cx('flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border', tones[tone])}>{icon}</div>}
      <div className="min-w-0">
        <p className="text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-400">{label}</p>
        <p className="mt-1 text-2xl font-semibold tracking-tight text-white">{value}</p>
        {sub && <p className="mt-1 text-xs leading-snug text-slate-400">{sub}</p>}
      </div>
    </div>
  );
}

export function ErrorBanner({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="mb-5 flex items-start gap-3 rounded-lg border border-rose-500/30 bg-rose-500/[0.08] px-4 py-3 text-sm text-rose-200">
      <XCircle className="mt-0.5 h-4 w-4 shrink-0" />
      <div className="flex-1">
        <p className="font-medium">Request failed</p>
        <p className="mt-0.5 text-rose-200/80">{message}</p>
      </div>
      {onRetry && (
        <button className="text-xs font-semibold text-rose-100 underline underline-offset-2 hover:text-white" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

export function Notice({ children, tone = 'info' }: { children: ReactNode; tone?: 'info' | 'warn' | 'success' }) {
  const styles = {
    info: 'border-cyan-500/20 bg-cyan-500/[0.06] text-cyan-100',
    warn: 'border-amber-500/25 bg-amber-500/[0.07] text-amber-100',
    success: 'border-emerald-500/25 bg-emerald-500/[0.07] text-emerald-100',
  }[tone];
  const Icon = tone === 'warn' ? AlertTriangle : tone === 'success' ? CheckCircle2 : Info;
  return (
    <div className={cx('flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 text-xs leading-relaxed', styles)}>
      <Icon className="mt-0.5 h-4 w-4 shrink-0" />
      <div>{children}</div>
    </div>
  );
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2.5 py-10 text-sm text-slate-400">
      <Loader2 className="h-4 w-4 animate-spin text-cyan-400" />
      {label || 'Loading evidence…'}
    </div>
  );
}

export function LoadingBlock({ label }: { label?: string }) {
  return (
    <div className="panel">
      <Spinner label={label} />
    </div>
  );
}

export function EmptyState({ title, description, icon }: { title: string; description?: string; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-edge px-5 py-10 text-center">
      {icon && <div className="mb-1 text-slate-500">{icon}</div>}
      <p className="text-sm font-medium text-slate-300">{title}</p>
      {description && <p className="max-w-md text-xs leading-relaxed text-slate-500">{description}</p>}
    </div>
  );
}

export function formatDate(iso?: string | null, withSeconds = false): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    ...(withSeconds ? { second: '2-digit' } : {}),
  });
}

export function formatFullDate(iso?: string | null): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, { year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', timeZoneName: 'short' });
}

export function timeAgo(iso?: string | null): string {
  if (!iso) return 'never';
  const ms = Date.now() - new Date(iso).getTime();
  if (Number.isNaN(ms)) return iso;
  if (ms < 0) return 'just now';
  const seconds = Math.floor(ms / 1000);
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

export function shortHash(value?: string | null, length = 12): string {
  if (!value) return '—';
  return value.length > length ? `${value.slice(0, length)}…` : value;
}

export function baseName(path: string): string {
  const parts = path.split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] || path;
}

export function parentPath(path: string): string {
  const normalized = path.replace(/\\/g, '/');
  const index = normalized.lastIndexOf('/');
  return index > 0 ? normalized.slice(0, index) : normalized;
}

export function formatNumber(value?: number | null): string {
  if (value === null || value === undefined) return '—';
  return value.toLocaleString();
}

export function formatBytes(bytes?: number | null): string {
  if (bytes === null || bytes === undefined) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
