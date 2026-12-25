import { useState } from 'react';
import { Crosshair, FileSearch, LockKeyhole, ShieldCheck } from 'lucide-react';
import { ApiError } from '../services/api';

export default function Login({ onLogin }: { onLogin: (token: string) => Promise<void> }) {
  const [token, setToken] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (!token.trim()) {
      setError('Paste the administrator token to continue.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await onLogin(token.trim());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not sign in. Check the token and API connection.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="relative flex min-h-screen items-center justify-center overflow-hidden bg-ink-950 px-4 py-10 text-slate-200">
      <div className="pointer-events-none absolute inset-0 grid-bg" />
      <div className="pointer-events-none absolute left-1/2 top-[-18rem] h-[36rem] w-[36rem] -translate-x-1/2 rounded-full bg-cyan-500/10 blur-[110px]" />
      <div className="relative grid w-full max-w-5xl overflow-hidden rounded-2xl border border-edge bg-ink-900/90 shadow-2xl lg:grid-cols-[1.05fr_0.95fr]">
        <section className="hidden flex-col justify-between border-r border-edge/70 bg-gradient-to-br from-ink-850 via-ink-900 to-ink-950 p-10 lg:flex">
          <div>
            <div className="flex items-center gap-3">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-cyan-400/30 bg-cyan-400/10 text-cyan-300 shadow-glow">
                <Crosshair className="h-6 w-6" />
              </div>
              <div>
                <p className="text-xl font-bold tracking-[0.16em] text-white">TRACEOS</p>
                <p className="text-[10px] uppercase tracking-[0.2em] text-slate-500">Autonomous digital forensics</p>
              </div>
            </div>
            <h1 className="mt-12 max-w-md text-3xl font-semibold leading-tight tracking-tight text-white">
              Every change has a story. <span className="text-cyan-300">Uncover it.</span>
            </h1>
            <p className="mt-4 max-w-md text-sm leading-relaxed text-slate-400">
              Reconstruct what changed, when it changed, and which evidence supports the conclusion. TraceOS separates confirmed evidence from possible explanations.
            </p>
          </div>
          <div className="space-y-4">
            {[
              { icon: FileSearch, title: 'Historical reconstruction', text: 'Hashes, metadata and redacted diffs for every monitored change.' },
              { icon: ShieldCheck, title: 'Evidence integrity', text: 'Hash-sealed events, hash-chained tool decisions and sealed reports.' },
              { icon: LockKeyhole, title: 'Controlled investigation', text: 'Read-only evidence tools with explicit denial records and no shell access.' },
            ].map((item) => (
              <div key={item.title} className="flex gap-3">
                <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-edge bg-ink-800 text-cyan-300">
                  <item.icon className="h-4 w-4" />
                </div>
                <div>
                  <p className="text-sm font-semibold text-slate-200">{item.title}</p>
                  <p className="mt-0.5 text-xs leading-relaxed text-slate-500">{item.text}</p>
                </div>
              </div>
            ))}
          </div>
          <p className="text-[11px] text-slate-600">Forensic command centre · Local-first · Human verification required</p>
        </section>

        <section className="p-7 sm:p-10">
          <div className="mb-8 flex items-center gap-3 lg:hidden">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-400/30 bg-cyan-400/10 text-cyan-300">
              <Crosshair className="h-5 w-5" />
            </div>
            <div>
              <p className="text-lg font-bold tracking-[0.14em] text-white">TRACEOS</p>
              <p className="text-[10px] uppercase tracking-[0.18em] text-slate-500">Autonomous digital forensics</p>
            </div>
          </div>
          <p className="text-[11px] font-bold uppercase tracking-[0.18em] text-cyan-400">Administrator access</p>
          <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white">Open the investigation console</h2>
          <p className="mt-2 text-sm leading-relaxed text-slate-400">Enter the bearer token for this TraceOS instance. The token stays in this browser tab and is sent only to the API.</p>

          <form onSubmit={submit} className="mt-7 space-y-4">
            <div>
              <label htmlFor="admin-token" className="label">
                Administrator token
              </label>
              <input id="admin-token" type="password" autoComplete="off" spellCheck={false} className="input font-mono" placeholder="Paste token from TRACEOS_ADMIN_TOKEN or backend/data/admin_token" value={token} onChange={(event) => setToken(event.target.value)} autoFocus />
            </div>
            {error && (
              <div role="alert" className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-sm text-rose-200">
                {error}
              </div>
            )}
            <button type="submit" disabled={busy} className="btn-primary w-full py-2.5">
              {busy ? 'Verifying token…' : 'Enter investigation console'}
            </button>
          </form>

          <div className="mt-7 rounded-lg border border-edge bg-ink-850/60 p-4 text-xs leading-relaxed text-slate-400">
            <p className="mb-1.5 font-semibold text-slate-300">Where is my token?</p>
            <p>
              If you did not set <code className="font-mono text-cyan-300">TRACEOS_ADMIN_TOKEN</code>, TraceOS generated one on first start. Open{' '}
              <code className="break-all font-mono text-slate-200">backend/data/admin_token</code> on the server and paste its contents here. Never share the token in chat or commit it to Git.
            </p>
          </div>
          <p className="mt-6 text-[11px] leading-relaxed text-slate-600">All data shown after sign-in comes from this TraceOS instance. Demonstration lab activity is labelled in the interface.</p>
        </section>
      </div>
    </div>
  );
}
