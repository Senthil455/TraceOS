import { useEffect, useState } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import {
  Activity,
  Crosshair,
  FileClock,
  FileText,
  LayoutDashboard,
  LogOut,
  Menu,
  Radar,
  ScrollText,
  ServerCog,
  Settings,
  ShieldAlert,
  X,
} from 'lucide-react';
import { api } from '../services/api';
import type { IntegrationStatus, SystemInfo } from '../types';
import { Dot, cx } from '../components/ui';

const NAV = [
  { to: '/overview', label: 'Overview', icon: LayoutDashboard },
  { to: '/events', label: 'Event Explorer', icon: ScrollText },
  { to: '/investigations', label: 'Investigation Centre', icon: Radar },
  { to: '/files', label: 'File History', icon: FileClock },
  { to: '/services', label: 'Service Intelligence', icon: ServerCog },
  { to: '/security', label: 'Security Centre', icon: ShieldAlert },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings },
];

const PAGE_TITLES: Record<string, string> = {
  '/overview': 'Command overview',
  '/events': 'Event Explorer',
  '/investigations': 'Investigation Centre',
  '/files': 'File History',
  '/services': 'Service Intelligence',
  '/security': 'Security Centre',
  '/reports': 'Investigation Reports',
  '/settings': 'Platform Settings',
};

interface StatusResponse {
  status: SystemInfo;
  integrations: { openclaw: IntegrationStatus; openshell: IntegrationStatus };
}

export default function AppLayout({ onLogout }: { onLogout: () => void }) {
  const location = useLocation();
  const [open, setOpen] = useState(false);
  const [status, setStatus] = useState<StatusResponse | null>(null);

  useEffect(() => {
    let active = true;
    const load = () => {
      api
        .get<StatusResponse>('/api/system/status')
        .then((data) => {
          if (active) setStatus(data);
        })
        .catch(() => undefined);
    };
    load();
    const timer = window.setInterval(load, 20000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    setOpen(false);
  }, [location.pathname]);

  const openclaw = status?.integrations.openclaw;
  const openshell = status?.integrations.openshell;
  const collection = status?.status.last_collection;

  return (
    <div className="min-h-screen bg-ink-950 text-slate-200">
      <div className="pointer-events-none fixed inset-0 grid-bg opacity-70" />
      <div className="relative flex min-h-screen">
        {/* Mobile backdrop */}
        {open && <button className="fixed inset-0 z-30 bg-black/60 lg:hidden" aria-label="Close navigation" onClick={() => setOpen(false)} />}

        <aside
          className={cx(
            'fixed inset-y-0 left-0 z-40 flex w-[264px] flex-col border-r border-edge/80 bg-ink-900/95 backdrop-blur transition-transform duration-200 lg:sticky lg:top-0 lg:h-screen lg:translate-x-0',
            open ? 'translate-x-0' : '-translate-x-full',
          )}
        >
          <div className="flex items-center justify-between px-5 pb-5 pt-6">
            <div className="flex items-center gap-3">
              <div className="relative flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-400/30 bg-cyan-400/10 text-cyan-300 shadow-glow">
                <Crosshair className="h-5 w-5" />
              </div>
              <div>
                <p className="text-[17px] font-bold tracking-[0.14em] text-white">TRACEOS</p>
                <p className="text-[10px] font-medium uppercase tracking-[0.16em] text-slate-500">Digital forensics</p>
              </div>
            </div>
            <button className="rounded-lg p-1.5 text-slate-400 hover:text-white lg:hidden" onClick={() => setOpen(false)} aria-label="Close navigation">
              <X className="h-5 w-5" />
            </button>
          </div>

          <div className="mx-5 mb-4 rounded-lg border border-edge/70 bg-ink-850/70 px-3 py-2.5">
            <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">Observation engine</p>
            <div className="mt-1.5 flex items-center gap-2 text-xs">
              <Dot tone={collection?.status === 'ok' ? 'green' : collection?.status === 'error' || collection?.status === 'partial' ? 'amber' : 'slate'} />
              <span className="font-medium capitalize text-slate-200">{collection?.status ? collection.status.replace('_', ' ') : 'Not started'}</span>
              <span className="ml-auto font-mono text-[10px] text-slate-500">{collection?.events_created !== undefined ? `+${collection.events_created} events` : ''}</span>
            </div>
          </div>

          <nav className="flex-1 space-y-1 overflow-y-auto px-3 pb-4" aria-label="Main navigation">
            {NAV.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  className={({ isActive }) =>
                    cx(
                      'group flex items-center gap-3 rounded-lg px-3 py-2.5 text-[13px] font-medium transition-colors',
                      isActive ? 'border border-cyan-400/20 bg-cyan-400/10 text-cyan-100' : 'border border-transparent text-slate-400 hover:bg-ink-800/70 hover:text-slate-100',
                    )
                  }
                >
                  {({ isActive }) => (
                    <>
                      <Icon className={cx('h-[17px] w-[17px] shrink-0', isActive ? 'text-cyan-300' : 'text-slate-500 group-hover:text-slate-300')} />
                      {item.label}
                      {isActive && <span className="ml-auto h-1.5 w-1.5 rounded-full bg-cyan-400" />}
                    </>
                  )}
                </NavLink>
              );
            })}
          </nav>

          <div className="border-t border-edge/70 px-5 py-4">
            <div className="mb-3 flex items-center justify-between text-[11px] text-slate-500">
              <span className="font-mono">v1.0.0</span>
              <span>Local-first forensics</span>
            </div>
            <button onClick={onLogout} className="flex w-full items-center justify-center gap-2 rounded-lg border border-edge bg-ink-800/60 px-3 py-2 text-xs font-semibold text-slate-300 hover:border-rose-500/40 hover:text-rose-200">
              <LogOut className="h-3.5 w-3.5" /> End admin session
            </button>
          </div>
        </aside>

        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-20 border-b border-edge/70 bg-ink-950/85 backdrop-blur-md">
            <div className="flex h-16 items-center gap-3 px-4 sm:px-6 lg:px-8">
              <button className="rounded-lg border border-edge p-2 text-slate-300 lg:hidden" onClick={() => setOpen(true)} aria-label="Open navigation">
                <Menu className="h-4 w-4" />
              </button>
              <div className="min-w-0">
                <p className="truncate text-sm font-semibold text-slate-100">{PAGE_TITLES[location.pathname] || 'TraceOS'}</p>
                <p className="hidden text-[11px] text-slate-500 sm:block">{status?.status.host.hostname ? `Host ${status.status.host.hostname}` : 'Autonomous digital forensics platform'}</p>
              </div>
              <div className="ml-auto flex items-center gap-2">
                <div className="hidden items-center gap-2 rounded-lg border border-edge bg-ink-900/80 px-3 py-1.5 text-[11px] md:flex" title={openclaw?.available ? openclaw.version || 'OpenClaw available' : openclaw?.error || 'OpenClaw unavailable'}>
                  <Dot tone={openclaw?.available ? 'green' : 'amber'} />
                  <span className="font-semibold text-slate-300">OpenClaw</span>
                  <span className="text-slate-500">{openclaw?.available ? 'connected' : 'local fallback'}</span>
                </div>
                <div className="hidden items-center gap-2 rounded-lg border border-edge bg-ink-900/80 px-3 py-1.5 text-[11px] xl:flex" title={openshell?.explanation || 'OpenShell status'}>
                  <Dot tone={openshell?.enforcement_active ? 'green' : openshell?.available ? 'cyan' : 'amber'} />
                  <span className="font-semibold text-slate-300">OpenShell</span>
                  <span className="text-slate-500">{openshell?.enforcement_active ? 'enforcing' : openshell?.available ? 'detected' : 'not installed'}</span>
                </div>
                <div className="flex items-center gap-2 rounded-lg border border-cyan-500/20 bg-cyan-500/[0.06] px-3 py-1.5 text-[11px]">
                  <Activity className="h-3.5 w-3.5 text-cyan-300" />
                  <span className="hidden font-medium text-cyan-100 sm:inline">Read-only evidence tools</span>
                </div>
              </div>
            </div>
          </header>

          <main className="mx-auto w-full max-w-[1540px] flex-1 px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
            <Outlet />
          </main>

          <footer className="border-t border-edge/50 px-6 py-4 text-center text-[11px] text-slate-600">
            TraceOS · Every Change Has a Story. Uncover It. · Causal explanations are hypotheses and need human verification.
          </footer>
        </div>
      </div>
    </div>
  );
}
