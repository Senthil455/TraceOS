import { useCallback, useEffect, useState } from 'react';
import { Navigate, Route, Routes } from 'react-router-dom';
import AppLayout from './layouts/AppLayout';
import Login from './pages/Login';
import Overview from './pages/Overview';
import Events from './pages/Events';
import Investigations from './pages/Investigations';
import Files from './pages/Files';
import Services from './pages/Services';
import Security from './pages/Security';
import Reports from './pages/Reports';
import SettingsPage from './pages/Settings';
import { api, getToken, setToken as persistToken } from './services/api';
import { Spinner } from './components/ui';

export default function App() {
  const [token, setTokenState] = useState<string>(() => getToken());
  const [checking, setChecking] = useState<boolean>(() => Boolean(getToken()));

  const clearSession = useCallback(() => {
    persistToken('');
    setTokenState('');
    setChecking(false);
  }, []);

  useEffect(() => {
    const listener = () => clearSession();
    window.addEventListener('traceos:unauthorized', listener);
    return () => window.removeEventListener('traceos:unauthorized', listener);
  }, [clearSession]);

  useEffect(() => {
    const existing = getToken();
    if (!existing) {
      setChecking(false);
      return;
    }
    let active = true;
    api
      .get('/api/dashboard/overview')
      .then(() => {
        if (active) {
          setTokenState(existing);
          setChecking(false);
        }
      })
      .catch(() => {
        if (active) clearSession();
      });
    return () => {
      active = false;
    };
  }, [clearSession]);

  async function handleLogin(candidate: string) {
    persistToken(candidate);
    try {
      await api.get('/api/dashboard/overview');
      setTokenState(candidate);
    } catch (error) {
      persistToken('');
      throw error;
    }
  }

  if (checking) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-ink-950">
        <Spinner label="Verifying administrator session…" />
      </div>
    );
  }

  if (!token) return <Login onLogin={handleLogin} />;

  return (
    <Routes>
      <Route element={<AppLayout onLogout={clearSession} />}>
        <Route path="/overview" element={<Overview />} />
        <Route path="/events" element={<Events />} />
        <Route path="/investigations" element={<Investigations />} />
        <Route path="/files" element={<Files />} />
        <Route path="/services" element={<Services />} />
        <Route path="/security" element={<Security />} />
        <Route path="/reports" element={<Reports />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/overview" replace />} />
      </Route>
    </Routes>
  );
}
