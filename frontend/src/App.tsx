import React, { useCallback, useEffect, useState } from 'react';
import { api, getStoredToken, ProjectConfig, setStoredToken, User } from './api';
import { AuthView } from './components/AuthView';
import { SetupWizard } from './components/SetupWizard';
import { Dashboard } from './components/Dashboard';

export type ThemeMode = 'dark' | 'light';

export const App: React.FC = () => {
  const [user, setUser] = useState<User | null>(null);
  const [project, setProject] = useState<ProjectConfig | null>(null);
  const [view, setView] = useState<'loading' | 'offline' | 'auth' | 'setup' | 'dashboard'>('loading');
  const [offlineMsg, setOfflineMsg] = useState<string>('');
  const [theme, setTheme] = useState<ThemeMode>(() => {
    const saved = localStorage.getItem('war_room_theme');
    return saved === 'light' ? 'light' : 'dark';
  });

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('war_room_theme', theme);
  }, [theme]);

  const hydrateSession = useCallback(() => {
    const token = getStoredToken();
    if (!token) {
      setView('auth');
      return;
    }
    setView('loading');
    api
      .me()
      .then((res) => {
        setUser(res.user);
        setProject(res.project);
        setView(res.project.setup_complete ? 'dashboard' : 'setup');
      })
      .catch((err: Error & { status?: number }) => {
        if (err?.status === 401) {
          setStoredToken(null);
          setView('auth');
        } else {
          // Backend temporarily stopped/restarting: keep token & let owner retry without losing session
          setOfflineMsg(err?.message || 'Backend server is not reachable.');
          setView('offline');
        }
      });
  }, []);

  useEffect(() => {
    hydrateSession();
  }, [hydrateSession]);

  const handleToggleTheme = () => {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  };

  const handleLogout = () => {
    setStoredToken(null);
    setUser(null);
    setProject(null);
    setView('auth');
  };

  if (view === 'loading') {
    return (
      <div className="auth-shell">
        <div className="card-subtitle mono">Connecting to WAR ROOM backend...</div>
      </div>
    );
  }

  if (view === 'offline') {
    return (
      <div className="auth-shell">
        <div className="auth-card" style={{ maxWidth: 420 }}>
          <div className="brand-title">WAR ROOM — BACKEND OFFLINE</div>
          <p className="card-subtitle">
            Your login session and saved credentials are intact, but the backend server is currently unreachable.
          </p>
          <div className="code-box mono" style={{ maxHeight: 80 }}>
            {offlineMsg}
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <button className="btn btn-primary" onClick={hydrateSession}>
              Retry Connection
            </button>
            <button className="btn btn-ghost" onClick={handleLogout}>
              Sign Out
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (view === 'auth' || !user || !project) {
    return (
      <AuthView
        onAuthenticated={(u, p) => {
          setUser(u);
          setProject(p);
          setView(p.setup_complete ? 'dashboard' : 'setup');
        }}
      />
    );
  }

  if (view === 'setup') {
    return (
      <SetupWizard
        user={user}
        project={project}
        onProjectUpdated={(updated) => setProject(updated)}
        onComplete={() => setView('dashboard')}
        onLogout={handleLogout}
      />
    );
  }

  return (
    <Dashboard
      user={user}
      initialProject={project}
      theme={theme}
      onToggleTheme={handleToggleTheme}
      onUserUpdated={(updatedUser) => setUser(updatedUser)}
      onOpenSetup={() => setView('setup')}
      onLogout={handleLogout}
    />
  );
};

export default App;
