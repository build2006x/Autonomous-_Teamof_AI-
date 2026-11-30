import React, { useEffect, useState } from 'react';
import { api, getStoredToken, ProjectConfig, setStoredToken, User } from './api';
import { AuthView } from './components/AuthView';
import { SetupWizard } from './components/SetupWizard';
import { Dashboard } from './components/Dashboard';

export type ThemeMode = 'dark' | 'light';

export const App: React.FC = () => {
  const [user, setUser] = useState<User | null>(null);
  const [project, setProject] = useState<ProjectConfig | null>(null);
  const [view, setView] = useState<'loading' | 'auth' | 'setup' | 'dashboard'>('loading');
  const [theme, setTheme] = useState<ThemeMode>(() => {
    const saved = localStorage.getItem('war_room_theme');
    return saved === 'light' ? 'light' : 'dark';
  });

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('war_room_theme', theme);
  }, [theme]);

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setView('auth');
      return;
    }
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
        }
        setView('auth');
      });
  }, []);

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
      onOpenSetup={() => setView('setup')}
      onLogout={handleLogout}
    />
  );
};

export default App;
