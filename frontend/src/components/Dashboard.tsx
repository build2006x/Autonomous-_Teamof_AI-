import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  Archive,
  Code2,
  FileCode2,
  Flame,
  GitBranch,
  GitPullRequest,
  Globe,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Moon,
  Play,
  RefreshCw,
  Settings,
  ShieldAlert,
  Square,
  Sun,
  Terminal,
  Trash2,
  User as UserIcon,
} from 'lucide-react';
import {
  AgentEvent,
  api,
  DashboardPayload,
  IncidentReport,
  ProjectConfig,
  RepoFileEntry,
  User,
} from '../api';
import { ThemeMode } from '../App';
import { IncidentModal } from './IncidentModal';

interface DashboardProps {
  user: User;
  initialProject: ProjectConfig;
  theme: ThemeMode;
  onToggleTheme: () => void;
  onUserUpdated: (user: User) => void;
  onOpenSetup: () => void;
  onLogout: () => void;
}

type NavTab = 'overview' | 'incidents' | 'repository' | 'logs' | 'archive' | 'profile';

function formatTermTime(iso: string): string {
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleTimeString([], {
      hour12: false,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return iso;
  }
}

function formatLocalDateTime(iso: string): string {
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString([], { hour12: false });
  } catch {
    return iso;
  }
}

export const Dashboard: React.FC<DashboardProps> = ({
  user,
  initialProject,
  theme,
  onToggleTheme,
  onUserUpdated,
  onOpenSetup,
  onLogout,
}) => {
  const [tab, setTab] = useState<NavTab>('overview');
  const [data, setData] = useState<DashboardPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState<string | null>(null);
  const [backendError, setBackendError] = useState<string | null>(null);
  const [selectedIncident, setSelectedIncident] = useState<IncidentReport | null>(null);
  const [focusedIncidentId, setFocusedIncidentId] = useState<number | null>(null);
  const [incidentFilter, setIncidentFilter] = useState<'active' | 'rejected'>('active');
  const [archivedEvents, setArchivedEvents] = useState<AgentEvent[]>([]);
  const [archiveLoading, setArchiveLoading] = useState(false);

  // Profile & Email OTP password change state
  const [profileName, setProfileName] = useState(user.name);
  const [otpSent, setOtpSent] = useState(false);
  const [otpCode, setOtpCode] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [profileMsg, setProfileMsg] = useState<string | null>(null);
  const [profileErr, setProfileErr] = useState<string | null>(null);

  // Repository explorer state
  const [repoFiles, setRepoFiles] = useState<RepoFileEntry[]>([]);
  const [activeFile, setActiveFile] = useState<{ path: string; content: string } | null>(null);
  const [repoLoading, setRepoLoading] = useState(false);

  const feedRef = useRef<HTMLDivElement | null>(null);

  const fetchDashboard = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const payload = await api.getDashboard();
      setData(payload);
      setBackendError(null);
    } catch (err) {
      setBackendError(
        err instanceof Error
          ? `Backend API unreachable or returned error: ${err.message}`
          : 'Backend API unavailable'
      );
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchDashboard();
    const timer = window.setInterval(() => fetchDashboard(true), 5000);
    return () => window.clearInterval(timer);
  }, [fetchDashboard]);

  useEffect(() => {
    if (feedRef.current) {
      feedRef.current.scrollTop = feedRef.current.scrollHeight;
    }
  }, [data?.agent_events?.length]);

  const loadRepoTree = useCallback(async () => {
    setRepoLoading(true);
    try {
      const res = await api.getRepoTree();
      setRepoFiles(res.files);
      setBackendError(null);
    } catch (err) {
      setBackendError(err instanceof Error ? err.message : 'Could not load repository tree');
    } finally {
      setRepoLoading(false);
    }
  }, []);

  useEffect(() => {
    if (tab === 'repository' && repoFiles.length === 0 && (data?.project || initialProject).repo_full_name) {
      loadRepoTree();
    }
  }, [tab, repoFiles.length, loadRepoTree, data?.project, initialProject]);

  const loadArchivedEvents = useCallback(async () => {
    setArchiveLoading(true);
    try {
      const res = await api.getArchivedEvents();
      setArchivedEvents(res.archived_events);
    } catch (err) {
      setBackendError(err instanceof Error ? err.message : 'Could not load archived logs');
    } finally {
      setArchiveLoading(false);
    }
  }, []);

  useEffect(() => {
    if (tab === 'archive') {
      loadArchivedEvents();
    }
  }, [tab, loadArchivedEvents]);

  const project = data?.project || initialProject;
  const metrics = data?.metrics || {
    total_checks: 0,
    healthy_checks: 0,
    uptime_percentage: null,
    avg_latency_ms: null,
  };
  const healthChecks = data?.health_checks || [];
  const incidents = data?.incidents || [];
  const activeIncidents = incidents.filter((i) => i.status !== 'rejected' && i.status !== 'dismissed');
  const rejectedIncidents = incidents.filter((i) => i.status === 'rejected' || i.status === 'dismissed');
  const agentEvents = data?.agent_events || [];
  const archivedCount = data?.archived_events_count || 0;
  const pendingCount = activeIncidents.filter((i) => i.status === 'pending_approval').length;

  const focusedIncident =
    activeIncidents.find((i) => i.id === focusedIncidentId) || activeIncidents[0] || null;

  const missingConfigs: string[] = [];
  if (!project.github_connected || !project.repo_full_name) {
    missingConfigs.push('GitHub repository not connected');
  }
  if (!project.sentry_verified) {
    missingConfigs.push('Sentry API key not configured/validated');
  }
  if (!project.app_url || !project.url_verified) {
    missingConfigs.push('Application URL not configured/verified');
  }

  const handleToggleMonitoring = async () => {
    setBackendError(null);
    setActionLoading('monitor');
    try {
      if (project.monitoring_active) {
        await api.stopMonitoring();
      } else {
        await api.startMonitoring();
      }
      await fetchDashboard(true);
    } catch (err) {
      setBackendError(err instanceof Error ? err.message : 'Failed to toggle monitoring');
    } finally {
      setActionLoading(null);
    }
  };

  const handleCheckNow = async () => {
    setBackendError(null);
    setActionLoading('ping');
    try {
      await api.checkNow();
      await fetchDashboard(true);
    } catch (err) {
      setBackendError(err instanceof Error ? err.message : 'Health check failed');
    } finally {
      setActionLoading(null);
    }
  };

  const handleSimulateIncident = async () => {
    setBackendError(null);
    setActionLoading('simulate');
    try {
      const res = await api.simulateIncident();
      setFocusedIncidentId(res.incident.id);
      await fetchDashboard(true);
    } catch (err) {
      setBackendError(err instanceof Error ? err.message : 'Incident pipeline failed');
    } finally {
      setActionLoading(null);
    }
  };

  const handleOpenFile = async (path: string) => {
    setBackendError(null);
    try {
      const file = await api.readRepoFile(path);
      setActiveFile({ path: file.path, content: file.content });
    } catch (err) {
      setBackendError(err instanceof Error ? err.message : 'Could not read file');
    }
  };

  const handleApproveIncident = async (incidentId: number) => {
    setBackendError(null);
    setActionLoading(`approve-${incidentId}`);
    try {
      await api.approveIncident(incidentId);
      await fetchDashboard(true);
    } catch (err) {
      setBackendError(err instanceof Error ? err.message : 'Approve & GitHub PR failed');
    } finally {
      setActionLoading(null);
    }
  };

  const handleRejectIncident = async (incidentId: number) => {
    setBackendError(null);
    setActionLoading(`reject-${incidentId}`);
    try {
      await api.rejectIncident(incidentId);
      if (focusedIncidentId === incidentId) setFocusedIncidentId(null);
      await fetchDashboard(true);
    } catch (err) {
      setBackendError(err instanceof Error ? err.message : 'Reject failed');
    } finally {
      setActionLoading(null);
    }
  };

  const handleClearLogs = async () => {
    setBackendError(null);
    setActionLoading('clear-logs');
    try {
      await api.clearAgentEvents();
      await fetchDashboard(true);
    } catch (err) {
      setBackendError(err instanceof Error ? err.message : 'Failed to clear logs');
    } finally {
      setActionLoading(null);
    }
  };

  const healthBadgeClass =
    project.health_status === 'healthy'
      ? 'badge-healthy'
      : project.health_status === 'down'
        ? 'badge-danger'
        : project.health_status === 'degraded'
          ? 'badge-warning'
          : 'badge-neutral';

  // Extract real stack trace, file_path, and line_number from focused incident's Sentry payload
  const focusedSentry = focusedIncident?.sentry_error_details;
  const focusedLocation =
    focusedSentry?.file_path
      ? `${focusedSentry.file_path}:${focusedSentry.line_number ?? '?'}`
      : null;

  const focusedStackLines: string[] = [];
  if (focusedSentry?.stack_trace) {
    focusedStackLines.push(...focusedSentry.stack_trace.split('\n'));
  } else if (focusedIncident) {
    for (const iss of focusedSentry?.issues || []) {
      for (const exc of iss.exceptions || []) {
        focusedStackLines.push(`${exc.type || 'Exception'}: ${exc.value || ''}`);
        for (const f of exc.frames || []) {
          focusedStackLines.push(
            `  at ${f.function || '<anonymous>'} (${f.filename || 'unknown'}:${f.lineNo ?? '?'})`
          );
        }
      }
    }
  }
  const focusedDiffLines = (focusedIncident?.proposed_patch?.diff || '').split('\n');

  return (
    <div className="app-layout">
      {/* Sidebar */}
      <aside className="sidebar">
        <div className="brand-mark">
          <div className="brand-icon">
            <ShieldAlert size={15} />
          </div>
          <div>
            <div className="brand-title">WAR ROOM</div>
            <div className="brand-sub mono">dev-mode v1.0</div>
          </div>
        </div>

        <nav className="sidebar-nav">
          <button
            className={`nav-item ${tab === 'overview' ? 'active' : ''}`}
            onClick={() => setTab('overview')}
          >
            <span className="nav-item-left">
              <LayoutDashboard size={14} /> Overview
            </span>
          </button>

          <button
            className={`nav-item ${tab === 'incidents' ? 'active' : ''}`}
            onClick={() => setTab('incidents')}
          >
            <span className="nav-item-left">
              <AlertTriangle size={14} /> Incidents
            </span>
            {pendingCount > 0 && <span className="badge badge-danger">{pendingCount}</span>}
          </button>

          <button
            className={`nav-item ${tab === 'repository' ? 'active' : ''}`}
            onClick={() => setTab('repository')}
          >
            <span className="nav-item-left">
              <Code2 size={14} /> Repository
            </span>
          </button>

          <button
            className={`nav-item ${tab === 'logs' ? 'active' : ''}`}
            onClick={() => setTab('logs')}
          >
            <span className="nav-item-left">
              <Terminal size={14} /> Health Logs
            </span>
          </button>

          <button
            className={`nav-item ${tab === 'archive' ? 'active' : ''}`}
            onClick={() => setTab('archive')}
          >
            <span className="nav-item-left">
              <Archive size={14} /> Archived Logs
            </span>
            {archivedCount > 0 && <span className="badge badge-neutral">{archivedCount}</span>}
          </button>

          <button
            className={`nav-item ${tab === 'profile' ? 'active' : ''}`}
            onClick={() => {
              setTab('profile');
              setProfileErr(null);
              setProfileMsg(null);
            }}
          >
            <span className="nav-item-left">
              <UserIcon size={14} /> Profile &amp; Security
            </span>
          </button>

          <button className="nav-item" onClick={onOpenSetup}>
            <span className="nav-item-left">
              <Settings size={14} /> Config &amp; Keys
            </span>
          </button>
        </nav>

        <div className="sidebar-footer">
          <div className="card card-compact" style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                MONITOR_JOB
              </span>
              <span className={`badge ${project.monitoring_active ? 'badge-healthy' : 'badge-neutral'}`}>
                <span className="status-dot" />
                {project.monitoring_active ? 'ACTIVE' : 'STOPPED'}
              </span>
            </div>
            <div className="card-subtitle mono">
              interval={project.monitor_interval_seconds || 60}s
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '0 2px' }}>
            <div style={{ overflow: 'hidden' }}>
              <div style={{ fontSize: 12, fontWeight: 600, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                {user.name}
              </div>
              <div className="card-subtitle mono" style={{ fontSize: 10.5, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                {user.email}
              </div>
            </div>
            <button className="btn btn-ghost btn-sm" onClick={onLogout} title="Sign Out">
              <LogOut size={13} />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="main-area">
        <header className="topbar">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
            <span className="mono" style={{ fontSize: 13, fontWeight: 600 }}>
              {tab === 'overview' && '/war-room/overview'}
              {tab === 'incidents' && '/war-room/incidents'}
              {tab === 'repository' && '/war-room/repository'}
              {tab === 'logs' && '/war-room/health-logs'}
              {tab === 'archive' && '/war-room/archived-logs'}
              {tab === 'profile' && '/war-room/profile'}
            </span>
            {project.app_url && (
              <span className="badge badge-neutral mono" style={{ maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                <Globe size={11} /> {project.app_url}
              </span>
            )}
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <button
              className="btn btn-sm"
              onClick={onToggleTheme}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
            >
              {theme === 'dark' ? <Sun size={13} /> : <Moon size={13} />}
              {theme === 'dark' ? 'Light' : 'Dark'}
            </button>

            <button
              className="btn btn-sm"
              onClick={handleCheckNow}
              disabled={actionLoading !== null || !project.app_url}
              title="Run live HTTP health check now"
            >
              <RefreshCw size={12} />
              {actionLoading === 'ping' ? 'Pinging...' : 'Ping Now'}
            </button>

            <button
              className="btn btn-sm"
              onClick={handleSimulateIncident}
              disabled={actionLoading !== null}
              title="Trigger real Sentry fetch + Python incident_analyzer.py pipeline"
            >
              <Flame size={12} />
              {actionLoading === 'simulate' ? 'Running...' : 'Trigger Incident'}
            </button>

            <button
              className={`btn btn-sm ${project.monitoring_active ? 'btn-danger' : 'btn-emerald'}`}
              onClick={handleToggleMonitoring}
              disabled={actionLoading !== null || !project.app_url}
            >
              {project.monitoring_active ? (
                <>
                  <Square size={11} /> Stop Agent Monitoring
                </>
              ) : (
                <>
                  <Play size={11} /> Start Agent Monitoring
                </>
              )}
            </button>
          </div>
        </header>

        <main className="content">
          {backendError && (
            <div className="alert alert-error">
              <AlertCircle size={14} style={{ flexShrink: 0, marginTop: 1 }} />
              <span className="mono">{backendError}</span>
            </div>
          )}

          {missingConfigs.length > 0 && (
            <div className="alert alert-warning" style={{ justifyContent: 'space-between', alignItems: 'center' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <AlertTriangle size={14} style={{ flexShrink: 0 }} />
                <span>
                  Missing configuration: <strong>{missingConfigs.join(' · ')}</strong>
                </span>
              </div>
              <button className="btn btn-sm" onClick={onOpenSetup}>
                Configure Now
              </button>
            </div>
          )}

          {loading && !data ? (
            <div className="empty-state mono">Fetching live state from /api/dashboard...</div>
          ) : (
            <>
              {/* OVERVIEW TAB */}
              {tab === 'overview' && (
                <>
                  {/* Compact 1px-border Metric Cards */}
                  <div className="metrics-grid">
                    <div className="card card-compact">
                      <div className="card-header" style={{ marginBottom: 2 }}>
                        <span className="card-subtitle mono">APP_HEALTH</span>
                        <span className={`badge ${healthBadgeClass}`}>
                          <span className="status-dot" />
                          {project.health_status.toUpperCase()}
                        </span>
                      </div>
                      <div className="metric-value">
                        {project.last_status_code ? `HTTP ${project.last_status_code}` : '—'}
                      </div>
                      <div className="metric-meta mono">
                        {project.last_latency_ms != null
                          ? `latency=${project.last_latency_ms}ms · uptime=${metrics.uptime_percentage ?? '—'}%`
                          : 'No health checks recorded yet'}
                      </div>
                    </div>

                    <div className="card card-compact">
                      <div className="card-header" style={{ marginBottom: 2 }}>
                        <span className="card-subtitle mono">AGENT_MONITOR</span>
                        <Activity
                          size={14}
                          color={project.monitoring_active ? 'var(--green)' : 'var(--text-muted)'}
                        />
                      </div>
                      <div className="metric-value">
                        {project.monitoring_active ? 'RUNNING' : 'IDLE'}
                      </div>
                      <div className="metric-meta mono">
                        checks={metrics.total_checks} · every {Math.round((project.monitor_interval_seconds || 60) / 60)}m
                      </div>
                    </div>

                    <div className="card card-compact">
                      <div className="card-header" style={{ marginBottom: 2 }}>
                        <span className="card-subtitle mono">INCIDENTS</span>
                        <AlertTriangle
                          size={14}
                          color={pendingCount > 0 ? 'var(--amber)' : 'var(--text-muted)'}
                        />
                      </div>
                      <div className="metric-value">{activeIncidents.length}</div>
                      <div className="metric-meta mono">
                        pending={pendingCount} · pr_opened={activeIncidents.filter((i) => i.status === 'pr_opened').length}
                      </div>
                    </div>

                    <div className="card card-compact">
                      <div className="card-header" style={{ marginBottom: 2 }}>
                        <span className="card-subtitle mono">INTEGRATIONS</span>
                        <span className={`badge ${missingConfigs.length === 0 ? 'badge-healthy' : 'badge-warning'}`}>
                          {missingConfigs.length === 0 ? 'READY' : 'INCOMPLETE'}
                        </span>
                      </div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 4, marginTop: 5 }}>
                        <div className="mono" style={{ fontSize: 11.5, display: 'flex', alignItems: 'center', gap: 6 }}>
                          <GitBranch size={12} />
                          <span>{project.repo_full_name || 'GitHub: not configured'}</span>
                        </div>
                        <div className="mono" style={{ fontSize: 11.5, display: 'flex', alignItems: 'center', gap: 6 }}>
                          <KeyRound size={12} />
                          <span>
                            {project.sentry_verified
                              ? `Sentry: ${project.sentry_org}/${project.sentry_project}`
                              : 'Sentry: not configured'}
                          </span>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Live Terminal-Style Agent Feed */}
                  <div className="code-panel">
                    <div className="code-panel-header">
                      <span className="mono" style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                        <Terminal size={13} /> LIVE AGENT FEED
                      </span>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <span className="card-subtitle mono">
                          {agentEvents.length} live · {archivedCount} archived
                        </span>
                        <button
                          className="btn btn-sm"
                          onClick={handleClearLogs}
                          disabled={actionLoading !== null || agentEvents.length === 0}
                          title="Move current logs to Archived Logs"
                        >
                          <Trash2 size={11} />
                          {actionLoading === 'clear-logs' ? 'Archiving...' : 'Clear Logs'}
                        </button>
                        {archivedCount > 0 && (
                          <button className="btn btn-sm" onClick={() => setTab('archive')}>
                            <Archive size={11} /> Archive
                          </button>
                        )}
                      </div>
                    </div>
                    <div className="terminal-feed" ref={feedRef}>
                      {agentEvents.length === 0 ? (
                        <div className="term-info">
                          No agent events recorded yet. Start Agent Monitoring, Ping Now, or Trigger Incident to stream real backend steps.
                        </div>
                      ) : (
                        agentEvents.map((ev) => (
                          <div key={ev.id} className="term-line">
                            <span className="term-ts">[{formatTermTime(ev.created_at)}]</span>
                            <span className={`term-stage term-${ev.level}`}>[{ev.stage}]</span>
                            <span className={`term-${ev.level === 'info' ? 'info' : ev.level}`}>
                              {ev.message}
                            </span>
                          </div>
                        ))
                      )}
                    </div>
                  </div>

                  {/* Stack Trace & Patch Diff Code Panels for Focused Incident */}
                  <div className="code-split-grid">
                    <div className="code-panel">
                      <div className="code-panel-header">
                        <span className="mono">
                          STACK TRACE {focusedIncident ? `· INC-${focusedIncident.id}` : ''}
                          {focusedLocation ? ` · ${focusedLocation}` : ''}
                        </span>
                        {focusedIncident && (
                          <button
                            className="btn btn-sm"
                            onClick={() => setSelectedIncident(focusedIncident)}
                          >
                            Full Report
                          </button>
                        )}
                      </div>
                      {focusedIncident ? (
                        focusedStackLines.length > 0 ? (
                          <div className="code-box">{focusedStackLines.join('\n')}</div>
                        ) : (
                          <div style={{ padding: 10 }}>
                            <div className="empty-state mono">
                              <div>
                                {focusedIncident.sentry_error_details?.reason ||
                                  'No Sentry exception frames returned for this incident.'}
                              </div>
                              <div>root_cause: {focusedIncident.root_cause}</div>
                            </div>
                          </div>
                        )
                      ) : (
                        <div style={{ padding: 10 }}>
                          <div className="empty-state mono">
                            No incidents yet. Stack traces from Sentry will render here when an error is captured.
                          </div>
                        </div>
                      )}
                    </div>

                    <div className="code-panel">
                      <div className="code-panel-header">
                        <span className="mono">
                          PATCH DIFF
                          {focusedIncident?.proposed_patch?.patch_id
                            ? ` #${focusedIncident.proposed_patch.patch_id}`
                            : ''}
                          {focusedIncident?.proposed_patch?.file_path
                            ? ` · ${focusedIncident.proposed_patch.file_path}`
                            : ''}
                          {focusedIncident?.proposed_patch?.function_name
                            ? `::${focusedIncident.proposed_patch.function_name}()`
                            : ''}
                        </span>
                        {focusedIncident?.sandbox_result && (
                          <span
                            className={`badge ${
                              focusedIncident.sandbox_result.passed ? 'badge-healthy' : 'badge-danger'
                            }`}
                          >
                            sandbox {focusedIncident.sandbox_result.tests_passed ?? 0}/
                            {focusedIncident.sandbox_result.tests_run ?? 0}
                          </span>
                        )}
                      </div>
                      {focusedIncident?.proposed_patch?.diff ? (
                        <div className="code-box">
                          {focusedDiffLines.map((line, i) => {
                            if (line.startsWith('+') && !line.startsWith('+++')) {
                              return (
                                <span key={i} className="diff-add">
                                  {line}
                                </span>
                              );
                            }
                            if (line.startsWith('-') && !line.startsWith('---')) {
                              return (
                                <span key={i} className="diff-del">
                                  {line}
                                </span>
                              );
                            }
                            if (line.startsWith('@@')) {
                              return (
                                <span key={i} className="diff-hunk">
                                  {line}
                                </span>
                              );
                            }
                            return <div key={i}>{line}</div>;
                          })}
                        </div>
                      ) : (
                        <div style={{ padding: 10 }}>
                          <div className="empty-state mono">
                            No proposed patch yet. Diffs generated by incident_analyzer.py will render here.
                          </div>
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Incidents List & Health Pulse */}
                  <div className="two-col-grid">
                    <div className="card">
                      <div className="card-header">
                        <div className="card-title mono">INCIDENT_REPORTS ({activeIncidents.length})</div>
                        <button className="btn btn-sm" onClick={() => setTab('incidents')}>
                          All
                        </button>
                      </div>

                      {activeIncidents.length === 0 ? (
                        <div className="empty-state mono">
                          No active incidents. Rejected incidents are archived under the Incidents tab.
                        </div>
                      ) : (
                        <div className="list-stack">
                          {activeIncidents.slice(0, 5).map((inc) => (
                            <div
                              key={inc.id}
                              className={`incident-row ${focusedIncident?.id === inc.id ? 'selected' : ''}`}
                              style={{ cursor: 'pointer' }}
                              onClick={() => setFocusedIncidentId(inc.id)}
                            >
                              <div style={{ minWidth: 0 }}>
                                <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 3 }}>
                                  <span
                                    className={`badge ${
                                      inc.severity === 'CRITICAL'
                                        ? 'badge-danger'
                                        : inc.severity === 'HIGH'
                                          ? 'badge-warning'
                                          : 'badge-indigo'
                                    }`}
                                  >
                                    {inc.severity}
                                  </span>
                                  <span className="card-subtitle mono">INC-{inc.id}</span>
                                </div>
                                <div style={{ fontSize: 12.5, fontWeight: 600, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                                  {inc.title}
                                </div>
                              </div>

                              <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                                <span
                                  className={`badge ${
                                    inc.status === 'pr_opened'
                                      ? 'badge-healthy'
                                      : inc.status === 'pending_approval'
                                        ? 'badge-warning'
                                        : 'badge-neutral'
                                  }`}
                                >
                                  {inc.status === 'pr_opened' && <GitPullRequest size={10} />}
                                  {inc.status}
                                </span>
                                <button
                                  className="btn btn-sm"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setSelectedIncident(inc);
                                  }}
                                >
                                  Review
                                </button>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    <div className="card">
                      <div className="card-header">
                        <div className="card-title mono">
                          HEALTH_PINGS ({healthChecks.length})
                        </div>
                        <span className="card-subtitle mono">
                          avg={metrics.avg_latency_ms != null ? `${metrics.avg_latency_ms}ms` : '—'}
                        </span>
                      </div>

                      {healthChecks.length === 0 ? (
                        <div className="empty-state mono">
                          No health check pings recorded yet.
                        </div>
                      ) : (
                        <>
                          <div className="pulse-bars">
                            {[...healthChecks]
                              .slice(0, 24)
                              .reverse()
                              .map((hc) => {
                                const height = Math.max(
                                  25,
                                  Math.min(100, Math.round(((hc.latency_ms || 150) / 1000) * 100))
                                );
                                return (
                                  <div
                                    key={hc.id}
                                    className={`pulse-bar ${hc.is_healthy ? 'ok' : 'fail'}`}
                                    style={{ height: `${height}%` }}
                                    title={`${hc.checked_at} · HTTP ${hc.status_code ?? 'ERR'} · ${hc.latency_ms ?? 0}ms`}
                                  />
                                );
                              })}
                          </div>

                          <div style={{ marginTop: 10 }}>
                            <table className="table mono">
                              <thead>
                                <tr>
                                  <th>Time</th>
                                  <th>Status</th>
                                  <th>Latency</th>
                                </tr>
                              </thead>
                              <tbody>
                                {healthChecks.slice(0, 5).map((hc) => (
                                  <tr key={hc.id}>
                                    <td>{formatTermTime(hc.checked_at)}</td>
                                    <td>
                                      <span className={`badge ${hc.is_healthy ? 'badge-healthy' : 'badge-danger'}`}>
                                        {hc.status_code ? `HTTP ${hc.status_code}` : 'FAIL'}
                                      </span>
                                    </td>
                                    <td>{hc.latency_ms ?? 0}ms</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </>
                      )}
                    </div>
                  </div>
                </>
              )}

              {/* INCIDENTS TAB */}
              {tab === 'incidents' && (
                <div className="card">
                  <div className="card-header">
                    <div className="card-title mono">
                      {incidentFilter === 'active'
                        ? `ACTIVE_INCIDENTS (${activeIncidents.length})`
                        : `REJECTED_INCIDENTS (${rejectedIncidents.length})`}
                    </div>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button
                        className={`btn btn-sm ${incidentFilter === 'active' ? 'btn-primary' : ''}`}
                        onClick={() => setIncidentFilter('active')}
                      >
                        Active ({activeIncidents.length})
                      </button>
                      <button
                        className={`btn btn-sm ${incidentFilter === 'rejected' ? 'btn-primary' : ''}`}
                        onClick={() => setIncidentFilter('rejected')}
                      >
                        Rejected ({rejectedIncidents.length})
                      </button>
                    </div>
                  </div>
                  {(incidentFilter === 'active' ? activeIncidents : rejectedIncidents).length === 0 ? (
                    <div className="empty-state mono">
                      {incidentFilter === 'active'
                        ? 'No active incidents.'
                        : 'No rejected incidents.'}
                    </div>
                  ) : (
                    <div className="list-stack">
                      {(incidentFilter === 'active' ? activeIncidents : rejectedIncidents).map((inc) => (
                        <div
                          key={inc.id}
                          className="incident-row"
                          style={{ cursor: 'pointer' }}
                          onClick={() => setSelectedIncident(inc)}
                        >
                          <div style={{ minWidth: 0, flex: 1 }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 4 }}>
                              <span
                                className={`badge ${
                                  inc.severity === 'CRITICAL'
                                    ? 'badge-danger'
                                    : inc.severity === 'HIGH'
                                      ? 'badge-warning'
                                      : 'badge-indigo'
                                }`}
                              >
                                {inc.severity}
                              </span>
                              <span className="card-subtitle mono">INC-{inc.id}</span>
                              <span className="card-subtitle mono">{inc.triggered_at}</span>
                            </div>
                            <div style={{ fontSize: 13, fontWeight: 600 }}>{inc.title}</div>
                            <div className="card-subtitle" style={{ marginTop: 3 }}>
                              {inc.summary}
                            </div>
                          </div>

                          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
                            <span
                              className={`badge ${
                                inc.status === 'pr_opened'
                                  ? 'badge-healthy'
                                  : inc.status === 'pending_approval'
                                    ? 'badge-warning'
                                    : inc.status === 'rejected' || inc.status === 'escalated'
                                      ? 'badge-danger'
                                      : 'badge-neutral'
                              }`}
                            >
                              {inc.status}
                            </span>
                            {inc.status === 'pending_approval' && (
                              <>
                                <button
                                  className="btn btn-sm btn-emerald"
                                  disabled={actionLoading !== null}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleApproveIncident(inc.id);
                                  }}
                                >
                                  {actionLoading === `approve-${inc.id}` ? 'Approving...' : 'Approve'}
                                </button>
                                <button
                                  className="btn btn-sm btn-danger"
                                  disabled={actionLoading !== null}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleRejectIncident(inc.id);
                                  }}
                                >
                                  {actionLoading === `reject-${inc.id}` ? 'Rejecting...' : 'Reject'}
                                </button>
                              </>
                            )}
                            <button
                              className="btn btn-sm"
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedIncident(inc);
                              }}
                            >
                              Inspect
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* REPOSITORY TAB */}
              {tab === 'repository' && (
                <div className="card">
                  <div className="card-header">
                    <div>
                      <div className="card-title mono">
                        <GitBranch size={14} /> {project.repo_full_name || 'No Repository Configured'}
                      </div>
                      <div className="card-subtitle mono">
                        branch={project.repo_default_branch} · files={repoFiles.length}
                      </div>
                    </div>
                    <button
                      className="btn btn-sm"
                      onClick={loadRepoTree}
                      disabled={repoLoading || !project.repo_full_name}
                    >
                      <RefreshCw size={12} /> Refresh
                    </button>
                  </div>

                  {!project.repo_full_name ? (
                    <div className="empty-state mono">
                      <span>GitHub repository is not connected.</span>
                      <div>
                        <button className="btn btn-sm" onClick={onOpenSetup}>
                          Connect GitHub Repository
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="file-browser">
                      <div className="file-list">
                        {repoFiles.map((f) => (
                          <button
                            key={f.path}
                            className={`file-btn mono ${activeFile?.path === f.path ? 'active' : ''}`}
                            onClick={() => handleOpenFile(f.path)}
                          >
                            <FileCode2 size={12} style={{ flexShrink: 0 }} />
                            <span>{f.path}</span>
                          </button>
                        ))}
                        {repoFiles.length === 0 && (
                          <div className="card-subtitle mono" style={{ padding: 8 }}>
                            {repoLoading ? 'Loading tree...' : 'Empty repository tree.'}
                          </div>
                        )}
                      </div>

                      <div className="code-panel">
                        <div className="code-panel-header mono">
                          {activeFile ? activeFile.path : 'SELECT A FILE'}
                        </div>
                        <div className="code-box" style={{ maxHeight: 430 }}>
                          {activeFile
                            ? activeFile.content
                            : '// Click any file on the left to fetch its live source from GitHub.'}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* HEby ALTH LOGS TAB */}
              {tab === 'logs' && (
                <div className="card">
                  <div className="card-header">
                    <div className="card-title mono">HEALTH_CHECK_HISTORY</div>
                    <span className="card-subtitle mono">{project.app_url || 'URL not configured'}</span>
                  </div>
                  {healthChecks.length === 0 ? (
                    <div className="empty-state mono">No health check records in database yet.</div>
                  ) : (
                    <table className="table mono">
                      <thead>
                        <tr>
                          <th>ID</th>
                          <th>Timestamp (Local)</th>
                          <th>Status</th>
                          <th>Latency</th>
                          <th>Error</th>
                        </tr>
                      </thead>
                      <tbody>
                        {healthChecks.map((hc) => (
                          <tr key={hc.id}>
                            <td>#{hc.id}</td>
                            <td>{formatLocalDateTime(hc.checked_at)}</td>
                            <td>
                              <span className={`badge ${hc.is_healthy ? 'badge-healthy' : 'badge-danger'}`}>
                                {hc.status_code ? `HTTP ${hc.status_code}` : 'UNREACHABLE'}
                              </span>
                            </td>
                            <td>{hc.latency_ms ?? 0}ms</td>
                            <td>{hc.error_message || 'OK'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              )}
              {/* ARCHIVED LOGS TAB */}
              {tab === 'archive' && (
                <div className="code-panel">
                  <div className="code-panel-header">
                    <span className="mono" style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                      <Archive size={13} /> ARCHIVED AGENT LOGS ({archivedEvents.length})
                    </span>
                    <button className="btn btn-sm" onClick={loadArchivedEvents} disabled={archiveLoading}>
                      <RefreshCw size={12} /> Refresh
                    </button>
                  </div>
                  <div className="terminal-feed" style={{ maxHeight: 520 }}>
                    {archivedEvents.length === 0 ? (
                      <div className="term-info">
                        No archived logs yet. Click Clear Logs in the Live Agent Feed to move past logs here.
                      </div>
                    ) : (
                      archivedEvents.map((ev) => (
                        <div key={ev.id} className="term-line">
                          <span className="term-ts">[{formatTermTime(ev.created_at)}]</span>
                          <span className={`term-stage term-${ev.level}`}>[{ev.stage}]</span>
                          <span className={`term-${ev.level === 'info' ? 'info' : ev.level}`}>
                            {ev.message}
                          </span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
              {/* PROFILE & EMAIL OTP SECURITY TAB */}
              {tab === 'profile' && (
                <div className="two-col-grid">
                  <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                    <div className="card-header" style={{ marginBottom: 0 }}>
                      <div className="card-title mono">OWNER_PROFILE</div>
                      <span className="badge badge-healthy">VERIFIED</span>
                    </div>

                    {profileErr && (
                      <div className="alert alert-error">
                        <AlertCircle size={14} style={{ flexShrink: 0 }} />
                        <span>{profileErr}</span>
                      </div>
                    )}
                    {profileMsg && (
                      <div className="alert alert-success">
                        <span>{profileMsg}</span>
                      </div>
                    )}

                    <div className="field">
                      <label>Owner Email</label>
                      <input className="input mono" value={user.email} disabled />
                    </div>

                    <div className="field">
                      <label>Display Name</label>
                      <div style={{ display: 'flex', gap: 8 }}>
                        <input
                          className="input"
                          value={profileName}
                          onChange={(e) => setProfileName(e.target.value)}
                        />
                        <button
                          className="btn btn-primary btn-sm"
                          disabled={actionLoading !== null || !profileName.trim()}
                          onClick={async () => {
                            setProfileErr(null);
                            setProfileMsg(null);
                            setActionLoading('save-profile');
                            try {
                              const res = await api.updateProfile(profileName);
                              onUserUpdated(res.user);
                              setProfileMsg('Profile name updated.');
                            } catch (err) {
                              setProfileErr(err instanceof Error ? err.message : 'Update failed');
                            } finally {
                              setActionLoading(null);
                            }
                          }}
                        >
                          Save
                        </button>
                      </div>
                    </div>

                    <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: 14, display: 'flex', flexDirection: 'column', gap: 10 }}>
                      <div className="card-title mono">CHANGE_PASSWORD (EMAIL OTP CONSENT)</div>
                      <div className="card-subtitle">
                        A 6-digit OTP is emailed to <span className="mono">{user.email}</span> before updating your password.
                      </div>

                      <div>
                        <button
                          className="btn btn-sm"
                          disabled={actionLoading !== null}
                          onClick={async () => {
                            setProfileErr(null);
                            setProfileMsg(null);
                            setActionLoading('send-otp');
                            try {
                              const res = await api.requestPasswordOtp();
                              setOtpSent(true);
                              setProfileMsg(`6-digit OTP sent to ${res.to} (valid for 10 min).`);
                            } catch (err) {
                              setProfileErr(err instanceof Error ? err.message : 'Failed to send OTP');
                            } finally {
                              setActionLoading(null);
                            }
                          }}
                        >
                          {actionLoading === 'send-otp' ? 'Sending OTP...' : otpSent ? 'Resend 6-Digit OTP' : 'Send 6-Digit OTP to Email'}
                        </button>
                      </div>

                      {otpSent && (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                          <div className="field">
                            <label>6-Digit OTP Code</label>
                            <input
                              className="input mono"
                              placeholder="123456"
                              maxLength={6}
                              value={otpCode}
                              onChange={(e) => setOtpCode(e.target.value)}
                            />
                          </div>
                          <div className="field">
                            <label>New Password</label>
                            <input
                              className="input"
                              type="password"
                              placeholder="At least 6 characters"
                              value={newPassword}
                              onChange={(e) => setNewPassword(e.target.value)}
                            />
                          </div>
                          <div>
                            <button
                              className="btn btn-emerald btn-sm"
                              disabled={actionLoading !== null || otpCode.length !== 6 || newPassword.length < 6}
                              onClick={async () => {
                                setProfileErr(null);
                                setProfileMsg(null);
                                setActionLoading('change-pw');
                                try {
                                  const res = await api.changePasswordWithOtp(otpCode, newPassword);
                                  setProfileMsg(res.message);
                                  setOtpSent(false);
                                  setOtpCode('');
                                  setNewPassword('');
                                } catch (err) {
                                  setProfileErr(err instanceof Error ? err.message : 'Password change failed');
                                } finally {
                                  setActionLoading(null);
                                }
                              }}
                            >
                              {actionLoading === 'change-pw' ? 'Updating...' : 'Verify OTP & Update Password'}
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                    <div className="card-header" style={{ marginBottom: 0 }}>
                      <div className="card-title mono">SAVED_CREDENTIALS</div>
                      <button className="btn btn-sm" onClick={onOpenSetup}>
                        Edit Integrations
                      </button>
                    </div>
                    <div className="card-subtitle">
                      Credentials are stored once in SQLite and reused automatically across restarts and refreshes.
                    </div>
                    <div className="list-stack mono" style={{ fontSize: 12 }}>
                      <div className="repo-row">
                        <span>GitHub Repository</span>
                        <span className={`badge ${project.repo_full_name ? 'badge-healthy' : 'badge-warning'}`}>
                          {project.repo_full_name || 'NOT SET'}
                        </span>
                      </div>
                      <div className="repo-row">
                        <span>Sentry Project</span>
                        <span className={`badge ${project.sentry_verified ? 'badge-healthy' : 'badge-warning'}`}>
                          {project.sentry_verified ? `${project.sentry_org}/${project.sentry_project}` : 'NOT SET'}
                        </span>
                      </div>
                      <div className="repo-row">
                        <span>Application URL</span>
                        <span className={`badge ${project.url_verified ? 'badge-healthy' : 'badge-warning'}`}>
                          {project.app_url || 'NOT SET'}
                        </span>
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </>
          )}
        </main>
      </div>

      {selectedIncident && (
        <IncidentModal
          incident={selectedIncident}
          onClose={() => setSelectedIncident(null)}
          onUpdated={(updated) => {
            setSelectedIncident(updated);
            fetchDashboard(true);
          }}
        />
      )}
    </div>
  );
};
