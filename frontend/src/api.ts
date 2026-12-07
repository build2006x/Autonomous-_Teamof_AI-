export interface User {
  id: number;
  name: string;
  email: string;
  created_at: string;
}

export interface ProjectConfig {
  id: number;
  github_connected: boolean;
  github_username: string | null;
  repo_full_name: string | null;
  repo_default_branch: string;
  sentry_configured: boolean;
  sentry_verified: boolean;
  sentry_org: string | null;
  sentry_project: string | null;
  app_url: string | null;
  url_verified: boolean;
  monitoring_active: boolean;
  monitor_interval_seconds: number;
  last_check_at: string | null;
  last_status_code: number | null;
  last_latency_ms: number | null;
  health_status: 'healthy' | 'degraded' | 'down' | 'unknown';
  setup_complete: boolean;
}

export interface RepoSummary {
  id: number;
  full_name: string;
  name: string;
  private: boolean;
  default_branch: string;
  language: string | null;
  description: string | null;
  updated_at: string;
  html_url: string;
}

export interface RepoFileEntry {
  path: string;
  type: string;
  size: number;
  sha: string;
}

export interface HealthCheckEntry {
  id: number;
  checked_at: string;
  status_code: number | null;
  latency_ms: number | null;
  is_healthy: number;
  error_message: string | null;
}

export interface ProposedPatch {
  patch_id?: number;
  attempt?: number;
  file_path?: string;
  function_name?: string;
  model_used?: string;
  explanation?: string;
  diff?: string;
  unified_diff?: string;
  new_content?: string;
}

export interface SandboxResult {
  passed?: boolean;
  tests_run?: number;
  tests_passed?: number;
  regression_check?: string;
  logs?: string[];
}

export interface IncidentReport {
  id: number;
  project_id: number;
  triggered_at: string;
  status:
    | 'open'
    | 'analyzing'
    | 'pending_approval'
    | 'pr_opened'
    | 'pr_merged'
    | 'deployed'
    | 'resolved'
    | 'rejected'
    | 'escalated'
    | 'dismissed';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  title: string;
  summary: string;
  root_cause: string;
  affected_files: string[];
  sentry_error_details: {
    fetched?: boolean;
    reason?: string;
    organization?: string;
    project?: string;
    issue_count?: number;
    error_title?: string | null;
    stack_trace?: string;
    file_path?: string | null;
    line_number?: number | null;
    permalink?: string | null;
    issues?: Array<{
      id?: string;
      short_id?: string;
      title?: string;
      culprit?: string;
      level?: string;
      count?: string | number;
      user_count?: number;
      permalink?: string;
      exceptions?: Array<{
        type?: string;
        value?: string;
        frames?: Array<{
          filename?: string;
          function?: string;
          lineNo?: number;
        }>;
      }>;
      breadcrumbs?: Array<{
        timestamp?: string;
        category?: string;
        level?: string;
        message?: string;
      }>;
    }>;
  };
  code_context: Array<{ path: string; snippet: string }>;
  proposed_patch: ProposedPatch;
  sandbox_result: SandboxResult;
  report_markdown: string;
  pr_branch: string | null;
  pr_url: string | null;
  pr_number: number | null;
  approved_at: string | null;
  resolved_at: string | null;
}

export interface AgentEvent {
  id: number;
  created_at: string;
  level: 'info' | 'ok' | 'warn' | 'error';
  stage: string;
  message: string;
}

export interface DashboardPayload {
  project: ProjectConfig;
  metrics: {
    total_checks: number;
    healthy_checks: number;
    uptime_percentage: number | null;
    avg_latency_ms: number | null;
  };
  health_checks: HealthCheckEntry[];
  incidents: IncidentReport[];
  agent_events: AgentEvent[];
  archived_events_count?: number;
}

const TOKEN_KEY = 'war_room_token';
const API_BASE = (import.meta.env.VITE_API_URL || '').trim().replace(/\/+$/, '');

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const url = path.startsWith('http') ? path : `${API_BASE}${path}`;
  const res = await fetch(url, { ...options, headers });
  const text = await res.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { detail: text };
  }

  if (!res.ok) {
    if (
      res.status === 404 &&
      !API_BASE &&
      window.location.hostname !== 'localhost' &&
      window.location.hostname !== '127.0.0.1'
    ) {
      throw new Error(
        'Backend API not connected: set VITE_API_URL in Vercel Environment Variables to your deployed FastAPI backend URL and redeploy.'
      );
    }
    const errObj = data as { detail?: string; message?: string } | null;
    const err = new Error(errObj?.detail || errObj?.message || `Request failed (${res.status})`) as Error & {
      status?: number;
    };
    err.status = res.status;
    throw err;
  }
  return data as T;
}

export const api = {
  signup: (name: string, email: string, password: string) =>
    request<{ token: string; user: User; project: ProjectConfig }>('/api/auth/signup', {
      method: 'POST',
      body: JSON.stringify({ name, email, password }),
    }),

  login: (email: string, password: string) =>
    request<{ token: string; user: User; project: ProjectConfig }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),

  me: () => request<{ user: User; project: ProjectConfig }>('/api/auth/me'),

  updateProfile: (name: string) =>
    request<{ user: User }>('/api/auth/profile', {
      method: 'PUT',
      body: JSON.stringify({ name }),
    }),

  requestPasswordOtp: () =>
    request<{ sent: boolean; to: string; expires_in_seconds: number }>('/api/auth/request-password-otp', {
      method: 'POST',
    }),

  changePasswordWithOtp: (otp: string, new_password: string) =>
    request<{ updated: boolean; message: string }>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ otp, new_password }),
    }),

  getSentryProjects: () =>
    request<{
      sentry_projects: Array<{
        slug: string;
        name: string;
        platform: string;
        organization_slug: string;
      }>;
    }>('/api/sentry/projects'),

  connectGitHub: (github_token: string) =>
    request<{
      github_user: { username: string; name: string; avatar_url: string };
      repositories: RepoSummary[];
      project: ProjectConfig;
    }>('/api/github/connect', {
      method: 'POST',
      body: JSON.stringify({ github_token }),
    }),

  getRepos: () => request<{ repositories: RepoSummary[] }>('/api/github/repos'),

  selectRepo: (repo_full_name: string, default_branch: string) =>
    request<{ project: ProjectConfig; file_count: number; files: RepoFileEntry[] }>(
      '/api/github/select-repo',
      {
        method: 'POST',
        body: JSON.stringify({ repo_full_name, default_branch }),
      }
    ),

  getRepoTree: () =>
    request<{ repo_full_name: string; branch: string; files: RepoFileEntry[] }>('/api/github/tree'),

  readRepoFile: (path: string) =>
    request<{ path: string; sha: string; size: number; content: string; html_url: string }>(
      `/api/github/file?path=${encodeURIComponent(path)}`
    ),

  configureSentry: (sentry_api_key: string, sentry_org?: string, sentry_project?: string) =>
    request<{
      valid: boolean;
      organizations: Array<{ slug: string; name: string }>;
      sentry_projects: Array<{
        slug: string;
        name: string;
        platform: string;
        organization_slug: string;
      }>;
      project: ProjectConfig;
    }>('/api/sentry/configure', {
      method: 'POST',
      body: JSON.stringify({ sentry_api_key, sentry_org, sentry_project }),
    }),

  selectSentryProject: (sentry_org: string, sentry_project: string) =>
    request<{ project: ProjectConfig }>('/api/sentry/select-project', {
      method: 'POST',
      body: JSON.stringify({ sentry_org, sentry_project }),
    }),

  verifyAppUrl: (app_url: string) =>
    request<{
      verification: {
        url: string;
        final_url: string;
        reachable: boolean;
        is_healthy: boolean;
        status_code: number;
        latency_ms: number;
        error_message: string | null;
      };
      project: ProjectConfig;
    }>('/api/app/verify-url', {
      method: 'POST',
      body: JSON.stringify({ app_url }),
    }),

  getDashboard: () => request<DashboardPayload>('/api/dashboard'),

  startMonitoring: () =>
    request<{ status: string; interval_seconds: number; project: ProjectConfig }>(
      '/api/monitor/start',
      { method: 'POST' }
    ),

  stopMonitoring: () =>
    request<{ status: string; project: ProjectConfig }>('/api/monitor/stop', {
      method: 'POST',
    }),

  checkNow: () => request<{ status_code: number | null; is_healthy: boolean; latency_ms: number; incident_id: number | null }>('/api/monitor/check-now', {
    method: 'POST',
  }),

  simulateIncident: (status_code = 500, error_message = 'HTTP 500 Internal Server Error detected by health agent') =>
    request<{ incident: IncidentReport }>('/api/monitor/simulate-incident', {
      method: 'POST',
      body: JSON.stringify({ status_code, error_message }),
    }),

  approveIncident: (incidentId: number) =>
    request<{
      pr: { branch: string; pr_number: number; pr_url: string; state: string };
      incident: IncidentReport;
    }>(`/api/incidents/${incidentId}/approve`, { method: 'POST' }),

  rejectIncident: (incidentId: number) =>
    request<{ incident: IncidentReport }>(`/api/incidents/${incidentId}/reject`, {
      method: 'POST',
    }),

  dismissIncident: (incidentId: number) =>
    request<{ incident: IncidentReport }>(`/api/incidents/${incidentId}/dismiss`, {
      method: 'POST',
    }),

  clearAgentEvents: () =>
    request<{ archived_count: number }>('/api/agent/events/clear', {
      method: 'POST',
    }),

  getArchivedEvents: () =>
    request<{ archived_events: AgentEvent[] }>('/api/agent/events/archived'),
};
