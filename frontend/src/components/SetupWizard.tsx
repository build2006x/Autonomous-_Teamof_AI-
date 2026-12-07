import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  Check,
  CheckCircle2,
  FileCode2,
  GitBranch,
  Globe,
  KeyRound,
  LogOut,
  ShieldAlert,
} from 'lucide-react';
import { api, ProjectConfig, RepoFileEntry, RepoSummary, User } from '../api';

interface SetupWizardProps {
  user: User;
  project: ProjectConfig;
  onProjectUpdated: (project: ProjectConfig) => void;
  onComplete: () => void;
  onLogout: () => void;
}

export const SetupWizard: React.FC<SetupWizardProps> = ({
  user,
  project,
  onProjectUpdated,
  onComplete,
  onLogout,
}) => {
  const initialStep = !project.repo_full_name ? 1 : !project.sentry_verified ? 2 : 3;
  const [step, setStep] = useState<1 | 2 | 3>(initialStep);

  // Step 1: GitHub
  const [ghToken, setGhToken] = useState('');
  const [repos, setRepos] = useState<RepoSummary[]>([]);
  const [repoSearch, setRepoSearch] = useState('');
  const [repoFiles, setRepoFiles] = useState<RepoFileEntry[]>([]);
  const [previewFile, setPreviewFile] = useState<{ path: string; content: string } | null>(null);
  const [ghLoading, setGhLoading] = useState(false);

  // Step 2: Sentry
  const [sentryKey, setSentryKey] = useState('');
  const [sentryProjects, setSentryProjects] = useState<
    Array<{ slug: string; name: string; platform: string; organization_slug: string }>
  >([]);
  const [selectedSentry, setSelectedSentry] = useState('');
  const [sentryLoading, setSentryLoading] = useState(false);

  // Step 3: App URL
  const [appUrl, setAppUrl] = useState(project.app_url || '');
  const [urlResult, setUrlResult] = useState<{
    status_code: number;
    latency_ms: number;
    url: string;
  } | null>(null);
  const [urlLoading, setUrlLoading] = useState(false);

  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  // Auto-load saved Sentry projects when already verified so user doesn't need to re-paste token
  useEffect(() => {
    if (project.sentry_verified) {
      if (project.sentry_org && project.sentry_project) {
        setSelectedSentry(`${project.sentry_org}/${project.sentry_project}`);
      }
      api
        .getSentryProjects()
        .then((res) => {
          if (res.sentry_projects.length > 0) {
            setSentryProjects(res.sentry_projects);
          }
        })
        .catch(() => {
          // ignore if Sentry temporarily unreachable
        });
    }
  }, [project.sentry_verified, project.sentry_org, project.sentry_project]);

  const handleConnectGitHub = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);
    setGhLoading(true);
    try {
      const res = await api.connectGitHub(ghToken);
      setRepos(res.repositories);
      onProjectUpdated(res.project);
      setSuccessMsg(`Connected GitHub as @${res.github_user.username}. Select a repository below.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'GitHub connection failed');
    } finally {
      setGhLoading(false);
    }
  };

  const handleLoadRepos = async () => {
    setError(null);
    setGhLoading(true);
    try {
      const res = await api.getRepos();
      setRepos(res.repositories);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load repositories');
    } finally {
      setGhLoading(false);
    }
  };

  const handleSelectRepo = async (repo: RepoSummary) => {
    setError(null);
    setSuccessMsg(null);
    setGhLoading(true);
    try {
      const res = await api.selectRepo(repo.full_name, repo.default_branch);
      onProjectUpdated(res.project);
      setRepoFiles(res.files);
      setPreviewFile(null);
      setSuccessMsg(
        `Repository ${repo.full_name} connected (${res.file_count} files indexed and readable).`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to read repository');
    } finally {
      setGhLoading(false);
    }
  };

  const handlePreviewFile = async (path: string) => {
    setError(null);
    try {
      const data = await api.readRepoFile(path);
      setPreviewFile({ path: data.path, content: data.content });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not read file');
    }
  };

  const handleValidateSentry = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);
    setSentryLoading(true);
    try {
      let org: string | undefined;
      let proj: string | undefined;
      if (selectedSentry) {
        [org, proj] = selectedSentry.split('/');
      }
      const res = await api.configureSentry(sentryKey, org, proj);
      setSentryProjects(res.sentry_projects);
      if (res.project.sentry_org && res.project.sentry_project) {
        setSelectedSentry(`${res.project.sentry_org}/${res.project.sentry_project}`);
      }
      onProjectUpdated(res.project);
      setSuccessMsg(
        `Sentry API key validated successfully (${res.sentry_projects.length} project(s) accessible).`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid Sentry API key');
    } finally {
      setSentryLoading(false);
    }
  };

  const handleVerifyUrl = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);
    setUrlLoading(true);
    try {
      const res = await api.verifyAppUrl(appUrl);
      onProjectUpdated(res.project);
      setUrlResult({
        status_code: res.verification.status_code,
        latency_ms: res.verification.latency_ms,
        url: res.verification.url,
      });
      setSuccessMsg(
        `Verified ${res.verification.url} — HTTP ${res.verification.status_code} (${res.verification.latency_ms}ms).`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'URL verification failed');
    } finally {
      setUrlLoading(false);
    }
  };

  const filteredRepos = repos.filter((r) =>
    r.full_name.toLowerCase().includes(repoSearch.toLowerCase())
  );

  return (
    <div className="setup-shell">
      <div className="setup-container">
        <div className="setup-topbar">
          <div className="brand-mark">
            <div className="brand-icon">
              <ShieldAlert size={18} />
            </div>
            <div>
              <div className="brand-title">WAR ROOM SETUP</div>
              <div className="brand-sub">Signed in as {user.email}</div>
            </div>
          </div>

          <div style={{ display: 'flex', gap: 8 }}>
            <button className="btn btn-sm" onClick={onComplete}>
              {project.setup_complete ? 'Go to Dashboard' : 'Skip to Dashboard'}
            </button>
            <button className="btn btn-ghost btn-sm" onClick={onLogout}>
              <LogOut size={14} /> Sign Out
            </button>
          </div>
        </div>

        {/* 3-Step Indicator */}
        <div className="stepper">
          <div
            className={`step-pill ${step === 1 ? 'active' : ''} ${project.repo_full_name ? 'done' : ''}`}
            onClick={() => {
              setStep(1);
              setError(null);
              setSuccessMsg(null);
            }}
          >
            <div className="step-num">{project.repo_full_name ? <Check size={13} /> : '1'}</div>
            <div>
              <div style={{ fontSize: 13, fontWeight: 600 }}>GitHub Repository</div>
              <div className="card-subtitle">
                {project.repo_full_name || 'Connect & select code'}
              </div>
            </div>
          </div>

          <div
            className={`step-pill ${step === 2 ? 'active' : ''} ${project.sentry_verified ? 'done' : ''}`}
            onClick={() => {
              setStep(2);
              setError(null);
              setSuccessMsg(null);
            }}
          >
            <div className="step-num">{project.sentry_verified ? <Check size={13} /> : '2'}</div>
            <div>
              <div style={{ fontSize: 13, fontWeight: 600 }}>Sentry API Key</div>
              <div className="card-subtitle">
                {project.sentry_verified
                  ? `${project.sentry_org || 'org'}/${project.sentry_project || 'project'}`
                  : 'Validate telemetry key'}
              </div>
            </div>
          </div>

          <div
            className={`step-pill ${step === 3 ? 'active' : ''} ${project.url_verified ? 'done' : ''}`}
            onClick={() => {
              if (!project.sentry_verified) {
                setError('Validate your Sentry API key before configuring the application URL.');
                return;
              }
              setStep(3);
              setError(null);
              setSuccessMsg(null);
            }}
          >
            <div className="step-num">{project.url_verified ? <Check size={13} /> : '3'}</div>
            <div>
              <div style={{ fontSize: 13, fontWeight: 600 }}>Application URL</div>
              <div className="card-subtitle">{project.app_url || 'Verify live endpoint'}</div>
            </div>
          </div>
        </div>

        {error && (
          <div className="alert alert-error">
            <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 1 }} />
            <span>{error}</span>
          </div>
        )}

        {successMsg && (
          <div className="alert alert-success">
            <CheckCircle2 size={16} style={{ flexShrink: 0, marginTop: 1 }} />
            <span>{successMsg}</span>
          </div>
        )}

        {/* STEP 1: GITHUB */}
        {step === 1 && (
          <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
            <div className="card-header" style={{ marginBottom: 0 }}>
              <div>
                <div className="card-title">
                  <GitBranch size={16} /> Connect GitHub &amp; Select Repository
                </div>
                <div className="card-subtitle" style={{ marginTop: 4 }}>
                  Provide a GitHub Personal Access Token (repo scope) so WAR ROOM can read code,
                  create fix branches, and open Pull Requests.
                </div>
              </div>
              {project.github_connected && (
                <span className="badge badge-healthy">@{project.github_username}</span>
              )}
            </div>

            <form onSubmit={handleConnectGitHub} style={{ display: 'flex', gap: 10 }}>
              <input
                className="input mono"
                type="password"
                placeholder="ghp_xxxxxxxxxxxxxxxxxxxx"
                value={ghToken}
                onChange={(e) => setGhToken(e.target.value)}
                required
              />
              <button type="submit" className="btn btn-primary" disabled={ghLoading} style={{ whiteSpace: 'nowrap' }}>
                {ghLoading ? 'Connecting...' : project.github_connected ? 'Reconnect' : 'Connect GitHub'}
              </button>
            </form>

            {project.github_connected && repos.length === 0 && (
              <div>
                <button className="btn btn-sm" onClick={handleLoadRepos} disabled={ghLoading}>
                  Load Accessible Repositories
                </button>
              </div>
            )}

            {repos.length > 0 && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <input
                  className="input"
                  placeholder="Filter repositories..."
                  value={repoSearch}
                  onChange={(e) => setRepoSearch(e.target.value)}
                />
                <div className="list-stack" style={{ maxHeight: 240, overflowY: 'auto' }}>
                  {filteredRepos.map((repo) => {
                    const isSelected = project.repo_full_name === repo.full_name;
                    return (
                      <div key={repo.id} className={`repo-row ${isSelected ? 'selected' : ''}`}>
                        <div>
                          <div style={{ fontSize: 13, fontWeight: 600 }}>{repo.full_name}</div>
                          <div className="card-subtitle">
                            {repo.language || 'Code'} · branch: {repo.default_branch}
                            {repo.private ? ' · Private' : ' · Public'}
                          </div>
                        </div>
                        <button
                          className={`btn btn-sm ${isSelected ? 'btn-emerald' : ''}`}
                          onClick={() => handleSelectRepo(repo)}
                          disabled={ghLoading}
                        >
                          {isSelected ? 'Selected' : 'Select Repo'}
                        </button>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {repoFiles.length > 0 && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div className="card-subtitle">
                  Repository files verified ({repoFiles.length} files). Click a file to preview:
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {repoFiles.slice(0, 12).map((f) => (
                    <button
                      key={f.path}
                      className="btn btn-sm mono"
                      onClick={() => handlePreviewFile(f.path)}
                    >
                      <FileCode2 size={12} /> {f.path}
                    </button>
                  ))}
                </div>
                {previewFile && (
                  <div className="code-box">{previewFile.content.slice(0, 2000)}</div>
                )}
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'flex-end', paddingTop: 6 }}>
              <button
                className="btn btn-primary"
                disabled={!project.repo_full_name}
                onClick={() => {
                  setStep(2);
                  setError(null);
                  setSuccessMsg(null);
                }}
              >
                Continue to Sentry <ArrowRight size={14} />
              </button>
            </div>
          </div>
        )}

        {/* STEP 2: SENTRY */}
        {step === 2 && (
          <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
            <div className="card-header" style={{ marginBottom: 0 }}>
              <div>
                <div className="card-title">
                  <KeyRound size={16} /> Configure &amp; Validate Sentry API Key
                </div>
                <div className="card-subtitle" style={{ marginTop: 4 }}>
                  WAR ROOM validates your Sentry Auth Token directly against Sentry&apos;s API before
                  proceeding. Required scopes: <span className="mono">org:read</span>,{' '}
                  <span className="mono">project:read</span>, <span className="mono">event:read</span>.
                </div>
              </div>
              {project.sentry_verified && <span className="badge badge-healthy">Verified</span>}
            </div>

            <form onSubmit={handleValidateSentry} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div className="field">
                <label>Sentry Auth Token</label>
                <input
                  className="input mono"
                  type="password"
                  placeholder="sntrys_xxxxxxxxxxxxxxxxxxxxxxxx"
                  value={sentryKey}
                  onChange={(e) => setSentryKey(e.target.value)}
                  required
                />
              </div>

              {sentryProjects.length > 0 && (
                <div className="field">
                  <label>Sentry Project (auto-saves on selection)</label>
                  <select
                    className="input"
                    value={selectedSentry}
                    onChange={async (e) => {
                      const val = e.target.value;
                      setSelectedSentry(val);
                      const [org, proj] = val.split('/');
                      if (org && proj) {
                        try {
                          const saved = await api.selectSentryProject(org, proj);
                          onProjectUpdated(saved.project);
                          setSuccessMsg(`Active Sentry project set to ${org} / ${proj}.`);
                        } catch (err) {
                          setError(err instanceof Error ? err.message : 'Failed to switch Sentry project');
                        }
                      }
                    }}
                  >
                    {sentryProjects.map((p) => (
                      <option key={`${p.organization_slug}/${p.slug}`} value={`${p.organization_slug}/${p.slug}`}>
                        {p.organization_slug} / {p.slug} ({p.platform || 'app'})
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <div>
                <button type="submit" className="btn btn-primary" disabled={sentryLoading}>
                  {sentryLoading ? 'Validating with Sentry API...' : 'Validate Sentry API Key'}
                </button>
              </div>
            </form>

            <div style={{ display: 'flex', justifyContent: 'space-between', paddingTop: 6 }}>
              <button className="btn" onClick={() => setStep(1)}>
                Back
              </button>
              <button
                className="btn btn-primary"
                disabled={!project.sentry_verified}
                onClick={() => {
                  setStep(3);
                  setError(null);
                  setSuccessMsg(null);
                }}
              >
                Continue to App URL <ArrowRight size={14} />
              </button>
            </div>
          </div>
        )}

        {/* STEP 3: APPLICATION URL */}
        {step === 3 && (
          <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
            <div className="card-header" style={{ marginBottom: 0 }}>
              <div>
                <div className="card-title">
                  <Globe size={16} /> Verify Application URL
                </div>
                <div className="card-subtitle" style={{ marginTop: 4 }}>
                  Enter your deployed application URL. WAR ROOM will verify reachability and latency
                  before launching the monitoring dashboard.
                </div>
              </div>
              {project.url_verified && <span className="badge badge-healthy">Verified</span>}
            </div>

            <form onSubmit={handleVerifyUrl} style={{ display: 'flex', gap: 10 }}>
              <input
                className="input mono"
                type="text"
                placeholder="https://your-deployed-app.com"
                value={appUrl}
                onChange={(e) => setAppUrl(e.target.value)}
                required
              />
              <button type="submit" className="btn btn-primary" disabled={urlLoading} style={{ whiteSpace: 'nowrap' }}>
                {urlLoading ? 'Verifying...' : 'Verify URL'}
              </button>
            </form>

            {urlResult && (
              <div className="repo-row selected">
                <div>
                  <div className="mono" style={{ fontSize: 13 }}>
                    {urlResult.url}
                  </div>
                  <div className="card-subtitle">
                    Response time: {urlResult.latency_ms}ms
                  </div>
                </div>
                <span className="badge badge-healthy">HTTP {urlResult.status_code}</span>
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'space-between', paddingTop: 6 }}>
              <button className="btn" onClick={() => setStep(2)}>
                Back
              </button>
              <button
                className="btn btn-emerald"
                disabled={!project.url_verified}
                onClick={onComplete}
              >
                Enter WAR ROOM Dashboard <ArrowRight size={15} />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
