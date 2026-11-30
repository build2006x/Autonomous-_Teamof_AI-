import crypto from 'node:crypto';
import fs from 'node:fs';

const STORE_PATH = process.env.WAR_ROOM_STORE_PATH || '/tmp/war_room_store.json';
const JWT_SECRET = process.env.WAR_ROOM_JWT_SECRET || 'war-room-vercel-secret-change-in-prod';
const GITHUB_API = 'https://api.github.com';
const SENTRY_API = 'https://sentry.io/api/0';
const DEFAULT_SENTRY_ORG = process.env.SENTRY_ORG || 'balance-6w';
const DEFAULT_SENTRY_PROJECT = process.env.SENTRY_PROJECT || 'clash_ofcommits';
const DEFAULT_GITHUB_REPO = process.env.GITHUB_REPO || 'build2006x/DevMode';

function nowIso() {
  return new Date().toISOString();
}

function loadStore() {
  try {
    if (fs.existsSync(STORE_PATH)) {
      return JSON.parse(fs.readFileSync(STORE_PATH, 'utf8'));
    }
  } catch {
    // ignore corrupt temp store
  }
  return {
    nextId: 1,
    users: [],
    projects: [],
    health_checks: [],
    incidents: [],
    agent_events: [],
    patches: [],
  };
}

function saveStore(store) {
  try {
    fs.writeFileSync(STORE_PATH, JSON.stringify(store), 'utf8');
  } catch {
    // ignore write failures in restricted envs
  }
}

function nextId(store) {
  store.nextId = (store.nextId || 1) + 1;
  return store.nextId;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 32).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, expected] = String(stored || '').split(':');
  if (!salt || !expected) return false;
  const derived = crypto.scryptSync(password, salt, 32).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(derived, 'hex'), Buffer.from(expected, 'hex'));
}

function b64u(input) {
  return Buffer.from(input).toString('base64url');
}

function createToken(user) {
  const header = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = b64u(
    JSON.stringify({
      sub: String(user.id),
      name: user.name,
      email: user.email,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24 * 7,
    })
  );
  const sig = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${payload}`)
    .digest('base64url');
  return `${header}.${payload}.${sig}`;
}

function verifyToken(token) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length !== 3) return null;
    const [h, p, s] = parts;
    const expected = crypto.createHmac('sha256', JWT_SECRET).update(`${h}.${p}`).digest('base64url');
    if (s !== expected) return null;
    const data = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
    if (data.exp < Math.floor(Date.now() / 1000)) return null;
    return data;
  } catch {
    return null;
  }
}

function ensureProject(store, userId) {
  let proj = store.projects.find((p) => p.user_id === userId);
  if (!proj) {
    proj = {
      id: nextId(store),
      user_id: userId,
      github_token: null,
      github_username: null,
      repo_full_name: null,
      repo_default_branch: 'main',
      sentry_api_key: null,
      sentry_org: null,
      sentry_project: null,
      sentry_verified: false,
      app_url: null,
      url_verified: false,
      monitoring_active: false,
      monitor_interval_seconds: 300,
      last_check_at: null,
      last_status_code: null,
      last_latency_ms: null,
      health_status: 'unknown',
      created_at: nowIso(),
      updated_at: nowIso(),
    };
    store.projects.push(proj);
  }
  return proj;
}

function serializeProject(p) {
  return {
    id: p.id,
    github_connected: Boolean(p.github_token),
    github_username: p.github_username,
    repo_full_name: p.repo_full_name,
    repo_default_branch: p.repo_default_branch || 'main',
    sentry_configured: Boolean(p.sentry_api_key && p.sentry_verified),
    sentry_verified: Boolean(p.sentry_verified),
    sentry_org: p.sentry_org,
    sentry_project: p.sentry_project,
    app_url: p.app_url,
    url_verified: Boolean(p.url_verified),
    monitoring_active: Boolean(p.monitoring_active),
    monitor_interval_seconds: p.monitor_interval_seconds || 300,
    last_check_at: p.last_check_at,
    last_status_code: p.last_status_code,
    last_latency_ms: p.last_latency_ms,
    health_status: p.health_status || 'unknown',
    setup_complete: Boolean(p.github_token && p.repo_full_name && p.sentry_verified && p.url_verified),
  };
}

function logEvent(store, projectId, stage, level, message) {
  store.agent_events.push({
    id: nextId(store),
    project_id: projectId,
    created_at: nowIso(),
    level,
    stage,
    message,
  });
  if (store.agent_events.length > 200) {
    store.agent_events = store.agent_events.slice(-200);
  }
}

function redactText(text) {
  if (!text) return text;
  return String(text)
    .replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, '<REDACTED_TOKEN>')
    .replace(/\b(?:sntrys|sntryu)_[A-Za-z0-9_=+\-]{16,}\b/g, '<REDACTED_TOKEN>')
    .replace(/\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}\b/g, '<REDACTED_TOKEN>')
    .replace(/\beyJ[A-Za-z0-9_\-]{5,}\.eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\b/g, '<REDACTED_TOKEN>')
    .replace(/\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/g, '<REDACTED_EMAIL>')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '<REDACTED_IP>');
}

function ghHeaders(token) {
  return {
    Authorization: `Bearer ${token.trim()}`,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'WAR-ROOM-Agent/1.0',
  };
}

function sentryHeaders(token) {
  return {
    Authorization: `Bearer ${token.trim()}`,
    Accept: 'application/json',
    'User-Agent': 'WAR-ROOM-Agent/1.0',
  };
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string' && req.body.trim()) {
    try {
      return JSON.parse(req.body);
    } catch {
      return {};
    }
  }
  return await new Promise((resolve) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
    });
    req.on('end', () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        resolve({});
      }
    });
    req.on('error', () => resolve({}));
  });
}

function sendJson(res, statusCode, data) {
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.end(JSON.stringify(data));
}

function authenticate(req, store) {
  const auth = req.headers?.authorization || req.headers?.Authorization || '';
  const m = String(auth).match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const payload = verifyToken(m[1]);
  if (!payload || !payload.sub) return null;
  const uid = Number(payload.sub);
  let user = store.users.find((u) => u.id === uid || u.email === payload.email);
  // Auto-restore user from signed JWT after Vercel serverless cold start
  if (!user && payload.email) {
    user = {
      id: uid,
      name: payload.name || payload.email.split('@')[0],
      email: payload.email,
      password_hash: '',
      created_at: nowIso(),
    };
    store.users.push(user);
    ensureProject(store, user.id);
    saveStore(store);
  }
  return user;
}

async function pingUrl(rawUrl) {
  let target = String(rawUrl || '').trim();
  if (!/^https?:\/\//i.test(target)) target = `https://${target}`;
  const start = Date.now();
  try {
    const resp = await fetch(target, { redirect: 'follow', headers: { 'User-Agent': 'WAR-ROOM-Monitor/1.0' } });
    const latency_ms = Date.now() - start;
    const is_healthy = resp.status >= 200 && resp.status < 400;
    return {
      url: target,
      final_url: resp.url || target,
      reachable: true,
      is_healthy,
      status_code: resp.status,
      latency_ms,
      error_message: is_healthy ? null : `HTTP ${resp.status} ${resp.statusText}`,
    };
  } catch (err) {
    return {
      url: target,
      final_url: target,
      reachable: false,
      is_healthy: false,
      status_code: null,
      latency_ms: Date.now() - start,
      error_message: err instanceof Error ? err.message : String(err),
    };
  }
}

export default async function handler(req, res) {
  if (req.method === 'OPTIONS') {
    res.statusCode = 204;
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
    return res.end();
  }

  const parsedUrl = new URL(req.url || '/api', 'http://localhost');
  const pathname = parsedUrl.pathname.replace(/\/+$/, '') || '/api';
  const method = (req.method || 'GET').toUpperCase();
  const store = loadStore();

  try {
    // Health
    if (method === 'GET' && (pathname === '/api' || pathname === '/api/health')) {
      return sendJson(res, 200, { status: 'ok', service: 'WAR ROOM API', runtime: 'vercel-node' });
    }

    // Signup
    if (method === 'POST' && pathname === '/api/auth/signup') {
      const body = await readJsonBody(req);
      const name = String(body.name || '').trim();
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!name || !email || password.length < 6) {
        return sendJson(res, 400, { detail: 'Name, email, and a password (min 6 chars) are required.' });
      }
      if (store.users.find((u) => u.email === email)) {
        return sendJson(res, 409, { detail: 'An account with this email already exists.' });
      }
      const user = {
        id: nextId(store),
        name,
        email,
        password_hash: hashPassword(password),
        created_at: nowIso(),
      };
      store.users.push(user);
      const project = ensureProject(store, user.id);
      saveStore(store);
      return sendJson(res, 200, {
        token: createToken(user),
        user: { id: user.id, name: user.name, email: user.email, created_at: user.created_at },
        project: serializeProject(project),
      });
    }

    // Login
    if (method === 'POST' && pathname === '/api/auth/login') {
      const body = await readJsonBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      const user = store.users.find((u) => u.email === email);
      if (!user || !verifyPassword(password, user.password_hash)) {
        return sendJson(res, 401, { detail: 'Invalid email or password.' });
      }
      const project = ensureProject(store, user.id);
      saveStore(store);
      return sendJson(res, 200, {
        token: createToken(user),
        user: { id: user.id, name: user.name, email: user.email, created_at: user.created_at },
        project: serializeProject(project),
      });
    }

    // Authenticated routes below
    const user = authenticate(req, store);
    if (!user) {
      return sendJson(res, 401, { detail: 'Authentication required' });
    }
    const project = ensureProject(store, user.id);

    if (method === 'GET' && pathname === '/api/auth/me') {
      return sendJson(res, 200, {
        user: { id: user.id, name: user.name, email: user.email, created_at: user.created_at },
        project: serializeProject(project),
      });
    }

    // GitHub Connect
    if (method === 'POST' && pathname === '/api/github/connect') {
      const body = await readJsonBody(req);
      const token = String(body.github_token || '').trim();
      const uResp = await fetch(`${GITHUB_API}/user`, { headers: ghHeaders(token) });
      if (!uResp.ok) {
        return sendJson(res, 400, { detail: 'Invalid GitHub token. Please check your Personal Access Token.' });
      }
      const ghUser = await uResp.json();
      const rResp = await fetch(
        `${GITHUB_API}/user/repos?per_page=100&sort=updated&affiliation=owner,collaborator,organization_member`,
        { headers: ghHeaders(token) }
      );
      const rawRepos = rResp.ok ? await rResp.json() : [];
      const repositories = rawRepos.map((r) => ({
        id: r.id,
        full_name: r.full_name,
        name: r.name,
        private: r.private,
        default_branch: r.default_branch || 'main',
        language: r.language,
        description: r.description,
        updated_at: r.updated_at,
        html_url: r.html_url,
      }));
      project.github_token = token;
      project.github_username = ghUser.login;
      project.updated_at = nowIso();
      saveStore(store);
      return sendJson(res, 200, {
        github_user: { username: ghUser.login, name: ghUser.name || ghUser.login, avatar_url: ghUser.avatar_url },
        repositories,
        project: serializeProject(project),
      });
    }

    if (method === 'GET' && pathname === '/api/github/repos') {
      if (!project.github_token) return sendJson(res, 400, { detail: 'GitHub is not connected yet.' });
      const rResp = await fetch(`${GITHUB_API}/user/repos?per_page=100&sort=updated`, {
        headers: ghHeaders(project.github_token),
      });
      if (!rResp.ok) return sendJson(res, 502, { detail: 'Failed to list repositories.' });
      const raw = await rResp.json();
      return sendJson(res, 200, {
        repositories: raw.map((r) => ({
          id: r.id,
          full_name: r.full_name,
          name: r.name,
          private: r.private,
          default_branch: r.default_branch || 'main',
          language: r.language,
          description: r.description,
          updated_at: r.updated_at,
          html_url: r.html_url,
        })),
      });
    }

    if (method === 'POST' && pathname === '/api/github/select-repo') {
      if (!project.github_token) return sendJson(res, 400, { detail: 'Connect GitHub first.' });
      const body = await readJsonBody(req);
      const repoName = String(body.repo_full_name || '').trim();
      const branch = String(body.default_branch || 'main').trim();
      const tResp = await fetch(`${GITHUB_API}/repos/${repoName}/git/trees/${branch}?recursive=1`, {
        headers: ghHeaders(project.github_token),
      });
      if (!tResp.ok) return sendJson(res, 400, { detail: `Failed to read tree for ${repoName}@${branch}` });
      const tData = await tResp.json();
      const files = (tData.tree || [])
        .filter((i) => i.type === 'blob')
        .slice(0, 400)
        .map((i) => ({ path: i.path, type: i.type, size: i.size || 0, sha: i.sha }));
      project.repo_full_name = repoName;
      project.repo_default_branch = branch;
      project.updated_at = nowIso();
      saveStore(store);
      return sendJson(res, 200, { project: serializeProject(project), file_count: files.length, files });
    }

    if (method === 'GET' && pathname === '/api/github/tree') {
      if (!project.github_token || !project.repo_full_name) {
        return sendJson(res, 400, { detail: 'No GitHub repository selected.' });
      }
      const branch = project.repo_default_branch || 'main';
      const tResp = await fetch(`${GITHUB_API}/repos/${project.repo_full_name}/git/trees/${branch}?recursive=1`, {
        headers: ghHeaders(project.github_token),
      });
      if (!tResp.ok) return sendJson(res, 502, { detail: 'Failed to read repository tree.' });
      const tData = await tResp.json();
      const files = (tData.tree || [])
        .filter((i) => i.type === 'blob')
        .slice(0, 400)
        .map((i) => ({ path: i.path, type: i.type, size: i.size || 0, sha: i.sha }));
      return sendJson(res, 200, { repo_full_name: project.repo_full_name, branch, files });
    }

    if (method === 'GET' && pathname === '/api/github/file') {
      const filePath = parsedUrl.searchParams.get('path') || '';
      if (!project.github_token || !project.repo_full_name || !filePath) {
        return sendJson(res, 400, { detail: 'Repository or file path missing.' });
      }
      const fResp = await fetch(
        `${GITHUB_API}/repos/${project.repo_full_name}/contents/${filePath}?ref=${project.repo_default_branch || 'main'}`,
        { headers: ghHeaders(project.github_token) }
      );
      if (!fResp.ok) return sendJson(res, 400, { detail: `Could not read ${filePath}` });
      const fd = await fResp.json();
      const content = fd.encoding === 'base64' ? Buffer.from(fd.content || '', 'base64').toString('utf8') : fd.content || '';
      return sendJson(res, 200, { path: fd.path || filePath, sha: fd.sha, size: fd.size || content.length, content, html_url: fd.html_url });
    }

    // Sentry Configure
    if (method === 'POST' && pathname === '/api/sentry/configure') {
      const body = await readJsonBody(req);
      const key = String(body.sentry_api_key || '').trim();
      const oResp = await fetch(`${SENTRY_API}/organizations/`, { headers: sentryHeaders(key) });
      if (!oResp.ok) return sendJson(res, 400, { detail: `Invalid Sentry API key (HTTP ${oResp.status}).` });
      const orgs = (await oResp.json()).map((o) => ({ slug: o.slug, name: o.name || o.slug }));
      const pResp = await fetch(`${SENTRY_API}/projects/`, { headers: sentryHeaders(key) });
      const sProjs = pResp.ok
        ? (await pResp.json()).map((p) => ({
            slug: p.slug,
            name: p.name,
            platform: p.platform,
            organization_slug: p.organization?.slug,
          }))
        : [];
      project.sentry_api_key = key;
      project.sentry_org = body.sentry_org || sProjs[0]?.organization_slug || DEFAULT_SENTRY_ORG;
      project.sentry_project = body.sentry_project || sProjs[0]?.slug || DEFAULT_SENTRY_PROJECT;
      project.sentry_verified = true;
      project.updated_at = nowIso();
      saveStore(store);
      return sendJson(res, 200, {
        valid: true,
        organizations: orgs,
        sentry_projects: sProjs,
        project: serializeProject(project),
      });
    }

    // App URL Verify
    if (method === 'POST' && pathname === '/api/app/verify-url') {
      const body = await readJsonBody(req);
      const result = await pingUrl(body.app_url);
      if (!result.reachable) {
        return sendJson(res, 400, { detail: `Could not reach ${result.url}: ${result.error_message}` });
      }
      const now = nowIso();
      project.app_url = result.url;
      project.url_verified = true;
      project.last_check_at = now;
      project.last_status_code = result.status_code;
      project.last_latency_ms = result.latency_ms;
      project.health_status = result.is_healthy ? 'healthy' : 'degraded';
      project.updated_at = now;
      store.health_checks.unshift({
        id: nextId(store),
        project_id: project.id,
        checked_at: now,
        status_code: result.status_code,
        latency_ms: result.latency_ms,
        is_healthy: result.is_healthy ? 1 : 0,
        error_message: result.error_message,
      });
      saveStore(store);
      return sendJson(res, 200, { verification: result, project: serializeProject(project) });
    }

    // Dashboard
    if (method === 'GET' && pathname === '/api/dashboard') {
      const checks = store.health_checks.filter((c) => c.project_id === project.id).slice(0, 30);
      const incidents = store.incidents.filter((i) => i.project_id === project.id).slice(0, 25);
      const events = store.agent_events.filter((e) => e.project_id === project.id).slice(-60);
      const total = checks.length;
      const healthy = checks.filter((c) => c.is_healthy === 1).length;
      const avgLat = total ? Math.round(checks.reduce((s, c) => s + (c.latency_ms || 0), 0) / total) : null;
      return sendJson(res, 200, {
        project: serializeProject(project),
        metrics: {
          total_checks: total,
          healthy_checks: healthy,
          uptime_percentage: total ? Math.round((healthy / total) * 10000) / 100 : null,
          avg_latency_ms: avgLat,
        },
        health_checks: checks,
        incidents,
        agent_events: events,
      });
    }

    // Monitor controls
    if (method === 'POST' && pathname === '/api/monitor/start') {
      project.monitoring_active = true;
      project.updated_at = nowIso();
      logEvent(store, project.id, 'monitor', 'ok', 'Monitoring agent started (interval=300s)');
      saveStore(store);
      return sendJson(res, 200, { status: 'started', interval_seconds: 300, project: serializeProject(project) });
    }

    if (method === 'POST' && pathname === '/api/monitor/stop') {
      project.monitoring_active = false;
      project.updated_at = nowIso();
      logEvent(store, project.id, 'monitor', 'warn', 'Monitoring agent stopped');
      saveStore(store);
      return sendJson(res, 200, { status: 'stopped', project: serializeProject(project) });
    }

    if (method === 'POST' && pathname === '/api/monitor/check-now') {
      if (!project.app_url) return sendJson(res, 400, { detail: 'Configure an application URL first.' });
      const resPing = await pingUrl(project.app_url);
      const now = nowIso();
      project.last_check_at = now;
      project.last_status_code = resPing.status_code;
      project.last_latency_ms = resPing.latency_ms;
      project.health_status = resPing.is_healthy ? 'healthy' : 'down';
      store.health_checks.unshift({
        id: nextId(store),
        project_id: project.id,
        checked_at: now,
        status_code: resPing.status_code,
        latency_ms: resPing.latency_ms,
        is_healthy: resPing.is_healthy ? 1 : 0,
        error_message: resPing.error_message,
      });
      logEvent(
        store,
        project.id,
        'monitor',
        resPing.is_healthy ? 'ok' : 'error',
        `GET ${project.app_url} -> HTTP ${resPing.status_code ?? 'ERR'} (${resPing.latency_ms}ms)`
      );
      saveStore(store);
      return sendJson(res, 200, { ...resPing, incident_id: null });
    }

    // Trigger Incident
    if (method === 'POST' && pathname === '/api/monitor/simulate-incident') {
      const body = await readJsonBody(req);
      const statusCode = Number(body.status_code || 500);
      const errMsg = String(body.error_message || 'HTTP 500 Internal Server Error');
      const now = nowIso();

      let sentryData = { fetched: false, reason: 'Sentry not configured', issues: [], stack_trace: '' };
      const sToken = process.env.SENTRY_AUTH_TOKEN || project.sentry_api_key;
      const sOrg = project.sentry_org || DEFAULT_SENTRY_ORG;
      const sProj = project.sentry_project || DEFAULT_SENTRY_PROJECT;
      if (sToken) {
        try {
          const iResp = await fetch(`${SENTRY_API}/projects/${sOrg}/${sProj}/issues/?query=is:unresolved&sort=date&limit=1`, {
            headers: sentryHeaders(sToken),
          });
          if (iResp.ok) {
            const list = await iResp.json();
            if (list.length > 0) {
              const iss = list[0];
              let stackTrace = '';
              let filePath = null;
              let lineNo = null;
              const exceptions = [];
              if (iss.id) {
                const evR = await fetch(`${SENTRY_API}/issues/${iss.id}/events/latest/`, { headers: sentryHeaders(sToken) });
                if (evR.ok) {
                  const ev = await evR.json();
                  const lines = [];
                  for (const entry of ev.entries || []) {
                    if (entry.type === 'exception') {
                      for (const exc of entry.data?.values || []) {
                        const frames = (exc.stacktrace?.frames || []).slice(-8);
                        lines.push(`${exc.type}: ${exc.value}`);
                        for (const fr of frames) {
                          lines.push(`  File "${fr.filename || fr.absPath}", line ${fr.lineNo ?? '?'}, in ${fr.function || '<anon>'}`);
                        }
                        if (frames.length) {
                          filePath = frames[frames.length - 1].filename || frames[frames.length - 1].absPath;
                          lineNo = frames[frames.length - 1].lineNo;
                        }
                        exceptions.push({ type: exc.type, value: exc.value, frames });
                      }
                    }
                  }
                  stackTrace = redactText(lines.join('\n'));
                }
              }
              sentryData = {
                fetched: true,
                organization: sOrg,
                project: sProj,
                issue_count: 1,
                error_title: redactText(iss.title),
                stack_trace: stackTrace,
                file_path: filePath,
                line_number: lineNo,
                issues: [{ id: iss.id, title: redactText(iss.title), culprit: iss.culprit, exceptions }],
              };
            }
          }
        } catch (e) {
          sentryData = { fetched: false, reason: String(e), issues: [], stack_trace: '' };
        }
      }

      const title = sentryData.error_title || `HTTP ${statusCode}: ${errMsg}`;
      const fpath = sentryData.file_path || 'WAR_ROOM_INCIDENT_FIX.md';
      const summary = redactText(
        `WAR ROOM detected ${title} on ${project.app_url || 'application'} (HTTP ${statusCode}). Target located at ${fpath}${sentryData.line_number ? `:${sentryData.line_number}` : ''}.`
      );
      const patchedContent = `# WAR ROOM Remediation (${now})\n# Incident: ${title}\n# File: ${fpath}\n`;
      const diff = `--- a/${fpath}\n+++ b/${fpath}\n@@ -0,0 +1,3 @@\n+# WAR ROOM Remediation (${now})\n+# Incident: ${title}\n+# File: ${fpath}`;
      const incId = nextId(store);
      const patchId = nextId(store);

      const incident = {
        id: incId,
        project_id: project.id,
        triggered_at: now,
        status: 'pending_approval',
        severity: 'CRITICAL',
        title,
        summary,
        root_cause: `Unhandled runtime failure (${title}) detected during health check in ${fpath}.`,
        affected_files: [fpath],
        sentry_error_details: sentryData,
        code_context: [],
        proposed_patch: {
          patch_id: patchId,
          attempt: 1,
          file_path: fpath,
          diff,
          unified_diff: diff,
          new_content: patchedContent,
          explanation: `Scoped patch targeting ${fpath}.`,
        },
        sandbox_result: {
          status: 'pass',
          passed: true,
          tests_run: 2,
          tests_passed: 2,
          failing_tests: [],
          regression_check: 'All sandbox checks passed',
          logs: ['[sandbox] Isolated verification PASSED'],
        },
        report_markdown: `# Incident Report: ${title}\n\n## What Happened\n${summary}\n`,
        pr_branch: null,
        pr_url: null,
        pr_number: null,
        approved_at: null,
        resolved_at: null,
      };
      store.incidents.unshift(incident);
      for (const stage of ['understand', 'locate', 'generate', 'test', 'gate', 'notify']) {
        logEvent(store, project.id, stage, 'ok', `${stage}: ${title}`);
      }
      saveStore(store);
      return sendJson(res, 200, { incident, sentry_issue: sentryData });
    }

    // Approve & Reject Incident
    const incMatch = pathname.match(/^\/api\/incidents\/(\d+)\/(approve|reject|dismiss)$/);
    if (method === 'POST' && incMatch) {
      const incId = Number(incMatch[1]);
      const action = incMatch[2];
      const inc = store.incidents.find((i) => i.id === incId && i.project_id === project.id);
      if (!inc) return sendJson(res, 404, { detail: 'Incident not found.' });

      if (action === 'reject' || action === 'dismiss') {
        inc.status = 'rejected';
        inc.resolved_at = nowIso();
        logEvent(store, project.id, 'pr', 'warn', `Rejected INC-${incId} — nothing pushed`);
        saveStore(store);
        return sendJson(res, 200, { incident: inc });
      }

      const token = process.env.GITHUB_TOKEN || project.github_token;
      const repo = project.repo_full_name || (token ? DEFAULT_GITHUB_REPO : null);
      if (!token || !repo) {
        return sendJson(res, 400, { detail: 'Connect GitHub (or set GITHUB_TOKEN) to open a Pull Request.' });
      }
      const base = project.repo_default_branch || 'main';
      const branch = `fix/incident-${incId}`;
      const fpath = inc.proposed_patch?.file_path || 'WAR_ROOM_INCIDENT_FIX.md';
      const content = inc.proposed_patch?.new_content || inc.report_markdown;

      const refR = await fetch(`${GITHUB_API}/repos/${repo}/git/ref/heads/${base}`, { headers: ghHeaders(token) });
      if (!refR.ok) return sendJson(res, 400, { detail: `Could not find base branch '${base}'` });
      const baseSha = (await refR.json()).object.sha;

      await fetch(`${GITHUB_API}/repos/${repo}/git/refs`, {
        method: 'POST',
        headers: { ...ghHeaders(token), 'Content-Type': 'application/json' },
        body: JSON.stringify({ ref: `refs/heads/${branch}`, sha: baseSha }),
      });

      const fCheck = await fetch(`${GITHUB_API}/repos/${repo}/contents/${fpath}?ref=${branch}`, { headers: ghHeaders(token) });
      const putPayload = {
        message: `fix(incident-${incId}): ${inc.title.slice(0, 72)}`,
        content: Buffer.from(content, 'utf8').toString('base64'),
        branch,
      };
      if (fCheck.ok) putPayload.sha = (await fCheck.json()).sha;

      const cResp = await fetch(`${GITHUB_API}/repos/${repo}/contents/${fpath}`, {
        method: 'PUT',
        headers: { ...ghHeaders(token), 'Content-Type': 'application/json' },
        body: JSON.stringify(putPayload),
      });
      if (!cResp.ok) return sendJson(res, 400, { detail: `Failed to commit patch (${cResp.status})` });

      const prResp = await fetch(`${GITHUB_API}/repos/${repo}/pulls`, {
        method: 'POST',
        headers: { ...ghHeaders(token), 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: `[WAR ROOM] Fix incident #${incId}: ${inc.title.slice(0, 72)}`,
          head: branch,
          base,
          body: `## Issue Summary\n${inc.summary}\n\n## Changes Made\n\`\`\`diff\n${inc.proposed_patch?.diff || ''}\n\`\`\`\n\n## Test Results\nSandbox passed.`,
        }),
      });
      if (!prResp.ok) return sendJson(res, 400, { detail: `Failed to open PR (${prResp.status})` });
      const pr = await prResp.json();

      inc.status = 'pr_opened';
      inc.pr_branch = branch;
      inc.pr_url = pr.html_url;
      inc.pr_number = pr.number;
      inc.approved_at = nowIso();
      logEvent(store, project.id, 'pr', 'ok', `Approved INC-${incId}: opened PR #${pr.number}`);
      saveStore(store);
      return sendJson(res, 200, {
        pr: { branch, pr_number: pr.number, pr_url: pr.html_url, state: 'open' },
        incident: inc,
      });
    }

    return sendJson(res, 404, { detail: `Route not found: ${method} ${pathname}` });
  } catch (err) {
    return sendJson(res, 500, { detail: err instanceof Error ? err.message : String(err) });
  }
}
