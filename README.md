# AI War Room

An autonomous, human-in-the-loop incident detection, root-cause analysis, sandboxed patch verification, and GitHub Pull Request remediation platform.

When a deployed application fails, **AI War Room** automatically detects the outage, pulls the latest unresolved error and stack trace from Sentry, redacts all secrets/PII before any AI call, runs a 7-node LangGraph multi-agent workflow to locate and patch the bug, verifies the patch inside an isolated Docker sandbox (`git apply` + `pytest`), and sends the verified diff to the developer for 1-click **Approve** (creates branch `fix/incident-{id}` & opens a PR) or **Reject** (pushes nothing).

---

## Complete Project Flow

```mermaid
flowchart TD
    A[1. Auth & Setup<br/>Signup/Login · Connect GitHub · Validate Sentry Key · Verify App URL] --> B[2. Health Monitoring<br/>5-min Python Background Job + Ping Now / Trigger Incident]
    B -->|HTTP 2xx-3xx| B1[Log Healthy Ping & Latency to Dashboard]
    B -->|HTTP 4xx/5xx or Unreachable| C[3. Sentry Error Capture<br/>Fetch latest unresolved issue: title, stack trace, file & line]
    C --> D[4. PII & Secret Redaction<br/>redact.py: Microsoft Presidio + Regex strips tokens, emails & IPs]
    D --> E[5. LangGraph Orchestrator — Understand<br/>agents/understander.py outputs JSON problem statement + confidence 0-1]
    E --> F[6. LangGraph Orchestrator — Locate<br/>agents/locator.py clones repo to temp dir, finds file, function & 20-line context]
    F --> G{7. Verified Patch Cache<br/>Fingerprint lookup: exception + file + line}
    G -->|Cache HIT| I
    G -->|Cache MISS| H[8. LangGraph Orchestrator — Generate<br/>agents/generator.py outputs function-scoped unified diff -> patches table]
    H --> I[9. Isolated Sandbox Test — Agent 4<br/>sandbox.py copies repo into fresh --network none Docker container<br/>runs git apply + pytest; never writes to live repo]
    I --> J{10. Quality Gate<br/>Tests pass AND confidence >= 0.7?}
    J -->|Fail & retries < 3| H
    J -->|Fail & retries == 3| K[Escalate<br/>Mark incident escalated · SendGrid email + Live Agent Feed]
    J -->|Pass| L[Save Diff to verified_patches & Notify<br/>Mark pending_approval · SendGrid email + Live Agent Feed]
    L --> M{11. Developer Review in Dashboard}
    M -->|Reject| N[Mark incident rejected · Nothing pushed to GitHub]
    M -->|Approve| O[12. GitHub PR Creation<br/>Create branch fix/incident-id · Commit diff · Open PR · Save PR URL]
    O --> P[13. GitHub Webhook Tracking<br/>POST /webhooks/github verifies HMAC-SHA256 signature]
    P -->|deployment_status: success| Q[Mark incident deployed & Notify Team]
    P -->|deployment_status: failure/error| K
```

### Step-by-Step Walkthrough

1. **Authentication & Setup Wizard**
   - Users sign up or log in (`scrypt` password hashing + HS256 JWT).
   - **Step 1 — GitHub**: Connect a GitHub Personal Access Token (`repo` scope), list accessible repositories, select the target repo, and inspect source files live.
   - **Step 2 — Sentry**: Enter a Sentry Auth Token; the backend validates it directly against Sentry's API (`/api/0/organizations/` & `/api/0/projects/`) before proceeding.
   - **Step 3 — Application URL**: Enter the deployed app URL; the backend verifies reachability, HTTP status, and latency before entering the dashboard.

2. **Continuous Health Monitoring**
   - Clicking **Start Agent Monitoring** launches an asynchronous Python background task (`monitor_service.py`) that pings the application URL every **5 minutes** and records status codes and latency to SQLite.
   - Developers can also run immediate checks (**Ping Now**) or test the full remediation pipeline on demand (**Trigger Incident**).

3. **Sentry Telemetry Capture**
   - When an error is detected, `sentry_service.py` makes authenticated API calls to Sentry for the latest unresolved issue and latest event, extracting the **error title**, formatted **stack trace**, **file path**, **line number**, and breadcrumbs.

4. **Privacy-Preserving Redaction (`redact.py`)**
   - Before any payload reaches an LLM or analysis step, `redact.py` runs **Microsoft Presidio** (`AnalyzerEngine` + `AnonymizerEngine`) plus regex rules to strip GitHub/Sentry/OpenAI/AWS/Slack tokens, JWTs, `Bearer` headers, email addresses, and IPv4/IPv6 addresses.

5. **7-Node LangGraph Orchestrator (`orchestrator.py`)**
   - Shared state holds `incident`, `problem`, `location`, `patch`, `test_result`, `retry_count`, and `confidence`.
   - Every node persists its progress into the SQLite `incidents` table and streams a timestamped line to the **Live Agent Feed** on the dashboard:
     1. **`understand`** (`agents/understander.py`): Converts the redacted stack trace into a JSON one-paragraph problem statement and confidence score (`0.0–1.0`).
     2. **`locate`** (`agents/locator.py`): Shallow-clones the repository into a temporary folder using `GITHUB_TOKEN`, identifies the exact file, enclosing function, and line range, and extracts 20 lines of surrounding context (always cleaning up the temp directory).
     3. **Fix Memory (`verified_patches`)**: Computes a SHA-256 fingerprint of `(exception_type, file_path, line_number)`. If a previously verified patch exists, it skips patch generation and jumps straight to sandbox testing.
     4. **`generate`** (`agents/generator.py`): Produces a **unified diff only**, strictly scoped to the located function, and saves it to the `patches` table for display in the **Patch Diff** panel.
     5. **`test`** (`sandbox.py` + `agents/tester.py`): Copies the repo into a fresh `--network none` Docker container (`docker create` → `docker cp` → `git apply` → `pytest` → `docker rm -f`), returning `pass`/`fail` and exact failing test names without ever touching the live repository or app.
     6. **`gate`**: Requires passing tests **and** `confidence >= 0.7`. On failure, loops back to `generate` with the test error feedback up to **3 retries**; if the limit is hit, routes to `escalate`. On pass, caches the diff in `verified_patches` and routes to `notify`.
     7. **`notify` / `escalate`** (`notifier.py`): Sends a plain-English summary via **SendGrid** and pushes a live update to the dashboard feed.

6. **Human-in-the-Loop Approval & Pull Request Creation**
   - On the **Incidents** page, developers inspect the root cause, stack trace, unified diff, and sandbox test logs:
     - **Approve** (`POST /api/incidents/{id}/approve`): Creates branch `fix/incident-{id}` with `GITHUB_TOKEN`, commits the diff, opens a Pull Request containing **Issue Summary**, **Changes Made**, and **Test Results**, saves the PR URL to the incident record, and sends a PR-opened notification.
     - **Reject** (`POST /api/incidents/{id}/reject`): Marks the incident `rejected` and pushes nothing to GitHub.

7. **Post-Merge Deployment Tracking (`POST /webhooks/github`)**
   - Verifies GitHub's `X-Hub-Signature-256` HMAC signature against `GITHUB_WEBHOOK_SECRET`.
   - Handles `pull_request` (marks merged PRs `pr_merged`) and `deployment_status` events: marks incidents `deployed` and notifies the team on `success`, or escalates on `failure`/`error`.

---

## Implemented Features

| Feature | Status |
| --- | --- |
| Signup / Login with `scrypt` + HS256 JWT | Done |
| GitHub PAT connection, repository browsing & live code reader | Done |
| Sentry API key validation & latest unresolved issue/stack trace fetch | Done |
| Application URL verification & 5-minute Python background monitor | Done |
| PII & secret redaction (Microsoft Presidio + regex) before every LLM call | Done |
| 7-node LangGraph orchestrator (`understand`, `locate`, `generate`, `test`, `gate`, `escalate`, `notify`) | Done |
| Function-scoped unified diff generator saved to `patches` table | Done |
| Isolated Docker sandbox (`git apply` + `pytest`, zero writes to live repo) | Done |
| Quality gate (max 3 retries with test-error feedback, confidence ≥ 0.7) | Done |
| Verified patch memory (`verified_patches` fingerprint cache → fast path to sandbox) | Done |
| Developer Approve (`fix/incident-{id}` branch + PR) & Reject flow | Done |
| SendGrid email notifications + real-time terminal Live Agent Feed | Done |
| Signed GitHub webhook handler (`pull_request` & `deployment_status`) | Done |
| Flat developer-mode UI (`#0d1117` dark theme + light mode toggle) | Done |

---

## Tech Stack

- **Backend:** Python 3.11+, FastAPI, Uvicorn, LangGraph, SQLite, httpx
- **Privacy & Redaction:** Microsoft Presidio (`presidio-analyzer`, `presidio-anonymizer`) + Regex
- **Sandbox:** Docker (`--network none`, isolated container copy) + `pytest`
- **Frontend:** React 18, TypeScript, Vite, Lucide Icons
- **Integrations:** GitHub REST API & Webhooks, Sentry REST API, Gemini / OpenAI API (optional LLM), SendGrid Mail API

---

## Project Structure

```text
backend/
  app/
    main.py                    # FastAPI routes (auth, GitHub, Sentry, monitor, approve/reject, webhooks)
    auth.py                    # scrypt password hashing + HS256 JWT helpers
    database.py                # SQLite schema (users, projects, health_checks, incidents, agent_events, patches, verified_patches)
    schemas.py                 # Pydantic request models
    services/
      github_service.py        # GitHub API (repos, file tree/content, branch creation, commit & PR)
      sentry_service.py        # Sentry API key validation & latest unresolved issue retrieval
      monitor_service.py       # URL verification & 5-minute background monitoring manager
  agents/
    understander.py            # Stack trace -> JSON problem statement & confidence (0-1)
    locator.py                 # Temp repo clone -> file, function, line range & 20-line context
    generator.py               # Function-scoped unified diff generator
    tester.py                  # Agent 4: evaluates sandbox pytest output -> pass/fail + failing tests
  orchestrator.py              # 7-node LangGraph StateGraph & step persistence
  redact.py                    # Presidio + regex secret/PII redaction
  sandbox.py                   # Isolated Docker container git apply + pytest runner
  notifier.py                  # SendGrid email + Live Agent Feed publisher
  incident_analyzer.py         # Standalone Python incident analysis & report generator
  tests/                       # 25 automated pytest tests (isolated temp DB via conftest.py)
  requirements.txt
frontend/
  src/
    App.tsx                    # Auth/setup/dashboard routing & dark/light theme manager
    api.ts                     # Typed API client (supports VITE_API_URL + local Vite proxy)
    styles.css                 # Flat #0d1117 developer-mode dark & light theme
    components/
      AuthView.tsx             # Sign In / Create Account view
      SetupWizard.tsx          # 3-step GitHub, Sentry & App URL onboarding
      Dashboard.tsx            # Overview, Live Agent Feed, Stack Trace, Patch Diff, Incidents, Repo Browser
      IncidentModal.tsx        # Detailed incident report, diff viewer, sandbox logs & Approve/Reject
  vercel.json                  # SPA & serverless routing configuration
  package.json
```

---

## Getting Started (Local Development)

### Prerequisites
- Python 3.11+
- Node.js 18+
- Docker (optional — for container sandbox mode; automatically falls back to an isolated temp copy if Docker daemon is stopped)

### 1. Configure Environment Variables
Copy the template to `.env` (already ignored in `.gitignore`):
```bash
cp backend/.env.example .env
```

| Variable | Required | Purpose |
| --- | --- | --- |
| `SENTRY_AUTH_TOKEN` | Recommended | Authenticates Sentry API calls (or enter in Setup UI) |
| `SENTRY_ORG` / `SENTRY_PROJECT` | Optional | Defaults to `balance-6w` / `clash_ofcommits` |
| `GITHUB_TOKEN` | Recommended | Clones repo, creates `fix/incident-{id}`, opens PRs (or enter in Setup UI) |
| `GITHUB_REPO` | Optional | Defaults to `build2006x/DevMode` |
| `GEMINI_API_KEY` or `OPENAI_API_KEY` | Optional | Enables LLM-powered understanding & diff generation (falls back to deterministic engine if unset) |
| `SENDGRID_API_KEY` / `SENDGRID_FROM_EMAIL` | Optional | Sends email alerts on pass, escalation, PR opened, and deploy |
| `GITHUB_WEBHOOK_SECRET` | For webhooks | Verifies `X-Hub-Signature-256` on `POST /webhooks/github` |

### 2. Start the Backend
```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### 3. Start the Frontend
```bash
cd frontend
npm install
npm run dev
```

Open **`http://localhost:5173`** in your browser.

---

## Running Tests

All 25 backend tests run against an isolated temporary SQLite database (`backend/tests/conftest.py`) and never modify your live `war_room.db`:

```bash
cd backend
./venv/bin/pytest -v tests/
```

---

## Deployment (Render + Vercel)

- **Backend (Render):** Deploy `backend/` with start command `uvicorn app.main:app --host 0.0.0.0 --port $PORT` and add your env vars in Render's Environment settings.
- **Frontend (Vercel):** Deploy `frontend/` and set `VITE_API_URL=https://your-render-backend.onrender.com` in **Vercel → Settings → Environment Variables**, then redeploy.
