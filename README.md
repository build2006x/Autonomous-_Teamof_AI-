# WAR ROOM

Autonomous incident monitoring, Sentry log retrieval, Python root-cause analysis, and human-in-the-loop GitHub Pull Request remediation.

## Architecture

- **Backend (`backend/`)** — Python FastAPI + SQLite (`war_room.db`)
  - `app/auth.py` — Signup/login with `scrypt` password hashing and HS256 JWT auth
  - `app/services/github_service.py` — GitHub PAT validation, repo browsing, code reading, branch creation, commit & Pull Request opening
  - `app/services/sentry_service.py` — Sentry API key validation and authenticated error/stacktrace/breadcrumb retrieval
  - `app/services/monitor_service.py` — Application URL verification and 5-minute Python background health-monitoring agent
  - `incident_analyzer.py` — Standalone Python analysis module that processes failure telemetry, Sentry logs, and repository code into a structured incident report, proposed patch, and isolated sandbox verification
- **Frontend (`frontend/`)** — Minimal dark-mode React + TypeScript + Vite dashboard

## Quick Start

### 1. Start Backend
```bash
cd backend
uvicorn app.main:app --reload --port 8000
```

### 2. Start Frontend
```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` in your browser.
# Autonomous-_Teamof_AI-
