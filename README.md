# AI War Room

An autonomous multi-agent system that detects application failures, finds the root cause, generates a code fix, tests it in an isolated sandbox, and sends a verified fix to a developer for approval before opening a pull request.

## The Problem

When a production app crashes, developers spend hours finding the cause and writing a fix. AI War Room automates the first pass. Specialised AI agents read the error, locate the code, write a patch, and test it. Nothing reaches the live app or the repository until a developer approves it.

## How It Works

```mermaid
flowchart LR
    Dev[Developer] --> Setup[Setup: GitHub, Sentry, App URL]
    Setup --> Monitor[Uptime Pinger and Sentry]
    Monitor --> Orch[LangGraph Orchestrator]
    Orch --> Agents[Agents: Understand, Locate, Generate, Test]
    Agents --> Sandbox[Docker Sandbox]
    Sandbox -->|Tests pass| Approve[Developer Approves]
    Sandbox -->|Tests fail| Agents
    Approve -->|Accept| PR[GitHub Pull Request]
    Approve -->|Reject| Stop[Nothing Pushed]
```

## Features

| Feature                                                           | Status      |
| ----------------------------------------------------------------- | ----------- |
| GitHub OAuth and repository connection                            | Done        |
| Sentry API key validation                                         | Done        |
| App URL verification                                              | Done        |
| Uptime monitoring (pings every 3 minutes, live feed)              | Done        |
| Sentry error capture and stack trace display                      | In progress |
| Redaction of tokens, emails, and personal data before any AI call | Planned     |
| Orchestrator and four-agent repair workflow                       | Planned     |
| Docker sandbox testing with regression checks                     | Planned     |
| Safety gate: retry limit and confidence threshold                 | Planned     |
| Fix memory: reuse verified patches for repeat errors              | Planned     |
| Approval flow and GitHub pull request creation                    | Planned     |
| Email notifications and deployment tracking                       | Planned     |

### Feature Details

- **Context-Aware Code Repair:** Understands intended behaviour and surrounding code before fixing.
- **Privacy-Preserving Debugging:** Removes tokens, emails, and personal data from logs before any AI call.
- **Self-Learning Recovery:** Reuses validated fixes for repeat errors.
- **Agent Safety:** Stops after repeated failures and escalates to a human.

## Screenshots

### 1. Setup: GitHub repository connected

![GitHub repository connected](docs/screenshots/01-github-repo-connected.png)

### 2. Setup: Sentry API key validated

![Sentry API key](docs/screenshots/02-sentry-key-validated.png)

### 3. Setup: Application URL verified

![Application URL verified](docs/screenshots/03-app-url-verified.png)

### 4. Dashboard: configuration check

![Dashboard configuration](docs/screenshots/04-dashboard-config.png)

### 5. Dashboard: monitoring running

![Monitoring running](docs/screenshots/05-monitoring-running.png)

### 6. Live agent feed

![Live agent feed](docs/screenshots/06-live-agent-feed.png)

## Getting Started

### Prerequisites

- Python 3.11+
- Node.js 18+
- Docker (for the sandbox)
- A GitHub Personal Access Token with `repo` scope
- A Sentry Auth Token with `org:read`, `project:read`, and `event:read` scopes

### Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/<your-username>/ai-war-room.git
   cd ai-war-room
   ```
2. Copy the environment template and fill in your values:
   ```bash
   cp .env.example .env
   ```
3. Install and start the backend:
   ```bash
   cd backend
   pip install -r requirements.txt
   uvicorn app.main:app --reload
   ```
4. Start the frontend:
   ```bash
   cd frontend
   npm install
   npm run dev
   ```
5. Open the dashboard, connect GitHub, validate the Sentry key, verify your app URL, and click **Start Agent Monitoring**.

### Environment Variables

| Variable            | Purpose                                               |
| ------------------- | ----------------------------------------------------- |
| `GITHUB_TOKEN`      | Reads code, creates fix branches, opens pull requests |
| `SENTRY_AUTH_TOKEN` | Reads error events from Sentry                        |
| `SENTRY_ORG`        | Sentry organisation slug                              |
| `SENTRY_PROJECT`    | Sentry project slug                                   |
| `APP_URL`           | Public URL of the monitored app                       |
| `SENDGRID_API_KEY`  | Sends approval and summary emails                     |

**Never commit real tokens.** Keep them in `.env`, and make sure `.env` is listed in `.gitignore`.

## Tech Stack

- **Backend:** FastAPI, LangGraph, PostgreSQL with pgvector
- **Frontend:** React
- **Monitoring:** Python pinger, Sentry
- **Sandbox:** Docker
- **Privacy:** Microsoft Presidio
- **Integrations:** GitHub REST API and webhooks, SendGrid

## Project Structure

```
backend/
  app/
    main.py              API entry point
    sentry_config.py     Sentry setup
  requirements.txt
frontend/                React dashboard
.env.example             Environment template
README.md
```

## Roadmap

- [x] Setup flow: GitHub, Sentry, and app URL
- [x] Uptime monitoring with live feed
- [ ] Sentry error capture and stack trace display
- [ ] Redaction layer
- [ ] Four-agent repair workflow on LangGraph
- [ ] Docker sandbox with regression tests
- [ ] Safety gate and fix memory
- [ ] Approval flow and GitHub pull requests
- [ ] Email notifications and deployment webhook

## Current Status

The setup and monitoring stages are working. The app is confirmed reachable (HTTP 200), and the dashboard shows live health pings. Error capture, the agent workflow, and pull request creation are still being built, so the incident counts and patch diff panels are empty for now.

## License

Add your license here.
