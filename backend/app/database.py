"""SQLite database setup and helper utilities for WAR ROOM."""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import sqlite3
from typing import Any, Dict, Iterator, Optional

DB_PATH = Path(os.getenv("WAR_ROOM_DB_PATH", str(Path(__file__).resolve().parent.parent / "war_room.db")))


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def get_db() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(str(DB_PATH), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA temp_store = MEMORY;")
    conn.execute("PRAGMA busy_timeout = 10000;")
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
    except sqlite3.OperationalError:
        pass
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with get_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL UNIQUE,
                github_token TEXT,
                github_username TEXT,
                repo_full_name TEXT,
                repo_default_branch TEXT DEFAULT 'main',
                sentry_api_key TEXT,
                sentry_org TEXT,
                sentry_project TEXT,
                sentry_verified INTEGER DEFAULT 0,
                app_url TEXT,
                url_verified INTEGER DEFAULT 0,
                monitoring_active INTEGER DEFAULT 0,
                monitor_interval_seconds INTEGER DEFAULT 60,
                last_check_at TEXT,
                last_status_code INTEGER,
                last_latency_ms INTEGER,
                health_status TEXT DEFAULT 'unknown',
                last_sentry_issue_id TEXT,
                recovery_branch TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS health_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                checked_at TEXT NOT NULL,
                status_code INTEGER,
                latency_ms INTEGER,
                is_healthy INTEGER NOT NULL,
                error_message TEXT,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_health_checks_project_time
                ON health_checks(project_id, checked_at DESC);

            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                triggered_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending_approval',
                severity TEXT NOT NULL DEFAULT 'HIGH',
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                root_cause TEXT NOT NULL,
                affected_files TEXT NOT NULL DEFAULT '[]',
                sentry_error_details TEXT NOT NULL DEFAULT '{}',
                code_context TEXT NOT NULL DEFAULT '[]',
                proposed_patch TEXT NOT NULL DEFAULT '{}',
                sandbox_result TEXT NOT NULL DEFAULT '{}',
                report_markdown TEXT NOT NULL DEFAULT '',
                orchestrator_steps TEXT NOT NULL DEFAULT '[]',
                confidence REAL NOT NULL DEFAULT 0.0,
                pr_branch TEXT,
                pr_url TEXT,
                pr_number INTEGER,
                approved_at TEXT,
                resolved_at TEXT,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_incidents_project_time
                ON incidents(project_id, triggered_at DESC);

            CREATE TABLE IF NOT EXISTS agent_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                level TEXT NOT NULL DEFAULT 'info',
                stage TEXT NOT NULL DEFAULT 'system',
                message TEXT NOT NULL,
                archived INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_agent_events_project_time
                ON agent_events(project_id, id DESC);

            CREATE TABLE IF NOT EXISTS patches (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                project_id INTEGER NOT NULL,
                attempt INTEGER NOT NULL DEFAULT 1,
                file_path TEXT NOT NULL,
                function_name TEXT,
                unified_diff TEXT NOT NULL,
                patched_content TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_patches_incident_time
                ON patches(incident_id, id DESC);

            CREATE TABLE IF NOT EXISTS verified_patches (
                fingerprint TEXT PRIMARY KEY,
                exception_type TEXT NOT NULL,
                file_path TEXT NOT NULL,
                line_number INTEGER,
                function_name TEXT,
                unified_diff TEXT NOT NULL,
                patched_content TEXT NOT NULL DEFAULT '',
                hit_count INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS password_otps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                otp_hash TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """
        )
        # Safe migrations for existing databases
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(incidents)").fetchall()}
        if "orchestrator_steps" not in cols:
            conn.execute(
                "ALTER TABLE incidents ADD COLUMN orchestrator_steps TEXT NOT NULL DEFAULT '[]'"
            )
        if "confidence" not in cols:
            conn.execute(
                "ALTER TABLE incidents ADD COLUMN confidence REAL NOT NULL DEFAULT 0.0"
            )
        proj_cols = {row["name"] for row in conn.execute("PRAGMA table_info(projects)").fetchall()}
        if "last_sentry_issue_id" not in proj_cols:
            conn.execute("ALTER TABLE projects ADD COLUMN last_sentry_issue_id TEXT")
        if "recovery_branch" not in proj_cols:
            conn.execute("ALTER TABLE projects ADD COLUMN recovery_branch TEXT")
        ev_cols = {row["name"] for row in conn.execute("PRAGMA table_info(agent_events)").fetchall()}
        if "archived" not in ev_cols:
            conn.execute("ALTER TABLE agent_events ADD COLUMN archived INTEGER NOT NULL DEFAULT 0")


def log_agent_event(project_id: int, stage: str, level: str, message: str) -> None:
    """Persist a real timestamped agent step for the live terminal feed (fail-safe + auto-pruned)."""
    try:
        with get_db() as conn:
            conn.execute(
                """
                INSERT INTO agent_events (project_id, created_at, level, stage, message)
                VALUES (?, ?, ?, ?, ?)
                """,
                (project_id, utc_now_iso(), level, stage, message),
            )
            conn.execute(
                """
                DELETE FROM agent_events
                WHERE project_id = ?
                  AND id NOT IN (
                      SELECT id FROM agent_events
                      WHERE project_id = ?
                      ORDER BY id DESC
                      LIMIT 500
                  )
                """,
                (project_id, project_id),
            )
    except sqlite3.OperationalError:
        # Never crash monitoring or API responses if SQLite hits a transient write error
        return


def save_patch(
    incident_id: int,
    project_id: int,
    attempt: int,
    file_path: str,
    function_name: str,
    unified_diff: str,
    patched_content: str = "",
) -> int:
    """Save a generated unified diff into the `patches` table and return its patch ID."""
    with get_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO patches (
                incident_id, project_id, attempt, file_path, function_name,
                unified_diff, patched_content, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                incident_id,
                project_id,
                attempt,
                file_path,
                function_name,
                unified_diff,
                patched_content,
                utc_now_iso(),
            ),
        )
        return int(cur.lastrowid)


def compute_patch_fingerprint(
    exception_type: str,
    file_path: str,
    line_number: Optional[int],
) -> str:
    """Compute a deterministic SHA-256 fingerprint from (exception_type, file_path, line_number)."""
    raw = f"{(exception_type or 'UnknownError').strip()}|{(file_path or '').strip()}|{line_number if line_number is not None else ''}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def save_verified_patch(
    exception_type: str,
    file_path: str,
    line_number: Optional[int],
    function_name: str,
    unified_diff: str,
    patched_content: str = "",
) -> str:
    """Upsert a passing unified diff into `verified_patches` keyed by its fingerprint."""
    fp = compute_patch_fingerprint(exception_type, file_path, line_number)
    now = utc_now_iso()
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO verified_patches (
                fingerprint, exception_type, file_path, line_number, function_name,
                unified_diff, patched_content, hit_count, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
            ON CONFLICT(fingerprint) DO UPDATE SET
                function_name = excluded.function_name,
                unified_diff = excluded.unified_diff,
                patched_content = excluded.patched_content,
                updated_at = excluded.updated_at
            """,
            (
                fp,
                exception_type or "UnknownError",
                file_path,
                line_number,
                function_name,
                unified_diff,
                patched_content,
                now,
                now,
            ),
        )
    return fp


def get_verified_patch(fingerprint: str) -> Optional[Dict[str, Any]]:
    """Look up a verified patch by fingerprint; increments hit_count on match."""
    if not fingerprint:
        return None
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM verified_patches WHERE fingerprint = ?",
            (fingerprint,),
        ).fetchone()
        if not row:
            return None
        conn.execute(
            "UPDATE verified_patches SET hit_count = hit_count + 1, updated_at = ? WHERE fingerprint = ?",
            (utc_now_iso(), fingerprint),
        )
        updated = conn.execute(
            "SELECT * FROM verified_patches WHERE fingerprint = ?",
            (fingerprint,),
        ).fetchone()
        return dict(updated) if updated else dict(row)


def ensure_project_for_user(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row:
    row = conn.execute(
        "SELECT * FROM projects WHERE user_id = ?", (user_id,)
    ).fetchone()
    if row:
        return row
    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO projects (user_id, created_at, updated_at)
        VALUES (?, ?, ?)
        """,
        (user_id, now, now),
    )
    return conn.execute(
        "SELECT * FROM projects WHERE user_id = ?", (user_id,)
    ).fetchone()
