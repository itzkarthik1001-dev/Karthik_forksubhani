"""SQLite persistence layer for NIDS Priority, Alerts, Settings, Monitoring State, and Auth."""

import argparse
import json
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from werkzeug.security import generate_password_hash

import config
import priority

_DB_LOCK = threading.RLock()
SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def utc_now_iso(ts: Optional[float] = None) -> str:
    dt = datetime.fromtimestamp(ts, tz=timezone.utc) if ts is not None else datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    target = str(db_path or config.DB_PATH)
    conn = sqlite3.connect(target, check_same_thread=False, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _get_table_columns(conn: sqlite3.Connection, table_name: str) -> set:
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {row["name"] for row in rows}


def _migrate_schema(conn: sqlite3.Connection) -> None:
    """Idempotently add new auth/session columns to existing SQLite tables without losing data."""
    user_cols = _get_table_columns(conn, "users")
    user_migrations = [
        ("mfa_secret", "TEXT"),
        ("mfa_secret_pending", "TEXT"),
        ("mfa_confirmed", "INTEGER NOT NULL DEFAULT 0"),
        ("failed_login_count", "INTEGER NOT NULL DEFAULT 0"),
        ("locked_until", "REAL"),
        ("last_totp_counter", "INTEGER"),
        ("must_change_password", "INTEGER NOT NULL DEFAULT 0"),
    ]
    for col_name, col_def in user_migrations:
        if col_name not in user_cols:
            conn.execute(f"ALTER TABLE users ADD COLUMN {col_name} {col_def}")

    session_cols = _get_table_columns(conn, "sessions")
    session_migrations = [
        ("created_at", "REAL"),
        ("last_active_at", "REAL"),
    ]
    for col_name, col_def in session_migrations:
        if col_name not in session_cols:
            conn.execute(f"ALTER TABLE sessions ADD COLUMN {col_name} {col_def}")

    now = time.time()
    conn.execute("UPDATE sessions SET created_at = ? WHERE created_at IS NULL", (now,))
    conn.execute("UPDATE sessions SET last_active_at = ? WHERE last_active_at IS NULL", (now,))
    conn.execute("UPDATE sessions SET last_active = ? WHERE last_active = 'Active now'", (utc_now_iso(now),))


def init_db(db_path: Optional[Path] = None) -> None:
    """Create tables from backend/schema.sql + auth tables, migrate, and seed defaults."""
    with _DB_LOCK:
        conn = get_connection(db_path)
        try:
            cols = [r["name"] for r in conn.execute("PRAGMA table_info(alerts)").fetchall()]
            if cols and ("needs_review" not in cols or "top_features" not in cols):
                conn.execute("DROP TABLE IF EXISTS alerts")

            if SCHEMA_PATH.exists():
                conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))

            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    username TEXT NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'Analyst',
                    job_title TEXT DEFAULT 'SOC Security Analyst',
                    shift TEXT DEFAULT 'Day Shift (08:00-16:00 UTC)',
                    station TEXT DEFAULT 'SOC-WORKSTATION',
                    gateway TEXT DEFAULT 'Campus Border Gateway',
                    status TEXT NOT NULL DEFAULT 'Active',
                    mfa_enabled INTEGER NOT NULL DEFAULT 1,
                    can_download_reports INTEGER NOT NULL DEFAULT 0,
                    last_login TEXT
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    device TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    started TEXT NOT NULL,
                    last_active TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS password_reset_tokens (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    used_at REAL
                );

                CREATE TABLE IF NOT EXISTS login_attempts (
                    id TEXT PRIMARY KEY,
                    ip TEXT NOT NULL,
                    attempted_at REAL NOT NULL,
                    success INTEGER NOT NULL DEFAULT 0,
                    kind TEXT NOT NULL DEFAULT 'login'
                );

                CREATE TABLE IF NOT EXISTS used_pending_tokens (
                    jti TEXT PRIMARY KEY,
                    expires_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    details TEXT DEFAULT '',
                    severity TEXT DEFAULT 'Low',
                    ip TEXT DEFAULT '127.0.0.1'
                );

                CREATE TABLE IF NOT EXISTS contact_submissions (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    message TEXT NOT NULL,
                    ip TEXT DEFAULT '127.0.0.1',
                    created_at TEXT NOT NULL
                );
                """
            )
            _migrate_schema(conn)
            _seed_defaults(conn)
            conn.commit()
        finally:
            conn.close()


def _seed_defaults(conn: sqlite3.Connection) -> None:
    if conn.execute("SELECT COUNT(*) FROM settings WHERE key = 'medium_threshold'").fetchone()[0] == 0:
        set_setting(conn, "medium_threshold", str(priority.DEFAULT_MEDIUM_THRESHOLD))
    if conn.execute("SELECT COUNT(*) FROM settings WHERE key = 'high_threshold'").fetchone()[0] == 0:
        set_setting(conn, "high_threshold", str(priority.DEFAULT_HIGH_THRESHOLD))
    if conn.execute("SELECT COUNT(*) FROM settings WHERE key = 'monitor_interface'").fetchone()[0] == 0:
        set_setting(conn, "monitor_interface", "")
    if conn.execute("SELECT COUNT(*) FROM settings WHERE key = 'allowed_count'").fetchone()[0] == 0:
        set_setting(conn, "allowed_count", "0")

    if conn.execute("SELECT COUNT(*) FROM monitor_state WHERE id = 1").fetchone()[0] == 0:
        conn.execute(
            "INSERT INTO monitor_state (id, interface, status, scope, started_at) VALUES (1, '', 'stopped', 'local_host_only', NULL)"
        )

    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        defaults = [
            ("usr-001", "Administrator", "admin", "admin@campus.edu", "admin2026", "Admin", "Lead NIDS Administrator", 1),
            ("usr-002", "Analyst 01", "analyst01", "analyst01@campus.edu", "nids2026", "Analyst", "SOC Security Analyst", 0),
        ]
        for uid, name, uname, email, pwd, role, job, can_dl in defaults:
            conn.execute(
                """
                INSERT INTO users (id, name, username, email, password_hash, role, job_title, status, mfa_enabled, mfa_confirmed, can_download_reports)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'Active', 1, 0, ?)
                """,
                (uid, name, uname, email, generate_password_hash(pwd), role, job, can_dl),
            )


def get_setting(conn: sqlite3.Connection, key: str, default: Optional[str] = None) -> Optional[str]:
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(conn: sqlite3.Connection, key: str, value: Any) -> None:
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, str(value)),
    )


def get_thresholds(conn: sqlite3.Connection) -> Tuple[float, float]:
    med = float(get_setting(conn, "medium_threshold", str(priority.DEFAULT_MEDIUM_THRESHOLD)))
    high = float(get_setting(conn, "high_threshold", str(priority.DEFAULT_HIGH_THRESHOLD)))
    return priority.validate_thresholds(med, high)


def increment_allowed_count(conn: sqlite3.Connection, delta: int) -> int:
    if delta <= 0:
        return int(get_setting(conn, "allowed_count", "0") or 0)
    cur = int(get_setting(conn, "allowed_count", "0") or 0)
    new_val = cur + delta
    set_setting(conn, "allowed_count", str(new_val))
    return new_val


def insert_alerts(conn: sqlite3.Connection, alert_dicts: Iterable[Dict[str, Any]]) -> List[int]:
    inserted_ids: List[int] = []
    now_iso = utc_now_iso()
    for a in alert_dicts:
        cur = conn.execute(
            """
            INSERT INTO alerts (
                upload_id, row_number, attack_type, confidence, severity_weight,
                priority_score, priority, status, needs_review, top_features,
                source_ip, dest_ip, src_port, dst_port, protocol, flow_start, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                a.get("upload_id", ""),
                int(a.get("row_number", 0)),
                a["attack_type"],
                float(a["confidence"]),
                float(a["severity_weight"]),
                float(a["priority_score"]),
                a["priority"],
                a.get("status", "Unreviewed"),
                1 if a.get("needs_review", True) else 0,
                json.dumps(a.get("top_features", [])),
                a.get("source_ip", ""),
                a.get("dest_ip", ""),
                int(a.get("src_port", 0)),
                int(a.get("dst_port", 0)),
                a.get("protocol", "TCP"),
                a.get("flow_start", now_iso),
                now_iso,
            ),
        )
        inserted_ids.append(int(cur.lastrowid))
    return inserted_ids


def row_to_alert_dict(row: sqlite3.Row) -> Dict[str, Any]:
    top_feats = json.loads(row["top_features"] or "[]")
    return {
        "id": row["id"],
        "upload_id": row["upload_id"],
        "row_number": row["row_number"],
        "attack_type": row["attack_type"],
        "confidence": row["confidence"],
        "severity_weight": row["severity_weight"],
        "priority_score": row["priority_score"],
        "priority": row["priority"],
        "status": row["status"],
        "needs_review": bool(row["needs_review"]),
        "top_features": top_feats,
        "source_ip": row["source_ip"],
        "dest_ip": row["dest_ip"],
        "src_port": row["src_port"],
        "dst_port": row["dst_port"],
        "protocol": row["protocol"],
        "flow_start": row["flow_start"],
        "analyst_note": row["analyst_note"],
        "created_at": row["created_at"],
    }


def add_audit_log(
    conn: sqlite3.Connection,
    actor: str,
    role: str,
    action: str,
    target: str,
    details: str = "",
    severity: str = "Low",
    ip: str = "127.0.0.1",
) -> None:
    audit_id = f"AUD-{secrets.token_hex(4).upper()}"
    conn.execute(
        """
        INSERT INTO audit_logs (id, timestamp, actor, role, action, target, details, severity, ip)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (audit_id, utc_now_iso(), actor, role, action, target, details, severity, ip),
    )


def _avatar_initials(name: str) -> str:
    parts = [p for p in str(name or "").strip().split() if p]
    if len(parts) >= 2:
        return (parts[0][0] + parts[1][0]).upper()
    if parts:
        return parts[0][:2].upper()
    return "U"


def row_to_user_dict(row: sqlite3.Row) -> Dict[str, Any]:
    keys = row.keys()
    mfa_enabled = bool(row["mfa_enabled"])
    mfa_confirmed = bool(row["mfa_confirmed"]) if "mfa_confirmed" in keys else False
    must_change = bool(row["must_change_password"]) if "must_change_password" in keys else False
    return {
        "id": row["id"],
        "name": row["name"],
        "username": row["username"],
        "email": row["email"],
        "role": row["role"],
        "jobTitle": row["job_title"],
        "shift": row["shift"],
        "station": row["station"],
        "gateway": row["gateway"],
        "status": row["status"],
        "avatarInitials": _avatar_initials(row["name"]),
        "mfaEnabled": mfa_enabled,
        "mfaConfirmed": mfa_confirmed,
        "mfa": "OTP" if (mfa_enabled and mfa_confirmed) else ("Pending" if mfa_enabled else "Disabled"),
        "mustChangePassword": must_change,
        "canDownloadReports": bool(row["can_download_reports"]) or row["role"] == "Admin",
        "lastLogin": row["last_login"],
    }


def get_user_by_email(conn: sqlite3.Connection, email: str) -> Optional[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM users WHERE lower(email) = ?",
        (email.strip().lower(),),
    ).fetchone()


def get_user_by_id(conn: sqlite3.Connection, user_id: str) -> Optional[sqlite3.Row]:
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def count_recent_ip_attempts(
    conn: sqlite3.Connection, ip: str, window_seconds: int, now: float, kind: str = "login"
) -> tuple:
    cutoff = now - window_seconds
    rows = conn.execute(
        "SELECT attempted_at FROM login_attempts WHERE ip = ? AND kind = ? AND attempted_at >= ? ORDER BY attempted_at ASC",
        (ip, kind, cutoff),
    ).fetchall()
    oldest = float(rows[0]["attempted_at"]) if rows else None
    return len(rows), oldest


def record_ip_attempt(
    conn: sqlite3.Connection, ip: str, now: float, success: int = 0, kind: str = "login"
) -> str:
    attempt_id = f"ATT-{secrets.token_hex(8)}"
    conn.execute(
        "INSERT INTO login_attempts (id, ip, attempted_at, success, kind) VALUES (?, ?, ?, ?, ?)",
        (attempt_id, ip, now, success, kind),
    )
    return attempt_id


def mark_ip_attempt_success(conn: sqlite3.Connection, attempt_id: str) -> None:
    conn.execute("UPDATE login_attempts SET success = 1 WHERE id = ?", (attempt_id,))


def increment_failed_login(
    conn: sqlite3.Connection,
    row: sqlite3.Row,
    now: float,
    threshold: int,
    lockout_seconds: int,
) -> bool:
    """Increment failed_login_count; return True if account became locked."""
    new_count = int(row["failed_login_count"] or 0) + 1
    if new_count >= threshold:
        conn.execute(
            "UPDATE users SET failed_login_count = 0, locked_until = ? WHERE id = ?",
            (now + lockout_seconds, row["id"]),
        )
        return True
    conn.execute(
        "UPDATE users SET failed_login_count = ? WHERE id = ?",
        (new_count, row["id"]),
    )
    return False


def reset_login_failures(conn: sqlite3.Connection, user_id: str) -> None:
    conn.execute(
        "UPDATE users SET failed_login_count = 0, locked_until = NULL WHERE id = ?",
        (user_id,),
    )


def is_pending_jti_used(conn: sqlite3.Connection, jti: str) -> bool:
    row = conn.execute(
        "SELECT jti FROM used_pending_tokens WHERE jti = ?",
        (jti,),
    ).fetchone()
    return row is not None


def mark_pending_jti_used(conn: sqlite3.Connection, jti: str, expires_at: float, now: float) -> None:
    conn.execute("DELETE FROM used_pending_tokens WHERE expires_at < ?", (now,))
    conn.execute(
        "INSERT INTO used_pending_tokens (jti, expires_at) VALUES (?, ?)",
        (jti, expires_at),
    )


def create_session(
    conn: sqlite3.Connection,
    session_id: str,
    user_id: str,
    device: str,
    ip: str,
    now: float,
) -> None:
    now_iso = utc_now_iso(now)
    conn.execute(
        """
        INSERT INTO sessions (id, user_id, device, ip, started, last_active, created_at, last_active_at, active)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
        """,
        (session_id, user_id, device, ip, now_iso, now_iso, now, now),
    )


def get_session(conn: sqlite3.Connection, session_id: str, user_id: str) -> Optional[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM sessions WHERE id = ? AND user_id = ?",
        (session_id, user_id),
    ).fetchone()


def touch_session(conn: sqlite3.Connection, session_id: str, now: float) -> None:
    conn.execute(
        "UPDATE sessions SET last_active_at = ?, last_active = ? WHERE id = ?",
        (now, utc_now_iso(now), session_id),
    )


def deactivate_session(conn: sqlite3.Connection, session_id: str) -> None:
    conn.execute("UPDATE sessions SET active = 0 WHERE id = ?", (session_id,))


def deactivate_user_sessions(
    conn: sqlite3.Connection, user_id: str, except_session_id: Optional[str] = None
) -> int:
    if except_session_id:
        cur = conn.execute(
            "UPDATE sessions SET active = 0 WHERE user_id = ? AND id != ? AND active = 1",
            (user_id, except_session_id),
        )
    else:
        cur = conn.execute(
            "UPDATE sessions SET active = 0 WHERE user_id = ? AND active = 1",
            (user_id,),
        )
    return cur.rowcount


def list_active_sessions(conn: sqlite3.Connection, user_id: str) -> List[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM sessions WHERE user_id = ? AND active = 1 ORDER BY created_at DESC",
        (user_id,),
    ).fetchall()


def create_password_reset_token(
    conn: sqlite3.Connection, token_hash: str, user_id: str, expires_at: float
) -> None:
    conn.execute(
        "DELETE FROM password_reset_tokens WHERE user_id = ? AND used_at IS NULL",
        (user_id,),
    )
    conn.execute(
        "INSERT INTO password_reset_tokens (token_hash, user_id, expires_at, used_at) VALUES (?, ?, ?, NULL)",
        (token_hash, user_id, expires_at),
    )


def get_password_reset_token(conn: sqlite3.Connection, token_hash: str) -> Optional[sqlite3.Row]:
    return conn.execute(
        """
        SELECT prt.token_hash, prt.user_id, prt.expires_at, prt.used_at, u.email, u.name, u.role, u.status
        FROM password_reset_tokens prt
        JOIN users u ON u.id = prt.user_id
        WHERE prt.token_hash = ?
        """,
        (token_hash,),
    ).fetchone()


def mark_reset_token_used(conn: sqlite3.Connection, token_hash: str, now: float) -> None:
    conn.execute(
        "UPDATE password_reset_tokens SET used_at = ? WHERE token_hash = ?",
        (now, token_hash),
    )


def create_admin_cli(name: str, email: str, password: str) -> str:
    """Create an Admin account from the CLI seed command."""
    init_db()
    norm_email = email.strip().lower()
    if len(password) < 8 or not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        raise ValueError("Password must be at least 8 characters and contain at least one letter and one number.")
    conn = get_connection()
    try:
        if get_user_by_email(conn, norm_email):
            raise ValueError(f"User with email '{norm_email}' already exists.")
        uid = f"usr-{secrets.token_hex(4)}"
        conn.execute(
            """
            INSERT INTO users (
                id, name, username, email, password_hash, role, job_title,
                shift, station, gateway, status, mfa_enabled, mfa_confirmed, can_download_reports
            ) VALUES (?, ?, ?, ?, ?, 'Admin', 'Lead NIDS Administrator', 'On-Call / Core Hours', 'SOC-ADMIN', 'Campus Border Gateway', 'Active', 1, 0, 1)
            """,
            (uid, name.strip(), norm_email.split("@")[0], norm_email, generate_password_hash(password)),
        )
        add_audit_log(conn, "CLI", "System", "USER_CREATED", norm_email, "Admin created via CLI seed command")
        conn.commit()
        return uid
    finally:
        conn.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="NIDS database management CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    ca = sub.add_parser("create-admin", help="Create an Admin user account")
    ca.add_argument("--name", required=True, help="Full name of the administrator")
    ca.add_argument("--email", required=True, help="Email address")
    ca.add_argument("--password", required=True, help="Initial password (min 8 chars, letter + number)")
    args = parser.parse_args()
    if args.command == "create-admin":
        user_id = create_admin_cli(args.name, args.email, args.password)
        print(f"Created Admin user {args.email} (id={user_id})")
