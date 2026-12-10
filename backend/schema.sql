-- NIDS Priority & Alerts SQLite Schema

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    upload_id TEXT DEFAULT '',
    row_number INTEGER NOT NULL DEFAULT 0,
    attack_type TEXT NOT NULL,
    confidence REAL NOT NULL,
    severity_weight REAL NOT NULL,
    priority_score REAL NOT NULL,
    priority TEXT NOT NULL CHECK (priority IN ('High', 'Medium', 'Low')),
    status TEXT NOT NULL DEFAULT 'Unreviewed' CHECK (status IN ('Unreviewed', 'Confirmed', 'False Positive')),
    needs_review INTEGER NOT NULL DEFAULT 1,
    top_features TEXT NOT NULL DEFAULT '[]',
    source_ip TEXT NOT NULL DEFAULT '',
    dest_ip TEXT NOT NULL DEFAULT '',
    src_port INTEGER NOT NULL DEFAULT 0,
    dst_port INTEGER NOT NULL DEFAULT 0,
    protocol TEXT NOT NULL DEFAULT 'TCP',
    flow_start TEXT NOT NULL DEFAULT '',
    analyst_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_rank
    ON alerts(priority_score DESC, confidence DESC);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitor_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    interface TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'stopped',
    scope TEXT NOT NULL DEFAULT 'local_host_only',
    started_at TEXT
);

-- Supporting auth tables (kept minimal for existing auth flow)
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

CREATE TABLE IF NOT EXISTS reset_tokens (
    token TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    expires_at REAL NOT NULL
);
