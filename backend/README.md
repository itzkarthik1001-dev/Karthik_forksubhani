# NIDS Backend (Flask + SQLite + Explainable Rule Engine)

Separate Python backend for **NIDS — Network Intrusion Detection and Traffic Analysis**.

## Features

- **Authentication & RBAC (`/api/v1/auth/*`):** HMAC-SHA256 signed bearer tokens, real RFC 6238 TOTP MFA (`pyotp`), 30-minute idle timeout + 12-hour max session lifetime, per-IP rate limiting, account lockout, hashed password reset tokens, and Admin vs Analyst guards.
- **Live Network Monitoring (`/api/v1/monitor/*`):**
  - Interface discovery (`GET /monitor/interfaces`) via `psutil` with safe fallback.
  - Three capture modes: `live` (header-only capture via Scapy/Npcap, never stores payloads), `pcap` (offline `.pcap` header replay), and `simulation` (safe lab A/B/C/D traffic generator).
  - Server-Sent Events stream (`GET /monitor/stream`) emitting `status`, `flows`, `alert`, and `heartbeat` events.
  - Live monitoring reports the rule engine and each available Random Forest, XGBoost, LSTM, and Transformer result per flow, plus a transparent consolidated verdict. Matched rules create the existing alert records; ML-only results remain monitor-only. Live ML output is marked experimental because some extracted feature values do not match NSL-KDD semantics. Monitoring never blocks or changes traffic.
  - Explainable rule-based detection engine (`detection_engine.py`) with rolling 10 s windows, duplicate alert grouping (`times_seen`), separate `confidence` / `severity` / `priority` scores, and monitor-IP exclusion (System D is never reported as a suspicious source).
  - Normal traffic is counted and held in a rolling 100-flow buffer only — never saved as alerts.
- **Coverage, Settings & Safe Demo Scenarios (`/api/v1/monitor/coverage`, `/api/v1/monitor/settings`, `/api/v1/demo/*`).**
- **Full NIDS API (`/api/v1/alerts`, `/rules`, `/incidents`, `/analyse/file`, `/models`, `/sensors`, `/reports`, `/users`, `/admin/*`, `/settings`).**

## Environment Variables

Copy `backend/.env.example` to `backend/.env` (or export variables in your shell). The server **refuses to start** without `NIDS_SECRET_KEY`.

| Variable | Required | Default | Description |
|---|---|---|---|
| `NIDS_SECRET_KEY` | **Yes** | — | Strong random secret for HMAC token signing (`python -c "import secrets; print(secrets.token_hex(32))"`) |
| `NIDS_ENV` | No | `production` | `development` logs password reset links to console when SMTP is unconfigured |
| `NIDS_DB_PATH` | No | `backend/data/nids.db` | SQLite database file path |
| `NIDS_SESSION_IDLE_SECONDS` | No | `1800` | Idle session timeout in seconds (30 minutes) |
| `NIDS_SESSION_MAX_SECONDS` | No | `43200` | Absolute max session lifetime in seconds (12 hours) |
| `NIDS_OTP_SESSION_SECONDS` | No | `600` | Pending Google Authenticator setup/verification session lifetime (10 minutes) |
| `NIDS_LOCKOUT_THRESHOLD` | No | `5` | Failed login/OTP attempts before account lockout |
| `NIDS_LOCKOUT_SECONDS` | No | `900` | Account lockout duration in seconds (15 minutes) |
| `NIDS_IP_RATE_LIMIT` | No | `20` | Max login or reset requests per IP per window |
| `NIDS_IP_RATE_WINDOW_SECONDS` | No | `900` | IP rate-limit window in seconds (15 minutes) |
| `NIDS_RESET_TOKEN_SECONDS` | No | `1800` | Password reset token lifetime in seconds (30 minutes) |
| `NIDS_CORS_ORIGINS` | No | `http://127.0.0.1:5500,...` | Comma-separated allowed CORS origins |
| `NIDS_SMTP_HOST`, `NIDS_SMTP_PORT`, `NIDS_SMTP_USER`, `NIDS_SMTP_PASSWORD`, `NIDS_SMTP_FROM` | No | — | Optional SMTP server for password reset emails |

## Setup & Run

> For real packet capture on Windows with Wireshark/Npcap, open **PowerShell as Administrator**.

```powershell
cd backend
py -3.13 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# Set required secret key (PowerShell)
$env:NIDS_SECRET_KEY = (python -c "import secrets; print(secrets.token_hex(32))")
$env:NIDS_ENV = "development"

python check_capture.py
python app.py
```

The server listens on `http://127.0.0.1:5000` with API base `/api/v1`.

## Creating the First Admin Account

Admin accounts cannot be created through the HTTP API (`POST /api/v1/users` only creates `Analyst` accounts). Use the CLI seed command:

```bash
cd backend
python db.py create-admin --name "Lead Admin" --email "admin@campus.edu" --password "StrongPassword1"
```

## Setting Up Google Authenticator (TOTP MFA)

1. Sign in via `POST /api/v1/auth/login` with email and password.
2. On first login (or after an Admin resets MFA via `POST /api/v1/users/:id/reset-mfa`), the response includes:
   ```json
   "setup": { "secret": "BASE32SECRET", "otpUri": "otpauth://totp/NIDS:..." }
   ```
3. Open **Google Authenticator** (or any RFC 6238 TOTP app), scan a QR code generated from `otpUri`, or choose **Enter a setup key** and paste `secret`.
4. Submit the 6-digit code to `POST /api/v1/auth/otp/verify` to complete enrolment and receive your session token. The QR is shown during first-time setup; enrolled users use their existing Google Authenticator code.

## Running Tests

```bash
python -m pytest backend/tests -v
```

## Switching to a Hosted Database Later

All SQL queries, schema definitions, and auth/session repository functions are centralized in `backend/db.py` using parameterized queries (`?` placeholders) and standard data types (epoch floats via `time.time()` and ISO strings). To migrate to PostgreSQL or MySQL later:

1. Replace `sqlite3.connect(...)` in `db.get_connection()` with your database driver/pool (e.g., `psycopg`).
2. Update parameter placeholders in `db.py` (or use SQLAlchemy Core) and replace `PRAGMA table_info` in `_migrate_schema()` with `information_schema.columns` (or Alembic migrations).
3. Point `NIDS_DB_URL` / connection string in `config.py` to your hosted database without changing route handlers.
