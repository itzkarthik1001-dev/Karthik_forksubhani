# Complete Project Technical Review — Network Intrusion Detection System (NIDS)

**Audit Date:** 2026-12-05  
**Repository Root:** `c:\Users\Dell\Downloads\naveen-Mini-Project_IDS-backend-n\naveen-Mini-Project_IDS-backend-n`  
**Active Branch:** `feature/landing-audit` (`8a3514b`)  
**Audit Scope:** Full-stack inspection of frontend, backend, database, live capture, ML status, tests, dependencies, and GitHub synchronization. No application code, dependencies, or Git state were modified during this review.

---

## PART 1 — Complete Project Overview

1. **Purpose:** An academic and prototype **Network Intrusion Detection System (NIDS)** with a 3D public portal, hardened operator authentication (TOTP MFA), passive live packet-header capture, rule-based intrusion detection, alert triage & prioritization, CSV flow analysis, and an ML evaluation/model registry view.
2. **Problem Solved:** Traditional IDS tools either expose raw packet tables without prioritization or lack explainability. This platform filters out normal traffic (`ALLOW`), computes a severity-weighted priority score (`priority_score = severity_weight × confidence`) for suspicious flows (`DoS`, `Probe`, `R2L`, `U2R`), persists only actionable alerts, and prepares a drop-in interface (`backend/detector.py`) for future NSL-KDD-trained ML/DL models.
3. **How the Complete System Works:**
   - **Public Portal:** Visitors open `frontend/index.html` (Three.js 3D observatory + 7 scenes), `about.html`, `contact.html`, `how-it-works.html`, `walkthrough.html`, and `privacy.html`.
   - **Authentication:** Clicking **Sign In** opens the Operator Authentication overlay (`index.html#signin`). Credentials are checked by `POST /api/v1/auth/login`, followed by mandatory RFC 6238 TOTP verification (`pages/otp.html` or inline 6-digit OTP via `POST /api/v1/auth/otp/verify`) before issuing a signed HMAC-SHA256 session bearer token and redirecting to `pages/overview.html`.
   - **Frontend ↔ Backend Communication:** Static HTML/JS pages served on `http://localhost:8000` call the Flask REST API on `http://127.0.0.1:5000/api/v1/*` using `fetch()` (wrapped in `frontend/js/api.js`) with `Authorization: Bearer <token>`, plus Server-Sent Events (`EventSource`) on `/api/v1/monitor/stream?token=...` for live flow/alert streaming.
   - **Traffic Entry & Processing:** Administrators select a host network interface (`GET /api/v1/monitor/interfaces`, `POST /api/v1/monitor/interface`) and start capture (`POST /api/v1/monitor/start`). When Scapy + Npcap are available on Windows (with Administrator privileges), `MonitorService` sniffs packet headers (`store=False`, no payload storage), aggregates 5-tuple flows, and extracts 41 NSL-KDD statistical features via `FeatureExtractor` (`backend/features.py`).
   - **Detection & Alert Storage:** If a trained `.pkl`/`.joblib` model exists in `backend/models/`, `Detector.predict()` runs ML inference; otherwise `_evaluate_rule_based()` checks `DoS`, `Probe`, and `R2L` heuristics. Normal flows increment `allowed_count` (`settings.allowed_count`); attack predictions pass through `priority.evaluate_prediction()` and are inserted into SQLite `alerts`.
4. **Implementation Status Summary:**
   - **Fully Implemented:** Hardened TOTP auth + RBAC + session management, SQLite schema/migrations, REST API (`51` registered route rules), passive interface discovery & capture pipeline, rule-based detection, alert ranking/review, CSV batch upload (`/api/v1/analyse`), contact form persistence, unified public portal pages, and dynamic Overview/Models UI.
   - **Partially Implemented:** Live capture on Windows requires Npcap + elevated PowerShell; password reset email logging works in `development` mode unless `NIDS_SMTP_*` is configured.
   - **Planned (Not Implemented):** Trained `.pkl`/`.joblib`/`.pt`/`.onnx` models for `Random Forest`, `XGBoost`, `LSTM`, and `Transformer` (`backend/models/` contains only `.gitkeep`), and live SHAP/DeepLIFT attribution on live packets.
   - **Current Limitations:** Switched networks only expose traffic visible to the host NIC unless connected to a SPAN/mirror port or test tap; no trained ML artifact is loaded yet (`detector_status = "no_detector_loaded"`).

### System Workflow Diagram

```mermaid
flowchart LR
    U["Operator / Visitor Browser<br/>localhost:8000"] -->|HTTPS/HTTP + Bearer Token| API["Flask REST API<br/>127.0.0.1:5000/api/v1"]
    API --> AUTH["Auth & RBAC<br/>HMAC-SHA256 + pyotp TOTP"]
    API --> MON["MonitorService<br/>Scapy / psutil"]
    NIC["Host NIC / Mirror Port<br/>Npcap Header Capture"] -->|Packet Headers| MON
    MON --> FEAT["FeatureExtractor<br/>41 NSL-KDD Features"]
    FEAT -->|Artifact Present| ML["Detector (backend/models/*)"]
    FEAT -->|No Artifact| RULE["Rule-Based Engine<br/>DoS / Probe / R2L"]
    ML --> PRIO["Priority Layer<br/>score = weight * confidence"]
    RULE --> PRIO
    PRIO -->|Normal| ALLOW["Increment allowed_count"]
    PRIO -->|Attack| DB[("SQLite<br/>backend/data/nids.db")]
    DB -->|REST + SSE /monitor/stream| U
```

---

## PART 2 — Every Technology Used and Why

### Frontend
| Technology | Version / Form | Purpose & Functionality | Where Used | Essential? | Alternatives | Notes |
|---|---|---|---|---|---|---|
| **HTML5** | Semantic HTML5 | Page structure, forms, ARIA accessibility | `frontend/index.html`, `about.html`, `contact.html`, `how-it-works.html`, `walkthrough.html`, `privacy.html`, `frontend/pages/*.html` | Essential | Jinja templates, React SPA | Zero build step required |
| **CSS3 + Custom Properties** | Custom CSS (`variables.css`, `content.css`, `landing.css`, `layout.css`, `components.css`, `monitoring.css`, `animations.css`, `responsive.css`) | Consistent design tokens, 3-column `.top-nav`, cards, tables, mobile drawer | All public and dashboard pages | Essential | Sass/SCSS | Modular per-concern files |
| **Tailwind CSS (compiled)** | Local compiled `frontend/css/tailwind.css` | Utility classes for authenticated console (`overview.html`, `models.html`, etc.) | `frontend/pages/*.html` | Essential (console) | CDN Tailwind, Bootstrap | Precompiled locally so offline loading works cleanly |
| **Vanilla JavaScript (ES5/ES6)** | Plain browser `<script>` modules (`window.NidsConfig`, `NidsAuth`, `NidsApi`, `NidsUI`) | API client, session/token guard, DOM rendering, SSE live stream, chart SVG generation | `frontend/js/*.js`, `frontend/js/pages/*.js` | Essential | React, Vue | No bundler or Node runtime required |
| **Three.js** | `r128` via cdnjs (`three.min.js`) | Interactive 3D network observatory & animated node/packet canvas | `index.html` (`landing.js`), `how-it-works.html` (`background.js`), legacy public pages (`spatial-backdrop.js`) | Optional (visual) | WebGL raw, Canvas 2D | Gracefully degrades if WebGL unavailable; requires external CDN unless bundled |
| **Inline SVG Icons & Charts** | Handcrafted inline `<svg>` + dynamic SVG polyline builder (`overview.js`) | Crisp icons (`nids-logo.svg`, shield/menu icons) and time-series traffic charts | All pages, `overview.js` | Essential | Chart.js, Lucide | Zero extra library weight |

### Backend
| Technology | Verified Version | Purpose & Why Selected | Files | Essential? |
|---|---|---|---|---|
| **Python** | `3.14.3` | Core backend language; ecosystem support for Scapy, PyOTP, scikit-learn | `backend/*.py` | Essential |
| **Flask** | `3.1.3` | Lightweight WSGI REST API framework with Blueprint modular routing | `backend/app.py`, `backend/routes/*.py` | Essential |
| **Flask-CORS** | `6.0.2` | Enables cross-origin browser requests from `localhost:8000` to `127.0.0.1:5000` | `backend/app.py` | Essential |
| **Werkzeug** | `3.1.8` | Password hashing (`generate_password_hash` / `check_password_hash`), WSGI server, `secure_filename` | `backend/db.py`, `backend/routes/system_routes.py` | Essential |
| **PyOTP** | `2.12.4` | RFC 6238 Time-based One-Time Password (TOTP) generation & verification (Google Authenticator compatible) | `backend/routes/auth_routes.py`, `backend/db.py` | Essential |
| **qrcode** | Listed in `requirements.txt` (`>=7.4`) | Generates TOTP setup QR codes (`otpauth://totp/...`) | `backend/routes/auth_routes.py` | Optional/Recommended |
| **Custom HMAC-SHA256 Token Auth** | Stdlib `hmac`, `hashlib`, `base64`, `secrets` | Stateless signed bearer tokens checked against SQLite `sessions` for idle (`1800s`) and max (`43200s`) timeouts | `backend/auth.py` | Essential |

### Network Monitoring & Detection
- **Interface Discovery:** `psutil` (`7.2.2`) inspects active NICs, IPv4 addresses, and up/down state (`MonitorService.list_interfaces()`, `GET /api/v1/monitor/interfaces`). Falls back cleanly if `psutil` returns empty.
- **Packet Capture:** `scapy` (`2.8.0`) + Npcap (Windows packet capture driver). `AsyncSniffer` / `sniff(..., store=False)` extracts L3/L4 header fields (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, TCP flags `SYN/ACK/FIN/RST`, packet count, byte length) without storing payload bytes.
- **Feature Extraction:** `backend/features.py` (`FeatureExtractor`) computes the 41 canonical NSL-KDD features (`duration`, `protocol_type`, `service`, `flag`, `src_bytes`, `dst_bytes`, `count`, `srv_count`, `serror_rate`, `dst_host_*`, etc.) over rolling windows.
- **Rule-Based Detection:** `MonitorService._evaluate_rule_based()` detects `DoS` (`serror_rate >= 0.8` or `flag == "S0"` with `packets >= 20`), `Probe` (`dst_host_srv_count >= 15`), and `R2L` (`dst_port in (21, 22, 23, 3389)` with `count >= 10`) when no ML artifact is loaded.
- **Alert Prioritization:** `backend/priority.py` computes `priority_score = severity_weight × confidence` (`Normal=0.0`, `Probe=0.4`, `DoS=0.7`, `R2L=0.8`, `U2R=1.0`) and classifies alerts into `High` (`>= 0.60`), `Medium` (`>= 0.30`), or `Low`.
- **Legacy / Unused:** `backend/detection_engine.py` (`RuleDetectionEngine`) exists on disk but is not imported by `monitor_service.py` or `app.py`.

### Database and Storage
- **Technology:** **SQLite 3** (`backend/data/nids.db`, configurable via `NIDS_DB_PATH`).
- **Connection Method:** `backend/db.py` (`get_connection()`) opens per-request connections with `sqlite3.Row` and `PRAGMA foreign_keys = ON`.
- **Initialization & Migrations:** `db.init_db()` executes `backend/schema.sql`, runs additional `CREATE TABLE IF NOT EXISTS` statements (`users`, `sessions`, `password_reset_tokens`, `login_attempts`, `used_pending_tokens`, `audit_logs`, `contact_submissions`), runs `_migrate_schema()` (`ALTER TABLE` checks for `mfa_secret`, `locked_until`, `failed_attempts`, etc.), and seeds default settings + accounts (`_seed_defaults()`).

| Table | Primary Key | Important Columns | Purpose |
|---|---|---|---|
| `alerts` | `id` (`INTEGER`) | `attack_type`, `confidence`, `severity_weight`, `priority_score`, `priority`, `status`, `top_features`, `source_ip`, `dest_ip`, `src_port`, `dst_port`, `protocol`, `created_at` | Ranked intrusion alerts (`Unreviewed`/`Confirmed`/`False Positive`) |
| `settings` | `key` (`TEXT`) | `value` (`TEXT`) | Thresholds (`medium_threshold`, `high_threshold`), `allowed_count`, monitor settings JSON |
| `monitor_state` | `id` (`INTEGER = 1`) | `interface`, `status`, `scope`, `started_at` | Persistent capture status row |
| `users` | `id` (`TEXT`) | `email` (`UNIQUE`), `username`, `password_hash`, `role`, `mfa_secret`, `mfa_enabled`, `failed_attempts`, `locked_until`, `last_login` | Operator accounts (`Admin`, `Analyst`) |
| `sessions` | `id` (`TEXT`) | `user_id`, `device`, `ip`, `created_at`, `last_active_at`, `active` | Active/revoked login sessions |
| `password_reset_tokens` | `token_hash` (`TEXT`) | `user_id`, `expires_at`, `used_at` | SHA-256 hashed single-use reset tokens |
| `login_attempts` | `id` (`TEXT`) | `ip`, `attempted_at`, `success`, `kind` | IP rate-limiting telemetry |
| `used_pending_tokens` | `jti` (`TEXT`) | `expires_at` | Replay protection for short-lived `otpSessionToken`s |
| `audit_logs` | `id` (`TEXT`) | `timestamp`, `actor`, `role`, `action`, `target`, `details`, `severity`, `ip` | Security & admin audit trail |
| `contact_submissions` | `id` (`TEXT`) | `name`, `email`, `subject`, `message`, `ip`, `created_at` | Public Contact Us enquiries |

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : "owns"
    USERS ||--o{ PASSWORD_RESET_TOKENS : "requests"
    USERS {
        text id PK
        text email UK
        text role
        text password_hash
        text mfa_secret
    }
    SESSIONS {
        text id PK
        text user_id FK
        int active
        real last_active_at
    }
    ALERTS {
        int id PK
        text attack_type
        real priority_score
        text priority
        text status
        text created_at
    }
    SETTINGS {
        text key PK
        text value
    }
    MONITOR_STATE {
        int id PK
        text interface
        text status
    }
    AUDIT_LOGS {
        text id PK
        text timestamp
        text actor
        text action
    }
    CONTACT_SUBMISSIONS {
        text id PK
        text email
        text subject
        text created_at
    }
```

### Machine Learning Status
- **Planned Models (4):** `Random Forest`, `XGBoost`, `LSTM`, `Transformer` (returned by `GET /api/v1/models` with `trained: false`, `accuracy: null`, `status: "Planned (Not Trained)"`).
- **Trained Artifacts Present:** **None.** `backend/models/` contains only `.gitkeep`.
- **Inference Integration:** `backend/detector.py` (`Detector`) is implemented and unit-tested (`test_real_pipeline_with_loaded_model_and_review_and_csv` with a temporary pickle object) to load `.pkl` or `.joblib` files automatically when placed in `backend/models/`.
- **Datasets:** `NSL-KDD` is referenced as the target training benchmark; no training dataset CSV is bundled in the repository.

### Supporting Tools
- **Git (`2.51.0.windows.2`) & GitHub:** Version control and multi-remote sync (`origin`, `origin2`, `tester`).
- **pytest (`9.2.0`):** Automated backend unit & integration test runner (`87 passed`).
- **Playwright (`1.65.3`):** Headless Chromium browser automation for end-to-end UI, auth/OTP, and responsive viewport verification.
- **Python `http.server`:** Serves static `frontend/` assets on `http://localhost:8000` during local development.

---

## PART 3 — Complete Folder and File-by-File Explanation

```text
naveen-Mini-Project_IDS-backend-n/
├── .gitignore
├── README.md
├── backend/
│   ├── .env.example
│   ├── README.md
│   ├── app.py                  (Modified earlier; Flask app factory & error handlers)
│   ├── auth.py                 (HMAC-SHA256 tokens, session validation, RBAC decorators)
│   ├── check_capture.py        (Npcap / Scapy capture readiness diagnostic script)
│   ├── config.py               (Environment settings, timeouts, CORS, monitor defaults)
│   ├── db.py                   (Modified: added contact_submissions table + CRUD/seeders)
│   ├── detection_engine.py     (Unchanged, UNUSED legacy rule engine)
│   ├── detector.py             (Real ML artifact loader: .pkl / .joblib)
│   ├── features.py             (41 NSL-KDD feature extractor)
│   ├── monitor_service.py      (Modified: live capture w/o ML, rule-based engine, coverage)
│   ├── priority.py             (Severity weight * confidence priority scorer)
│   ├── requirements.txt        (Python backend dependencies)
│   ├── schema.sql              (Core SQLite DDL for alerts, settings, monitor_state)
│   ├── start_all.ps1           (One-command Windows PowerShell launcher)
│   ├── data/nids.db            (Local runtime SQLite database)
│   ├── models/.gitkeep         (Empty directory awaiting trained ML artifacts)
│   ├── routes/
│   │   ├── alerts_routes.py    (GET /alerts, GET /alerts/:id, POST /alerts/:id/review)
│   │   ├── auth_routes.py      (Login, TOTP verify/reenroll, sessions, password reset)
│   │   ├── monitor_routes.py   (Modified: added GET /monitor/coverage)
│   │   └── system_routes.py    (Modified: stats/timeseries, models, contact, health)
│   └── tests/
│       ├── test_api.py         (API & pipeline integration tests)
│       ├── test_auth_hardening.py (Auth, lockout, rate-limit, OTP, session tests)
│       ├── test_features.py    (41-feature extractor tests)
│       └── test_priority.py    (Priority scoring & threshold tests)
├── frontend/
│   ├── index.html              (Modified: removed debug coords/HUD, updated nav links)
│   ├── about.html              (Created: About NIDS page with unified nav + Sign In)
│   ├── contact.html            (Created: Contact Us form wired to POST /api/v1/contact)
│   ├── how-it-works.html       (Created: 8-chapter technical pipeline walkthrough)
│   ├── walkthrough.html        (Created: 12-section project walkthrough + demonstration CTA)
│   ├── privacy.html            (Created: 21-section software Privacy & Acceptable Use Policy)
│   ├── assets/icons/nids-logo.svg
│   ├── css/                    (content.css created; landing.css, tailwind.css, variables.css, etc.)
│   ├── docs/                   (API_CONTRACT.md, PAGE_AUDIT.md, TEST_CHECKLIST.md)
│   ├── js/
│   │   ├── api.js              (Modified: added getStatsTimeseries & getMonitorCoverage)
│   │   ├── auth.js             (Modified: retired pages/login.html -> index.html#signin)
│   │   ├── config.js           (API_BASE_URL = http://127.0.0.1:5000/api/v1, USE_MOCK = false)
│   │   ├── main.js             (Modified: auth guard redirects to index.html#signin)
│   │   ├── public-shell.js     (Modified: removed Register CTA, pointed Sign In to index.html#signin)
│   │   ├── shell.js            (Modified: hid Stopped monitoring pill in topbar)
│   │   ├── mock/*.json         (Legacy offline mock fixtures; unused when USE_MOCK=false)
│   │   └── pages/*.js          (Page controllers; landing.js, overview.js, models.js, live-monitoring.js, contact.js, background.js, etc.)
│   └── pages/                  (Dashboard & auth subpages; login.html retired from active redirects but preserved on disk)
└── scripts/                    (Repo search & workspace validation PowerShell/Bash helpers)
```

---

## PART 4 — Detailed Explanation of Every Page

### Public Pages (Unified 3-Column `.top-nav` + `Sign In` -> `index.html#signin`)
- **`frontend/index.html` (`http://localhost:8000/index.html`)**: 3D Three.js observatory (`landing.js`), 7 scroll-driven scenes, single `Sign In` button opening the Operator Authentication overlay (`#login-portal-overlay`, also auto-opened on `#signin` hash). Debug coordinate labels and `DEPTH Z` HUD were removed.
- **`frontend/about.html`**: Project overview, mission, capabilities, and team/scope context. Uses `content.css` + `background.js`.
- **`frontend/contact.html`**: Enquiry form (`Name`, `Email`, `Subject`, `Message`) validated and posted by `js/pages/contact.js` to `POST /api/v1/contact`, displaying reference IDs (`CNT-...`).
- **`frontend/how-it-works.html`**: 8-chapter visual explanation of packet capture, 41-feature extraction, rule-based detection, priority scoring, and planned ML integration.
- **`frontend/walkthrough.html`**: 12-section academic walkthrough including Section 12 **Project Demonstration** linking to `contact.html` and `index.html#signin`.
- **`frontend/privacy.html`**: 21-section software Privacy Policy and Acceptable Use Policy (header-only capture scope, no raw payload retention, session hygiene).

### Authentication & Recovery Pages
- **`frontend/pages/otp.html` (`js/pages/otp.js`)**: Dedicated 6-digit Google Authenticator TOTP verification screen (with first-time QR setup URI/secret when unenrolled). Rejects empty/invalid codes via `POST /api/v1/auth/otp/verify` and redirects directly to `overview.html`.
- **`frontend/pages/forgot-password.html` & `reset-password.html`**: Requests and validates password reset tokens (`POST /api/v1/auth/forgot-password`, `validate-reset-token`, `reset-password`). Links back solely via `← Back to sign in` (`../index.html#signin`).
- **`frontend/pages/login.html` & `register.html`**: Preserved on disk (not deleted) but retired from active navigation/redirects; public self-registration is disabled (`404` on backend).

### Authenticated Dashboard Pages (`shell.js` + `main.js` Auth Guard)
- **`frontend/pages/overview.html` (`js/pages/overview.js`)**: KPI cards, role-specific widgets (Analyst queue vs Admin system health), live monitor status summary, dynamic SVG Traffic Over Time chart (`GET /api/v1/stats/timeseries?range=...`), Attacks by Type bars, and recent alerts table (`GET /api/v1/stats/summary`, `GET /api/v1/alerts`). Time-range filters (`15m`, `1h`, `24h`, `7d`) reload live data.
- **`frontend/pages/live-monitoring.html` (`js/pages/live-monitoring.js`)**: Real-time SSE/polled flow table, interface display, confirmation modal to start/stop capture (`POST /api/v1/monitor/start`, `/stop`), and live alert feed.
- **`frontend/pages/monitor-coverage.html` (`js/pages/monitor-coverage.js`)**: Network visibility scope (`GET /api/v1/monitor/coverage`) and interface selection (`GET /api/v1/monitor/interfaces`).
- **`frontend/pages/models.html` (`js/pages/models.js`)**: Dedicated Loading / Loaded / Empty / Error states displaying the 4 planned ML models (`Random Forest`, `XGBoost`, `LSTM`, `Transformer`) from `GET /api/v1/models`, `NSL-KDD` dataset status, and `backend/models/` artifact listing without fabricated accuracies.
- **Secondary Dashboard Pages (`alerts.html`, `alert-detail.html`, `analyse-file.html`, `admin.html`, `settings.html`, `monitor-settings.html`, `profile.html`) & Legacy Public Pages (`capabilities.html`, `architecture.html`, `ml-models.html`, `compliance.html`, `demo-scenarios.html`, `incident-response.html`, `reports.html`, `request-demo.html`, `sensor-fleet.html`)**: Wired through `shell.js` / `public-shell.js` / `api.js`.

### Complete User Journey
`index.html` -> click **Sign In** -> enter credentials (`POST /api/v1/auth/login`) -> `otpSessionToken` -> `pages/otp.html` -> enter 6-digit TOTP (`POST /api/v1/auth/otp/verify`) -> `pages/overview.html` -> inspect KPIs/charts -> open `live-monitoring.html` -> confirm **Start Monitoring** (`Monitoring is active`) -> inspect traffic & alerts -> stop monitoring (`Idle`) -> inspect `models.html` -> **Logout** (`POST /api/v1/auth/logout`) -> redirected to `index.html#signin`.

---

## PART 5 — Backend APIs and Communication

All `51` registered Flask routes (verified via `app.url_map`):

| Endpoint | Method(s) | Auth | Purpose | DB Interaction |
|---|---|---|---|---|
| `/api/v1/health` | `GET` | Public | Backend health, monitoring state, `detector_status` | Reads `monitor_state` |
| `/api/v1/contact` | `POST` | Public | Persist Contact Us form submissions (rate-limited) | Inserts `contact_submissions` |
| `/api/v1/auth/login` | `POST` | Public | Verify email/username + password, check lockout/rate-limit, return `otpSessionToken` | Reads `users`, writes `login_attempts` |
| `/api/v1/auth/otp/verify` | `POST` | Pending Token | Verify RFC 6238 TOTP code, mark `jti` used, create session & return bearer token | Writes `used_pending_tokens`, `sessions`, `audit_logs` |
| `/api/v1/auth/me` | `GET` | Bearer | Validate active session and return user profile | Reads `sessions`, `users` |
| `/api/v1/auth/logout` | `POST` | Bearer | Revoke current session | Updates `sessions.active = 0` |
| `/api/v1/auth/logout-all` | `POST` | Bearer | Revoke all sessions for current user | Updates `sessions` |
| `/api/v1/auth/sessions` | `GET` | Bearer | List user sessions | Reads `sessions` |
| `/api/v1/auth/sessions/revoke-others` | `POST` | Bearer | Revoke all sessions except current `sid` | Updates `sessions` |
| `/api/v1/auth/tokens` | `GET` | Bearer | List active token metadata | Reads `sessions` |
| `/api/v1/auth/change-password` | `POST` | Bearer | Update password & revoke other sessions | Updates `users`, `sessions` |
| `/api/v1/auth/otp/reenroll`, `/reenroll/confirm` | `POST` | Bearer | Rotate TOTP secret safely (only active after confirmation) | Updates `users.mfa_secret` |
| `/api/v1/auth/forgot-password`, `/validate-reset-token`, `/reset-password` | `POST` | Public | Generate/validate/consume SHA-256 reset tokens | Reads/writes `password_reset_tokens`, `users` |
| `/api/v1/stats/summary` | `GET` | Bearer | Overview KPIs (`15m`, `1h`, `24h`, `7d`), attack classes, audit preview | Reads `alerts`, `settings`, `users`, `audit_logs` |
| `/api/v1/stats/timeseries` | `GET` | Bearer | Time-bucketed normal vs attack flow counts for Overview SVG chart | Reads `alerts` + live flow buffer |
| `/api/v1/stats/badges` | `GET` | Bearer | Unreviewed alert badge counts | Reads `alerts` |
| `/api/v1/priority/summary` | `GET` | Bearer | Priority distribution (`High`, `Medium`, `Low`, `allowed`) | Reads `alerts`, `settings` |
| `/api/v1/alerts` | `GET` | Bearer | Ranked alert list (paginated, filterable) | Reads `alerts` |
| `/api/v1/alerts/<id>` | `GET` | Bearer | Full alert details + `top_features` | Reads `alerts` |
| `/api/v1/alerts/<id>/review` | `POST` | Bearer | Mark `Confirmed` or `False Positive` with analyst note | Updates `alerts`, inserts `audit_logs` |
| `/api/v1/analyse`, `/api/v1/analyse/file` | `POST` | Bearer | Batch-analyse uploaded CSV rows through feature/detector/priority pipeline | Inserts `alerts`, updates `settings.allowed_count` |
| `/api/v1/models` | `GET` | Bearer | Return 4 planned models, `NSL-KDD` dataset status, and `backend/models/` artifacts | None (filesystem + metadata) |
| `/api/v1/models/active` | `POST` | Admin | Select active engine/model preference | Updates `settings` |
| `/api/v1/interfaces`, `/api/v1/monitor/interfaces` | `GET` | Bearer | Discover NICs via `psutil` | None |
| `/api/v1/monitor/interface` | `POST` | Admin | Select capture interface | Updates `monitor_state` |
| `/api/v1/monitor/status` | `GET` | Bearer | Live capture state, packets, flows, alerts, `detector_status` | Reads `monitor_state` |
| `/api/v1/monitor/coverage` | `GET` | Bearer | Host/network capture scope & placement metadata | Reads `settings` |
| `/api/v1/monitor/start`, `/stop` | `POST` | Admin | Start or stop passive capture thread | Updates `monitor_state` |
| `/api/v1/monitor/flows` | `GET` | Bearer | Recent 100 captured flow summaries | In-memory deque |
| `/api/v1/monitor/stream` | `GET` | Bearer (`?token=`) | SSE stream (`status`, `flows`, `alert`, `heartbeat`) | Live queue |
| `/api/v1/monitor/settings` | `GET`, `PUT` | Bearer / Admin | Read or save capture thresholds & placement | Reads/writes `settings` |
| `/api/v1/settings` | `GET`, `PUT` | Bearer / Admin | Read or validate priority thresholds (`0 < med < high <= 1`) | Reads/writes `settings` |
| `/api/v1/users`, `/api/v1/admin/users` | `GET`, `POST` | Admin | List or create `Analyst` users | Reads/writes `users`, `audit_logs` |
| `/api/v1/users/<id>`, `/admin/users/<id>` | `PUT`/`PATCH` | Admin | Update user role/status | Updates `users` |
| `/api/v1/users/<id>/reset-mfa`, `/reset-password` | `POST` | Admin | Reset user TOTP secret or password | Updates `users`, `audit_logs` |
| `/api/v1/admin/audit` | `GET` | Admin | Security audit log entries | Reads `audit_logs` |

---

## PART 6 — GitHub: Everything Done & Verified State

- **Local Repository:** `c:\Users\Dell\Downloads\naveen-Mini-Project_IDS-backend-n\naveen-Mini-Project_IDS-backend-n`
- **Current Branch:** `feature/landing-audit` (tracks `origin/feature/landing-audit`)
- **Configured Remotes (`git remote -v`):**
  - `origin`: `https://github.com/nnaveennpm-design/naveen-Mini-Project_IDS.git` (original repository)
  - `origin2`: `https://github.com/Subhani101/Mini-Project_IDS.git` (target/mirror repository)
  - `tester`: `https://github.com/nnaveennpm-design/naveen-Mini-Project_IDS.git`
- **Branches & Synchronization (`git branch -vv`):**
  - `feature/landing-audit`: `8a3514b` — synchronized with **both** `origin/feature/landing-audit` (`8a3514becd33b5b054bf2e9b3184848296f6c87f`) and `origin2/backend` (`8a3514becd33b5b054bf2e9b3184848296f6c87f`).
  - `backend-n`: `f0fff07` (tracks `origin/backend-n`).
  - `main`: `f9ca0f3` (tracks `origin/main`).
- **Recent Commit History:**
  1. `d7b2346` — `docs: add Step 1 frontend page and link audit report`
  2. `d296151` — `refactor: split inline CSS and JS from index.html into landing.css and landing.js`
  3. `8a3514b` — `feat: complete NIDS auth/OTP hardening, rule-based live monitoring, models API, and public portal pages` (`33 files changed, 2905 insertions(+), 692 deletions(-)`)
- **Working Tree Verification:**
  - `git diff --name-status origin2/backend` (excluding `__pycache__` and `backend/data/nids.db`) returns **0 differences**.
  - Only runtime `.pyc` files and `backend/data/nids.db` show local modification in `git status`; no source code, HTML, CSS, JS, or test files are uncommitted or unpushed.
  - Note: `__pycache__/*.pyc` and `backend/data/nids.db` were tracked in earlier commits before `.gitignore` rules were tightened; keeping `.pyc` / `nids.db` out of future commits or adding `__pycache__/` and `*.pyc` to `.gitignore` is recommended later.

---

## PART 7 — Dependencies and Installation

From `backend/requirements.txt` and verified `pip list`:

| Package | Specified (`requirements.txt`) | Installed | Purpose | Mandatory? |
|---|---|---|---|---|
| `Flask` | `>=3.0.0` | `3.1.3` | Web/REST API framework | Yes |
| `flask-cors` | `>=4.0.0` | `6.0.2` | Cross-origin requests from `localhost:8000` | Yes |
| `Werkzeug` | `>=3.0.0` | `3.1.8` | Password hashing & WSGI utilities | Yes |
| `pyotp` | `>=2.9.0` | `2.12.4` | RFC 6238 TOTP MFA | Yes |
| `qrcode` | `>=7.4` | Not listed in filtered pip check (`Not verified` if installed globally) | TOTP QR generation | Optional |
| `psutil` | `>=5.9.8` | `7.2.2` | Network interface discovery | Yes |
| `scapy` | `>=2.5.0` | `2.8.0` | Passive packet header capture | Yes (for live capture) |
| `pytest` | `>=8.0.0` | `9.2.0` | Backend test suite | Dev/Test |

Frontend dependencies require **no npm install**: `tailwind.css` is precompiled locally, and Three.js `r128` is loaded via CDN script tag.

---

## PART 8 & PART 9 — Setup, Run, and Troubleshooting Summary

See the dedicated companion guide [PROJECT_SETUP_AND_RUN_GUIDE.md](file:///c:/Users/Dell/Downloads/naveen-Mini-Project_IDS-backend-n/naveen-Mini-Project_IDS-backend-n/frontend/docs/PROJECT_SETUP_AND_RUN_GUIDE.md) for the complete 15-step Windows PowerShell instructions.

### Quick Troubleshooting Matrix
| Issue | Cause | Diagnosis | Fix |
|---|---|---|---|
| `RuntimeError: NIDS_SECRET_KEY environment variable is required` | Missing `NIDS_SECRET_KEY` | Check `$env:NIDS_SECRET_KEY` | Generate 64-char hex key via `secrets.token_hex(32)` |
| `Scapy/Npcap is not available` / permission denied | Npcap missing or non-Admin shell | Run `python backend/check_capture.py` | Install Npcap (WinPcap API-compatible) and run PowerShell as Administrator |
| `CORS` blocked in browser | Frontend origin not in `NIDS_CORS_ORIGINS` | Check browser DevTools Network tab | Add `http://127.0.0.1:8000,http://localhost:8000` to `NIDS_CORS_ORIGINS` |
| `HTTP 401` on OTP verify | Expired `otpSessionToken` (600s by default) or clock skew | Check system time & TOTP code | Re-login from `index.html#signin` and enter fresh 6-digit Google Authenticator code |
| Port `5000` or `8000` already in use | Previous Python server running | `Get-NetTCPConnection -LocalPort 5000,8000` | Stop existing Python PID or set `PORT` env var |
| No traffic visible during live capture | Switched LAN only delivers host traffic | Check `GET /api/v1/monitor/coverage` | Connect to mirror/SPAN port or generate local/CSV test flows |

---

## PART 10 — Testing and Validation Report

| Test ID | Module | Test Performed | Expected Result | Actual Result | Status | Evidence |
|---|---|---|---|---|---|---|
| `T-01` | Backend Suite | `python -m pytest backend/tests -q` (`test_api.py`, `test_auth_hardening.py`, `test_features.py`, `test_priority.py`) | All unit & integration tests pass | `87 passed, 1 warning in 23.42s` | **PASS** | Terminal pytest run |
| `T-02` | Public Navigation & Layout | Playwright across `index.html`, `about.html`, `contact.html`, `how-it-works.html`, `walkthrough.html`, `privacy.html` (`1366x768`, `360x800`) | 0 JS errors, 0 horizontal overflow, 5 links + `Sign In` | `public_page_errors: []`, `overflows: []`, all 6 pages verified | **PASS** | `verify_nids_app.py` |
| `T-03` | Landing & Policy Cleanup | Verify `.stage-coord`/`.spatial-hud` removed, `Dr.ACS`/`ORGANISATION` absent in `privacy.html`, `#demonstration` -> `contact.html` in `walkthrough.html` | Clean UI without debug HUD or org block | `landing_no_debug_hud: true`, `privacy_ok: true`, `walkthrough_demo_ok: true` | **PASS** | `verify_nids_app.py` |
| `T-04` | Contact Form API | Submit enquiry on `contact.html` -> `POST /api/v1/contact` | HTTP `201` + reference ID | `contact_status: 201`, `CNT-10F0B82F` | **PASS** | `verify_nids_app.py` |
| `T-05` | Auth, OTP & Forgot Password | Unauth guard -> `index.html#signin`; empty/wrong OTP rejected (`401`); valid TOTP -> `pages/overview.html`; logout -> `index.html#signin`; `forgot-password.html` links | Single continuous auth flow, no OTP bypass | All assertions passed (`otp_page_url`, `post_otp_url`, `logout_url`) | **PASS** | `verify_nids_app.py` |
| `T-06` | Overview & Time Filters | Verify no `Stopped`/`Sample data`/`Start replay`/`no_detector_loaded`/`Ensemble`; click `15m`, `1h`, `24h`, `7d` | HTTP `200` on `/stats/summary` + clean UI | `overview_no_stopped_pill: true`, `overview_clean_text: true`, `overview_time_filters_ok: true` | **PASS** | `verify_nids_app.py` |
| `T-07` | Live Monitoring & Coverage | Start/stop capture in `live-monitoring.html`; load `monitor-coverage.html` | `Monitoring is active` -> `Idle`, 0 JS errors | `live_mon_started: "Monitoring is active"`, `live_mon_stopped: "Idle"`, `coverage_clean: true` | **PASS** | `verify_nids_app.py` |
| `T-08` | Models Page | Open `pages/models.html`, wait 2s | Stays populated with 4 planned models | `models_populated_visible: true`, `models_empty_hidden: true`, `models_has_4_models: true` | **PASS** | `verify_nids_app.py` |
| `T-09` | GitHub Sync | Compare `HEAD` vs `origin2/backend` and `origin/feature/landing-audit` | Exact commit match, 0 source diff | Both remotes at `8a3514becd33b5b054bf2e9b3184848296f6c87f` | **PASS** | `git ls-remote` + `git diff` |
| `T-10` | Secondary Console Pages | `alerts.html`, `alert-detail.html`, `analyse-file.html`, `admin.html`, `settings.html`, legacy `pages/*.html` | Functional rendering | Not individually clicked in final Playwright run | **NOT TESTED** | — |

---

## PART 11 — Security, Privacy & Code Quality Review

- **Implemented Protections:** PBKDF2/scrypt password hashing via Werkzeug, HMAC-SHA256 bearer tokens with `hmac.compare_digest`, 30-minute idle & 12-hour max session timeouts, mandatory RFC 6238 TOTP MFA with `used_pending_tokens` replay protection, per-IP rate limiting & account lockout, parameterized SQLite queries (`?` placeholders), DOM text escaping (`textContent` / `NidsUI.el`), header-only capture (`store=False`).
- **Remaining Risks / Technical Debt:**
  - **Low/Medium:** Tracked `__pycache__/*.pyc` and `backend/data/nids.db` from earlier commits appear in `git status` after runs; should be untracked (`git rm --cached`) and ignored in `.gitignore` in a future housekeeping commit.
  - **Low:** Legacy `backend/detection_engine.py` and `frontend/js/mock/*.json` remain on disk (preserved intentionally per no-delete rule).
  - **Operational:** Production deployments should serve behind HTTPS/TLS reverse proxy and configure `NIDS_SMTP_*` for password recovery emails.

---

## PART 12 — Architecture & Design Decisions

```mermaid
sequenceDiagram
    participant B as Browser (localhost:8000)
    participant F as Flask API (127.0.0.1:5000)
    participant D as SQLite (nids.db)
    B->>F: POST /api/v1/auth/login (email, password)
    F->>D: Verify password_hash & lockout
    F-->>B: 200 { otpRequired: true, otpSessionToken }
    B->>F: POST /api/v1/auth/otp/verify (otpSessionToken, 6-digit TOTP)
    F->>D: Verify pyotp + mark jti used + insert session
    F-->>B: 200 { token, user }
    B->>F: GET /api/v1/stats/summary + Bearer token
    F->>D: Query alerts, settings, audit_logs
    F-->>B: 200 JSON KPIs & timeseries
```

---

## PART 13 — Completed vs Remaining Matrix

| Feature | Planned | Implemented | Tested | Remaining Work | Notes |
|---|---|---|---|---|---|
| Public 3D Portal & 6 Pages | Yes | Yes | Yes | None | Zero overflow, unified header |
| Operator Auth + TOTP MFA | Yes | Yes | Yes | Optional SMTP config for email resets | `pages/login.html` retired |
| Live Passive Capture + Rules | Yes | Yes | Yes | Admin + Npcap on target host | Works without ML files |
| Alert Priority & Triage | Yes | Yes | Yes (`pytest`) | Playwright spot-check of `alerts.html` | `severity_weight * confidence` |
| Overview Dynamic Charts & Filters | Yes | Yes | Yes | None | Real backend timeseries |
| Models Registry Page | Yes | Yes | Yes | Train 4 ML artifacts | Honest `Planned (Not Trained)` |
| ML Model Inference (`Random Forest`, `XGBoost`, `LSTM`, `Transformer`) | Yes | Hooked (`detector.py`) | Unit-tested w/ dummy `.pkl` | Train on `NSL-KDD` & place in `backend/models/` | No trained models yet |

---

## PART 14 & PART 15 — Recommendations & Handover Checklist

**Priority Next Steps:** (1) Train `Random Forest` / `XGBoost` on `NSL-KDD` and save `.pkl` into `backend/models/` before final project submission; (2) Spot-check `alerts.html`, `analyse-file.html`, and `admin.html` in browser; (3) Untrack `__pycache__` & `nids.db` in `.gitignore` when ready.

- [x] Project folder structure documented
- [x] Technologies and reasons documented
- [x] Dependencies and versions documented
- [x] Frontend pages documented
- [x] Backend APIs documented
- [x] Database schema documented
- [x] Network monitoring workflow documented
- [x] Authentication documented
- [x] Git remotes and branches verified
- [x] Commits and pushes explained
- [x] Installation steps verified
- [x] Run commands verified
- [x] Troubleshooting documented
- [x] Tests and evidence documented
- [x] Security review documented
- [x] Remaining work documented
