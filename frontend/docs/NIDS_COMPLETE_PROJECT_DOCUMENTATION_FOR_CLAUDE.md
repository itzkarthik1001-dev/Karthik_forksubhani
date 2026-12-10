# NIDS — Complete Technical Project Documentation

**Project Title:** Explainable Network Intrusion Detection and Traffic Analysis System (NIDS Platform)  
**Target Degree:** B.E. Computer Science / Cyber Security Engineering  
**Repository Snapshot:** Branch `feature/landing-audit` / `backend` (`8a3514b`)  
**Documentation Policy:** Strictly reflects the verified codebase as inspected. Planned features and untrained ML models are explicitly separated from implemented functionality.

---

## 1. Project Introduction

### 1.1 Background & Problem Statement
Modern enterprise and campus networks generate continuous high-volume traffic across TCP, UDP, and ICMP protocols. Traditional signature-based intrusion detection systems struggle to prioritize high-impact threats, often flooding analysts with unranked raw packet alerts and opaque labels without context.

### 1.2 Objectives & Scope
1. Build a **web-accessible NIDS monitoring platform** with a public 3D observatory portal and a role-protected security operations dashboard.
2. Enforce **hardened multi-factor operator authentication** (password hashing + RFC 6238 TOTP MFA + session lifecycle controls).
3. Perform **authorized passive packet-header capture** (excluding raw application payloads for privacy), flow aggregation, and **41-feature NSL-KDD extraction**.
4. Provide immediate **rule-based intrusion detection** (`DoS`, `Probe`, `R2L`) and **severity-weighted alert prioritization** (`High`, `Medium`, `Low`), while keeping a clean modular interface (`Detector`) for future trained ML/DL models.

---

## 2. Complete Technology Stack

| Layer | Technology | Version / Form | Implementation Location | Selection Rationale |
|---|---|---|---|---|
| **Frontend Structure** | HTML5 | Semantic HTML5 | `frontend/*.html`, `frontend/pages/*.html` | Native browser rendering without build overhead |
| **Styling** | CSS3 + Local Tailwind CSS | Custom CSS + compiled `tailwind.css` | `frontend/css/*.css` | Rapid utility layout for console + custom 3-col public nav |
| **Client Logic** | Vanilla JavaScript (ES5/ES6) | Browser `<script>` modules | `frontend/js/*.js`, `frontend/js/pages/*.js` | Direct DOM/Fetch/EventSource control, zero bundler complexity |
| **3D Graphics** | Three.js | `r128` (CDN) | `frontend/index.html`, `how-it-works.html`, `landing.js`, `background.js` | Interactive WebGL network topology visualization |
| **Backend Runtime** | Python | `3.14.3` | `backend/*.py` | Standard ecosystem for networking (`scapy`) and ML (`scikit-learn`) |
| **Web Framework** | Flask + Flask-CORS | `3.1.3` / `6.0.2` | `backend/app.py`, `backend/routes/*.py` | Lightweight REST Blueprints and SSE streaming |
| **Security & MFA** | Werkzeug + PyOTP + HMAC-SHA256 | `3.1.8` / `2.12.4` / Stdlib | `backend/auth.py`, `backend/routes/auth_routes.py` | Secure password hashing, Google Authenticator TOTP, stateless signed tokens |
| **Packet & NIC Tools** | Scapy + psutil | `2.8.0` / `7.2.2` | `backend/monitor_service.py`, `backend/check_capture.py` | Cross-platform NIC discovery and passive L3/L4 header sniffing |
| **Database** | SQLite 3 | Built-in `sqlite3` | `backend/schema.sql`, `backend/db.py`, `backend/data/nids.db` | Zero-configuration ACID embedded relational persistence |
| **Testing** | pytest + Playwright | `9.2.0` / `1.65.3` | `backend/tests/*.py` | Automated API/unit tests and headless Chromium E2E checks |

---

## 3. System Architecture

### 3.1 High-Level Component Architecture

```mermaid
flowchart TB
    subgraph Client ["Frontend Layer (localhost:8000)"]
        PUB["Public Portal<br/>index, about, contact, how-it-works, walkthrough, privacy"]
        AUTHUI["Auth Overlay & OTP<br/>index.html#signin, otp.html, forgot-password.html"]
        DASH["Operator Console<br/>overview, live-monitoring, monitor-coverage, alerts, models, admin"]
    end

    subgraph Server ["Backend Layer (127.0.0.1:5000 /api/v1)"]
        API["Flask Blueprints<br/>auth, monitor, alerts, system"]
        SEC["Auth & RBAC<br/>HMAC-SHA256 + pyotp + Rate Limit"]
        CAPTURE["MonitorService<br/>psutil + Scapy AsyncSniffer"]
        PIPE["Detection Pipeline<br/>41-Feature Extractor -> ML Detector / Rule Engine -> Priority Scorer"]
    end

    subgraph Storage ["Persistence Layer"]
        DB[("SQLite<br/>backend/data/nids.db")]
        MODELS[("backend/models/<br/>.pkl / .joblib (Planned)")]
    end

    PUB --> API
    AUTHUI --> SEC
    DASH --> API
    API --> SEC
    API --> CAPTURE
    CAPTURE --> PIPE
    MODELS -.->|Loads if present| PIPE
    PIPE --> DB
    SEC --> DB
    API --> DB
```

### 3.2 Data-Flow Diagram
1. Network frames arrive at the selected host interface (`psutil` + Scapy/Npcap) in header-only mode (`store=False`).
2. `MonitorService` aggregates 5-tuple flow summaries (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, flags, packet/byte counts) into a rolling 100-flow buffer and pushes live SSE updates via `/api/v1/monitor/stream`.
3. `FeatureExtractor` (`backend/features.py`) converts each flow into a 41-feature NSL-KDD dictionary.
4. If a real model artifact is loaded in `backend/models/`, `Detector.predict()` classifies it; otherwise `_evaluate_rule_based()` applies `DoS`, `Probe`, and `R2L` heuristics.
5. `priority.evaluate_prediction()` assigns `ALLOW` (`Normal` -> increments `allowed_count`) or `ALERT` (`priority_score = severity_weight × confidence` -> stored in `alerts`).

---

## 4. Detailed Module Documentation

- **`backend/app.py` (`create_app`)**: Initializes config validation (`validate_config()`), CORS (`NIDS_CORS_ORIGINS`), SQLite schema (`db.init_db()`), 4 Blueprints (`auth_bp`, `monitor_bp`, `alerts_bp`, `system_bp`), and JSON error handlers (`400`, `404`, `405`, `500`).
- **`backend/auth.py`**: Implements `sign_token()`, `verify_token()`, `extract_bearer_token()`, `get_authenticated_user_with_reason()` (validating session active flag, idle timeout `1800s`, max lifetime `43200s`), and `@require_auth` / `@require_admin` decorators.
- **`backend/monitor_service.py` (`MonitorService`)**: Thread-safe singleton managing NIC discovery, live capture threads, flow batch processing (`process_flow_batch()`), rule-based fallback (`_evaluate_rule_based()`), SSE subscriber queues, and coverage metadata (`get_coverage()`).
- **`backend/features.py` (`FeatureExtractor`)**: Maps raw packet-header flows into all 41 canonical NSL-KDD features (`NSL_KDD_FEATURE_NAMES`), tracking rolling connection rates (`count`, `srv_count`, `serror_rate`, `dst_host_srv_count`).
- **`backend/priority.py`**: Implements `SEVERITY_WEIGHTS` (`Normal=0.0`, `Probe=0.4`, `DoS=0.7`, `R2L=0.8`, `U2R=1.0`), `compute_priority_score()`, `classify_level()` (`High >= 0.60`, `Medium >= 0.30`, `Low < 0.30`), and `rank_alerts()`.
- **`backend/detector.py` (`Detector`)**: Scans `backend/models/` for `.pkl` / `.joblib` artifacts. Returns `no_detector_loaded` when absent; never fabricates ML scores.

---

## 5. Network Monitoring and Detection

- **Interface Discovery:** `psutil.net_if_addrs()` and `psutil.net_if_stats()` list active NICs and IPv4 addresses.
- **Header-Only Passive Capture:** Scapy captures L3/L4 headers without retaining application payloads (`store=False`), minimizing privacy exposure.
- **Rule-Based Detection Thresholds (Active Today):**
  - **DoS:** `serror_rate >= 0.8` or (`flag == "S0"` and `packets >= 20`) -> confidence `0.85`.
  - **Probe:** `dst_host_srv_count >= 15` -> confidence `0.78`.
  - **R2L:** `dst_port in (21, 22, 23, 3389)` and `count >= 10` -> confidence `0.74`.
- **Visibility Constraints:** On standard switched networks, host NICs only observe traffic to/from the host and broadcast/multicast traffic unless placed on a SPAN/mirror port.

---

## 6. Database Design

**Engine:** SQLite 3 (`backend/data/nids.db`).

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : has
    USERS ||--o{ PASSWORD_RESET_TOKENS : requests
    USERS {
        text id PK
        text name
        text username
        text email UK
        text password_hash
        text role
        text mfa_secret
        int mfa_enabled
        int failed_attempts
        real locked_until
    }
    SESSIONS {
        text id PK
        text user_id FK
        text device
        text ip
        real created_at
        real last_active_at
        int active
    }
    ALERTS {
        int id PK
        text attack_type
        real confidence
        real severity_weight
        real priority_score
        text priority
        text status
        text top_features
        text source_ip
        text dest_ip
        text protocol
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
        text scope
        text started_at
    }
    CONTACT_SUBMISSIONS {
        text id PK
        text name
        text email
        text subject
        text message
        text created_at
    }
```

Additional supporting tables in `backend/db.py`: `login_attempts`, `used_pending_tokens` (OTP token replay guard), and `audit_logs`.

---

## 7. Frontend and User Interface

- **Public Portal:** Unified 3-column `.top-nav` (`Home`, `About us`, `Contact us`, `How it works`, `Project walkthrough`, and `Sign In` -> `index.html#signin`) across `index.html`, `about.html`, `contact.html`, `how-it-works.html`, `walkthrough.html`, and `privacy.html`. Responsive from `1920x1080` down to `360x800` mobile drawer with zero horizontal overflow.
- **Authentication Flow:** Single entry via `index.html#signin` -> `POST /api/v1/auth/login` -> `pages/otp.html` (`POST /api/v1/auth/otp/verify`) -> `pages/overview.html`. Legacy `pages/login.html` is retired from active redirects and `register.html` public links are removed.
- **Dashboard Console:** `shell.js` provides shared sidebar/topbar navigation; `overview.js` renders live KPIs, dynamic SVG traffic-over-time charts (`15m`, `1h`, `24h`, `7d`), and recent alerts; `live-monitoring.js` handles SSE streaming and start/stop modals; `models.js` cleanly separates Loading, Loaded, Empty, and Error states.

---

## 8. Backend and API Documentation

The Flask backend exposes **51 route rules** under `/api/v1`:
- **Auth (`/api/v1/auth/*`):** `login`, `otp/verify`, `me`, `logout`, `logout-all`, `sessions`, `sessions/revoke-others`, `tokens`, `change-password`, `otp/reenroll`, `otp/reenroll/confirm`, `forgot-password`, `validate-reset-token`, `reset-password`.
- **Monitoring (`/api/v1/monitor/*`, `/interfaces`):** `interfaces`, `interface`, `status`, `coverage`, `start`, `stop`, `flows`, `stream`, `settings`.
- **Alerts & Analysis (`/api/v1/alerts*`, `/analyse*`, `/priority/summary`):** `alerts`, `alerts/<id>`, `alerts/<id>/review`, `analyse`, `analyse/file`, `priority/summary`.
- **Stats, Models, System & Contact (`/api/v1/stats/*`, `/models*`, `/users*`, `/admin/*`, `/contact`, `/health`, `/settings`):** `stats/summary`, `stats/timeseries`, `stats/badges`, `models`, `models/active`, `contact`, `health`, `settings`, `users`, `admin/users`, `admin/audit`.

---

## 9. Machine Learning Component

- **Planned Models:** `Random Forest`, `XGBoost`, `LSTM`, and `Transformer` targeted at multi-class `NSL-KDD` classification (`Normal`, `DoS`, `Probe`, `R2L`, `U2R`) with SHAP / DeepLIFT explainability.
- **Current Implementation Status:**
  - **Planned / Metadata Only:** All 4 models return `trained: false`, `accuracy: null`, `status: "Planned (Not Trained)"` via `GET /api/v1/models`.
  - **Trained Artifacts:** **None** (`backend/models/` contains `.gitkeep` only).
  - **Inference Pipeline:** `backend/detector.py` and `backend/features.py` are implemented and verified with a unit-test pickle model (`test_api.py`), ready to activate automatically once trained `.pkl`/`.joblib` artifacts are added.

---

## 10. Implementation Details

- **Environment Configuration (`backend/config.py`):** Requires `NIDS_SECRET_KEY`; configures `NIDS_ENV`, `NIDS_DB_PATH`, timeouts (`SESSION_IDLE_SECONDS=1800`, `SESSION_MAX_SECONDS=43200`, `OTP_SESSION_SECONDS=600` by default), lockout (`5` failures -> `900s`), IP rate limit (`20` / `900s`), and `NIDS_CORS_ORIGINS`.
- **Unused Legacy Code:** `backend/detection_engine.py` (`RuleDetectionEngine`) and `frontend/js/mock/*.json` (when `USE_MOCK = false`) remain on disk but are not executed in live mode.

---

## 11. Testing and Results

- **Backend Automated Tests (`pytest`):** `python -m pytest backend/tests -q` -> **87 passed** (`test_api.py`, `test_auth_hardening.py`, `test_features.py`, `test_priority.py`).
- **End-to-End Browser Verification (Playwright Chromium):**
  - All 6 public pages verified at `1366x768` and `360x800`: 0 JS errors, 0 horizontal overflow, consistent 5-link + `Sign In` header.
  - Contact form (`POST /api/v1/contact`) returned `HTTP 201`.
  - Unauthenticated access to `overview.html` redirected to `index.html#signin`.
  - Empty and wrong OTP codes were rejected (`401`); valid RFC 6238 TOTP redirected directly to `pages/overview.html`.
  - `overview.html` time filters (`15m`, `1h`, `24h`, `7d`) returned `HTTP 200` with no fake/sample badges.
  - `live-monitoring.html` toggled `Idle` -> `Monitoring is active` -> `Idle`.
  - `models.html` remained populated with all 4 planned models (`Random Forest`, `XGBoost`, `LSTM`, `Transformer`).
  - Secondary pages (`alerts.html`, `analyse-file.html`, `admin.html`, legacy `pages/*.html`) were not individually clicked in the final Playwright run (`Not tested`).

---

## 12. Security, Privacy & Limitations

- Password hashes use Werkzeug PBKDF2/scrypt; bearer tokens use HMAC-SHA256 with constant-time comparison (`hmac.compare_digest`).
- TOTP `otpSessionToken` JTIs are stored in `used_pending_tokens` to prevent replay attacks.
- Packet capture extracts metadata headers only (`store=False`), never inspecting or storing application payloads.
- Limitations: Npcap + Administrator privileges required on Windows for live NIC sniffing; no trained ML weights bundled yet; production deployment requires HTTPS/TLS and SMTP credentials.

---

## 13. GitHub and Development History

- **Remotes:** `origin` (`nnaveennpm-design/naveen-Mini-Project_IDS.git`), `origin2` (`Subhani101/Mini-Project_IDS.git`), `tester` (`nnaveennpm-design/naveen-Mini-Project_IDS.git`).
- **Verified Synchronized Commit:** `8a3514becd33b5b054bf2e9b3184848296f6c87f` (`feat: complete NIDS auth/OTP hardening, rule-based live monitoring, models API, and public portal pages`, 33 files changed) is pushed and verified identical on both `origin/feature/landing-audit` and `origin2/backend`.

---

## 14. Installation and Execution

1. Create & activate venv inside `backend/`: `python -m venv .venv` -> `.\.venv\Scripts\Activate.ps1`.
2. Install requirements: `pip install -r requirements.txt`.
3. Set env vars: `$env:NIDS_SECRET_KEY = (python -c "import secrets; print(secrets.token_hex(32))"); $env:NIDS_ENV = "development"`.
4. Create admin if needed: `python db.py create-admin --name "Lead Admin" --email "<email>" --password "<password>"`.
5. Run backend: `python app.py` (`http://127.0.0.1:5000`).
6. Run frontend (from repo root): `python -m http.server 8000 --directory frontend` (`http://localhost:8000`).

---

## 15. Future Scope & Conclusion

1. **Train & Deploy ML/DL Models:** Train `Random Forest`, `XGBoost`, `LSTM`, and `Transformer` on `NSL-KDD` (and `CIC-IDS2017` / `UNSW-NB15`) and drop artifacts into `backend/models/`.
2. **Explainability Integration:** Attach SHAP and DeepLIFT feature attributions to live ML alert records.
3. **Conclusion:** The platform delivers a working, tested, security-hardened full-stack NIDS foundation ready for college demonstration and incremental ML model integration.
