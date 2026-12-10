# NIDS Frontend

Frontend for **Network Intrusion Detection and Traffic Analysis (NIDS)** — a final-year college project evaluating ML/DL models on the **NSL-KDD** dataset.

> [!NOTE]
> All numbers in the UI are **Sample data** (mock). No real network traffic is captured by the frontend.

---

## Running Locally (Offline)

No build step or backend server is required:

```bash
cd frontend
python -m http.server 8000
```

Open **http://localhost:8000** in your browser.

> [!TIP]
> The app works fully offline with mock data. No internet connection is needed once the page loads (Tailwind CSS is loaded from CDN on first load only — cache it for air-gapped use).

---

## Developer Notes: Mock Authentication

| Role | Email | Password | OTP |
|------|-------|----------|-----|
| Admin | `admin@campus.edu` | `admin2026` | `123456` |
| Analyst | `analyst01@campus.edu` | `nids2026` | `123456` |
| Analyst (extra) | `analyst02@campus.edu` | `nids2026` | `123456` |

> [!CAUTION]
> These credentials exist only in the mock data layer (`js/mock/users.json`). They have no real authentication backing.
> Mock account details and the OTP are intentionally documented here only; they are not displayed in the login flow.

---

## Switching from Mock to Real Flask Backend

1. Build the Flask API matching [`docs/API_CONTRACT.md`](docs/API_CONTRACT.md).
2. Open `js/config.js` and change:

```js
// js/config.js
const NidsConfig = {
  USE_MOCK: false,          // ← change this to false
  API_BASE_URL: '/api/v1',  // ← set to your Flask server URL if different
  SESSION_TTL_MS: 15 * 60 * 1000,
};
```

That is the **only** change needed. All page scripts call `window.NidsApi.*` which reads `NidsConfig.USE_MOCK` to decide whether to serve mock data or call the real endpoint.

---

## Folder Structure

```
frontend/
├── index.html                     # Public landing page
├── pages/                         # 19 application pages
│   ├── login.html, otp.html       # Auth flow
│   ├── forgot-password.html       # Forgot password
│   ├── reset-password.html        # Token-based reset
│   ├── overview.html              # Dashboard (role-aware)
│   ├── alerts.html                # Alert list (sort/filter/paginate)
│   ├── alert-detail.html          # Alert detail + SHAP explanation
│   ├── analyse-file.html          # CSV upload + ML inference
│   ├── models.html                # Model metrics + confusion matrix
│   ├── incident-response.html     # Incident workflow
│   ├── sensor-fleet.html          # Sensor list + live capture
│   ├── reports.html               # Reports & compliance
│   ├── admin.html                 # Users & Audit (Admin only)
│   ├── settings.html              # System settings (Admin only)
│   ├── profile.html               # Profile & Security
│   ├── access-denied.html         # 403 page
│   └── not-found.html             # 404 page
├── css/
│   ├── variables.css              # Design tokens (colours, fonts)
│   ├── base.css                   # Global form baseline (min-height, line-height)
│   ├── layout.css                 # Sidebar + topbar shell
│   ├── components.css             # Shared components (.nids-input, .nids-select, …)
│   ├── pages.css                  # Page-specific overrides
│   └── responsive.css             # Breakpoints
├── js/
│   ├── config.js                  # USE_MOCK flag + API_BASE_URL ← edit to switch
│   ├── auth.js                    # NidsAuth: session, role guards, logout
│   ├── api.js                     # NidsApi: all 39 API methods (mock or fetch)
│   ├── main.js                    # Shell hydration, sidebar, back-button guard
│   ├── components.js              # NidsUI: icon sprite, toast, modal, NidsUI.el()
│   ├── mock-data.js               # Legacy: NidsMock data (used by api.js fallback)
│   ├── data-service.js            # Legacy: NidsData shim (kept for compatibility)
│   ├── mock/
│   │   ├── users.json             # Mock user accounts
│   │   ├── alerts.json            # Mock NSL-KDD alerts with SHAP
│   │   ├── models.json            # Mock model metrics
│   │   └── system.json            # Sensors, incidents, rules, audit, reports
│   └── pages/
│       ├── login.js, otp.js       # Auth pages
│       ├── forgot-password.js     # Forgot password flow
│       ├── reset-password.js      # Reset password + strength meter
│       ├── overview.js            # Dashboard widgets
│       ├── alerts.js              # Alerts list logic
│       ├── alert-detail.js        # Alert detail + review actions
│       ├── analyse-file.js        # CSV upload + inference results
│       ├── models.js              # Model metrics rendering
│       ├── sensor-fleet.js        # Sensor list + capture
│       ├── reports.js             # Report generation + download
│       ├── admin.js               # Users table + audit log
│       ├── settings.js            # Settings form
│       ├── profile.js             # Profile hydration + security actions
│       └── incident-response.js  # Incident workflow
└── docs/
    ├── API_CONTRACT.md            # Full Flask API endpoint reference
    └── TEST_CHECKLIST.md          # Per-page, per-role test checklist
```

---

## What Is Still Mocked

| Feature | Mock behaviour | Real endpoint (see API_CONTRACT.md) |
|---------|---------------|--------------------------------------|
| Login / OTP | Credentials validated against `mock/users.json` | `POST /api/v1/auth/login`, `POST /api/v1/auth/otp/verify` |
| Alert data | Loaded from `mock/alerts.json` | `GET /api/v1/alerts` |
| ML inference | Returns fixed label from mock data | `POST /api/v1/analyse` |
| Model metrics | Loaded from `mock/models.json` | `GET /api/v1/models` |
| Sensors | Loaded from `mock/system.json` | `GET /api/v1/sensors` |
| Reports | Generated in memory | `POST /api/v1/reports` |
| Users & Audit | Loaded from `mock/users.json` / `mock/system.json` | `GET /api/v1/users`, `GET /api/v1/audit-logs` |
| Settings | Stored in `sessionStorage` | `GET /api/v1/settings`, `PUT /api/v1/settings` |
| File downloads | Shows a toast; no real file | `GET /api/v1/reports/:id/download` |

---

## Notes

- **Stack:** HTML + CSS (Tailwind CDN, custom CSS variables) + Vanilla JavaScript. No build step, no React.
- **Font:** System font stack only — no Google Fonts or external font CDN.
- **Security:** `innerHTML` is never used for user/API-supplied text. All dynamic text uses `textContent` or `NidsUI.el()`.
- **Git branch:** All frontend work is on the `frontend` branch. Never merge to `main`, `development`, or `production`.
- **Scripts:** `scripts/` at the repository root is backend/ML code — untouched.
