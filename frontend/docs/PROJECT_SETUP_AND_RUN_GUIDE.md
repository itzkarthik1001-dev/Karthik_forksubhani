# Project Setup and Run Guide — NIDS Platform (Windows PowerShell)

A complete, beginner-friendly step-by-step guide to clone, configure, initialize, run, and verify the **Network Intrusion Detection System (NIDS)** on a Windows computer.

---

## Step 1: Download or Clone the Project

Choose the repository and branch you want to run:

```powershell
# Clone from Subhani101 (backend branch)
git clone -b backend https://github.com/Subhani101/Mini-Project_IDS.git
cd Mini-Project_IDS
```

*(Or, if cloning the feature branch from `nnaveennpm-design`: `git clone -b feature/landing-audit https://github.com/nnaveennpm-design/naveen-Mini-Project_IDS.git`)*

Verify the download:

```powershell
git branch
git log --oneline -n 3
```

---

## Step 2: Open the Project

1. Open **Visual Studio Code**.
2. Go to **File → Open Folder...** and select the cloned repository root folder (the folder containing `backend/` and `frontend/`).
3. Open the integrated terminal (**Terminal → New Terminal**) and confirm you are using **Windows PowerShell**:

```powershell
Get-ChildItem -Name
```

You should see `backend`, `frontend`, `scripts`, `.gitignore`, and `README.md`.

---

## Step 3: Install Prerequisites

Check installed tool versions:

```powershell
python --version
git --version
```

- **Python:** Python `3.11+` (verified on Python `3.14.3`). Download from https://www.python.org/downloads/ and check **"Add Python to PATH"**.
- **Git:** Git for Windows (`2.51.0` verified).
- **Node.js:** Not required (the frontend uses plain HTML/CSS/JS and precompiled `frontend/css/tailwind.css`).
- **Npcap (only required for live packet capture):** Download from https://npcap.com/ and install with **"Install Npcap in WinPcap API-compatible Mode"** checked.

---

## Step 4: Create the Python Virtual Environment

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

- `python -m venv .venv` creates an isolated Python environment inside `backend\.venv`.
- `.\.venv\Scripts\Activate.ps1` activates it so `python` and `pip` point inside `.venv`.
- If PowerShell blocks activation scripts, run once:
  `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`

---

## Step 5: Install Dependencies

With `(.venv)` active inside `backend\`:

```powershell
pip install -r requirements.txt
```

This installs `Flask`, `flask-cors`, `Werkzeug`, `pyotp`, `qrcode`, `psutil`, `scapy`, and `pytest`.

---

## Step 6: Configure Environment Variables

Copy `backend\.env.example` to `backend\.env` (never commit `.env` to Git):

```powershell
Copy-Item .env.example .env
```

Safe `.env.example` structure:

```ini
NIDS_ENV=development
NIDS_SECRET_KEY=replace-with-a-64-char-random-hex-secret
NIDS_DB_PATH=
NIDS_SESSION_IDLE_SECONDS=1800
NIDS_SESSION_MAX_SECONDS=43200
NIDS_OTP_SESSION_SECONDS=600
NIDS_TOTP_VALID_WINDOW=4
NIDS_LOCKOUT_THRESHOLD=5
NIDS_LOCKOUT_SECONDS=900
NIDS_IP_RATE_LIMIT=20
NIDS_IP_RATE_WINDOW_SECONDS=900
NIDS_RESET_TOKEN_SECONDS=1800
NIDS_CORS_ORIGINS=http://127.0.0.1:8000,http://localhost:8000,http://127.0.0.1:5500,http://localhost:5500
NIDS_SMTP_HOST=
NIDS_SMTP_PORT=587
NIDS_SMTP_USER=
NIDS_SMTP_PASSWORD=
NIDS_SMTP_FROM=noreply@nids.local
PORT=5000
```

Before running `python app.py` in PowerShell, export a strong random secret key for your session:

```powershell
$env:NIDS_SECRET_KEY = (python -c "import secrets; print(secrets.token_hex(32))")
$env:NIDS_ENV = "development"
```

> The Flask server intentionally refuses to start if `NIDS_SECRET_KEY` is missing or left as the placeholder default.

---

## Step 7: Database Setup

The SQLite database (`backend/data/nids.db`) is created and migrated automatically when `create_app()` runs `db.init_db()`.

To initialize or create your first Admin account manually from `backend\`:

```powershell
python -c "import db; db.init_db(); print('DB initialized')"
python db.py create-admin --name "Lead Admin" --email "admin@yourdomain.edu" --password "ChooseAStrongPassword123!"
```

- All tables (`alerts`, `settings`, `monitor_state`, `users`, `sessions`, `password_reset_tokens`, `login_attempts`, `used_pending_tokens`, `audit_logs`, `contact_submissions`) are created from `backend/schema.sql` and `backend/db.py`.
- If the database file is deleted, re-running `app.py` recreates the schema cleanly.

---

## Step 8: Frontend Setup

The frontend is static HTML/CSS/JavaScript located in `frontend/`. It is served separately from the Flask backend during development (e.g., via Python's built-in HTTP server on port `8000`) and talks to `http://127.0.0.1:5000/api/v1` (configured in `frontend/js/config.js`).

---

## Step 9: Start the Backend

From the `backend\` folder (with `.venv` active and `$env:NIDS_SECRET_KEY` set):

```powershell
python app.py
```

Expected output:

```text
 * Serving Flask app 'app'
 * Running on http://127.0.0.1:5000
```

*(Note: For live packet capture via Scapy/Npcap on Windows, launch PowerShell **as Administrator** before starting `python app.py`.)*

---

## Step 10: Start the Frontend

Open a **second** PowerShell terminal at the repository root and run:

```powershell
python -m http.server 8000 --directory frontend
```

Alternatively, `backend/start_all.ps1` automates virtual-environment setup, dependency check, frontend window launch (`8000`), and backend launch (`5000`).

---

## Step 11: Open the Application

Open your browser to:

- **Landing Page (3D Observatory):** `http://localhost:8000/index.html`
- **About Us:** `http://localhost:8000/about.html`
- **Contact Us:** `http://localhost:8000/contact.html`
- **How It Works:** `http://localhost:8000/how-it-works.html`
- **Project Walkthrough:** `http://localhost:8000/walkthrough.html`
- **Privacy Policy:** `http://localhost:8000/privacy.html`
- **Sign In Overlay:** `http://localhost:8000/index.html#signin`
- **Overview Dashboard (authenticated):** `http://localhost:8000/pages/overview.html`
- **Live Monitoring (authenticated):** `http://localhost:8000/pages/live-monitoring.html`
- **Models Registry (authenticated):** `http://localhost:8000/pages/models.html`

---

## Step 12: Login and Authentication

1. Click **Sign In** on any public page (opens `index.html#signin`).
2. Enter your registered operator email and password.
3. On first login, the backend issues a 10-minute `otpSessionToken` and displays your **Google Authenticator QR code / Base32 setup key** on `pages/otp.html`. Repeated login attempts before setup confirmation reuse the same setup key.
4. Scan the QR code in Google Authenticator (or any RFC 6238 TOTP app) and enter the 6-digit code. Later sign-ins use the existing authenticator entry and do not generate a new QR code.
5. After verification, the app issues a signed session token (`sessionStorage`) and opens `pages/overview.html`.

---

## Step 13: Start Network Monitoring

1. Sign in as an **Admin** operator.
2. Open **Monitor Coverage** (`pages/monitor-coverage.html`) or **Live Monitoring** (`pages/live-monitoring.html`) to view discovered host network interfaces.
3. Click **Start Monitoring** and confirm the modal.
4. **Important Visibility Note:** On a standard switched LAN or Wi-Fi network, your network adapter normally sees traffic addressed to/from your own host, plus broadcast/multicast traffic. Capturing traffic across other devices requires connecting the monitoring host to a switch **SPAN / mirror port** or authorized network tap.

---

## Step 14: Verify the Application

1. **Backend health:** Visit `http://127.0.0.1:5000/api/v1/health` -> returns `{"status": "ok", ...}`.
2. **Backend automated tests:** Run `python -m pytest backend/tests -v` from repo root -> `87 passed`.
3. **Frontend & Auth:** Load `http://localhost:8000/index.html`, verify 0 console errors in DevTools (`F12`), sign in with valid credentials + TOTP, and confirm `pages/overview.html` loads.
4. **Synthetic / CSV Verification:** Upload a sample CSV on `pages/analyse-file.html` (`POST /api/v1/analyse`) or run benign authorized local traffic while monitoring is active, and verify real metrics appear on `pages/overview.html`.

---

## Step 15: Stop the Application

1. In the browser, click **Stop Monitoring** on `pages/live-monitoring.html` (if active), then **Logout** from the user menu.
2. In both PowerShell terminals (backend and frontend), press `Ctrl + C` to shut down Flask and `http.server` cleanly.
3. Deactivate the Python virtual environment:

```powershell
deactivate
```
