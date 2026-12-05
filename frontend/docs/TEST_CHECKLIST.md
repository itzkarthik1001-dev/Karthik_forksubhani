# NIDS Frontend — Test Checklist

> All tests are **static** (code inspection + server at `http://localhost:8000`).  
> Mock sign-in details are in the frontend README's Developer Notes.

---

## 1. Bugs

| # | Item | Analyst | Admin | Notes |
|---|------|---------|-------|-------|
| 1.1 | Selects and inputs show full text — Analyse File | ☐ | ☐ | task + model selects |
| 1.2 | Selects and inputs show full text — Alerts | ☐ | ☐ | severity, status, type filters |
| 1.3 | Selects and inputs show full text — Admin (Users & Audit) | — | ☐ | role filter, action filter |
| 1.4 | Selects and inputs show full text — Settings | — | ☐ | threshold input, speed slider |
| 1.5 | Selects and inputs show full text — Reports | ☐ | ☐ | report-type, format, date-range |
| 1.6 | Selects and inputs show full text — Profile | ☐ | ☐ | change-password inputs |
| 1.7 | No clipping at 125% browser zoom | ☐ | ☐ | Ctrl+= to zoom |
| 1.8 | No clipping at 1366px viewport width | ☐ | ☐ | resize browser |
| 1.9 | Dropdown lists not cut by parent card overflow | ☐ | ☐ | open selects inside cards |
| 1.10 | Sidebar "ADMINISTRATION" label not clipped | ☐ | ☐ | left edge, collapsed view |
| 1.11 | Sidebar footer text not clipped | ☐ | ☐ | "App Engine", "v1.0" |
| 1.12 | Header shows logged-in user name | ☐ | ☐ | topbar right corner |
| 1.13 | Sidebar footer shows logged-in user name + role | ☐ | ☐ | bottom of sidebar |
| 1.14 | Profile page shows logged-in user data | ☐ | ☐ | name, email, role, shift, station |
| 1.15 | No "Sarah Jenkins" in HTML or JS | ☐ | ☐ | grep passes |
| 1.16 | No hardcoded emails (sjenkins@campus.edu) in HTML/JS | ☐ | ☐ | grep passes |
| 1.17 | No "SOC-BORDER-DESK-04" or other fixed station | ☐ | ☐ | grep passes |
| 1.18 | No hardcoded alert count integers in HTML | ☐ | ☐ | grep passes |
| 1.19 | Login page has no credentials or demo text | ☐ | ☐ | visual check |
| 1.20 | Login page has no role selector | ☐ | ☐ | visual check |

---

## 2. Login Flow

| # | Item | Result | Notes |
|---|------|--------|-------|
| 2.1 | Wrong email/password → clear error message | ☐ | "Invalid credentials" |
| 2.2 | 3 failed attempts → lockout message | ☐ | "Too many attempts" |
| 2.3 | Correct login → OTP page | ☐ | URL: `otp.html` |
| 2.4 | Wrong OTP → error | ☐ | "Invalid OTP" |
| 2.5 | Correct OTP → role landing page | ☐ | Analyst → overview; Admin → overview |
| 2.6 | Forgot password link → forgot-password.html | ☐ | |
| 2.7 | Forgot password: submit email → neutral confirmation | ☐ | Never reveals if address is registered |
| 2.8 | Resend button disabled for 30s after first send | ☐ | Countdown visible |
| 2.9 | Reset page: invalid/expired token → error state | ☐ | Shows invalid-token section |
| 2.10 | Reset page: valid token → password form shown | ☐ | |
| 2.11 | Reset page: password strength meter updates | ☐ | Weak/Fair/Good/Strong |
| 2.12 | Reset page: rules checklist updates as you type | ☐ | 8+ chars, uppercase, lowercase, number |
| 2.13 | Reset page: mismatched passwords → validation error | ☐ | |
| 2.14 | Reset page: success → redirect to login | ☐ | |
| 2.15 | Logout → login page (window.location.replace) | ☐ | |
| 2.16 | After logout, Back button does not reopen app | ☐ | pageshow guard in main.js |

---

## 3. Admin vs Analyst

| # | Item | Analyst | Admin |
|---|------|---------|-------|
| 3.1 | Console heading says "Analyst Console" / "Admin Console" | "Analyst Console" | "Admin Console" |
| 3.2 | Role badge colour | Blue | Purple |
| 3.3 | Sidebar shows "Users & Audit" | ✗ hidden | ✓ visible |
| 3.4 | Sidebar shows "Settings" | ✗ hidden | ✓ visible |
| 3.5 | Navigating to `admin.html` as Analyst → access-denied.html | ✓ redirect | — |
| 3.6 | Navigating to `settings.html` as Analyst → access-denied.html | ✓ redirect | — |
| 3.7 | Analyst cannot see Delete/Revoke buttons on alerts | ✓ buttons hidden | — |
| 3.8 | Admin can Delete alert (with reason required) | — | ✓ |
| 3.9 | Admin can Revoke/Quarantine (with reason required) | — | ✓ |
| 3.10 | Overview widgets differ: Analyst sees queue; Admin sees health | ☐ | ☐ |

---

## 4. Pages (test as both roles)

### 4.1 Overview (`overview.html`)

| Item | Analyst | Admin |
|------|---------|-------|
| KPI cards load with Sample data label | ☐ | ☐ |
| Analyst-only queue widget visible | ✓ | ✗ |
| Admin-only system health widget visible | ✗ | ✓ |
| Recent alerts table populates | ☐ | ☐ |
| No console errors | ☐ | ☐ |

### 4.2 Alerts (`alerts.html`)

| Item | Analyst | Admin |
|------|---------|-------|
| Alert rows render from mock data | ☐ | ☐ |
| Sort by severity/confidence/timestamp | ☐ | ☐ |
| Filter by severity / status / type | ☐ | ☐ |
| Pagination controls work | ☐ | ☐ |
| Click row → alert-detail.html | ☐ | ☐ |
| False Positive action | ☐ | ☐ |
| Confirm Attack action | ☐ | ☐ |
| Emergency Quarantine (with confirmation + reason) | ☐ | ☐ |
| Custom Mitigation Rule action | ☐ | ☐ |
| Delete button hidden for Analyst | ✓ hidden | ✓ visible |
| CSV export gated (Analyst cannot download) | ✓ gated | ✓ available |

### 4.3 Alert Detail (`alert-detail.html`)

| Item | Analyst | Admin |
|------|---------|-------|
| Alert data loads from NidsApi | ☐ | ☐ |
| Feature table renders | ☐ | ☐ |
| SHAP explanation panel renders | ☐ | ☐ |
| Review action buttons appear | ☐ | ☐ |
| No "Sarah Jenkins" fallback in reviewer field | ☐ | ☐ |

### 4.4 Analyse File (`analyse-file.html`)

| Item | Analyst | Admin |
|------|---------|-------|
| File upload input accepts CSV | ☐ | ☐ |
| Task select (binary / multi-class) works | ☐ | ☐ |
| Model select works | ☐ | ☐ |
| SHAP checkbox toggles | ☐ | ☐ |
| Submit calls NidsApi.analyseFile() | ☐ | ☐ |
| Results table renders with Sample data label | ☐ | ☐ |

### 4.5 Models (`models.html`)

| Item | Analyst | Admin |
|------|---------|-------|
| Model cards load from NidsApi | ☐ | ☐ |
| Metrics table shows accuracy/precision/recall/F1 | ☐ | ☐ |
| Confusion matrix renders | ☐ | ☐ |
| "Sample data" label visible | ☐ | ☐ |
| "Set as Active" button visible (Admin only) | ✗ hidden | ✓ visible |

### 4.6 Sensor Fleet (`sensor-fleet.html`)

| Item | Analyst | Admin |
|------|---------|-------|
| Sensor list loads from NidsApi | ☐ | ☐ |
| Sensor status badges correct | ☐ | ☐ |
| Start Capture button (Admin only) | ✗ disabled | ✓ works |
| Stop Capture button (Admin only) | ✗ disabled | ✓ works |

### 4.7 Reports & Compliance (`reports.html`)

| Item | Analyst | Admin |
|------|---------|-------|
| Report list loads (or static HTML shown) | ☐ | ☐ |
| "Generate Report" modal opens | ☐ | ☐ |
| Modal selects (type, format, range) work | ☐ | ☐ |
| Confirm Generate calls NidsApi.generateReport() | ☐ | ☐ |
| Download button gated by canDownloadReports() | ✗ gated | ✓ available |
| No "Sarah Jenkins" in table rows | ☐ | ☐ |

### 4.8 Incident Response (`incident-response.html`)

| Item | Analyst | Admin |
|------|---------|-------|
| Incident list renders | ☐ | ☐ |
| Timeline updates on status change | ☐ | ☐ |
| Toast fires on action | ☐ | ☐ |

### 4.9 Users & Audit (`admin.html`) — Admin only

| Item | Admin |
|------|-------|
| User table loads from NidsApi.getUsers() | ☐ |
| Search/filter works | ☐ |
| Add User drawer opens and submits | ☐ |
| Disable user modal fires and updates | ☐ |
| Audit log loads from NidsApi.getAuditLogs() | ☐ |
| Audit filter (action / user) triggers reload | ☐ |
| Export buttons fire toast | ☐ |

### 4.10 Settings (`settings.html`) — Admin only

| Item | Admin |
|------|-------|
| Form loads current settings from NidsApi | ☐ |
| Threshold input validates range 0.1–0.75 | ☐ |
| Speed slider syncs with display | ☐ |
| Save calls NidsApi.saveSettings() | ☐ |
| Reset to defaults works | ☐ |

### 4.11 Profile & Security (`profile.html`)

| Item | Analyst | Admin |
|------|---------|-------|
| Name, email, role, shift, station shown for logged-in user | ☐ | ☐ |
| Change password form validates rules | ☐ | ☐ |
| OTP re-enrol section present | ☐ | ☐ |
| Active sessions table renders | ☐ | ☐ |
| "Sign out other sessions" calls NidsApi | ☐ | ☐ |
| No FIDO2 / WebAuthn / YubiKey / SOC-BORDER-DESK-04 | ☐ | ☐ |

---

## 5. Quality

| # | Item | Result | File/Evidence |
|---|------|--------|---------------|
| 5.1 | No browser console errors on any page | ☐ | |
| 5.2 | No dead buttons or non-functional links | ☐ | |
| 5.3 | Loading state shown while NidsApi awaits | ☐ | |
| 5.4 | Empty state shown when NidsApi returns [] | ☐ | |
| 5.5 | Error state shown when NidsApi rejects | ☐ | |
| 5.6 | No external font requests (Google Fonts, etc.) | ☐ | css/variables.css: system font stack only |
| 5.7 | Monospace font used only for IPs, hashes, IDs | ☐ | `font-code-sm` class |
| 5.8 | All mock numbers labelled "Sample data" | ☐ | |
| 5.9 | All data goes through js/api.js (NidsApi) | ☐ | No page calls window.NidsData |
| 5.10 | USE_MOCK + API_BASE_URL in js/config.js only | ☐ | js/config.js |
| 5.11 | No innerHTML for user/API text (use textContent or NidsUI.el) | ☐ | |

---

## 6. Handover

| # | Item | Result | File |
|---|------|--------|------|
| 6.1 | docs/API_CONTRACT.md exists and covers all endpoints | ☐ | frontend/docs/API_CONTRACT.md |
| 6.2 | README.md has run steps | ☐ | frontend/README.md |
| 6.3 | README.md has mock-to-real switch instructions | ☐ | frontend/README.md |
| 6.4 | README.md has mock account and OTP developer notes | ☐ | frontend/README.md |
| 6.5 | docs/TEST_CHECKLIST.md exists | ☐ | frontend/docs/TEST_CHECKLIST.md |
| 6.6 | All work on frontend branch only | ☐ | `git branch` |
| 6.7 | README.md lists what is still mocked | ☐ | "What Is Still Mocked" table |
| 6.8 | Sidebar, bell, Overview unreviewed, and filtered Alerts totals match and decrement after review | Verified | Browser check |
| 6.9 | Incident Response, Sensor Fleet, Alerts, Users, and Reports tables fit/scroll within 1366px and 1920px viewports | Verified | Browser viewport check |
| 6.10 | No "Open Alert Queue" button remains | Verified | `frontend/pages/overview.html` |

---

## Summary Table (fill in after test run)

| Section | Total items | Passed | Failed | Fixed | Still open |
|---------|-------------|--------|--------|-------|------------|
| 1. Bugs | 20 | | | | |
| 2. Login Flow | 16 | | | | |
| 3. Admin vs Analyst | 10 | | | | |
| 4. Pages | 56 | | | | |
| 5. Quality | 11 | | | | |
| 6. Handover | 10 | | | | |
| **Total** | **123** | | | | |
