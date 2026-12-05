# NIDS API Contract

> **Status:** Mock implementation — `NidsConfig.USE_MOCK = true` in `js/config.js`.  
> Set `USE_MOCK: false` and `API_BASE_URL` to point to the real Flask server to activate.

All requests that require authentication must include a valid session token in the `Authorization` header:

```
Authorization: Bearer <token>
```

The token is stored in `sessionStorage` under the key `nids_session` by `NidsAuth.setSession()`.

---

## Base URL

```
/api/v1
```

---

## 1. Auth Endpoints

### POST /auth/login
Validate credentials and initiate OTP flow.

**Request body**
```json
{ "email": "user@example.edu", "password": "string" }
```

**Response (200)**
```json
{
  "otpSessionToken": "<temp-token>",
  "email": "user@example.edu",
  "setup": {
    "secret": "BASE32SECRET",
    "otpUri": "otpauth://totp/NIDS:user@example.edu?secret=BASE32SECRET&issuer=NIDS"
  }
}
```
> `setup` is included only on first login or after an Admin resets MFA.

**Response (401)**
```json
{ "error": "Invalid credentials" }
```

**Response (429)**
```json
{ "error": "Account is temporarily locked due to too many failed attempts.", "retryAfter": 900 }
```

---

### POST /auth/otp/verify
Verify the 6-digit OTP and issue a full session token.

**Request body**
```json
{ "otpSessionToken": "<temp-token>", "otp": "<six-digit-code>" }
```

**Response (200)**
```json
{
  "token": "<session-token>",
  "user": {
    "id": "u1",
    "name": "Admin User",
    "email": "user@example.edu",
    "role": "Admin",
    "shift": "Alpha",
    "station": "SOC-A",
    "avatarInitials": "AU",
    "canDownloadReports": true
  }
}
```

---

### POST /auth/forgot-password
Send a password-reset email (always returns a neutral success message).

**Request body**
```json
{ "email": "user@campus.edu" }
```

**Response (200)**
```json
{ "message": "If that address is registered, a reset link has been sent." }
```

---

### POST /auth/validate-reset-token
Check whether a password-reset token is valid and unexpired.

**Request body**
```json
{ "token": "<reset-token>" }
```

**Response (200)**
```json
{ "valid": true, "email": "user@campus.edu" }
```

**Response (200) — expired or invalid**
```json
{ "valid": false }
```

---

### POST /auth/reset-password
Set a new password using a valid reset token.

**Request body**
```json
{ "token": "<reset-token>", "password": "NewPassword1!" }
```

**Response (200)**
```json
{ "success": true }
```

---

### POST /auth/change-password
Change the password of the currently authenticated user.  
**Auth required.**

**Request body**
```json
{ "currentPassword": "old", "newPassword": "New1!" }
```

**Response (200)**
```json
{ "success": true }
```

---

### POST /auth/otp/reenroll
Begin re-enrolling the authenticated user's OTP authenticator (stores pending secret until confirmed).  
**Auth required.**

**Response (200)**
```json
{ "otpSecret": "BASE32SECRET", "otpUri": "otpauth://totp/..." }
```

---

### POST /auth/otp/reenroll/confirm
Verify a TOTP code against the pending secret from `/auth/otp/reenroll` and activate it.  
**Auth required.**

**Request body**
```json
{ "otp": "123456" }
```

**Response (200)**
```json
{ "success": true }
```

---

### GET /auth/sessions
List active, unexpired sessions for the authenticated user.  
**Auth required.**

**Response (200)**
```json
[
  { "id": "SES-1A2B3C", "device": "Chrome / Windows", "ip": "127.0.0.1", "started": "2026-11-27T12:00:00Z", "lastActive": "2026-11-27T12:05:00Z", "current": true }
]
```

---

### POST /auth/sessions/revoke-others
Revoke all sessions except the current one and return the remaining active sessions.  
**Auth required.**

**Response (200)**
```json
[
  { "id": "SES-1A2B3C", "device": "Chrome / Windows", "ip": "127.0.0.1", "started": "2026-11-27T12:00:00Z", "lastActive": "2026-11-27T12:05:00Z", "current": true }
]
```

---

## 2. Overview

### GET /overview
Return KPI summary for the dashboard.  
**Auth required.**

**Response (200)**
```json
{
  "totalAlertsToday": 142,
  "criticalOpen": 7,
  "avgConfidence": 0.91,
  "activeSensors": 4,
  "pendingReview": 12,
  "systemHealth": 98,
  "lastUpdated": "2026-11-27T12:00:00Z"
}
```

---

## 3. Alerts

### GET /alerts
Return a paginated, filterable list of alerts.  
**Auth required.**

**Query parameters**

| Param | Type | Description |
|-------|------|-------------|
| `page` | int | Page number (default 1) |
| `perPage` | int | Items per page (default 20) |
| `severity` | string | `Critical`, `High`, `Medium`, `Low` |
| `status` | string | `Open`, `Reviewing`, `Closed` |
| `type` | string | NSL-KDD attack type |
| `sort` | string | Field name to sort by |
| `dir` | string | `asc` or `desc` |

**Response (200)**
```json
{
  "alerts": [ { "id": "a1", "timestamp": "...", "severity": "Critical", "type": "DoS", "confidence": 0.97, "status": "Open", "srcIp": "192.168.1.100", "dstIp": "10.0.0.1", "protocol": "TCP", "label": "neptune" } ],
  "total": 142,
  "page": 1,
  "perPage": 20
}
```

---

### GET /alerts/:id
Return full details of a single alert.  
**Auth required.**

**Response (200)**
```json
{
  "id": "a1",
  "timestamp": "2026-11-27 11:42:03",
  "severity": "Critical",
  "type": "DoS",
  "confidence": 0.97,
  "status": "Open",
  "srcIp": "192.168.1.100",
  "dstIp": "10.0.0.1",
  "protocol": "TCP",
  "label": "neptune",
  "features": { "duration": 0, "protocol_type": "tcp", "flag": "S0", "src_bytes": 0, "dst_bytes": 0 },
  "reviewedBy": null,
  "reviewedAt": null,
  "note": null
}
```

---

### GET /alerts/:id/explanation
Return SHAP feature explanation for an alert.  
**Auth required.**

**Response (200)**
```json
{
  "alertId": "a1",
  "shapValues": [
    { "feature": "flag", "value": "S0", "shap": 0.42 },
    { "feature": "dst_bytes", "value": 0, "shap": 0.31 }
  ],
  "baseValue": 0.12,
  "prediction": "neptune",
  "confidence": 0.97
}
```

---

### POST /alerts/:id/review
Submit a review action on an alert.  
**Auth required.**

**Request body**
```json
{ "action": "FalsePositive", "note": "Known scanner" }
```

`action` values: `FalsePositive`, `ConfirmAttack`, `CustomMitigationRule`

**Response (200)**
```json
{ "success": true, "alertId": "a1", "newStatus": "Closed" }
```

---

### POST /alerts/:id/quarantine
Trigger emergency quarantine for the alert's source IP.  
**Auth required. Reason required.**

**Request body**
```json
{ "reason": "Active C2 beacon detected" }
```

**Response (200)**
```json
{ "success": true, "quarantinedIp": "192.168.1.100" }
```

---

### DELETE /alerts/:id
Delete an alert (soft-delete, recorded in audit log).  
**Admin required. Reason required.**

**Request body**
```json
{ "reason": "Duplicate of a3" }
```

**Response (200)**
```json
{ "success": true }
```

---

## 4. Rules

### GET /rules
List all mitigation rules.  
**Auth required.**

**Response (200)**
```json
[ { "id": "r1", "name": "Block DoS Source", "action": "BLOCK", "enabled": true, "createdAt": "2026-11-01" } ]
```

---

### POST /rules
Create a new mitigation rule.  
**Admin required.**

**Request body**
```json
{ "name": "Block R2L Subnet", "action": "BLOCK", "condition": "type=R2L", "enabled": true }
```

**Response (201)**
```json
{ "id": "r5", "name": "Block R2L Subnet", "action": "BLOCK", "enabled": true }
```

---

### PUT /rules/:id
Update an existing rule.  
**Admin required.**

**Request body** — partial update (send only changed fields)
```json
{ "enabled": false }
```

**Response (200)**
```json
{ "success": true }
```

---

### DELETE /rules/:id
Delete a rule.  
**Admin required.**

**Response (200)**
```json
{ "success": true }
```

---

## 5. Incidents

### GET /incidents
Return a list of open incidents.  
**Auth required.**

**Response (200)**
```json
[ { "id": "i1", "title": "DoS Wave — VLAN 10", "severity": "Critical", "status": "Active", "assignee": "Analyst 01", "createdAt": "2026-11-27 09:00" } ]
```

---

### PATCH /incidents/:id
Update incident status or add a timeline entry.  
**Auth required.**

**Request body**
```json
{ "status": "Contained", "note": "Quarantine applied to 192.168.1.100" }
```

**Response (200)**
```json
{ "success": true }
```

---

## 6. Analyse File

### POST /analyse
Submit a CSV file for ML classification.  
**Auth required.**

**Request body** — `multipart/form-data`

| Field | Type | Description |
|-------|------|-------------|
| `file` | File | CSV file of network flow records |
| `task` | string | `binary` or `multiclass` |
| `model` | string | `rf`, `xgboost`, `lstm`, `ensemble` |
| `shap` | boolean | Include SHAP explanation |

**Response (200)**
```json
{
  "totalRows": 150,
  "predictions": [
    { "row": 1, "label": "normal", "confidence": 0.95, "shap": [ { "feature": "flag", "shap": 0.1 } ] }
  ],
  "summary": { "normal": 130, "attack": 20 },
  "modelUsed": "ensemble"
}
```

---

## 7. Models

### GET /models
Return all registered ML models and their metrics.  
**Auth required.**

**Response (200)**
```json
[
  {
    "id": "m1",
    "name": "Random Forest",
    "shortName": "RF",
    "active": true,
    "metrics": { "accuracy": 0.993, "precision": 0.991, "recall": 0.994, "f1": 0.992 },
    "confusionMatrix": { "labels": ["Normal","DoS","Probe","R2L","U2R"], "matrix": [[...]] }
  }
]
```

---

### PUT /models/:id/activate
Set a model as the active inference model.  
**Admin required.**

**Response (200)**
```json
{ "success": true, "activeModelId": "m2" }
```

---

## 8. Sensors

### GET /sensors
List all registered sensor nodes.  
**Auth required.**

**Response (200)**
```json
[ { "id": "sn1", "name": "VLAN-10-TAP", "ip": "10.10.10.1", "status": "Online", "capturing": false, "lastSeen": "2026-11-27 12:00" } ]
```

---

### POST /sensors/:id/capture
Start or stop live packet capture on a sensor.  
**Admin required.**

**Request body**
```json
{ "action": "start" }
```

`action`: `start` or `stop`

**Response (200)**
```json
{ "success": true, "capturing": true }
```

---

## 9. Reports

### GET /reports
Return the list of generated reports.  
**Auth required.**

**Response (200)**
```json
[ { "id": "rep1", "name": "Weekly Security Summary", "type": "WEEKLY", "format": "PDF", "createdAt": "2026-11-27 08:00", "size": "2.4 MB", "scope": "VLAN 10/20" } ]
```

---

### POST /reports
Generate a new report.  
**Auth required.**

**Request body**
```json
{ "type": "WEEKLY", "format": "PDF", "dateRange": "7d" }
```

**Response (201)**
```json
{ "id": "rep4", "name": "Weekly Security Summary", "type": "WEEKLY", "format": "PDF", "createdAt": "2026-11-27 12:34", "size": "1.8 MB" }
```

---

### GET /reports/:id/download
Download a report file.  
**Auth required. Analyst with `canDownloadReports: false` receives 403.**

**Response (200)** — file attachment (PDF or CSV)

**Response (403)**
```json
{ "error": "Download not permitted for this role." }
```

---

## 10. Users (Admin only)

### GET /users
List all user accounts.  
**Admin required.**

**Response (200)**
```json
[ { "id": "u1", "name": "Admin User", "email": "user@example.edu", "role": "Admin", "status": "Active", "lastLogin": "2026-11-27 12:00", "mfa": "OTP" } ]
```

---

### POST /users
Create a new user account.  
**Admin required.**

**Request body**
```json
{ "name": "New Analyst", "email": "new@campus.edu", "role": "Analyst", "password": "Temp1234!" }
```

**Response (201)**
```json
{ "id": "u4", "email": "new@campus.edu", "role": "Analyst", "status": "Active" }
```

---

### PUT /users/:id
Update a user account (role, status).  
**Admin required.**

**Request body** — partial
```json
{ "role": "Admin", "status": "Inactive" }
```

**Response (200)**
```json
{ "success": true }
```

---

### POST /users/:id/reset-password
Trigger a password-reset email for the specified user.  
**Admin required.**

**Response (200)**
```json
{ "success": true }
```

---

### POST /users/:id/reset-mfa
Reset MFA enrolment for the specified user.  
**Admin required.**

**Response (200)**
```json
{ "success": true }
```

---

## 11. Audit Logs (Admin only)

### GET /audit-logs
Return the immutable audit ledger.  
**Admin required.**

**Query parameters**

| Param | Type | Description |
|-------|------|-------------|
| `action` | string | Filter by action type |
| `user` | string | Filter by actor username |
| `from` | ISO date | Start date |
| `to` | ISO date | End date |

**Response (200)**
```json
[ { "id": "al1", "timestamp": "2026-11-27 11:42", "user": "user@example.edu", "actor": "Admin User", "action": "LOGIN", "severity": "Low", "ip": "192.168.0.5" } ]
```

---

## 12. Settings (Admin only)

### GET /settings
Return current system settings.  
**Admin required.**

**Response (200)**
```json
{ "mediumThreshold": 0.45, "replaySpeed": 20 }
```

---

### PUT /settings
Save updated settings.  
**Admin required.**

**Request body**
```json
{ "mediumThreshold": 0.5, "replaySpeed": 30 }
```

**Response (200)**
```json
{ "success": true }
```

---

## 13. Badges (Shell)

### GET /badges
Return unread alert count and notification count for the topbar.  
**Auth required.**

**Response (200)**
```json
{ "alertCount": 7, "notifCount": 3 }
```

---

## Error Responses

All endpoints return JSON errors in this shape:

```json
{ "error": "Human-readable message" }
```

| Status | Meaning |
|--------|---------|
| 400 | Bad request / validation error |
| 401 | Not authenticated |
| 403 | Not authorised (wrong role or missing permission) |
| 404 | Resource not found |
| 429 | Too many requests (login lockout) |
| 500 | Internal server error |
