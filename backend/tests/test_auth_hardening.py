"""Comprehensive security and authentication tests for the NIDS backend."""

import base64
import hashlib
import os
import secrets
import sqlite3
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import pyotp
import pytest
from werkzeug.security import generate_password_hash

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("NIDS_SECRET_KEY", "pytest-secret-key-for-auth-hardening-tests")

import auth  # noqa: E402
import config  # noqa: E402
import db  # noqa: E402
from app import create_app  # noqa: E402


@pytest.fixture
def app_ctx(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "test_nids.db")
    monkeypatch.setattr(config, "SECRET_KEY", "pytest-secret-key-for-auth-hardening-tests")
    monkeypatch.setattr(config, "NIDS_ENV", "development")
    monkeypatch.setattr(config, "SESSION_IDLE_SECONDS", 1800)
    monkeypatch.setattr(config, "SESSION_MAX_SECONDS", 43200)
    monkeypatch.setattr(config, "LOCKOUT_THRESHOLD", 5)
    monkeypatch.setattr(config, "LOCKOUT_SECONDS", 900)
    monkeypatch.setattr(config, "IP_RATE_LIMIT", 20)
    monkeypatch.setattr(config, "IP_RATE_WINDOW_SECONDS", 900)
    monkeypatch.setattr(config, "RESET_TOKEN_SECONDS", 1800)
    app = create_app()
    return app, app.test_client()


def _complete_login(client, email: str, password: str, for_time: float = None):
    res = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200
    body = res.get_json()
    conn = db.get_connection()
    try:
        row = db.get_user_by_email(conn, email)
        secret = row["mfa_secret"]
    finally:
        conn.close()
    t = for_time if for_time is not None else time.time()
    code = pyotp.TOTP(secret).at(t)
    verify = client.post(
        "/api/v1/auth/otp/verify",
        json={"otpSessionToken": body["otpSessionToken"], "otp": code},
    )
    assert verify.status_code == 200
    return verify.get_json(), secret


def test_startup_fails_without_secret_key(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "no_secret.db")
    monkeypatch.delenv("NIDS_SECRET_KEY", raising=False)
    monkeypatch.setattr(config, "SECRET_KEY", "")
    with pytest.raises(RuntimeError, match="NIDS_SECRET_KEY"):
        create_app()

    monkeypatch.setattr(config, "SECRET_KEY", "nids-dev-secret-change-in-production")
    with pytest.raises(RuntimeError, match="NIDS_SECRET_KEY"):
        create_app()


def test_login_returns_pending_token_not_session(app_ctx):
    _, client = app_ctx
    res = client.post(
        "/api/v1/auth/login",
        json={"email": "ADMIN@campus.edu", "password": "admin2026"},
    )
    assert res.status_code == 200
    body = res.get_json()
    assert "otpSessionToken" in body
    assert body["otpExpiresIn"] == config.OTP_SESSION_SECONDS
    assert "token" not in body
    assert body["email"] == "admin@campus.edu"
    payload = auth.verify_token(body["otpSessionToken"])
    assert payload["kind"] == "pending_otp"

    # Pending token must not grant access to protected endpoints
    me_res = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {body['otpSessionToken']}"},
    )
    assert me_res.status_code == 401


def test_wrong_password_lockout_and_unlock_after_window(app_ctx, monkeypatch):
    _, client = app_ctx
    clock = [1_700_000_000.0]
    monkeypatch.setattr(time, "time", lambda: clock[0])

    # 4 failed attempts -> 401
    for _ in range(4):
        r = client.post(
            "/api/v1/auth/login",
            json={"email": "analyst01@campus.edu", "password": "wrong"},
        )
        assert r.status_code == 401
        assert r.get_json()["error"] == "Invalid credentials"

    # 5th failed attempt triggers lockout; next attempt returns 429 even with correct password
    r5 = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst01@campus.edu", "password": "wrong"},
    )
    assert r5.status_code == 401

    locked_res = client.post(
        "/api/v1/auth/login",
        json={"email": "ANALYST01@campus.edu", "password": "nids2026"},
    )
    assert locked_res.status_code == 429
    assert locked_res.get_json()["retryAfter"] > 0

    # Advance past 900s lockout window
    clock[0] += 901.0
    unlocked_res = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst01@campus.edu", "password": "nids2026"},
    )
    assert unlocked_res.status_code == 200


def test_ip_rate_limit_returns_429(app_ctx, monkeypatch):
    _, client = app_ctx
    monkeypatch.setattr(config, "IP_RATE_LIMIT", 3)
    for _ in range(3):
        r = client.post(
            "/api/v1/auth/login",
            json={"email": "unknown@campus.edu", "password": "wrong"},
        )
        assert r.status_code == 401

    r4 = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@campus.edu", "password": "admin2026"},
    )
    assert r4.status_code == 429
    assert r4.get_json()["retryAfter"] > 0


def test_otp_enrolment_valid_window_and_replay_protection(app_ctx, monkeypatch):
    _, client = app_ctx
    monkeypatch.setattr(config, "TOTP_VALID_WINDOW", 1)
    clock = [1_700_000_010.0]
    monkeypatch.setattr(time, "time", lambda: clock[0])

    # First login returns setup data and leaves mfa_confirmed = 0
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst01@campus.edu", "password": "nids2026"},
    )
    assert login_res.status_code == 200
    body = login_res.get_json()
    assert "setup" in body
    secret = body["setup"]["secret"]
    assert body["setup"]["otpUri"].startswith("otpauth://totp/")
    qr_svg = base64.b64decode(body["setup"]["qrDataUri"].split(",", 1)[1])
    assert ET.fromstring(qr_svg).tag.endswith("svg")
    assert pyotp.parse_uri(body["setup"]["otpUri"]).secret == secret
    assert body["setup"]["qrDataUri"].startswith("data:image/svg+xml;base64,")

    # Wrong code fails
    bad = client.post(
        "/api/v1/auth/otp/verify",
        json={"otpSessionToken": body["otpSessionToken"], "otp": "000000"},
    )
    assert bad.status_code == 401

    # Code from two steps ago (-60s) fails
    totp = pyotp.TOTP(secret)
    two_steps_ago = totp.at(clock[0] - 60)
    old_res = client.post(
        "/api/v1/auth/otp/verify",
        json={"otpSessionToken": body["otpSessionToken"], "otp": two_steps_ago},
    )
    assert old_res.status_code == 401

    # Code from one step ago (-30s) is accepted (valid_window=1)
    one_step_ago = totp.at(clock[0] - 30)
    ok_res = client.post(
        "/api/v1/auth/otp/verify",
        json={"otpSessionToken": body["otpSessionToken"], "otp": one_step_ago},
    )
    assert ok_res.status_code == 200
    assert ok_res.get_json()["user"]["mfaConfirmed"] is True

    # Reusing the same pending token fails (single use)
    reused_pending = client.post(
        "/api/v1/auth/otp/verify",
        json={"otpSessionToken": body["otpSessionToken"], "otp": totp.at(clock[0])},
    )
    assert reused_pending.status_code == 401

    # New login, but reusing the exact same TOTP code (from -30s, which is <= last_totp_counter) fails
    login2 = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst01@campus.edu", "password": "nids2026"},
    )
    assert login2.status_code == 200
    assert "otpSessionToken" in login2.get_json()
    assert "token" not in login2.get_json()
    assert "setup" not in login2.get_json()
    replay_res = client.post(
        "/api/v1/auth/otp/verify",
        json={"otpSessionToken": login2.get_json()["otpSessionToken"], "otp": one_step_ago},
    )
    assert replay_res.status_code == 401

    # Advancing 30s gives a fresh counter and succeeds
    clock[0] += 30.0
    fresh_res = client.post(
        "/api/v1/auth/otp/verify",
        json={"otpSessionToken": login2.get_json()["otpSessionToken"], "otp": totp.at(clock[0])},
    )
    assert fresh_res.status_code == 200


def test_unconfirmed_login_reuses_the_same_authenticator_setup(app_ctx):
    _, client = app_ctx
    payloads = []
    for _ in range(2):
        response = client.post(
            "/api/v1/auth/login",
            json={"email": "analyst01@campus.edu", "password": "nids2026"},
        )
        assert response.status_code == 200
        payloads.append(response.get_json())

    first_setup = payloads[0]["setup"]
    second_setup = payloads[1]["setup"]
    assert first_setup["secret"] == second_setup["secret"]
    assert first_setup["otpUri"] == second_setup["otpUri"]
    assert first_setup["qrDataUri"] == second_setup["qrDataUri"]


def test_session_idle_timeout_and_max_lifetime(app_ctx, monkeypatch):
    _, client = app_ctx
    clock = [1_700_000_000.0]
    monkeypatch.setattr(time, "time", lambda: clock[0])

    sess, _ = _complete_login(client, "admin@campus.edu", "admin2026", for_time=clock[0])
    headers = {"Authorization": f"Bearer {sess['token']}"}

    # At 29 minutes: succeeds and refreshes last_active_at
    clock[0] += 29 * 60
    r_ok = client.get("/api/v1/auth/me", headers=headers)
    assert r_ok.status_code == 200

    # At +31 minutes of inactivity: 401 and session marked inactive
    clock[0] += 31 * 60
    r_expired = client.get("/api/v1/auth/me", headers=headers)
    assert r_expired.status_code == 401
    assert "inactivity" in r_expired.get_json()["error"].lower()

    # Subsequent request even if clock were earlier is still rejected because active=0
    r_after = client.get("/api/v1/auth/me", headers=headers)
    assert r_after.status_code == 401

    # Max lifetime cap test (12 hours = 43200s)
    sess2, _ = _complete_login(client, "admin@campus.edu", "admin2026", for_time=clock[0])
    headers2 = {"Authorization": f"Bearer {sess2['token']}"}
    # Keep touching every 20 minutes up to 12 hours + 1 second
    for _ in range(36):
        clock[0] += 20 * 60
        assert client.get("/api/v1/auth/me", headers=headers2).status_code == 200
    clock[0] += 60
    r_max = client.get("/api/v1/auth/me", headers=headers2)
    assert r_max.status_code == 401


def test_sessions_list_and_revoke_others(app_ctx, monkeypatch):
    _, client = app_ctx
    clock = [1_700_000_000.0]
    monkeypatch.setattr(time, "time", lambda: clock[0])

    s1, _ = _complete_login(client, "admin@campus.edu", "admin2026", for_time=clock[0])
    clock[0] += 30.0
    s2, _ = _complete_login(client, "admin@campus.edu", "admin2026", for_time=clock[0])
    clock[0] += 30.0
    analyst_s, _ = _complete_login(client, "analyst01@campus.edu", "nids2026", for_time=clock[0])

    list_res = client.get(
        "/api/v1/auth/sessions",
        headers={"Authorization": f"Bearer {s2['token']}"},
    )
    assert list_res.status_code == 200
    sessions = list_res.get_json()
    assert len(sessions) == 2
    assert sum(1 for s in sessions if s["current"]) == 1

    rev_res = client.post(
        "/api/v1/auth/sessions/revoke-others",
        headers={"Authorization": f"Bearer {s2['token']}"},
    )
    assert rev_res.status_code == 200
    assert len(rev_res.get_json()) == 1
    assert rev_res.get_json()[0]["current"] is True

    # s1 is revoked, s2 and analyst_s remain active
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {s1['token']}"}).status_code == 401
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {s2['token']}"}).status_code == 200
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {analyst_s['token']}"}).status_code == 200


def test_change_password_revokes_other_sessions(app_ctx, monkeypatch):
    _, client = app_ctx
    clock = [1_700_000_000.0]
    monkeypatch.setattr(time, "time", lambda: clock[0])

    s1, _ = _complete_login(client, "analyst01@campus.edu", "nids2026", for_time=clock[0])
    clock[0] += 30.0
    s2, _ = _complete_login(client, "analyst01@campus.edu", "nids2026", for_time=clock[0])

    bad = client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {s2['token']}"},
        json={"currentPassword": "wrong", "newPassword": "NewPassword1"},
    )
    assert bad.status_code == 400

    ok = client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {s2['token']}"},
        json={"currentPassword": "nids2026", "newPassword": "NewPassword1"},
    )
    assert ok.status_code == 200

    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {s1['token']}"}).status_code == 401
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {s2['token']}"}).status_code == 200


def test_forgot_validate_and_reset_password(app_ctx, monkeypatch):
    _, client = app_ctx
    clock = [1_700_000_000.0]
    monkeypatch.setattr(time, "time", lambda: clock[0])

    # Lock analyst account and create an active session first
    sess, _ = _complete_login(client, "analyst01@campus.edu", "nids2026", for_time=clock[0])
    for _ in range(5):
        client.post("/api/v1/auth/login", json={"email": "analyst01@campus.edu", "password": "wrong"})

    captured_tokens = []
    from routes import auth_routes
    orig_send = auth_routes._send_reset_email
    monkeypatch.setattr(auth_routes, "_send_reset_email", lambda rec, tok: captured_tokens.append(tok))

    r_known = client.post("/api/v1/auth/forgot-password", json={"email": "analyst01@campus.edu"})
    r_unknown = client.post("/api/v1/auth/forgot-password", json={"email": "nobody@campus.edu"})
    assert r_known.status_code == 200
    assert r_unknown.status_code == 200
    assert r_known.get_json() == r_unknown.get_json()
    assert "token" not in str(r_known.get_json()).lower()
    assert len(captured_tokens) == 1
    raw_token = captured_tokens[0]

    # Token is stored hashed in DB
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT token_hash FROM password_reset_tokens").fetchall()
        assert len(rows) == 1
        assert rows[0]["token_hash"] == hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        assert rows[0]["token_hash"] != raw_token
    finally:
        conn.close()

    # Validate token
    val = client.post("/api/v1/auth/validate-reset-token", json={"token": raw_token})
    assert val.status_code == 200
    assert val.get_json() == {"valid": True, "email": "analyst01@campus.edu"}

    # Reset password revokes sessions and clears lockout
    rst = client.post(
        "/api/v1/auth/reset-password",
        json={"token": raw_token, "password": "ResetPass123"},
    )
    assert rst.status_code == 200
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {sess['token']}"}).status_code == 401

    # Reusing used token fails
    assert client.post("/api/v1/auth/validate-reset-token", json={"token": raw_token}).get_json() == {"valid": False}
    assert client.post("/api/v1/auth/reset-password", json={"token": raw_token, "password": "ResetPass456"}).status_code == 400

    # Lockout was cleared, so login with new password works
    clock[0] += 30.0
    assert client.post("/api/v1/auth/login", json={"email": "analyst01@campus.edu", "password": "ResetPass123"}).status_code == 200

    # Expired token is rejected
    monkeypatch.setattr(auth_routes, "_send_reset_email", orig_send)
    captured2 = []
    monkeypatch.setattr(auth_routes, "_send_reset_email", lambda rec, tok: captured2.append(tok))
    client.post("/api/v1/auth/forgot-password", json={"email": "analyst01@campus.edu"})
    clock[0] += 1801.0
    assert client.post("/api/v1/auth/validate-reset-token", json={"token": captured2[0]}).get_json() == {"valid": False}
    assert client.post("/api/v1/auth/reset-password", json={"token": captured2[0], "password": "AnotherPass1"}).status_code == 400


def test_register_endpoint_removed(app_ctx):
    _, client = app_ctx
    res = client.post(
        "/api/v1/auth/register",
        json={"name": "Rogue", "email": "rogue@campus.edu", "password": "Password123"},
    )
    assert res.status_code == 404


def test_admin_create_users_rbac_and_validation(app_ctx):
    _, client = app_ctx
    # Unauthenticated -> 401
    assert client.post("/api/v1/users", json={"name": "A", "email": "a@campus.edu"}).status_code == 401

    # Analyst -> 403
    analyst_sess, _ = _complete_login(client, "analyst01@campus.edu", "nids2026")
    assert (
        client.post(
            "/api/v1/users",
            headers={"Authorization": f"Bearer {analyst_sess['token']}"},
            json={"name": "A", "email": "a@campus.edu"},
        ).status_code
        == 403
    )

    # Admin succeeds for Analyst
    admin_sess, _ = _complete_login(client, "admin@campus.edu", "admin2026")
    admin_headers = {"Authorization": f"Bearer {admin_sess['token']}"}
    ok = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"name": "New Analyst", "email": "new@campus.edu", "role": "Analyst", "password": "Temp1234!"},
    )
    assert ok.status_code == 201
    assert ok.get_json()["role"] == "Analyst"
    assert "password_hash" not in ok.get_json()

    # Role other than Analyst -> 400
    bad_role = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"name": "Bad Admin", "email": "badadmin@campus.edu", "role": "Admin", "password": "Temp1234!"},
    )
    assert bad_role.status_code == 400

    # Duplicate email -> 409
    dup = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"name": "Dup", "email": "new@campus.edu", "role": "Analyst", "password": "Temp1234!"},
    )
    assert dup.status_code == 409


def test_reenroll_keeps_old_secret_until_confirmed(app_ctx, monkeypatch):
    _, client = app_ctx
    clock = [1_700_000_000.0]
    monkeypatch.setattr(time, "time", lambda: clock[0])

    sess, old_secret = _complete_login(client, "admin@campus.edu", "admin2026", for_time=clock[0])
    headers = {"Authorization": f"Bearer {sess['token']}"}

    reenroll = client.post("/api/v1/auth/otp/reenroll", headers=headers)
    assert reenroll.status_code == 200
    new_secret = reenroll.get_json()["otpSecret"]
    assert new_secret != old_secret

    # Before confirm, old secret is still active
    clock[0] += 30.0
    login_before = client.post("/api/v1/auth/login", json={"email": "admin@campus.edu", "password": "admin2026"})
    old_ok = client.post(
        "/api/v1/auth/otp/verify",
        json={"otpSessionToken": login_before.get_json()["otpSessionToken"], "otp": pyotp.TOTP(old_secret).at(clock[0])},
    )
    assert old_ok.status_code == 200

    # Confirm reenroll with new secret
    confirm = client.post(
        "/api/v1/auth/otp/reenroll/confirm",
        headers=headers,
        json={"otp": pyotp.TOTP(new_secret).at(clock[0])},
    )
    assert confirm.status_code == 200

    # Now new secret works and old secret does not
    clock[0] += 30.0
    login_after = client.post("/api/v1/auth/login", json={"email": "admin@campus.edu", "password": "admin2026"})
    tok = login_after.get_json()["otpSessionToken"]
    assert client.post("/api/v1/auth/otp/verify", json={"otpSessionToken": tok, "otp": pyotp.TOTP(old_secret).at(clock[0])}).status_code == 401
    assert client.post("/api/v1/auth/otp/verify", json={"otpSessionToken": tok, "otp": pyotp.TOTP(new_secret).at(clock[0])}).status_code == 200


def test_migration_preserves_existing_users(tmp_path, monkeypatch):
    old_db = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(old_db))
    conn.executescript(
        """
        CREATE TABLE users (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            username TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'Analyst',
            job_title TEXT DEFAULT 'SOC Security Analyst',
            shift TEXT DEFAULT 'Day Shift',
            station TEXT DEFAULT 'SOC-1',
            gateway TEXT DEFAULT 'eth0',
            status TEXT NOT NULL DEFAULT 'Active',
            mfa_enabled INTEGER NOT NULL DEFAULT 1,
            can_download_reports INTEGER NOT NULL DEFAULT 0,
            last_login TEXT
        );
        CREATE TABLE sessions (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            device TEXT NOT NULL,
            ip TEXT NOT NULL,
            started TEXT NOT NULL,
            last_active TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1
        );
        """
    )
    conn.execute(
        "INSERT INTO users (id, name, username, email, password_hash, role) VALUES (?, ?, ?, ?, ?, ?)",
        ("usr-legacy", "Legacy User", "legacy", "legacy@campus.edu", generate_password_hash("Legacy123"), "Analyst"),
    )
    conn.commit()
    conn.close()

    monkeypatch.setattr(config, "DB_PATH", old_db)
    monkeypatch.setattr(config, "SECRET_KEY", "pytest-secret-key-for-auth-hardening-tests")
    db.init_db(old_db)

    migrated = db.get_connection(old_db)
    try:
        user_cols = {r["name"] for r in migrated.execute("PRAGMA table_info(users)").fetchall()}
        assert {"mfa_secret", "mfa_confirmed", "failed_login_count", "locked_until", "last_totp_counter"} <= user_cols
        sess_cols = {r["name"] for r in migrated.execute("PRAGMA table_info(sessions)").fetchall()}
        assert {"created_at", "last_active_at"} <= sess_cols
        row = db.get_user_by_email(migrated, "legacy@campus.edu")
        assert row is not None
        assert row["name"] == "Legacy User"
    finally:
        migrated.close()
