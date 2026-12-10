"""Authentication, TOTP MFA, session, and password recovery routes."""

import base64
import hashlib
import hmac
import io
import logging
import secrets
import smtplib
import time
from email.message import EmailMessage
from typing import Optional

import pyotp
import qrcode
import qrcode.image.svg
from flask import Blueprint, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

import auth
import config
import db

logger = logging.getLogger("nids.auth")

auth_bp = Blueprint("auth", __name__, url_prefix="/api/v1/auth")


def _client_ip() -> str:
    return request.remote_addr or "127.0.0.1"


def validate_password_policy(password: str) -> Optional[str]:
    if len(password) < 12 or not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        return "Password must be at least 12 characters and include at least one letter and one number."
    return None


def _verify_totp_with_replay(
    secret: str, code: str, last_counter: Optional[int], now: float
) -> Optional[int]:
    if not secret or not code:
        return None
    totp = pyotp.TOTP(secret)
    base_counter = totp.timecode(now)
    window = max(0, int(config.TOTP_VALID_WINDOW))
    offsets = [0]
    for step in range(1, window + 1):
        offsets.extend([-step, step])
    for offset in offsets:
        candidate_counter = base_counter + offset
        expected = totp.generate_otp(candidate_counter)
        if hmac.compare_digest(str(expected), str(code)):
            if last_counter is not None and candidate_counter <= int(last_counter):
                return None
            return candidate_counter
    return None


def _make_qr_data_uri(otp_uri: str) -> str:
    buf = io.BytesIO()
    img = qrcode.make(otp_uri, image_factory=qrcode.image.svg.SvgPathImage)
    img.save(buf)
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"


def _send_reset_email(recipient: str, raw_token: str) -> None:
    reset_link = f"reset-password.html?token={raw_token}"
    if config.SMTP_HOST:
        msg = EmailMessage()
        msg["Subject"] = "NIDS Password Reset"
        msg["From"] = config.SMTP_FROM
        msg["To"] = recipient
        msg.set_content(
            f"A password reset was requested for your NIDS account.\n\n"
            f"Use this link to set a new password (expires in {config.RESET_TOKEN_SECONDS // 60} minutes):\n"
            f"{reset_link}\n"
        )
        with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=10) as smtp:
            smtp.starttls()
            if config.SMTP_USER:
                smtp.login(config.SMTP_USER, config.SMTP_PASSWORD)
            smtp.send_message(msg)
    elif config.NIDS_ENV == "development":
        logger.info("Development password reset link for %s: %s", recipient, reset_link)


def issue_password_reset(conn, user_row, actor: str, actor_role: str, client_ip: str) -> None:
    now = time.time()
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    db.create_password_reset_token(conn, token_hash, user_row["id"], now + config.RESET_TOKEN_SECONDS)
    db.add_audit_log(
        conn,
        actor,
        actor_role,
        "PASSWORD_RESET_REQUESTED",
        user_row["email"],
        "Password reset link issued",
        "Low",
        client_ip,
    )
    conn.commit()
    try:
        _send_reset_email(user_row["email"], raw_token)
    except Exception:
        logger.exception("Failed to dispatch password reset email for %s", user_row["email"])


def _check_ip_rate_limit(conn, ip: str, now: float, kind: str = "login") -> Optional[int]:
    count, oldest = db.count_recent_ip_attempts(
        conn, ip, config.IP_RATE_WINDOW_SECONDS, now, kind=kind
    )
    if count >= config.IP_RATE_LIMIT and oldest is not None:
        retry_after = max(1, int((oldest + config.IP_RATE_WINDOW_SECONDS) - now))
        return retry_after
    return None


@auth_bp.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    if not email or not password:
        return jsonify({"error": "Email and password are required."}), 400

    now = time.time()
    ip = _client_ip()
    conn = db.get_connection()
    try:
        retry_after = _check_ip_rate_limit(conn, ip, now, kind="login")
        if retry_after is not None:
            return jsonify(
                {
                    "error": "Too many login attempts from this IP. Please try again later.",
                    "retryAfter": retry_after,
                }
            ), 429

        attempt_id = db.record_ip_attempt(conn, ip, now, success=0, kind="login")
        row = db.get_user_by_email(conn, email)

        if row and row["locked_until"] is not None and float(row["locked_until"]) > now:
            conn.commit()
            locked_retry = max(1, int(float(row["locked_until"]) - now))
            return jsonify(
                {
                    "error": "Account is temporarily locked due to too many failed attempts.",
                    "retryAfter": locked_retry,
                }
            ), 429

        if not row or not check_password_hash(row["password_hash"], password):
            if row:
                locked = db.increment_failed_login(
                    conn, row, now, config.LOCKOUT_THRESHOLD, config.LOCKOUT_SECONDS
                )
                db.add_audit_log(
                    conn,
                    row["name"],
                    row["role"],
                    "LOCKOUT" if locked else "LOGIN_FAILED",
                    row["email"],
                    "Account locked after failed login attempts" if locked else "Invalid password",
                    "High" if locked else "Medium",
                    ip,
                )
            else:
                db.add_audit_log(
                    conn,
                    email,
                    "Unknown",
                    "LOGIN_FAILED",
                    email,
                    "Unknown email address",
                    "Medium",
                    ip,
                )
            conn.commit()
            return jsonify({"error": "Invalid credentials"}), 401

        if row["status"] != "Active":
            conn.commit()
            return jsonify({"error": "This account has been disabled. Contact an administrator."}), 403

        db.reset_login_failures(conn, row["id"])
        db.mark_ip_attempt_success(conn, attempt_id)

        response_body = {
            "email": row["email"],
        }

        if not row["mfa_confirmed"] or not row["mfa_secret"]:
            secret = row["mfa_secret_pending"] or pyotp.random_base32()
            otp_uri = pyotp.TOTP(secret).provisioning_uri(name=row["email"], issuer_name="NIDS")
            conn.execute(
                "UPDATE users SET mfa_secret_pending = ?, mfa_secret = NULL, mfa_confirmed = 0 WHERE id = ?",
                (secret, row["id"]),
            )
            response_body["setup"] = {
                "secret": secret,
                "otpUri": otp_uri,
                "qrDataUri": _make_qr_data_uri(otp_uri),
            }

        conn.commit()
        otp_session_token, _ = auth.sign_token(
            {"kind": "pending_otp", "sub": row["id"]}, ttl_seconds=config.OTP_SESSION_SECONDS
        )
        response_body["otpSessionToken"] = otp_session_token
        response_body["otpExpiresIn"] = config.OTP_SESSION_SECONDS
        return jsonify(response_body), 200
    finally:
        conn.close()


@auth_bp.post("/otp/verify")
def verify_otp():
    data = request.get_json(silent=True) or {}
    otp_session_token = str(data.get("otpSessionToken", "")).strip()
    otp = str(data.get("otp", "")).strip()

    if not otp_session_token or not otp:
        return jsonify({"error": "otpSessionToken and otp are required."}), 400

    pending = auth.verify_token(otp_session_token)
    if not pending or pending.get("kind") != "pending_otp":
        return jsonify({"error": "Session expired. Please sign in again."}), 401

    user_id = pending.get("sub")
    jti = pending.get("jti")
    now = time.time()
    ip = _client_ip()

    conn = db.get_connection()
    try:
        if jti and db.is_pending_jti_used(conn, jti):
            return jsonify({"error": "OTP session token has already been used. Please sign in again."}), 401

        row = db.get_user_by_id(conn, user_id)
        if not row or row["status"] != "Active":
            return jsonify({"error": "Account not found or disabled."}), 401

        if row["locked_until"] is not None and float(row["locked_until"]) > now:
            locked_retry = max(1, int(float(row["locked_until"]) - now))
            return jsonify(
                {
                    "error": "Account is temporarily locked due to too many failed attempts.",
                    "retryAfter": locked_retry,
                }
            ), 429

        secret = row["mfa_secret_pending"] or row["mfa_secret"]
        if not secret:
            return jsonify({"error": "Authenticator setup is missing. Please sign in again."}), 401
        matched_counter = _verify_totp_with_replay(secret, otp, row["last_totp_counter"], now)
        if matched_counter is None:
            locked = db.increment_failed_login(
                conn, row, now, config.LOCKOUT_THRESHOLD, config.LOCKOUT_SECONDS
            )
            db.add_audit_log(
                conn,
                row["name"],
                row["role"],
                "LOCKOUT" if locked else "OTP_FAILED",
                row["email"],
                "Account locked after failed OTP attempts" if locked else "Invalid or replayed TOTP code",
                "High" if locked else "Medium",
                ip,
            )
            conn.commit()
            return jsonify({"error": "Invalid or expired verification code."}), 401

        if jti:
            db.mark_pending_jti_used(conn, jti, float(pending["exp"]), now)

        was_unconfirmed = not bool(row["mfa_confirmed"])
        now_iso = db.utc_now_iso(now)
        conn.execute(
            """
            UPDATE users
            SET last_totp_counter = ?,
                failed_login_count = 0,
                locked_until = NULL,
                mfa_secret = ?,
                mfa_secret_pending = NULL,
                mfa_confirmed = 1,
                mfa_enabled = 1,
                last_login = ?
            WHERE id = ?
            """,
            (matched_counter, secret, now_iso, user_id),
        )
        if was_unconfirmed:
            db.add_audit_log(
                conn,
                row["name"],
                row["role"],
                "OTP_ENROLLED",
                row["email"],
                "Completed first-time TOTP authenticator enrolment",
                "Low",
                ip,
            )

        sid = "SES-" + secrets.token_hex(6).upper()
        device = request.headers.get("User-Agent", "Browser")[:60]
        db.create_session(conn, sid, user_id, device, ip, now)
        db.add_audit_log(
            conn,
            row["name"],
            row["role"],
            "LOGIN_SUCCESS",
            row["email"],
            "Signed in with TOTP MFA",
            "Low",
            ip,
        )
        conn.commit()

        updated = db.get_user_by_id(conn, user_id)
        user = db.row_to_user_dict(updated)
        token, expires_at = auth.sign_token(
            {"kind": "session", "sub": user["id"], "role": user["role"], "sid": sid}
        )
        return jsonify({"token": token, "expiresAt": expires_at, "user": user}), 200
    finally:
        conn.close()


@auth_bp.post("/forgot-password")
def forgot_password():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    if not email:
        return jsonify({"error": "Email is required."}), 400

    now = time.time()
    ip = _client_ip()
    conn = db.get_connection()
    try:
        retry_after = _check_ip_rate_limit(conn, ip, now, kind="forgot_password")
        if retry_after is not None:
            return jsonify(
                {
                    "error": "Too many password reset requests. Please try again later.",
                    "retryAfter": retry_after,
                }
            ), 429

        db.record_ip_attempt(conn, ip, now, success=1, kind="forgot_password")
        row = db.get_user_by_email(conn, email)
        if row and row["status"] == "Active":
            issue_password_reset(conn, row, row["name"], row["role"], ip)
        else:
            conn.commit()
    finally:
        conn.close()

    return jsonify({"message": "If that address is registered, a reset link has been sent."}), 200


@auth_bp.post("/validate-reset-token")
def validate_reset_token():
    data = request.get_json(silent=True) or {}
    raw_token = str(data.get("token", "")).strip()
    if not raw_token:
        return jsonify({"valid": False}), 200

    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    conn = db.get_connection()
    try:
        rec = db.get_password_reset_token(conn, token_hash)
        if not rec or rec["used_at"] is not None or time.time() >= float(rec["expires_at"]):
            return jsonify({"valid": False}), 200
        return jsonify({"valid": True, "email": rec["email"]}), 200
    finally:
        conn.close()


@auth_bp.post("/reset-password")
def reset_password():
    data = request.get_json(silent=True) or {}
    raw_token = str(data.get("token", "")).strip()
    new_pwd = str(data.get("password", ""))
    if not raw_token:
        return jsonify({"error": "Reset token is required."}), 400

    pwd_err = validate_password_policy(new_pwd)
    if pwd_err:
        return jsonify({"error": pwd_err}), 400

    now = time.time()
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    conn = db.get_connection()
    try:
        rec = db.get_password_reset_token(conn, token_hash)
        if not rec or rec["used_at"] is not None or now >= float(rec["expires_at"]):
            return jsonify({"error": "This reset link is invalid or has expired."}), 400

        db.mark_reset_token_used(conn, token_hash, now)
        conn.execute(
            """
            UPDATE users
            SET password_hash = ?,
                failed_login_count = 0,
                locked_until = NULL,
                must_change_password = 0
            WHERE id = ?
            """,
            (generate_password_hash(new_pwd), rec["user_id"]),
        )
        db.deactivate_user_sessions(conn, rec["user_id"])
        db.add_audit_log(
            conn,
            rec["name"],
            rec["role"],
            "PASSWORD_RESET",
            rec["email"],
            "Password reset using recovery token",
            "Medium",
            _client_ip(),
        )
        conn.commit()
        return jsonify({"success": True}), 200
    finally:
        conn.close()


@auth_bp.get("/me")
@auth.require_auth
def me():
    return jsonify(g.current_user), 200


@auth_bp.post("/logout")
@auth.require_auth
def logout():
    sid = g.current_user.get("_session_id")
    if sid:
        conn = db.get_connection()
        try:
            db.deactivate_session(conn, sid)
            db.add_audit_log(
                conn,
                g.current_user["name"],
                g.current_user["role"],
                "LOGOUT",
                g.current_user["email"],
                "Signed out",
                "Low",
                _client_ip(),
            )
            conn.commit()
        finally:
            conn.close()
    return jsonify({"message": "Signed out."}), 200


@auth_bp.post("/change-password")
@auth.require_auth
def change_password():
    data = request.get_json(silent=True) or {}
    curr = str(data.get("currentPassword", ""))
    new_pwd = str(data.get("newPassword", ""))
    if not curr or not new_pwd:
        return jsonify({"error": "currentPassword and newPassword are required."}), 400

    pwd_err = validate_password_policy(new_pwd)
    if pwd_err:
        return jsonify({"error": pwd_err}), 400

    cur_sid = g.current_user.get("_session_id")
    conn = db.get_connection()
    try:
        row = db.get_user_by_id(conn, g.current_user["id"])
        if not row or not check_password_hash(row["password_hash"], curr):
            return jsonify({"error": "Current password is incorrect."}), 400

        conn.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",
            (generate_password_hash(new_pwd), row["id"]),
        )
        db.deactivate_user_sessions(conn, row["id"], except_session_id=cur_sid)
        db.add_audit_log(
            conn,
            row["name"],
            row["role"],
            "PASSWORD_CHANGED",
            row["email"],
            "User changed own password",
            "Low",
            _client_ip(),
        )
        conn.commit()
        return jsonify({"success": True}), 200
    finally:
        conn.close()


@auth_bp.post("/otp/reenroll")
@auth.require_auth
def reenroll_otp():
    secret = pyotp.random_base32()
    otp_uri = pyotp.TOTP(secret).provisioning_uri(name=g.current_user["email"], issuer_name="NIDS")
    conn = db.get_connection()
    try:
        conn.execute(
            "UPDATE users SET mfa_secret_pending = ? WHERE id = ?",
            (secret, g.current_user["id"]),
        )
        conn.commit()
    finally:
        conn.close()
    return jsonify(
        {
            "otpSecret": secret,
            "otpUri": otp_uri,
            "qrDataUri": _make_qr_data_uri(otp_uri),
        }
    ), 200


@auth_bp.post("/otp/reenroll/confirm")
@auth.require_auth
def confirm_reenroll_otp():
    data = request.get_json(silent=True) or {}
    otp = str(data.get("otp", "")).strip()
    if not otp:
        return jsonify({"error": "otp is required."}), 400

    now = time.time()
    conn = db.get_connection()
    try:
        row = db.get_user_by_id(conn, g.current_user["id"])
        pending_secret = row["mfa_secret_pending"] if row else None
        if not pending_secret:
            return jsonify({"error": "No pending MFA re-enrolment found."}), 400

        matched_counter = _verify_totp_with_replay(pending_secret, otp, None, now)
        if matched_counter is None:
            return jsonify({"error": "Invalid verification code."}), 401

        conn.execute(
            """
            UPDATE users
            SET mfa_secret = ?,
                mfa_secret_pending = NULL,
                mfa_confirmed = 1,
                mfa_enabled = 1,
                last_totp_counter = ?
            WHERE id = ?
            """,
            (pending_secret, matched_counter, g.current_user["id"]),
        )
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "OTP_REENROLLED",
            g.current_user["email"],
            "Confirmed new TOTP authenticator secret",
            "Low",
            _client_ip(),
        )
        conn.commit()
        return jsonify({"success": True}), 200
    finally:
        conn.close()


def _format_active_sessions(rows, cur_sid: Optional[str], now: float):
    result = []
    for r in rows:
        created_at = r["created_at"]
        last_active_at = r["last_active_at"]
        if created_at is not None and (now - float(created_at)) > config.SESSION_MAX_SECONDS:
            continue
        if last_active_at is None or (now - float(last_active_at)) > config.SESSION_IDLE_SECONDS:
            continue
        result.append(
            {
                "id": r["id"],
                "device": r["device"],
                "ip": r["ip"],
                "started": r["started"],
                "lastActive": db.utc_now_iso(float(last_active_at)),
                "current": r["id"] == cur_sid,
            }
        )
    return result


@auth_bp.get("/sessions")
@auth.require_auth
def list_sessions():
    cur_sid = g.current_user.get("_session_id")
    now = time.time()
    conn = db.get_connection()
    try:
        rows = db.list_active_sessions(conn, g.current_user["id"])
        return jsonify(_format_active_sessions(rows, cur_sid, now)), 200
    finally:
        conn.close()


@auth_bp.post("/sessions/revoke-others")
@auth.require_auth
def revoke_other_sessions():
    cur_sid = g.current_user.get("_session_id")
    now = time.time()
    conn = db.get_connection()
    try:
        db.deactivate_user_sessions(conn, g.current_user["id"], except_session_id=cur_sid)
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "SESSION_REVOKED",
            "self",
            "Signed out all other active sessions",
            "Low",
            _client_ip(),
        )
        conn.commit()
        rows = db.list_active_sessions(conn, g.current_user["id"])
        return jsonify(_format_active_sessions(rows, cur_sid, now)), 200
    finally:
        conn.close()


@auth_bp.post("/logout-all")
@auth.require_auth
def logout_all():
    conn = db.get_connection()
    try:
        db.deactivate_user_sessions(conn, g.current_user["id"])
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "SESSION_REVOKED",
            "self",
            "Signed out all active sessions",
            "Low",
            _client_ip(),
        )
        conn.commit()
    finally:
        conn.close()
    return jsonify({"message": "All sessions signed out."}), 200


@auth_bp.get("/tokens")
@auth.require_auth
def list_tokens():
    return jsonify([]), 200
