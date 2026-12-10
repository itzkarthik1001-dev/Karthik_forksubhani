"""Authentication, signed session tokens, and RBAC guards for NIDS."""

import base64
import hashlib
import hmac
import json
import secrets
import time
from functools import wraps
from typing import Any, Dict, Optional, Tuple

from flask import g, jsonify, request

import config
import db


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(val: str) -> bytes:
    pad = "=" * (-len(val) % 4)
    return base64.urlsafe_b64decode(val + pad)


def _get_signing_key() -> bytes:
    config.validate_config()
    return config.SECRET_KEY.encode("utf-8")


def sign_token(payload: Dict[str, Any], ttl_seconds: Optional[int] = None) -> Tuple[str, int]:
    """Create a compact HMAC-SHA256 signed token."""
    ttl = ttl_seconds if ttl_seconds is not None else config.SESSION_MAX_SECONDS
    now = time.time()
    exp = int(now) + int(ttl)
    body = dict(payload)
    body["exp"] = exp
    body.setdefault("jti", secrets.token_hex(12))
    encoded = _b64url_encode(json.dumps(body, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(_get_signing_key(), encoded.encode("ascii"), hashlib.sha256).digest()
    return f"{encoded}.{_b64url_encode(sig)}", exp * 1000


def verify_token(token: str) -> Optional[Dict[str, Any]]:
    """Validate signature and expiry of a signed token using constant-time comparison."""
    if not token or "." not in token:
        return None
    try:
        encoded, sig_b64 = token.split(".", 1)
        expected = hmac.new(
            _get_signing_key(),
            encoded.encode("ascii"),
            hashlib.sha256,
        ).digest()
        actual = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected, actual):
            return None
        payload = json.loads(_b64url_decode(encoded).decode("utf-8"))
        if float(payload.get("exp", 0)) < time.time():
            return None
        return payload
    except Exception:
        return None


def extract_bearer_token() -> Optional[str]:
    """Extract Bearer token from Authorization header (or ?token= for SSE stream only)."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    # EventSource cannot easily set custom headers; allow ?token= only on SSE stream routes.
    if request.path.endswith("/monitor/stream") and request.args.get("token"):
        return request.args.get("token", "").strip()
    return None


def get_authenticated_user_with_reason() -> Tuple[Optional[Dict[str, Any]], str]:
    """Validate session token, idle timeout, max lifetime, and active user status."""
    token = extract_bearer_token()
    if not token:
        return None, "Authentication required."
    payload = verify_token(token)
    if not payload or payload.get("kind") != "session":
        return None, "Authentication required or session expired."

    user_id = payload.get("sub")
    sid = payload.get("sid")
    if not user_id or not sid:
        return None, "Authentication required or session expired."

    now = time.time()
    conn = db.get_connection()
    try:
        sess = db.get_session(conn, sid, user_id)
        if not sess or not sess["active"]:
            return None, "Authentication required or session expired."

        created_at = sess["created_at"]
        last_active_at = sess["last_active_at"]

        if created_at is not None and (now - float(created_at)) > config.SESSION_MAX_SECONDS:
            db.deactivate_session(conn, sid)
            user_row = db.get_user_by_id(conn, user_id)
            actor = user_row["name"] if user_row else user_id
            role = user_row["role"] if user_row else "Unknown"
            target = user_row["email"] if user_row else user_id
            db.add_audit_log(
                conn,
                actor,
                role,
                "SESSION_EXPIRED",
                target,
                "Session exceeded maximum lifetime",
                "Low",
                request.remote_addr or "127.0.0.1",
            )
            conn.commit()
            return None, "Session expired. Please sign in again."

        if last_active_at is None or (now - float(last_active_at)) > config.SESSION_IDLE_SECONDS:
            db.deactivate_session(conn, sid)
            user_row = db.get_user_by_id(conn, user_id)
            actor = user_row["name"] if user_row else user_id
            role = user_row["role"] if user_row else "Unknown"
            target = user_row["email"] if user_row else user_id
            db.add_audit_log(
                conn,
                actor,
                role,
                "SESSION_EXPIRED",
                target,
                "Session expired due to inactivity",
                "Low",
                request.remote_addr or "127.0.0.1",
            )
            conn.commit()
            return None, "Session expired due to inactivity. Please sign in again."

        row = db.get_user_by_id(conn, user_id)
        if not row or row["status"] != "Active":
            return None, "Account not found or disabled."

        db.touch_session(conn, sid, now)
        conn.commit()

        user = db.row_to_user_dict(row)
        user["_session_id"] = sid
        return user, ""
    finally:
        conn.close()


def get_authenticated_user() -> Optional[Dict[str, Any]]:
    user, _ = get_authenticated_user_with_reason()
    return user


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user, err = get_authenticated_user_with_reason()
        if not user:
            return jsonify({"error": err}), 401
        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper


def require_admin(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user, err = get_authenticated_user_with_reason()
        if not user:
            return jsonify({"error": err}), 401
        if user.get("role") != "Admin":
            return jsonify({"error": "Not authorised: Admin role required."}), 403
        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper
