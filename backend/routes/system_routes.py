"""Health, priority summary, CSV analysis pipeline, admin user management, and settings routes."""

import csv
import io
import json
import secrets
import time
import uuid
from flask import Blueprint, g, jsonify, request
from werkzeug.security import generate_password_hash

import auth
import config
import db
import detector
import priority
from detector import Detector
from features import NSL_KDD_FEATURE_NAMES
from monitor_service import monitor_service

system_bp = Blueprint("system", __name__, url_prefix="/api/v1")


@system_bp.get("/health")
def health():
    st = monitor_service.get_status()
    return jsonify(
        {
            "status": "ok",
            "time": db.utc_now_iso(),
            "interface": st["interface"],
            "interface_ip": st["interface_ip"],
            "monitoring": st["monitoring"],
            "detector_status": st["detector_status"],
        }
    )


@system_bp.get("/priority/summary")
@auth.require_auth
def priority_summary():
    st = monitor_service.get_status()
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT priority, attack_type, status FROM alerts").fetchall()
        allowed = int(db.get_setting(conn, "allowed_count", "0") or 0)
    finally:
        conn.close()

    counts = {"High": 0, "Medium": 0, "Low": 0}
    by_type = {"Probe": 0, "DoS": 0, "R2L": 0, "U2R": 0}
    unreviewed = 0
    for r in rows:
        if r["priority"] in counts:
            counts[r["priority"]] += 1
        if r["attack_type"] in by_type:
            by_type[r["attack_type"]] += 1
        if r["status"] == "Unreviewed":
            unreviewed += 1

    return jsonify(
        {
            "High": counts["High"],
            "Medium": counts["Medium"],
            "Low": counts["Low"],
            "total_alerts": len(rows),
            "unreviewed": unreviewed,
            "by_type": by_type,
            "allowed": allowed,
            "monitoring": st["monitoring"],
            "detector_status": st["detector_status"],
            "scope": st["scope"],
            "interface": st["interface"],
            "interface_ip": st["interface_ip"],
        }
    )


@system_bp.get("/stats/badges")
@auth.require_auth
def badge_counts():
    conn = db.get_connection()
    try:
        unreviewed = conn.execute("SELECT COUNT(*) FROM alerts WHERE status = 'Unreviewed'").fetchone()[0]
        return jsonify({"alertsCount": unreviewed, "notificationsCount": unreviewed})
    finally:
        conn.close()


def _cutoff_iso_for_range(range_label: str) -> str:
    seconds_map = {
        "15m": 15 * 60,
        "1h": 60 * 60,
        "24h": 24 * 60 * 60,
        "7d": 7 * 24 * 60 * 60,
    }
    secs = seconds_map.get(str(range_label or "24h").lower(), 24 * 60 * 60)
    return db.utc_now_iso(time.time() - secs)


@system_bp.get("/stats/summary")
@auth.require_auth
def stats_summary():
    range_label = request.args.get("range", "24h")
    cutoff = _cutoff_iso_for_range(range_label)
    st = monitor_service.get_status()
    conn = db.get_connection()
    try:
        rows = conn.execute(
            "SELECT priority, attack_type, status, confidence, created_at FROM alerts WHERE created_at >= ?",
            (cutoff,),
        ).fetchall()
        allowed = int(db.get_setting(conn, "allowed_count", "0") or 0)
        active_users = conn.execute("SELECT COUNT(*) FROM users WHERE status = 'Active'").fetchone()[0]
        recent_audit = [
            dict(r)
            for r in conn.execute("SELECT action, actor, timestamp FROM audit_logs ORDER BY timestamp DESC LIMIT 3").fetchall()
        ]
    finally:
        conn.close()

    by_class = {"Probe": 0, "DoS": 0, "R2L": 0, "U2R": 0}
    high_prio = 0
    unreviewed = 0
    conf_sum = 0.0
    for r in rows:
        if r["priority"] == "High":
            high_prio += 1
        if r["attack_type"] in by_class:
            by_class[r["attack_type"]] += 1
        if r["status"] == "Unreviewed":
            unreviewed += 1
        conf_sum += float(r["confidence"] or 0.0)

    total_alerts = len(rows)
    avg_conf = (conf_sum / total_alerts) if total_alerts else 0.0
    live_flows = int(st.get("flows", 0))
    total_flows = max(live_flows, total_alerts + allowed)
    return jsonify(
        {
            "range": range_label,
            "unreviewed": unreviewed,
            "highPriority": high_prio,
            "attacks": total_alerts,
            "total": total_alerts,
            "totalFlows": total_flows,
            "packets": int(st.get("packets", 0)),
            "avgConfidence": round(avg_conf, 4),
            "byClass": by_class,
            "activeUsers": active_users,
            "recentAudit": recent_audit,
            "monitoring": st["monitoring"],
            "detector_status": st["detector_status"],
        }
    )


@system_bp.get("/stats/timeseries")
@auth.require_auth
def stats_timeseries():
    range_label = request.args.get("range", "24h")
    cutoff = _cutoff_iso_for_range(range_label)
    conn = db.get_connection()
    try:
        rows = conn.execute(
            "SELECT attack_type, created_at FROM alerts WHERE created_at >= ? ORDER BY created_at ASC",
            (cutoff,),
        ).fetchall()
    finally:
        conn.close()

    buckets = {}
    for r in rows:
        ts = str(r["created_at"] or "")
        label = ts[:16].replace("T", " ") if range_label in ("15m", "1h") else ts[:13].replace("T", " ") + ":00"
        if label not in buckets:
            buckets[label] = {"time": label, "total": 0, "DoS": 0, "Probe": 0, "R2L": 0, "U2R": 0}
        buckets[label]["total"] += 1
        if r["attack_type"] in buckets[label]:
            buckets[label][r["attack_type"]] += 1

    return jsonify(list(buckets.values())), 200


@system_bp.get("/models")
@auth.require_auth
def get_models():
    models_dir = detector.MODELS_DIR
    artifacts = []
    if models_dir.exists():
        for f in sorted(models_dir.iterdir()):
            if f.is_file() and f.suffix.lower() in (".pkl", ".joblib", ".pt", ".onnx"):
                artifacts.append({"name": f.name, "sizeBytes": f.stat().st_size})

    planned_models = [
        {
            "id": "random-forest",
            "name": "Random Forest",
            "family": "Classical ML (Ensemble)",
            "status": "Planned (Not Trained)",
            "trained": False,
            "accuracy": None,
            "precision": None,
            "recall": None,
            "f1": None,
            "dataset": "NSL-KDD (Planned benchmark)",
            "description": "Tree-based supervised classifier planned for tabular 41-feature flow classification with TreeSHAP explanations.",
        },
        {
            "id": "xgboost",
            "name": "XGBoost",
            "family": "Gradient Boosted Trees",
            "status": "Planned (Not Trained)",
            "trained": False,
            "accuracy": None,
            "precision": None,
            "recall": None,
            "f1": None,
            "dataset": "NSL-KDD (Planned benchmark)",
            "description": "Gradient-boosted decision tree model planned for high-precision multi-class intrusion detection.",
        },
        {
            "id": "lstm",
            "name": "LSTM",
            "family": "Deep Learning (Sequence)",
            "status": "Planned (Not Trained)",
            "trained": False,
            "accuracy": None,
            "precision": None,
            "recall": None,
            "f1": None,
            "dataset": "NSL-KDD (Planned benchmark)",
            "description": "Recurrent sequence model planned for temporal flow pattern analysis with DeepLIFT attribution.",
        },
        {
            "id": "transformer",
            "name": "Transformer",
            "family": "Deep Learning (Attention)",
            "status": "Planned (Not Trained)",
            "trained": False,
            "accuracy": None,
            "precision": None,
            "recall": None,
            "f1": None,
            "dataset": "NSL-KDD (Planned benchmark)",
            "description": "Self-attention architecture planned for multi-class DoS, Probe, R2L, and U2R classification.",
        },
    ]

    conn = db.get_connection()
    try:
        active_id = db.get_setting(conn, "active_model_id", "rule-based")
    finally:
        conn.close()

    return jsonify(
        {
            "activeModelId": active_id,
            "trainedArtifacts": artifacts,
            "models": planned_models,
            "datasets": [
                {
                    "id": "nsl-kdd",
                    "name": "NSL-KDD",
                    "status": "Planned Benchmark",
                    "classes": ["Normal", "DoS", "Probe", "R2L", "U2R"],
                    "features": 41,
                }
            ],
        }
    ), 200


@system_bp.post("/models/active")
@auth.require_admin
def set_active_model():
    data = request.get_json(silent=True) or {}
    model_id = str(data.get("modelId", "")).strip()
    if not model_id:
        return jsonify({"error": "modelId is required."}), 400
    conn = db.get_connection()
    try:
        db.set_setting(conn, "active_model_id", model_id)
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "MODEL_SWITCH",
            model_id,
            f"Updated active model preference to {model_id}",
            "Low",
            request.remote_addr or "127.0.0.1",
        )
        conn.commit()
    finally:
        conn.close()
    return jsonify({"activeModelId": model_id}), 200


@system_bp.post("/contact")
def submit_contact():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    email = str(data.get("email", "")).strip()
    subject = str(data.get("subject", "")).strip()
    message = str(data.get("message", "")).strip()

    if not name or not email or not subject or not message:
        return jsonify({"error": "Name, email, subject, and message are required."}), 400
    if "@" not in email or "." not in email.split("@")[-1]:
        return jsonify({"error": "Please enter a valid email address."}), 400
    if len(message) < 10:
        return jsonify({"error": "Message must be at least 10 characters."}), 400

    now = time.time()
    ip = request.remote_addr or "127.0.0.1"
    conn = db.get_connection()
    try:
        count, oldest = db.count_recent_ip_attempts(conn, ip, config.IP_RATE_WINDOW_SECONDS, now, kind="contact")
        if count >= 10 and oldest is not None:
            retry_after = max(1, int((oldest + config.IP_RATE_WINDOW_SECONDS) - now))
            return jsonify({"error": "Too many enquiries submitted. Please try again later.", "retryAfter": retry_after}), 429

        db.record_ip_attempt(conn, ip, now, success=1, kind="contact")
        cid = f"CNT-{secrets.token_hex(4).upper()}"
        conn.execute(
            "INSERT INTO contact_submissions (id, name, email, subject, message, ip, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (cid, name[:120], email[:160], subject[:160], message[:2000], ip, db.utc_now_iso(now)),
        )
        db.add_audit_log(conn, name[:80], "Public", "CONTACT_SUBMIT", email[:120], f"Subject: {subject[:80]}", "Low", ip)
        conn.commit()
        return jsonify({"success": True, "id": cid, "message": "Your enquiry has been recorded."}), 201
    finally:
        conn.close()


@system_bp.post("/analyse")
@system_bp.post("/analyse/file")
@auth.require_auth
def analyse_csv():
    f = request.files.get("file")
    if not f:
        return jsonify({"error": "CSV file is required."}), 400

    det = Detector()
    if not det.is_loaded():
        return jsonify({"error": "No trained model artifact loaded in backend/models/ (no_detector_loaded)."}), 400

    text = f.read().decode("utf-8", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return jsonify({"error": "Row 1: CSV file has no header row."}), 400

    upload_id = "UPL-" + uuid.uuid4().hex[:8].upper()
    predictions = []
    for row_num, row in enumerate(reader, start=1):
        try:
            feats = {}
            for name in NSL_KDD_FEATURE_NAMES:
                raw_val = row.get(name)
                if name in ("protocol_type", "service", "flag"):
                    feats[name] = str(raw_val or ("tcp" if name == "protocol_type" else ("http" if name == "service" else "SF")))
                else:
                    if raw_val is None or raw_val == "":
                        feats[name] = 0
                    else:
                        feats[name] = float(raw_val)
            pred = det.predict(feats)
            predictions.append(
                {
                    "upload_id": upload_id,
                    "row_number": row_num,
                    "label": pred["label"],
                    "confidence": pred["confidence"],
                    "top_features": pred.get("top_features", []),
                    "source_ip": row.get("src_ip", ""),
                    "dest_ip": row.get("dst_ip", ""),
                    "src_port": int(float(row.get("src_port", 0) or 0)),
                    "dst_port": int(float(row.get("dst_port", 0) or 0)),
                    "protocol": str(feats["protocol_type"]).upper(),
                    "flow_start": db.utc_now_iso(),
                }
            )
        except Exception as exc:
            return jsonify({"error": f"Row {row_num}: {exc}"}), 400

    conn = db.get_connection()
    try:
        med, high = db.get_thresholds(conn)
        res = priority.create_alerts(predictions, med, high, upload_id=upload_id)
        if res["allowed_count"]:
            db.increment_allowed_count(conn, res["allowed_count"])
        ids = db.insert_alerts(conn, res["alerts"])
        conn.commit()
    finally:
        conn.close()

    return jsonify(
        {
            "upload_id": upload_id,
            "filename": f.filename,
            "totalRows": len(predictions),
            "allowed_count": res["allowed_count"],
            "alerts_created": len(ids),
            "detector_status": det.status(),
            "alerts": res["alerts"],
        }
    )


# ── Admin Users & Audit ──
@system_bp.get("/users")
@system_bp.get("/admin/users")
@auth.require_admin
def get_users():
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
        return jsonify([db.row_to_user_dict(r) for r in rows]), 200
    finally:
        conn.close()


@system_bp.post("/users")
@system_bp.post("/admin/users")
@auth.require_admin
def create_user():
    from routes.auth_routes import validate_password_policy

    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email", "")).strip().lower()
    name = str(payload.get("name", "")).strip()
    if not email or not name:
        return jsonify({"error": "Name and email are required."}), 400

    requested_role = payload.get("role")
    if requested_role is not None and str(requested_role).strip() != "Analyst":
        return jsonify({"error": "Only Analyst accounts can be created via the API."}), 400
    role = "Analyst"

    raw_password = payload.get("password")
    must_change = 0
    if raw_password is not None and str(raw_password) != "":
        password = str(raw_password)
        pwd_err = validate_password_policy(password)
        if pwd_err:
            return jsonify({"error": pwd_err}), 400
    else:
        password = secrets.token_urlsafe(12) + "A1"
        must_change = 1

    conn = db.get_connection()
    try:
        if db.get_user_by_email(conn, email):
            return jsonify({"error": "A user with this email already exists."}), 409
        uid = f"usr-{secrets.token_hex(4)}"
        conn.execute(
            """
            INSERT INTO users (
                id, name, username, email, password_hash, role, job_title, shift, station,
                gateway, status, mfa_enabled, mfa_confirmed, must_change_password, can_download_reports
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Campus Border Gateway', 'Active', 1, 0, ?, ?)
            """,
            (
                uid,
                name,
                email.split("@")[0],
                email,
                generate_password_hash(password),
                role,
                payload.get("jobTitle") or "SOC Security Analyst",
                payload.get("shift") or "Day Shift (08:00-16:00 UTC)",
                payload.get("station") or "SOC-WORKSTATION",
                must_change,
                1 if payload.get("canDownloadReports") else 0,
            ),
        )
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "USER_CREATED",
            email,
            f"Created Analyst account (must_change_password={bool(must_change)})",
            "Low",
            request.remote_addr or "127.0.0.1",
        )
        conn.commit()
        row = db.get_user_by_id(conn, uid)
        return jsonify(db.row_to_user_dict(row)), 201
    finally:
        conn.close()


@system_bp.put("/users/<user_id>")
@system_bp.patch("/admin/users/<user_id>")
@auth.require_admin
def update_user(user_id: str):
    patch = request.get_json(silent=True) or {}
    conn = db.get_connection()
    try:
        row = db.get_user_by_id(conn, user_id)
        if not row:
            return jsonify({"error": "User not found."}), 404

        role = patch.get("role", row["role"])
        status = patch.get("status", row["status"])
        can_dl = 1 if patch.get("canDownloadReports", bool(row["can_download_reports"])) else 0

        if user_id == g.current_user["id"] and status == "Inactive":
            return jsonify({"error": "You cannot disable your own account."}), 400

        conn.execute(
            "UPDATE users SET role = ?, status = ?, can_download_reports = ? WHERE id = ?",
            (role, status, can_dl, user_id),
        )
        if status == "Inactive" and row["status"] != "Inactive":
            db.deactivate_user_sessions(conn, user_id)
            db.add_audit_log(
                conn,
                g.current_user["name"],
                g.current_user["role"],
                "USER_DISABLED",
                row["email"],
                "Admin disabled user account and revoked active sessions",
                "High",
                request.remote_addr or "127.0.0.1",
            )
        else:
            db.add_audit_log(
                conn,
                g.current_user["name"],
                g.current_user["role"],
                "USER_UPDATE",
                row["email"],
                json.dumps(patch),
                "Low",
                request.remote_addr or "127.0.0.1",
            )
        conn.commit()
        return jsonify({"success": True}), 200
    finally:
        conn.close()


@system_bp.post("/users/<user_id>/reset-password")
@system_bp.post("/admin/users/<user_id>/reset-password")
@auth.require_admin
def reset_user_password(user_id: str):
    from routes.auth_routes import issue_password_reset

    conn = db.get_connection()
    try:
        row = db.get_user_by_id(conn, user_id)
        if not row:
            return jsonify({"error": "User not found."}), 404
        issue_password_reset(
            conn,
            row,
            g.current_user["name"],
            g.current_user["role"],
            request.remote_addr or "127.0.0.1",
        )
        return jsonify({"success": True}), 200
    finally:
        conn.close()


@system_bp.post("/users/<user_id>/reset-mfa")
@system_bp.post("/admin/users/<user_id>/reset-mfa")
@auth.require_admin
def reset_user_mfa(user_id: str):
    conn = db.get_connection()
    try:
        row = db.get_user_by_id(conn, user_id)
        if not row:
            return jsonify({"error": "User not found."}), 404
        conn.execute(
            """
            UPDATE users
            SET mfa_secret = NULL,
                mfa_secret_pending = NULL,
                mfa_confirmed = 0,
                last_totp_counter = NULL
            WHERE id = ?
            """,
            (user_id,),
        )
        db.deactivate_user_sessions(conn, user_id)
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "MFA_RESET",
            row["email"],
            "Admin reset authenticator MFA and revoked active sessions",
            "Medium",
            request.remote_addr or "127.0.0.1",
        )
        conn.commit()
        return jsonify({"success": True}), 200
    finally:
        conn.close()


@system_bp.get("/admin/audit")
@auth.require_admin
def get_audit_logs():
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 200").fetchall()
        return jsonify([dict(r) for r in rows])
    finally:
        conn.close()


# ── System Settings ──
@system_bp.get("/settings")
@auth.require_admin
def get_settings():
    conn = db.get_connection()
    try:
        med, high = db.get_thresholds(conn)
        iface = db.get_setting(conn, "monitor_interface", "")
    finally:
        conn.close()
    return jsonify({"medium_threshold": med, "high_threshold": high, "monitor_interface": iface})


@system_bp.put("/settings")
@auth.require_admin
def save_settings():
    patch = request.get_json(silent=True) or {}
    conn = db.get_connection()
    try:
        cur_med, cur_high = db.get_thresholds(conn)
        med, high = priority.validate_thresholds(
            patch.get("medium_threshold", cur_med),
            patch.get("high_threshold", cur_high),
        )
        db.set_setting(conn, "medium_threshold", med)
        db.set_setting(conn, "high_threshold", high)
        conn.commit()
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    finally:
        conn.close()
    return jsonify({"medium_threshold": med, "high_threshold": high})
