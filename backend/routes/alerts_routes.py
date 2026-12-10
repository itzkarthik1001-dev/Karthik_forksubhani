"""Alerts listing (ranked, paginated), detail, and review routes (no Quarantine/Block)."""

from flask import Blueprint, jsonify, request

import auth
import db
from detector import Detector

alerts_bp = Blueprint("alerts", __name__, url_prefix="/api/v1/alerts")


@alerts_bp.get("")
@auth.require_auth
def list_alerts():
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    try:
        per_page = max(1, min(200, int(request.args.get("perPage", 20))))
    except ValueError:
        per_page = 20

    f_prio = (request.args.get("priority") or "").strip()
    f_type = (request.args.get("attack_type") or request.args.get("type") or "").strip()
    f_status = (request.args.get("status") or "").strip()
    f_search = (request.args.get("search") or "").strip().lower()

    where_clauses = ["1=1"]
    params = []

    if f_prio and f_prio.lower() != "all":
        where_clauses.append("lower(priority) = ?")
        params.append(f_prio.lower())
    if f_type and f_type.lower() != "all":
        where_clauses.append("lower(attack_type) = ?")
        params.append(f_type.lower())
    if f_status and f_status.lower() != "all":
        where_clauses.append("lower(status) = ?")
        params.append(f_status.lower())
    if f_search:
        where_clauses.append("(lower(source_ip) LIKE ? OR lower(dest_ip) LIKE ? OR lower(attack_type) LIKE ? OR CAST(id AS TEXT) LIKE ?)")
        like = f"%{f_search}%"
        params.extend([like, like, like, like])

    where_sql = " AND ".join(where_clauses)
    conn = db.get_connection()
    try:
        total = conn.execute(f"SELECT COUNT(*) FROM alerts WHERE {where_sql}", params).fetchone()[0]
        offset = (page - 1) * per_page
        rows = conn.execute(
            f"""
            SELECT * FROM alerts
            WHERE {where_sql}
            ORDER BY priority_score DESC, confidence DESC, row_number ASC, id ASC
            LIMIT ? OFFSET ?
            """,
            params + [per_page, offset],
        ).fetchall()
        alerts = [db.row_to_alert_dict(r) for r in rows]
    finally:
        conn.close()

    detector_status = Detector().status()
    return jsonify(
        {
            "alerts": alerts,
            "total": total,
            "page": page,
            "perPage": per_page,
            "detector_status": detector_status,
        }
    )


@alerts_bp.get("/<int:alert_id>")
@auth.require_auth
def get_alert(alert_id: int):
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return jsonify({"error": f"Alert {alert_id} not found."}), 404
        return jsonify(db.row_to_alert_dict(row))
    finally:
        conn.close()


@alerts_bp.post("/<int:alert_id>/review")
@auth.require_auth
def review_alert(alert_id: int):
    data = request.get_json(silent=True) or {}
    raw_action = str(data.get("action") or data.get("decision") or "").strip()
    note = str(data.get("note") or data.get("reason") or "").strip()

    action_map = {
        "Confirm": "Confirmed",
        "Confirmed": "Confirmed",
        "Confirmed Attack": "Confirmed",
        "FalsePositive": "False Positive",
        "False Positive": "False Positive",
        "False positive": "False Positive",
    }
    if raw_action not in action_map:
        return jsonify({"error": "Invalid review action. Allowed: 'Confirm' or 'FalsePositive'."}), 400

    new_status = action_map[raw_action]
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return jsonify({"error": f"Alert {alert_id} not found."}), 404
        conn.execute(
            "UPDATE alerts SET status = ?, needs_review = 0, analyst_note = ? WHERE id = ?",
            (new_status, note if note else row["analyst_note"], alert_id),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return jsonify(db.row_to_alert_dict(updated))
    finally:
        conn.close()
