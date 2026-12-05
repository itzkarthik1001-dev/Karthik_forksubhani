"""Live monitoring, interface selection, settings, and SSE stream routes."""

import json
import queue
from flask import Blueprint, Response, jsonify, request, stream_with_context

import auth
import db
import priority
from monitor_service import monitor_service

monitor_bp = Blueprint("monitor", __name__, url_prefix="/api/v1")


@monitor_bp.get("/interfaces")
@monitor_bp.get("/monitor/interfaces")
@auth.require_auth
def get_interfaces():
    return jsonify(monitor_service.list_interfaces())


@monitor_bp.post("/monitor/interface")
@auth.require_admin
def select_interface():
    data = request.get_json(silent=True) or {}
    iface_name = str(data.get("interface", "")).strip()
    ok_flag, payload = monitor_service.set_interface(iface_name)
    if not ok_flag:
        return jsonify({"error": str(payload)}), 400
    return jsonify(payload)


@monitor_bp.post("/monitor/start")
@auth.require_admin
def start_monitoring():
    data = request.get_json(silent=True) or {}
    ok_flag, payload = monitor_service.start(interface=data.get("interface"))
    if not ok_flag:
        return jsonify({"error": str(payload)}), 400
    return jsonify(payload)


@monitor_bp.post("/monitor/stop")
@auth.require_admin
def stop_monitoring():
    _, payload = monitor_service.stop()
    return jsonify(payload)


@monitor_bp.get("/monitor/status")
@auth.require_auth
def get_status():
    return jsonify(monitor_service.get_status())


@monitor_bp.get("/monitor/coverage")
@auth.require_auth
def get_coverage():
    return jsonify(monitor_service.get_coverage())


@monitor_bp.get("/monitor/flows")
@auth.require_auth
def get_flows():
    try:
        lim = int(request.args.get("limit", 100))
    except ValueError:
        lim = 100
    return jsonify(monitor_service.get_flows(lim))


@monitor_bp.get("/monitor/stream")
@auth.require_auth
def monitor_stream():
    q = monitor_service.subscribe()

    def generate():
        try:
            yield f"event: status\ndata: {json.dumps(monitor_service.get_status())}\n\n"
            init_flows = monitor_service.get_flows(50)
            if init_flows:
                yield f"event: flows\ndata: {json.dumps(init_flows)}\n\n"
            while True:
                try:
                    event_name, payload = q.get(timeout=5.0)
                    yield f"event: {event_name}\ndata: {json.dumps(payload)}\n\n"
                except queue.Empty:
                    hb = {"timestamp": db.utc_now_iso(), "state": monitor_service.get_status()["state"]}
                    yield f"event: heartbeat\ndata: {json.dumps(hb)}\n\n"
        finally:
            monitor_service.unsubscribe(q)

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )


@monitor_bp.get("/monitor/settings")
@auth.require_admin
def get_monitor_settings():
    conn = db.get_connection()
    try:
        med, high = db.get_thresholds(conn)
        iface = db.get_setting(conn, "monitor_interface", "")
    finally:
        conn.close()
    status = monitor_service.get_status()
    return jsonify(
        {
            "interface": iface or status["interface"],
            "interface_ip": status["interface_ip"],
            "medium_threshold": med,
            "high_threshold": high,
            "detector_status": status["detector_status"],
            "scope": status["scope"],
        }
    )


@monitor_bp.put("/monitor/settings")
@auth.require_admin
def save_monitor_settings():
    patch = request.get_json(silent=True) or {}
    conn = db.get_connection()
    try:
        cur_med, cur_high = db.get_thresholds(conn)
        new_med = patch.get("medium_threshold", cur_med)
        new_high = patch.get("high_threshold", cur_high)
        try:
            med, high = priority.validate_thresholds(new_med, new_high)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        if "interface" in patch and patch["interface"]:
            ok_flag, res = monitor_service.set_interface(str(patch["interface"]).strip())
            if not ok_flag:
                return jsonify({"error": str(res)}), 400

        db.set_setting(conn, "medium_threshold", med)
        db.set_setting(conn, "high_threshold", high)
        conn.commit()
    finally:
        conn.close()

    return get_monitor_settings()
