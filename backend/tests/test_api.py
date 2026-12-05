"""Integration tests for health, live interfaces, pipeline, alerts, priority, and CSV analysis."""

import io
import os
import pickle
import sys
import tempfile
from pathlib import Path
import pyotp
import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("NIDS_SECRET_KEY", "test-secret-key-for-api-tests-32bytes")

import config  # noqa: E402
import db  # noqa: E402
import detector  # noqa: E402
from app import create_app  # noqa: E402
from monitor_service import monitor_service  # noqa: E402


class DummyArtifactModel:
    """Minimal picklable model used only inside unit tests to verify real artifact loading."""

    def predict_flow(self, features):
        if features.get("flag") == "S0" or features.get("serror_rate", 0) >= 0.8:
            return {
                "label": "DoS",
                "confidence": 0.92,
                "probabilities": {"DoS": 0.92, "Normal": 0.08},
                "top_features": [{"feature": "serror_rate", "value": features.get("serror_rate"), "contribution": 0.45}],
            }
        return {
            "label": "Normal",
            "confidence": 0.98,
            "probabilities": {"Normal": 0.98, "DoS": 0.02},
            "top_features": [],
        }


@pytest.fixture()
def client_env(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        monkeypatch.setattr(config, "DB_PATH", tmp_path / "test_nids.db")
        monkeypatch.setattr(config, "SECRET_KEY", "test-secret-key-for-api-tests-32bytes")
        orig_models_dir = detector.MODELS_DIR
        models_dir = tmp_path / "models"
        models_dir.mkdir()
        detector.MODELS_DIR = models_dir
        monitor_service._detector = detector.Detector(models_dir=models_dir)

        app = create_app()
        yield app.test_client(), models_dir

        detector.MODELS_DIR = orig_models_dir
        monitor_service._detector = detector.Detector(models_dir=orig_models_dir)


def _login(client, email, password):
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200
    tmp_tok = r.get_json()["otpSessionToken"]
    conn = db.get_connection()
    try:
        secret = db.get_user_by_email(conn, email)["mfa_secret"]
    finally:
        conn.close()
    o = client.post("/api/v1/auth/otp/verify", json={"otpSessionToken": tmp_tok, "otp": pyotp.TOTP(secret).now()})
    assert o.status_code == 200
    return o.get_json()["token"]


def test_health_and_interfaces(client_env):
    client, _ = client_env
    h = client.get("/api/v1/health")
    assert h.status_code == 200
    data = h.get_json()
    assert data["status"] == "ok"
    assert data["monitoring"] in ("stopped", "running", "no_detector_loaded")
    assert data["detector_status"] == "no_detector_loaded"

    tok = _login(client, "admin@campus.edu", "admin2026")
    headers = {"Authorization": f"Bearer {tok}"}

    ifaces = client.get("/api/v1/interfaces", headers=headers)
    assert ifaces.status_code == 200
    iface_list = ifaces.get_json()
    assert len(iface_list) >= 1
    first_name = iface_list[0]["name"]

    sel = client.post("/api/v1/monitor/interface", headers=headers, json={"interface": first_name})
    assert sel.status_code == 200
    assert sel.get_json()["name"] == first_name

    bad_sel = client.post("/api/v1/monitor/interface", headers=headers, json={"interface": "nonexistent-iface-99"})
    assert bad_sel.status_code == 400


def test_no_detector_loaded_creates_zero_alerts(client_env):
    client, _ = client_env
    tok = _login(client, "admin@campus.edu", "admin2026")
    headers = {"Authorization": f"Bearer {tok}"}

    res = monitor_service.process_flow_batch(
        [{"src_ip": "192.168.13.50", "dst_ip": "192.168.13.113", "src_port": 1234, "dst_port": 80, "protocol": "TCP", "packets": 5, "bytes": 300, "tcp_flags": {"SYN": 5, "ACK": 0}}],
        local_ip="192.168.13.113",
    )
    assert res["alerts"] == []

    al = client.get("/api/v1/alerts", headers=headers)
    assert al.status_code == 200
    body = al.get_json()
    assert body["detector_status"] == "no_detector_loaded"
    assert body["total"] == 0


def test_real_pipeline_with_loaded_model_and_review_and_csv(client_env):
    client, models_dir = client_env
    with (models_dir / "test_model.pkl").open("wb") as fh:
        pickle.dump(DummyArtifactModel(), fh)
    monitor_service._detector.reload()
    assert monitor_service._detector.is_loaded()

    tok = _login(client, "admin@campus.edu", "admin2026")
    headers = {"Authorization": f"Bearer {tok}"}

    # Pipeline batch: 1 Normal + 1 DoS (S0)
    res = monitor_service.process_flow_batch(
        [
            {"src_ip": "192.168.13.20", "dst_ip": "192.168.13.113", "src_port": 50001, "dst_port": 443, "protocol": "TCP", "packets": 4, "bytes": 1200, "tcp_flags": {"SYN": 1, "ACK": 3, "FIN": 1}},
            {"src_ip": "192.168.13.99", "dst_ip": "192.168.13.113", "src_port": 50002, "dst_port": 80, "protocol": "TCP", "packets": 10, "bytes": 600, "tcp_flags": {"SYN": 10, "ACK": 0}},
        ],
        local_ip="192.168.13.113",
    )
    assert res["allowed_count"] == 1
    assert len(res["alerts"]) == 1
    aid = res["alerts"][0]["id"]
    assert res["alerts"][0]["priority"] == "High"  # 0.7 * 0.92 = 0.644

    # Ranked alerts endpoint
    al = client.get("/api/v1/alerts?page=1&perPage=10", headers=headers)
    assert al.status_code == 200
    assert al.get_json()["total"] == 1

    # Detail + review
    det = client.get(f"/api/v1/alerts/{aid}", headers=headers)
    assert det.status_code == 200
    assert len(det.get_json()["top_features"]) == 1

    rev = client.post(f"/api/v1/alerts/{aid}/review", headers=headers, json={"action": "Confirm", "note": "Verified"})
    assert rev.status_code == 200
    assert rev.get_json()["status"] == "Confirmed"

    # Priority summary
    ps = client.get("/api/v1/priority/summary", headers=headers)
    assert ps.status_code == 200
    assert ps.get_json()["High"] == 1
    assert ps.get_json()["allowed"] == 1

    # Threshold validation
    bad_th = client.put("/api/v1/monitor/settings", headers=headers, json={"medium_threshold": 0.8, "high_threshold": 0.5})
    assert bad_th.status_code == 400

    # CSV upload
    csv_data = "protocol_type,service,flag,src_bytes\ntcp,http,S0,600\ntcp,http,SF,200\n"
    up = client.post(
        "/api/v1/analyse",
        headers=headers,
        data={"file": (io.BytesIO(csv_data.encode("utf-8")), "test.csv")},
        content_type="multipart/form-data",
    )
    assert up.status_code == 200
    assert up.get_json()["alerts_created"] == 1
    assert up.get_json()["allowed_count"] == 1
