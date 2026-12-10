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
        orig_shadow_mode = monitor_service.shadow_parallel_enabled
        orig_shadow_detectors = monitor_service._shadow_detectors
        orig_shadow_paths = monitor_service._shadow_detector_paths
        models_dir = tmp_path / "models"
        models_dir.mkdir()
        detector.MODELS_DIR = models_dir
        monitor_service.shadow_parallel_enabled = False
        monitor_service._detector = detector.Detector(models_dir=models_dir)

        app = create_app()
        yield app.test_client(), models_dir

        detector.MODELS_DIR = orig_models_dir
        monitor_service.shadow_parallel_enabled = orig_shadow_mode
        monitor_service._shadow_detectors = orig_shadow_detectors
        monitor_service._shadow_detector_paths = orig_shadow_paths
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


def test_missing_integrated_model_reports_artifact_reason(tmp_path):
    model = detector.Detector(
        models_dir=tmp_path / "models",
        artifacts_dir=tmp_path / "artifacts",
        active_model_id="lstm",
    )
    assert model.load_status() == "unavailable"
    assert "model.pt" in model.load_reason()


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


def test_shadow_predictions_do_not_change_rule_based_alerts(client_env, monkeypatch):
    class ShadowModel:
        def __init__(self, loaded, label="Normal"):
            self.loaded = loaded
            self.label = label

        def is_loaded(self):
            return self.loaded

        def load_status(self):
            return "available" if self.loaded else "unavailable"

        def load_reason(self):
            return None if self.loaded else "Checkpoint missing."

        def status(self):
            return "loaded" if self.loaded else "no_detector_loaded"

        def artifact_name(self):
            return "shadow-test" if self.loaded else None

        def predict(self, _features):
            probabilities = {name: 0.0025 for name in ("DoS", "Normal", "Probe", "R2L", "U2R")}
            probabilities[self.label] = 0.99
            return {
                "label": self.label,
                "confidence": 0.99,
                "probabilities": probabilities,
            }

    monitor_service.shadow_parallel_enabled = True
    monitor_service._shadow_detectors = {
        "random-forest": ShadowModel(True),
        "xgboost": ShadowModel(True),
        "lstm": ShadowModel(False),
        "transformer": ShadowModel(False),
    }
    monkeypatch.setattr(monitor_service, "_refresh_shadow_detectors", lambda force=False: None)
    monitor_service._recent_flows.clear()

    result = monitor_service.process_flow_batch(
        [{
            "src_ip": "192.168.13.99",
            "dst_ip": "192.168.13.113",
            "src_port": 40000,
            "dst_port": 80,
            "protocol": "TCP",
            "packets": 25,
            "bytes": 1500,
            "tcp_flags": {"SYN": 25, "ACK": 0},
        }],
        local_ip="192.168.13.113",
    )

    flow = monitor_service.get_flows(1)[0]
    assert flow["prediction"] == "DoS"
    assert flow["detection_method"] == "Rule-based"
    assert flow["detector_results"]["rule-engine"]["matched_rule"]["id"] == "dos_syn_failure_volume"
    assert flow["shadow_predictions"]["random-forest"]["label"] == "Normal"
    assert flow["shadow_predictions"]["xgboost"]["label"] == "Normal"
    assert flow["detector_results"]["random-forest"]["predicted_category"] == "Normal"
    assert flow["detector_results"]["random-forest"]["decision"] == "Uncertain / experimental"
    assert flow["detector_results"]["random-forest"]["category"] == "Normal"
    assert flow["detector_results"]["random-forest"]["score"] == {
        "name": "confidence",
        "value": 0.99,
    }
    assert flow["detector_results"]["random-forest"]["experimental"] is True
    assert flow["detector_results"]["lstm"]["status"] == "unavailable"
    assert flow["detector_results"]["transformer"]["status"] == "unavailable"
    assert flow["consolidated_result"]["decision"] == "Rule alert"
    assert flow["consolidated_result"]["unavailable_detector_count"] == 2
    assert len(result["alerts"]) == 1


def test_candidate_outputs_do_not_create_consolidated_ml_alerts(client_env, monkeypatch):
    class ShadowModel:
        def is_loaded(self):
            return True

        def load_status(self):
            return "available"

        def artifact_name(self):
            return "shadow-test"

        def load_reason(self):
            return None

        def predict(self, _features):
            return {
                "label": "DoS",
                "confidence": 0.99,
                "probabilities": {
                    "DoS": 0.99,
                    "Normal": 0.0025,
                    "Probe": 0.0025,
                    "R2L": 0.0025,
                    "U2R": 0.0025,
                },
            }

    client, _ = client_env
    monitor_service.shadow_parallel_enabled = True
    monitor_service._shadow_detectors = {
        "random-forest": ShadowModel(),
        "xgboost": ShadowModel(),
    }
    monkeypatch.setattr(monitor_service, "_refresh_shadow_detectors", lambda force=False: None)
    monkeypatch.setattr(
        monitor_service,
        "_evaluate_rule_based",
        lambda *_: {
            "label": "Normal",
            "confidence": 1.0,
            "matched_rule": None,
            "top_features": [],
        },
    )
    monitor_service._recent_flows.clear()

    result = monitor_service.process_flow_batch([{
        "src_ip": "192.168.13.99",
        "dst_ip": "192.168.13.113",
        "src_port": 40000,
        "dst_port": 80,
        "protocol": "TCP",
        "packets": 1,
        "bytes": 64,
    }], local_ip="192.168.13.113")

    flow = monitor_service.get_flows(1)[0]
    assert flow["detector_results"]["random-forest"]["predicted_category"] == "DoS"
    assert flow["consolidated_result"]["decision"] == "No alert — rules only"
    assert flow["consolidated_result"]["attacking_ml_count"] == 0
    assert flow["consolidated_result"]["passive_candidate_count"] == 2
    assert result["alerts"] == []


def test_consolidated_result_policy_and_detector_counts():
    rule_normal = {
        "status": "available",
        "label": "Normal",
        "category": None,
        "matched_rule": None,
    }
    ml_normal = {"status": "available", "label": "Normal", "category": None}
    ml_dos = {"status": "available", "label": "DoS", "category": "DoS"}
    ml_probe = {"status": "available", "label": "Probe", "category": "Probe"}
    missing = {"status": "unavailable"}
    failed = {"status": "failed"}

    two_attacks = monitor_service._consolidate_detector_results({
        "rule-engine": rule_normal,
        "random-forest": {**ml_dos, "experimental": True},
        "xgboost": {**ml_probe, "experimental": True},
        "lstm": missing,
        "transformer": failed,
    })
    assert two_attacks["decision"] == "No alert — rules only"
    assert two_attacks["policy"] == "rules_only"
    assert two_attacks["attacking_ml_count"] == 0
    assert two_attacks["passive_candidate_count"] == 2
    assert two_attacks["category"] is None
    assert two_attacks["unavailable_detector_count"] == 1
    assert two_attacks["failed_detector_count"] == 1
    assert two_attacks["disagreements"] == []

    one_attack = monitor_service._consolidate_detector_results({
        "rule-engine": rule_normal,
        "random-forest": {**ml_dos, "experimental": True},
        "xgboost": missing,
    })
    assert one_attack["decision"] == "No alert — rules only"
    assert one_attack["policy"] == "rules_only"

    all_normal = monitor_service._consolidate_detector_results({
        "rule-engine": rule_normal,
        "random-forest": {**ml_normal, "experimental": True},
    })
    assert all_normal["decision"] == "No alert — rules only"
    assert all_normal["policy"] == "rules_only"

    none_available = monitor_service._consolidate_detector_results({
        "rule-engine": failed,
        "random-forest": missing,
    })
    assert none_available["decision"] == "Detection unavailable"
    assert none_available["policy"] == "no_detector_available"

    rule_alert = monitor_service._consolidate_detector_results({
        "rule-engine": {
            "status": "available",
            "label": "DoS",
            "category": "DoS",
            "matched_rule": {"name": "DoS rule"},
        },
        "random-forest": ml_normal,
        "xgboost": ml_dos,
    })
    assert rule_alert["decision"] == "Rule alert"
    assert rule_alert["policy"] == "rule_match"
    assert rule_alert["reason"] == "Matched rule: DoS rule."


def test_failed_model_does_not_hide_results_from_other_detectors(client_env, monkeypatch):
    class ShadowModel:
        def __init__(self, loaded, label="Normal", error=None):
            self.loaded = loaded
            self.label = label
            self.error = error

        def is_loaded(self):
            return self.loaded

        def load_status(self):
            return "available" if self.loaded else "unavailable"

        def load_reason(self):
            return None if self.loaded else "Checkpoint missing."

        def status(self):
            return "loaded" if self.loaded else "no_detector_loaded"

        def artifact_name(self):
            return "shadow-test" if self.loaded else None

        def predict(self, _features):
            if self.error:
                raise RuntimeError(self.error)
            probabilities = {name: 0.05 for name in ("DoS", "Normal", "Probe", "R2L", "U2R")}
            probabilities[self.label] = 0.8
            return {
                "label": self.label,
                "confidence": 0.8,
                "probabilities": probabilities,
            }

    monitor_service.shadow_parallel_enabled = True
    monitor_service._shadow_detectors = {
        "random-forest": ShadowModel(True, "DoS"),
        "xgboost": ShadowModel(True, error="inference failed"),
        "lstm": ShadowModel(False),
        "transformer": ShadowModel(False),
    }
    monkeypatch.setattr(monitor_service, "_refresh_shadow_detectors", lambda force=False: None)
    monitor_service._recent_flows.clear()

    monitor_service.process_flow_batch(
        [{
            "src_ip": "192.168.13.99",
            "dst_ip": "192.168.13.113",
            "src_port": 40000,
            "dst_port": 443,
            "protocol": "TCP",
            "packets": 1,
            "bytes": 128,
            "tcp_flags": {"SYN": 1, "ACK": 1},
        }],
        local_ip="192.168.13.113",
    )

    flow = monitor_service.get_flows(1)[0]
    assert flow["detector_results"]["random-forest"]["status"] == "available"
    assert flow["detector_results"]["xgboost"]["status"] == "failed"
    assert "inference failed" in flow["detector_results"]["xgboost"]["reason"]
    assert flow["consolidated_result"]["decision"] == "No alert — rules only"
    assert flow["consolidated_result"]["failed_detector_count"] == 1
    assert flow["consolidated_result"]["unavailable_detector_count"] == 2
