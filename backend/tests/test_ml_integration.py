"""Integration tests for backend/ml/ (XGBoost, Random Forest, LSTM, Transformer) with Detector and Flask API."""

import io
import os
import sys
import tempfile
from pathlib import Path

import pandas as pd
import pyotp
import pytest
import numpy as np

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("NIDS_SECRET_KEY", "test-secret-key-for-ml-integration-32b")

import config  # noqa: E402
import db  # noqa: E402
import detector  # noqa: E402
from app import create_app  # noqa: E402
from features import NSL_KDD_FEATURE_NAMES  # noqa: E402
from ml import config as ml_config  # noqa: E402
from ml.data import prepare, save_preprocessing  # noqa: E402
from ml.evaluate import evaluate  # noqa: E402
from ml.models import REGISTRY  # noqa: E402
from ml import predict as ml_predict  # noqa: E402
from ml.train import save_model  # noqa: E402
from monitor_service import monitor_service  # noqa: E402


def _make_synthetic_nsl_kdd_csv(csv_path: Path) -> None:
    rows = []
    # 30 Normal, 30 DoS, 30 Probe rows so stratified train/val/test splits have every class
    for i in range(30):
        base = {name: 0 for name in NSL_KDD_FEATURE_NAMES}
        base.update({
            "duration": 1 + (i % 5),
            "protocol_type": "tcp",
            "service": "http",
            "flag": "SF",
            "src_bytes": 250 + i * 3,
            "dst_bytes": 1800 + i * 10,
            "logged_in": 1,
            "count": 2,
            "srv_count": 2,
            "same_srv_rate": 1.0,
            "Label": "Normal",
        })
        rows.append(base)

        dos = {name: 0 for name in NSL_KDD_FEATURE_NAMES}
        dos.update({
            "duration": 0,
            "protocol_type": "tcp",
            "service": "http",
            "flag": "S0",
            "src_bytes": 600 + i * 2,
            "dst_bytes": 0,
            "count": 120 + i,
            "srv_count": 120 + i,
            "serror_rate": 1.0,
            "srv_serror_rate": 1.0,
            "same_srv_rate": 1.0,
            "dst_host_serror_rate": 1.0,
            "Label": "DoS",
        })
        rows.append(dos)

        probe = {name: 0 for name in NSL_KDD_FEATURE_NAMES}
        probe.update({
            "duration": 0,
            "protocol_type": "tcp",
            "service": "private",
            "flag": "REJ",
            "src_bytes": 0,
            "dst_bytes": 0,
            "count": 40 + i,
            "srv_count": 2,
            "rerror_rate": 1.0,
            "diff_srv_rate": 0.9,
            "dst_host_diff_srv_rate": 0.85,
            "Label": "Probe",
        })
        rows.append(probe)

    pd.DataFrame(rows).to_csv(csv_path, index=False)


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


def test_predict_df_decodes_saved_class_order_and_returns_every_class_score(monkeypatch):
    class LabelEncoder:
        classes_ = np.asarray(["DoS", "Normal", "Probe", "R2L", "U2R"])

        def inverse_transform(self, indices):
            return self.classes_[indices]

    class Model:
        classes_ = np.arange(5)

        def predict_proba(self, _features):
            return np.asarray([[0.1, 0.2, 0.4, 0.2, 0.1]])

    monkeypatch.setattr(ml_predict, "transform_new", lambda df, _pre: np.zeros((len(df), 4)))
    frame = pd.DataFrame({"flow": ["example"]}, index=[7])
    result = ml_predict.predict_df(frame, Model(), {"label_encoder": LabelEncoder()})

    assert result.loc[7, "prediction"] == "Probe"
    assert result.loc[7, "decision"] == "Uncertain / experimental"
    assert not result.loc[7, "threshold_validated"]
    assert result.loc[7, "confidence"] == 0.4
    assert result.loc[7, "score_DoS"] == 0.1
    assert result.loc[7, "score_Normal"] == 0.2
    assert result.loc[7, "score_Probe"] == 0.4
    assert result.loc[7, "score_R2L"] == 0.2
    assert result.loc[7, "score_U2R"] == 0.1

    class MisorderedModel(Model):
        classes_ = np.asarray([1, 0, 2, 3, 4])

    with pytest.raises(ValueError, match="class indices"):
        ml_predict.predict_df(frame, MisorderedModel(), {"label_encoder": LabelEncoder()})


@pytest.fixture()
def ml_env(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        models_dir = tmp_path / "models"
        artifacts_dir = tmp_path / "artifacts"
        results_dir = tmp_path / "results"
        models_dir.mkdir()
        artifacts_dir.mkdir()
        results_dir.mkdir()

        monkeypatch.setattr(config, "DB_PATH", tmp_path / "test_ml.db")
        monkeypatch.setattr(config, "SECRET_KEY", "test-secret-key-for-ml-integration-32b")
        monkeypatch.setattr(detector, "MODELS_DIR", models_dir)
        monkeypatch.setattr(detector, "ARTIFACTS_DIR", artifacts_dir)
        monkeypatch.setattr(detector, "RESULTS_DIR", results_dir)
        monkeypatch.setattr(ml_config, "DEEP", {**ml_config.DEEP, "epochs": 2, "batch_size": 32})
        monkeypatch.setattr(ml_config, "RANDOM_FOREST", {**ml_config.RANDOM_FOREST, "n_estimators": 10})
        monkeypatch.setattr(ml_config, "XGBOOST", {**ml_config.XGBOOST, "n_estimators": 20, "early_stopping_rounds": 5})

        orig_det = monitor_service._detector
        monitor_service._detector = detector.Detector(models_dir=models_dir, artifacts_dir=artifacts_dir)

        app = create_app()
        yield app.test_client(), tmp_path, artifacts_dir, results_dir

        monitor_service._detector = orig_det


def test_untrained_models_status_and_activation_guard(ml_env):
    client, _, _, _ = ml_env
    tok = _login(client, "admin@campus.edu", "admin2026")
    headers = {"Authorization": f"Bearer {tok}"}

    res = client.get("/api/v1/models", headers=headers)
    assert res.status_code == 200
    body = res.get_json()
    assert body["activeModelId"] == "rule-based"
    assert len(body["models"]) == 4
    assert all(m["trained"] is False for m in body["models"])
    assert all(m["status"] == "Integrated (Not Trained)" for m in body["models"])

    # Cannot activate an untrained model
    act = client.post("/api/v1/models/active", headers=headers, json={"modelId": "xgboost"})
    assert act.status_code == 400
    assert "no trained checkpoint" in act.get_json()["error"].lower()


def test_train_all_four_models_and_run_end_to_end_inference(ml_env):
    client, tmp_path, artifacts_dir, results_dir = ml_env
    csv_path = tmp_path / "nsl_kdd_synth.csv"
    _make_synthetic_nsl_kdd_csv(csv_path)

    data = prepare(str(csv_path), target="Label", test_size=0.2, val_size=0.15, seed=42)
    save_preprocessing(data, str(artifacts_dir))

    for ml_key in ("random_forest", "xgboost", "lstm", "transformer"):
        model = REGISTRY[ml_key].train(data)
        save_model(ml_key, model, data, artifacts_dir / ml_key)
        evaluate(model, data.X_test, data.y_test, data.class_names, ml_key, str(results_dir))

    dos_features = {name: 0 for name in NSL_KDD_FEATURE_NAMES}
    dos_features.update({
        "protocol_type": "tcp",
        "service": "http",
        "flag": "S0",
        "src_bytes": 620,
        "count": 130,
        "srv_count": 130,
        "serror_rate": 1.0,
        "srv_serror_rate": 1.0,
        "same_srv_rate": 1.0,
        "dst_host_serror_rate": 1.0,
    })

    # Verify Detector loads and predicts with every integrated architecture
    for model_id in ("random-forest", "xgboost", "lstm", "transformer"):
        det = detector.Detector(
            models_dir=tmp_path / "models",
            artifacts_dir=artifacts_dir,
            active_model_id=model_id,
        )
        assert det.is_loaded(), f"{model_id} failed to load"
        assert det.status() == "loaded"
        pred = det.predict(dos_features)
        assert pred["label"] in ("Normal", "DoS", "Probe")
        assert 0.0 <= pred["confidence"] <= 1.0
        assert set(pred["probabilities"].keys()) == {"DoS", "Normal", "Probe"}
        if model_id in ("random-forest", "xgboost"):
            assert len(pred["top_features"]) > 0

    tok = _login(client, "admin@campus.edu", "admin2026")
    headers = {"Authorization": f"Bearer {tok}"}

    # Verify /models reports trained status + real metrics
    res = client.get("/api/v1/models", headers=headers)
    assert res.status_code == 200
    body = res.get_json()
    assert all(m["trained"] is True for m in body["models"])
    assert all(m["accuracy"] is not None for m in body["models"])

    # Activate xgboost and analyse a CSV through the Flask API
    act = client.post("/api/v1/models/active", headers=headers, json={"modelId": "xgboost"})
    assert act.status_code == 200
    assert act.get_json()["activeModelId"] == "xgboost"
    assert act.get_json()["detectorStatus"] == "loaded"

    csv_upload = (
        "protocol_type,service,flag,src_bytes,dst_bytes,logged_in,count,srv_count,serror_rate,srv_serror_rate,same_srv_rate,dst_host_serror_rate\n"
        "tcp,http,S0,620,0,0,130,130,1.0,1.0,1.0,1.0\n"
        "tcp,http,SF,260,1850,1,2,2,0.0,0.0,1.0,0.0\n"
    )
    up = client.post(
        "/api/v1/analyse",
        headers=headers,
        data={"file": (io.BytesIO(csv_upload.encode("utf-8")), "flows.csv")},
        content_type="multipart/form-data",
    )
    assert up.status_code == 200
    up_json = up.get_json()
    assert up_json["detector_status"] == "loaded"
    assert up_json["totalRows"] == 2
    assert up_json["alerts_created"] >= 1
