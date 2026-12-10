import sys
from pathlib import Path

import numpy as np
import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.live_candidate import LIVE_CANDIDATE_FEATURE_NAMES, transform_live_candidate
from ml import predict as ml_predict
from ml.train_live_candidate import ATTACK_CATEGORIES, prepare
from monitor_service import monitor_service


def test_live_candidate_has_only_reliable_features():
    assert LIVE_CANDIDATE_FEATURE_NAMES == ["protocol_type", "land"]


def test_live_candidate_transform_requires_exact_input_and_never_fills():
    import pandas as pd
    pre = {
        "protocol_encoder": type("Encoder", (), {
            "categories_": [np.asarray(["icmp", "tcp", "udp"])],
            "transform": lambda self, value: np.zeros((len(value), 3), dtype=np.float32)
        })(),
        "land_scaler": type("Scaler", (), {
            "transform": lambda self, value: np.asarray(value, dtype=np.float32)
        })(),
    }
    result = transform_live_candidate(pd.DataFrame({
        "protocol_type": ["tcp"],
        "land": [0],
    }), pre)
    assert result.shape == (1, 4)

    with pytest.raises(ValueError):
        transform_live_candidate(pd.DataFrame({"protocol_type": ["tcp"]}), pre)
    with pytest.raises(ValueError):
        transform_live_candidate(pd.DataFrame({"protocol_type": ["tcp"], "land": [None]}), pre)
    with pytest.raises(ValueError, match="Unsupported live-candidate protocol_type"):
        transform_live_candidate(pd.DataFrame({
            "protocol_type": ["gre"],
            "land": [0],
        }), pre)
    with pytest.raises(ValueError, match="protocol_type.*non-empty"):
        transform_live_candidate(pd.DataFrame({
            "protocol_type": [""],
            "land": [0],
        }), pre)


def test_attack_category_mapping_covers_training_attack_families():
    assert ATTACK_CATEGORIES["normal"] == "Normal"
    assert ATTACK_CATEGORIES["neptune"] == "DoS"
    assert ATTACK_CATEGORIES["satan"] == "Probe"
    assert ATTACK_CATEGORIES["guess_passwd"] == "R2L"
    assert ATTACK_CATEGORIES["rootkit"] == "U2R"


def test_candidate_prediction_preserves_class_order_scores_and_model_inputs(monkeypatch):
    class LabelEncoder:
        classes_ = np.asarray(["DoS", "Normal", "Probe", "R2L", "U2R"])

        def inverse_transform(self, indices):
            return self.classes_[indices]

    class ProtocolEncoder:
        categories_ = [np.asarray(["icmp", "tcp", "udp"])]

        def transform(self, values):
            return np.asarray([[0.0, 1.0, 0.0]], dtype=np.float32)

        def get_feature_names_out(self, _input_features=None):
            return np.asarray(["protocol_type_icmp", "protocol_type_tcp", "protocol_type_udp"])

    class LandScaler:
        def transform(self, values):
            return np.asarray(values, dtype=np.float32) + 0.25

    class Model:
        def predict_proba(self, values):
            assert values.shape == (1, 4)
            return np.asarray([[0.1, 0.2, 0.3, 0.25, 0.15]])

    pre = {
        "label_encoder": LabelEncoder(),
        "protocol_encoder": ProtocolEncoder(),
        "land_scaler": LandScaler(),
    }
    monkeypatch.setattr(monitor_service, "_shadow_detectors", {
        "random-forest": {
            "status": "available",
            "model": Model(),
            "pre": pre,
            "class_order": ["DoS", "Normal", "Probe", "R2L", "U2R"],
            "feature_names": ["protocol_type", "land"],
            "model_feature_names": [
                "protocol_type_icmp",
                "protocol_type_tcp",
                "protocol_type_udp",
                "land_scaled",
            ],
        },
    })

    result = monitor_service._predict_shadow_models(
        {"protocol_type": "tcp", "land": 0},
        "flow-test",
    )["random-forest"]

    assert result["predicted_category"] == "Probe"
    assert result["decision"] == "Uncertain / experimental"
    assert result["class_order"] == ["DoS", "Normal", "Probe", "R2L", "U2R"]
    assert result["class_scores"] == {
        "DoS": 0.1,
        "Normal": 0.2,
        "Probe": 0.3,
        "R2L": 0.25,
        "U2R": 0.15,
    }
    assert result["source_feature_values"] == {"protocol_type": "tcp", "land": 0}
    assert result["model_input_features"] == {
        "protocol_type_icmp": 0.0,
        "protocol_type_tcp": 1.0,
        "protocol_type_udp": 0.0,
        "land_scaled": 0.25,
    }
    assert result["threshold_validated"] is False


def test_candidate_prediction_rejects_missing_live_feature_without_defaults(monkeypatch):
    class LabelEncoder:
        classes_ = np.asarray(["DoS", "Normal", "Probe", "R2L", "U2R"])

    class ProtocolEncoder:
        categories_ = [np.asarray(["icmp", "tcp", "udp"])]

    class Model:
        def predict_proba(self, _features):
            raise AssertionError("Model must not run with a missing live feature.")

    pre = {
        "label_encoder": LabelEncoder(),
        "protocol_encoder": ProtocolEncoder(),
    }
    monkeypatch.setattr(monitor_service, "_shadow_detectors", {
        "random-forest": {
            "status": "available",
            "model": Model(),
            "pre": pre,
            "class_order": ["DoS", "Normal", "Probe", "R2L", "U2R"],
            "feature_names": ["protocol_type", "land"],
            "model_feature_names": [
                "protocol_type_icmp",
                "protocol_type_tcp",
                "protocol_type_udp",
                "land_scaled",
            ],
        },
    })

    result = monitor_service._predict_shadow_models(
        {"protocol_type": "tcp"},
        "flow-missing-land",
    )["random-forest"]

    assert result["status"] == "failed"
    assert result.get("decision") is None
    assert "missing candidate features: ['land']" in result["reason"]


def test_predict_df_emits_decoded_category_and_all_class_scores(monkeypatch):
    import pandas as pd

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
    assert [result.loc[7, f"score_{name}"] for name in LabelEncoder.classes_] == [
        0.1, 0.2, 0.4, 0.2, 0.1,
    ]


def test_non_normal_candidate_does_not_create_consolidated_alert():
    result = monitor_service._consolidate_detector_results({
        "rule-engine": {
            "status": "available",
            "label": "Normal",
            "decision": "Normal",
            "matched_rule": None,
            "experimental": False,
        },
        "random-forest": {
            "status": "available",
            "label": "DoS",
            "predicted_category": "DoS",
            "decision": "Uncertain / experimental",
            "class_scores": {
                "DoS": 0.8,
                "Normal": 0.1,
                "Probe": 0.05,
                "R2L": 0.03,
                "U2R": 0.02,
            },
            "threshold_validated": False,
            "experimental": True,
        },
    })

    assert result["decision"] == "No alert — rules only"
    assert result["policy"] == "rules_only"
    assert result["passive_candidate_count"] == 1
    assert result["available_ml_count"] == 0
    assert result["attacking_ml_count"] == 0
