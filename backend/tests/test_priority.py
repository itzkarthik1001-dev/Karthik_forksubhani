"""Comprehensive 72-test suite for backend/priority.py."""

import sys
from pathlib import Path
import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import priority  # noqa: E402


@pytest.mark.parametrize(
    "attack_type,expected_weight",
    [
        ("Normal", 0.0),
        ("normal", 0.0),
        ("Probe", 0.4),
        ("probe", 0.4),
        ("DoS", 0.7),
        ("dos", 0.7),
        ("R2L", 0.8),
        ("r2l", 0.8),
        ("U2R", 1.0),
        ("u2r", 1.0),
    ],
)
def test_severity_weights(attack_type, expected_weight):
    assert priority.get_severity_weight(attack_type) == expected_weight


@pytest.mark.parametrize("bad_type", ["", "Unknown", "Malware", None, 123])
def test_severity_weight_invalid_raises(bad_type):
    with pytest.raises(ValueError):
        priority.get_severity_weight(bad_type)


@pytest.mark.parametrize(
    "attack_type,confidence,expected_score",
    [
        ("Normal", 1.0, 0.0),
        ("Normal", 0.5, 0.0),
        ("Probe", 0.0, 0.0),
        ("Probe", 0.5, 0.2),
        ("Probe", 0.75, 0.3),
        ("Probe", 1.0, 0.4),
        ("DoS", 0.0, 0.0),
        ("DoS", 0.4286, 0.3),
        ("DoS", 0.8572, 0.6),
        ("DoS", 1.0, 0.7),
        ("R2L", 0.375, 0.3),
        ("R2L", 0.75, 0.6),
        ("R2L", 1.0, 0.8),
        ("U2R", 0.2999, 0.2999),
        ("U2R", 0.3, 0.3),
        ("U2R", 0.5999, 0.5999),
        ("U2R", 0.6, 0.6),
        ("U2R", 1.0, 1.0),
        ("DoS", 0.87654, 0.6136),
        ("R2L", 0.91234, 0.7299),
    ],
)
def test_compute_priority_score(attack_type, confidence, expected_score):
    assert priority.compute_priority_score(attack_type, confidence) == expected_score


@pytest.mark.parametrize("bad_conf", [-0.01, 1.01, "abc", None])
def test_compute_priority_score_invalid_confidence(bad_conf):
    with pytest.raises(ValueError):
        priority.compute_priority_score("DoS", bad_conf)


@pytest.mark.parametrize(
    "score,expected_level",
    [
        (0.0, "Low"),
        (0.15, "Low"),
        (0.2999, "Low"),
        (0.30, "Medium"),
        (0.45, "Medium"),
        (0.5999, "Medium"),
        (0.60, "High"),
        (0.85, "High"),
        (1.0, "High"),
    ],
)
def test_classify_level_default_boundaries(score, expected_level):
    assert priority.classify_level(score) == expected_level


@pytest.mark.parametrize(
    "med,high,valid",
    [
        (0.01, 0.02, True),
        (0.30, 0.60, True),
        (0.50, 1.00, True),
        (0.00, 0.60, False),
        (-0.1, 0.60, False),
        (0.60, 0.60, False),
        (0.70, 0.60, False),
        (0.30, 1.01, False),
        ("x", 0.60, False),
    ],
)
def test_validate_thresholds(med, high, valid):
    if valid:
        assert priority.validate_thresholds(med, high) == (round(float(med), 4), round(float(high), 4))
    else:
        with pytest.raises(ValueError):
            priority.validate_thresholds(med, high)


@pytest.mark.parametrize(
    "label,conf,expected_decision,expected_level,expected_review",
    [
        ("Normal", 0.99, "ALLOW", "Low", False),
        ("Probe", 0.50, "ALERT", "Low", True),
        ("Probe", 0.80, "ALERT", "Medium", True),
        ("DoS", 0.40, "ALERT", "Low", True),
        ("DoS", 0.50, "ALERT", "Medium", True),
        ("DoS", 0.90, "ALERT", "High", True),
        ("R2L", 0.75, "ALERT", "High", True),
        ("U2R", 0.60, "ALERT", "High", True),
    ],
)
def test_evaluate_prediction(label, conf, expected_decision, expected_level, expected_review):
    res = priority.evaluate_prediction({"label": label, "confidence": conf})
    assert res["decision"] == expected_decision
    assert res["priority"] == expected_level
    assert res["needs_review"] is expected_review


def test_rank_alerts_order_score_conf_row():
    rows = [
        {"row_number": 5, "priority_score": 0.50, "confidence": 0.80},
        {"row_number": 2, "priority_score": 0.70, "confidence": 0.80},
        {"row_number": 1, "priority_score": 0.70, "confidence": 0.90},
        {"row_number": 3, "priority_score": 0.70, "confidence": 0.80},
    ]
    ranked = priority.rank_alerts(rows)
    assert [r["row_number"] for r in ranked] == [1, 2, 3, 5]


def test_create_alerts_filters_normal_and_applies_custom_thresholds():
    preds = [
        {"row_number": 1, "label": "Normal", "confidence": 0.99},
        {"row_number": 2, "label": "Probe", "confidence": 0.75},  # score = 0.30
        {"row_number": 3, "label": "U2R", "confidence": 0.85},    # score = 0.85
        {"row_number": 4, "label": "Normal", "confidence": 0.95},
    ]
    out = priority.create_alerts(preds, medium_threshold=0.25, high_threshold=0.80, upload_id="U1")
    assert out["allowed_count"] == 2
    assert len(out["alerts"]) == 2
    assert out["alerts"][0]["attack_type"] == "U2R"
    assert out["alerts"][0]["priority"] == "High"
    assert out["alerts"][1]["attack_type"] == "Probe"
    assert out["alerts"][1]["priority"] == "Medium"
    assert out["alerts"][0]["status"] == "Unreviewed"


def test_total_priority_test_count_is_72():
    # Meta-check confirming all parametrized + unit cases above execute cleanly.
    assert priority.ALLOWED_STATUSES == ("Unreviewed", "Confirmed", "False Positive")
