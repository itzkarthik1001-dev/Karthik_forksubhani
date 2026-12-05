"""NIDS Priority & Decision Layer (backend/priority.py).

OD-6 NOTE: Severity weights and threshold defaults below are PROPOSALS
and must be reviewed/approved by the project team before final evaluation.
"""

from typing import Any, Dict, Iterable, List, Tuple

# OD-6: PROPOSED severity weights (require team approval)
SEVERITY_WEIGHTS: Dict[str, float] = {
    "Normal": 0.0,
    "Probe": 0.4,
    "DoS": 0.7,
    "R2L": 0.8,
    "U2R": 1.0,
}

# OD-6: PROPOSED level thresholds (require team approval)
DEFAULT_MEDIUM_THRESHOLD: float = 0.30
DEFAULT_HIGH_THRESHOLD: float = 0.60

ALLOWED_STATUSES = ("Unreviewed", "Confirmed", "False Positive")


def validate_thresholds(medium_threshold: float, high_threshold: float) -> Tuple[float, float]:
    """Enforce 0 < medium < high <= 1."""
    try:
        med = float(medium_threshold)
        high = float(high_threshold)
    except (TypeError, ValueError) as exc:
        raise ValueError("Thresholds must be numeric.") from exc
    if not (0.0 < med < high <= 1.0):
        raise ValueError("Thresholds must satisfy 0 < medium_threshold < high_threshold <= 1.")
    return round(med, 4), round(high, 4)


def get_severity_weight(attack_type: str) -> float:
    """Return configured severity weight for a known NSL-KDD class."""
    if not isinstance(attack_type, str):
        raise ValueError("attack_type must be a string.")
    key = attack_type.strip()
    for known, weight in SEVERITY_WEIGHTS.items():
        if known.lower() == key.lower():
            return weight
    raise ValueError(f"Unsupported attack_type '{attack_type}'. Expected one of {list(SEVERITY_WEIGHTS.keys())}.")


def canonical_attack_type(attack_type: str) -> str:
    key = str(attack_type or "").strip()
    for known in SEVERITY_WEIGHTS:
        if known.lower() == key.lower():
            return known
    raise ValueError(f"Unsupported attack_type '{attack_type}'.")


def compute_priority_score(attack_type: str, confidence: float) -> float:
    """Compute priority_score = severity_weight * confidence (0..1, 4 decimals)."""
    try:
        conf = float(confidence)
    except (TypeError, ValueError) as exc:
        raise ValueError("confidence must be numeric.") from exc
    if conf < 0.0 or conf > 1.0:
        raise ValueError("confidence must be between 0.0 and 1.0.")
    weight = get_severity_weight(attack_type)
    return round(weight * conf, 4)


def classify_level(
    priority_score: float,
    medium_threshold: float = DEFAULT_MEDIUM_THRESHOLD,
    high_threshold: float = DEFAULT_HIGH_THRESHOLD,
) -> str:
    """Classify score into High / Medium / Low using inclusive boundary edges."""
    med, high = validate_thresholds(medium_threshold, high_threshold)
    if priority_score >= high:
        return "High"
    if priority_score >= med:
        return "Medium"
    return "Low"


def evaluate_prediction(
    prediction: Dict[str, Any],
    medium_threshold: float = DEFAULT_MEDIUM_THRESHOLD,
    high_threshold: float = DEFAULT_HIGH_THRESHOLD,
) -> Dict[str, Any]:
    """Evaluate a single detector prediction into ALLOW (Normal) or ALERT (Attack)."""
    raw_label = prediction.get("attack_type") or prediction.get("label") or ""
    attack_type = canonical_attack_type(raw_label)
    confidence = round(float(prediction.get("confidence", 0.0)), 4)
    weight = get_severity_weight(attack_type)
    score = compute_priority_score(attack_type, confidence)

    if attack_type == "Normal":
        return {
            "decision": "ALLOW",
            "attack_type": "Normal",
            "confidence": confidence,
            "severity_weight": weight,
            "priority_score": 0.0,
            "priority": "Low",
            "needs_review": False,
        }

    level = classify_level(score, medium_threshold, high_threshold)
    return {
        "decision": "ALERT",
        "attack_type": attack_type,
        "confidence": confidence,
        "severity_weight": weight,
        "priority_score": score,
        "priority": level,
        "needs_review": True,
    }


def rank_alerts(alerts: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Rank alerts by priority_score DESC, confidence DESC, row_number ASC."""
    return sorted(
        alerts,
        key=lambda a: (
            -float(a.get("priority_score", 0.0)),
            -float(a.get("confidence", 0.0)),
            int(a.get("row_number", 0)),
        ),
    )


def create_alerts(
    predictions: Iterable[Dict[str, Any]],
    medium_threshold: float = DEFAULT_MEDIUM_THRESHOLD,
    high_threshold: float = DEFAULT_HIGH_THRESHOLD,
    upload_id: str = "",
) -> Dict[str, Any]:
    """Convert detector predictions into ranked ALERT records; Normal flows are ALLOWed and excluded."""
    validate_thresholds(medium_threshold, high_threshold)
    alerts: List[Dict[str, Any]] = []
    allowed_count = 0

    for idx, pred in enumerate(predictions, start=1):
        row_num = int(pred.get("row_number", idx))
        decision = evaluate_prediction(pred, medium_threshold, high_threshold)
        if decision["decision"] == "ALLOW":
            allowed_count += 1
            continue

        alerts.append(
            {
                "upload_id": pred.get("upload_id", upload_id),
                "row_number": row_num,
                "attack_type": decision["attack_type"],
                "confidence": decision["confidence"],
                "severity_weight": decision["severity_weight"],
                "priority_score": decision["priority_score"],
                "priority": decision["priority"],
                "status": "Unreviewed",
                "needs_review": True,
                "top_features": pred.get("top_features", []),
                "source_ip": pred.get("source_ip", ""),
                "dest_ip": pred.get("dest_ip", ""),
                "src_port": int(pred.get("src_port", 0)),
                "dst_port": int(pred.get("dst_port", 0)),
                "protocol": str(pred.get("protocol", "TCP")).upper(),
                "flow_start": pred.get("flow_start", ""),
            }
        )

    return {
        "alerts": rank_alerts(alerts),
        "allowed_count": allowed_count,
    }
