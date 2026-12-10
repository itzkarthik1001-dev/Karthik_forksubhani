"""Live-candidate feature contract and fitted preprocessing helpers."""

from pathlib import Path
from typing import Dict

import numpy as np
import pandas as pd


LIVE_CANDIDATE_FEATURE_NAMES = ["protocol_type", "land"]
LIVE_CANDIDATE_ROOT = Path(__file__).resolve().parent / "live_candidate"
LIVE_CANDIDATE_ARTIFACTS_DIR = LIVE_CANDIDATE_ROOT / "artifacts"
LIVE_CANDIDATE_RESULTS_DIR = LIVE_CANDIDATE_ROOT / "results"
LIVE_CANDIDATE_PREPROCESS_PATH = LIVE_CANDIDATE_ARTIFACTS_DIR / "preprocess.joblib"


def transform_live_candidate(df: pd.DataFrame, pre: Dict) -> np.ndarray:
    """Apply the candidate bundle's fitted transform to its required source fields."""
    missing = [name for name in LIVE_CANDIDATE_FEATURE_NAMES if name not in df.columns]
    if missing:
        raise ValueError(f"Live-candidate input missing required features: {missing}")

    selected = df[LIVE_CANDIDATE_FEATURE_NAMES].copy()
    protocol_type = selected["protocol_type"].fillna("").astype(str).str.strip().str.lower()
    if protocol_type.eq("").any():
        raise ValueError("Live-candidate feature 'protocol_type' must be non-empty.")
    try:
        known_protocols = {
            str(value).strip().lower()
            for value in pre["protocol_encoder"].categories_[0]
        }
    except (AttributeError, IndexError, KeyError, TypeError) as exc:
        raise ValueError("Saved protocol encoder does not expose its fitted categories.") from exc
    unknown_protocols = sorted(set(protocol_type) - known_protocols)
    if unknown_protocols:
        raise ValueError(f"Unsupported live-candidate protocol_type values: {unknown_protocols}")
    selected["protocol_type"] = protocol_type
    land = pd.to_numeric(selected["land"], errors="coerce")
    if land.isna().any() or not np.isfinite(land.to_numpy(dtype=np.float64)).all():
        raise ValueError("Live-candidate feature 'land' must contain finite numeric values.")
    if not land.isin([0, 1]).all():
        raise ValueError("Live-candidate feature 'land' must be 0 or 1.")
    selected["land"] = land.astype(np.float32)

    protocol = pre["protocol_encoder"].transform(selected[["protocol_type"]].to_numpy())
    land_scaled = pre["land_scaler"].transform(selected[["land"]].to_numpy(dtype=np.float32))
    return np.concatenate([protocol, land_scaled], axis=1).astype(np.float32)
