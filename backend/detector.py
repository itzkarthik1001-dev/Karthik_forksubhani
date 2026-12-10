"""Detector interface for NIDS (backend/detector.py).

Loads trained model artifacts from:
- backend/ml/artifacts/ (integrated XGBoost, Random Forest, LSTM, Transformer models)
- backend/models/ (standalone .pkl / .joblib detector artifacts)

Never fabricates or simulates predictions when no trained model artifact is present.
"""

import json
import pickle
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import config

MODELS_DIR = config.BASE_DIR / "models"
ARTIFACTS_DIR = config.BASE_DIR / "ml" / "artifacts"
RESULTS_DIR = config.BASE_DIR / "ml" / "results"
SUPPORTED_EXTENSIONS = (".pkl", ".joblib", ".pt", ".onnx")

MODEL_ID_TO_KEY: Dict[str, str] = {
    "random-forest": "random_forest",
    "xgboost": "xgboost",
    "lstm": "lstm",
    "transformer": "transformer",
}

MODEL_KEY_TO_ARTIFACT: Dict[str, str] = {
    "random_forest": "model.joblib",
    "xgboost": "model.joblib",
    "lstm": "model.pt",
    "transformer": "model.pt",
}


class DetectorNotLoadedError(RuntimeError):
    """Raised when predict() is called without a real loaded model artifact."""


def read_active_model_id() -> str:
    """Read active_model_id from SQLite if initialized; otherwise default to rule-based."""
    db_path = Path(config.DB_PATH)
    if not db_path.exists():
        return "rule-based"
    try:
        conn = sqlite3.connect(str(db_path), timeout=2.0)
        try:
            row = conn.execute(
                "SELECT value FROM settings WHERE key = 'active_model_id'"
            ).fetchone()
            return str(row[0]) if row and row[0] else "rule-based"
        finally:
            conn.close()
    except Exception:
        return "rule-based"


def get_integrated_model_status(
    artifacts_dir: Optional[Path] = None,
    results_dir: Optional[Path] = None,
) -> Dict[str, Dict[str, Any]]:
    """Inspect backend/ml/artifacts and backend/ml/results for the 4 integrated models."""
    art_root = Path(artifacts_dir or ARTIFACTS_DIR)
    res_root = Path(results_dir or RESULTS_DIR)
    preprocess_exists = (art_root / "preprocess.joblib").is_file()

    statuses: Dict[str, Dict[str, Any]] = {}
    for model_id, ml_key in MODEL_ID_TO_KEY.items():
        art_filename = MODEL_KEY_TO_ARTIFACT[ml_key]
        art_path = art_root / ml_key / art_filename
        metrics_path = res_root / ml_key / "metrics.json"

        trained = preprocess_exists and art_path.is_file()
        metrics: Dict[str, Any] = {}
        if metrics_path.is_file():
            try:
                metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
            except Exception:
                metrics = {}

        statuses[model_id] = {
            "mlKey": ml_key,
            "trained": trained,
            "artifactPath": str(art_path) if art_path.is_file() else None,
            "artifactSizeBytes": art_path.stat().st_size if art_path.is_file() else 0,
            "accuracy": metrics.get("accuracy"),
            "precision": metrics.get("precision_macro"),
            "recall": metrics.get("recall_macro"),
            "f1": metrics.get("f1_macro"),
            "f1Weighted": metrics.get("f1_weighted"),
        }
    return statuses


def _aggregate_feature_importances(
    encoded_names: List[str],
    importances: Any,
    input_features: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Map one-hot encoded feature importances back to the 41 base NSL-KDD features."""
    base_keys = sorted(input_features.keys(), key=len, reverse=True)
    agg: Dict[str, float] = {}
    for enc_name, imp in zip(encoded_names, importances):
        matched_key = None
        for bk in base_keys:
            if enc_name == bk or enc_name.startswith(bk + "_"):
                matched_key = bk
                break
        target_key = matched_key or enc_name
        agg[target_key] = agg.get(target_key, 0.0) + float(imp)

    ranked = sorted(agg.items(), key=lambda x: abs(x[1]), reverse=True)[:5]
    return [
        {
            "feature": k,
            "value": input_features.get(k),
            "contribution": round(float(val), 4),
        }
        for k, val in ranked
    ]


class Detector:
    """Wrapper around trained NIDS models in backend/ml/artifacts/ or backend/models/."""

    def __init__(
        self,
        models_dir: Optional[Path] = None,
        artifacts_dir: Optional[Path] = None,
        active_model_id: Optional[str] = None,
    ) -> None:
        self.models_dir = Path(models_dir or MODELS_DIR)
        self.models_dir.mkdir(parents=True, exist_ok=True)
        self.artifacts_dir = Path(artifacts_dir or ARTIFACTS_DIR)
        self._forced_model_id = active_model_id
        self._active_model_id = active_model_id or "rule-based"
        self._model: Any = None
        self._pre: Optional[Dict[str, Any]] = None
        self._artifact_path: Optional[Path] = None
        self._loaded_signature: Optional[Tuple[Any, ...]] = None
        self._load_status = "unavailable"
        self._load_reason: Optional[str] = None
        self.reload()

    def _find_artifact(self) -> Optional[Path]:
        if not self.models_dir.exists():
            return None
        for p in sorted(self.models_dir.iterdir()):
            if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS:
                return p
        return None

    def set_active_model(self, model_id: Optional[str]) -> bool:
        """Explicitly select an active model ID ('rule-based', 'random-forest', 'xgboost', 'lstm', 'transformer')."""
        self._forced_model_id = model_id
        return self.reload(force=True)

    def _load_integrated_model(self, model_id: str, force: bool = False) -> bool:
        ml_key = MODEL_ID_TO_KEY[model_id]
        pre_path = self.artifacts_dir / "preprocess.joblib"
        art_path = self.artifacts_dir / ml_key / MODEL_KEY_TO_ARTIFACT[ml_key]
        if not pre_path.is_file() or not art_path.is_file():
            self._clear_loaded()
            missing = []
            if not pre_path.is_file():
                missing.append(pre_path.name)
            if not art_path.is_file():
                missing.append(art_path.name)
            self._load_status = "unavailable"
            self._load_reason = f"Missing required artifact(s): {', '.join(missing)}."
            return False

        sig = (
            "ml",
            model_id,
            str(art_path),
            art_path.stat().st_mtime,
            pre_path.stat().st_mtime,
        )
        if not force and self._model is not None and self._loaded_signature == sig:
            self._load_status = "available"
            return True

        try:
            import joblib  # type: ignore
            from ml.models import REGISTRY  # type: ignore

            pre = joblib.load(pre_path)
            model = REGISTRY[ml_key].load(art_path.parent)
            self._pre = pre
            self._model = model
            self._artifact_path = art_path
            self._active_model_id = model_id
            self._loaded_signature = sig
            self._load_status = "available"
            self._load_reason = None
            return True
        except Exception as exc:
            self._clear_loaded()
            self._load_status = "failed"
            self._load_reason = f"{type(exc).__name__}: {exc}"[:240]
            return False

    def _clear_loaded(self) -> None:
        self._model = None
        self._pre = None
        self._artifact_path = None
        self._loaded_signature = None

    def reload(self, force: bool = False) -> bool:
        self._load_status = "unavailable"
        self._load_reason = None
        target_id = self._forced_model_id if self._forced_model_id is not None else read_active_model_id()
        self._active_model_id = target_id or "rule-based"

        if target_id in MODEL_ID_TO_KEY:
            return self._load_integrated_model(target_id, force=force)

        art_path = self._find_artifact()
        if not art_path:
            self._clear_loaded()
            self._load_reason = "No compatible model checkpoint was found."
            return False

        sig = ("standalone", str(art_path), art_path.stat().st_mtime)
        if not force and self._model is not None and self._loaded_signature == sig:
            self._load_status = "available"
            return True

        suffix = art_path.suffix.lower()
        if suffix == ".pkl":
            try:
                with art_path.open("rb") as fh:
                    self._model = pickle.load(fh)
                self._pre = None
                self._artifact_path = art_path
                self._loaded_signature = sig
                self._load_status = "available"
                return True
            except Exception as exc:
                self._clear_loaded()
                self._load_status = "failed"
                self._load_reason = f"{type(exc).__name__}: {exc}"[:240]
                return False
        if suffix == ".joblib":
            try:
                import joblib  # type: ignore

                self._model = joblib.load(art_path)
                self._pre = None
                self._artifact_path = art_path
                self._loaded_signature = sig
                self._load_status = "available"
                return True
            except Exception as exc:
                self._clear_loaded()
                self._load_status = "failed"
                self._load_reason = f"{type(exc).__name__}: {exc}"[:240]
                return False

        self._clear_loaded()
        self._load_reason = f"Unsupported model checkpoint format: {suffix or 'unknown'}."
        return False

    def is_loaded(self) -> bool:
        return self._model is not None

    def status(self) -> str:
        return "loaded" if self.is_loaded() else "no_detector_loaded"

    def load_status(self) -> str:
        return "available" if self.is_loaded() else self._load_status

    def load_reason(self) -> Optional[str]:
        return self._load_reason

    def active_model_id(self) -> str:
        return self._active_model_id

    def artifact_name(self) -> Optional[str]:
        if self._model is None or not self._artifact_path:
            return None
        if self._pre is not None:
            return f"{self._active_model_id}/{self._artifact_path.name}"
        return self._artifact_path.name

    def predict(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """Run real model inference on a 41-feature dict.

        Returns:
            { "label": str, "confidence": float, "probabilities": dict, "top_features": list }
        """
        if not self.is_loaded():
            raise DetectorNotLoadedError(
                "No trained model artifact found in backend/models/ or backend/ml/artifacts/. Status: no_detector_loaded."
            )

        if self._pre is not None:
            import pandas as pd  # type: ignore
            from ml.data import transform_features  # type: ignore

            df = pd.DataFrame([features])
            X = transform_features(df, self._pre)
            probs = self._model.predict_proba(X)[0]
            classes = [str(c) for c in self._pre["label_encoder"].classes_]
            best_idx = int(probs.argmax())
            label = classes[best_idx]
            confidence = round(float(probs[best_idx]), 4)
            probs_dict = {cls: round(float(p), 4) for cls, p in zip(classes, probs)}

            top_features: List[Dict[str, Any]] = []
            if hasattr(self._model, "feature_importances_"):
                top_features = _aggregate_feature_importances(
                    self._pre["feature_names"],
                    self._model.feature_importances_,
                    features,
                )

            return {
                "label": label,
                "confidence": confidence,
                "probabilities": probs_dict,
                "top_features": top_features,
            }

        if hasattr(self._model, "predict_flow"):
            return self._model.predict_flow(features)

        # Standard scikit-learn estimator interface fallback
        vector = [[features.get(k, 0) for k in features]]
        label = str(self._model.predict(vector)[0])
        probs_dict = {}
        confidence = 1.0
        if hasattr(self._model, "predict_proba") and hasattr(self._model, "classes_"):
            probs = self._model.predict_proba(vector)[0]
            probs_dict = {str(cls): round(float(p), 4) for cls, p in zip(self._model.classes_, probs)}
            confidence = round(float(max(probs)), 4)

        top_features = []
        if hasattr(self._model, "feature_importances_"):
            keys = list(features.keys())
            ranked = sorted(
                zip(keys, self._model.feature_importances_),
                key=lambda x: abs(float(x[1])),
                reverse=True,
            )[:5]
            top_features = [
                {"feature": k, "value": features.get(k), "contribution": round(float(imp), 4)}
                for k, imp in ranked
            ]

        return {
            "label": label,
            "confidence": confidence,
            "probabilities": probs_dict,
            "top_features": top_features,
        }
