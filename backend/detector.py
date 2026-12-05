"""Detector interface for NIDS (backend/detector.py).

Loads ONLY real trained model artifacts from backend/models/.
Never fabricates or simulates predictions when no model artifact is present.
"""

import pickle
from pathlib import Path
from typing import Any, Dict, List, Optional

import config

MODELS_DIR = config.BASE_DIR / "models"
SUPPORTED_EXTENSIONS = (".pkl", ".joblib", ".pt", ".onnx")


class DetectorNotLoadedError(RuntimeError):
    """Raised when predict() is called without a real loaded model artifact."""


class Detector:
    """Wrapper around a real trained NIDS model artifact stored in backend/models/."""

    def __init__(self, models_dir: Optional[Path] = None) -> None:
        self.models_dir = Path(models_dir or MODELS_DIR)
        self.models_dir.mkdir(parents=True, exist_ok=True)
        self._model: Any = None
        self._artifact_path: Optional[Path] = None
        self.reload()

    def _find_artifact(self) -> Optional[Path]:
        if not self.models_dir.exists():
            return None
        for p in sorted(self.models_dir.iterdir()):
            if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS:
                return p
        return None

    def reload(self) -> bool:
        self._model = None
        self._artifact_path = self._find_artifact()
        if not self._artifact_path:
            return False

        suffix = self._artifact_path.suffix.lower()
        if suffix == ".pkl":
            with self._artifact_path.open("rb") as fh:
                self._model = pickle.load(fh)
            return True
        if suffix == ".joblib":
            try:
                import joblib  # type: ignore
                self._model = joblib.load(self._artifact_path)
                return True
            except Exception:
                self._model = None
                return False
        # Other artifact formats (.pt, .onnx) can be wired when those models are added.
        self._model = None
        return False

    def is_loaded(self) -> bool:
        return self._model is not None

    def status(self) -> str:
        return "loaded" if self.is_loaded() else "no_detector_loaded"

    def artifact_name(self) -> Optional[str]:
        return self._artifact_path.name if (self._model is not None and self._artifact_path) else None

    def predict(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """Run real model inference on a 41-feature dict.

        Returns:
            { "label": str, "confidence": float, "probabilities": dict, "top_features": list }
        """
        if not self.is_loaded():
            raise DetectorNotLoadedError(
                "No trained model artifact found in backend/models/. Status: no_detector_loaded."
            )

        if hasattr(self._model, "predict_flow"):
            return self._model.predict_flow(features)

        # Standard scikit-learn estimator interface fallback
        vector = [[features.get(k, 0) for k in features]]
        label = str(self._model.predict(vector)[0])
        probs_dict: Dict[str, float] = {}
        confidence = 1.0
        if hasattr(self._model, "predict_proba") and hasattr(self._model, "classes_"):
            probs = self._model.predict_proba(vector)[0]
            probs_dict = {str(cls): round(float(p), 4) for cls, p in zip(self._model.classes_, probs)}
            confidence = round(float(max(probs)), 4)

        top_features: List[Dict[str, Any]] = []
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
