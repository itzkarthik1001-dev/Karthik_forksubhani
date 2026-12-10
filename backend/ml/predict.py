"""Predict labels for new data using a trained model.

    python ml/predict.py --model xgboost --input new_data.csv --output predictions.csv
"""
import argparse
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

if __package__:
    from . import config
    from .data import transform_features, transform_new
    from .models import REGISTRY
else:
    sys.path.insert(0, str(Path(__file__).parent))
    import config
    from data import transform_features, transform_new
    from models import REGISTRY


def load_artifacts(model_name, artifacts_dir=config.ARTIFACTS_DIR):
    pre = joblib.load(Path(artifacts_dir) / "preprocess.joblib")
    model = REGISTRY[model_name].load(Path(artifacts_dir) / model_name)
    return model, pre


def predict_df(df, model, pre):
    """Return decoded predictions, top scores, and scores in saved class order."""
    X = transform_new(df, pre)
    proba = np.asarray(model.predict_proba(X), dtype=np.float64)
    label_encoder = pre["label_encoder"]
    class_order = [str(label) for label in label_encoder.classes_]
    if proba.ndim != 2 or proba.shape[1] != len(class_order):
        raise ValueError("Model probability columns do not match the saved label encoder.")
    if hasattr(model, "classes_"):
        try:
            model_class_indices = [int(value) for value in model.classes_]
        except (TypeError, ValueError) as exc:
            raise ValueError("Model classes are not encoded label indices.") from exc
        if model_class_indices != list(range(len(class_order))):
            raise ValueError("Model class indices do not match the saved label encoder order.")
    if not np.isfinite(proba).all() or (proba < 0.0).any() or (proba > 1.0).any():
        raise ValueError("Model returned invalid class scores.")
    if not np.allclose(proba.sum(axis=1), 1.0, rtol=1e-4, atol=1e-4):
        raise ValueError("Model class scores do not sum to one.")
    idx = proba.argmax(axis=1)
    predictions = label_encoder.inverse_transform(idx)
    scores = pd.DataFrame(
        {
            f"score_{class_name}": proba[:, class_index].round(6)
            for class_index, class_name in enumerate(class_order)
        },
        index=df.index,
    )
    return pd.concat(
        [
            pd.DataFrame(
                {
                    "prediction": predictions,
                    "decision": "Uncertain / experimental",
                    "threshold_validated": False,
                    "confidence": proba.max(axis=1).round(4),
                },
                index=df.index,
            ),
            scores,
        ],
        axis=1,
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--model", required=True, choices=REGISTRY.keys())
    p.add_argument("--input", required=True)
    p.add_argument("--output", default="predictions.csv")
    a = p.parse_args()
    m, pre = load_artifacts(a.model)
    out = predict_df(pd.read_csv(a.input), m, pre)
    out.to_csv(a.output, index=False)
    print(out.head())
    print(f"Saved {len(out)} predictions to {a.output}")
