"""Metrics shared by all models."""
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score)


def evaluate(model, X, y, class_names, name, results_dir):
    proba = model.predict_proba(X)
    pred = proba.argmax(axis=1)
    labels = np.arange(len(class_names))

    metrics = {
        "model": name,
        "accuracy": accuracy_score(y, pred),
        "precision_macro": precision_score(y, pred, average="macro", zero_division=0),
        "recall_macro": recall_score(y, pred, average="macro", zero_division=0),
        "f1_macro": f1_score(y, pred, average="macro", zero_division=0),
        "f1_weighted": f1_score(y, pred, average="weighted", zero_division=0),
    }
    report = classification_report(y, pred, labels=labels, target_names=class_names,
                                   zero_division=0, output_dict=True)
    cm = confusion_matrix(y, pred, labels=labels)

    out = Path(results_dir) / name
    out.mkdir(parents=True, exist_ok=True)
    (out / "metrics.json").write_text(json.dumps({**metrics, "per_class": report}, indent=2))
    pd.DataFrame(cm, index=class_names, columns=class_names).to_csv(out / "confusion_matrix.csv")

    print(f"\n=== {name} (test set) ===")
    print(classification_report(y, pred, labels=labels, target_names=class_names, zero_division=0))
    return metrics
