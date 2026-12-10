"""Train a separate binary experiment from independently verified live-flow rows."""

import argparse
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.utils.class_weight import compute_sample_weight

if __package__:
    from . import config
    from .models import REGISTRY
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    import config
    from ml.models import REGISTRY

from features import NSL_KDD_FEATURE_NAMES


TARGET = "Label"
VERIFIED = "label_verified"
GROUP = "capture_group"
CATEGORICAL = {"protocol_type", "service", "flag"}
TRUE_VALUES = {"true", "1", "yes"}
FALSE_VALUES = {"false", "0", "no", ""}
OUTPUT_ROOT = Path(__file__).resolve().parent / "experiments" / "live_binary"


def load_verified_rows(csv_path: Path) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    required = set(NSL_KDD_FEATURE_NAMES) | {TARGET, VERIFIED, GROUP}
    missing = sorted(required - set(df.columns))
    extra = sorted(set(df.columns) - required)
    if missing or extra:
        raise ValueError(f"CSV schema mismatch; missing columns: {missing}; unexpected columns: {extra}")

    flags = df[VERIFIED].fillna("").astype(str).str.strip().str.lower()
    invalid_flags = sorted(set(flags) - TRUE_VALUES - FALSE_VALUES)
    if invalid_flags:
        raise ValueError(f"{VERIFIED} must be true/false (or yes/no, 1/0); invalid values: {invalid_flags}")
    df = df.loc[flags.isin(TRUE_VALUES)].copy()
    if df.empty:
        raise ValueError("No verified rows found. Set label_verified=true only after independent review.")

    labels = df[TARGET].astype(str).str.strip().str.lower()
    label_map = {"normal": "Normal", "suspicious": "Suspicious"}
    unknown_labels = sorted(set(labels) - set(label_map))
    if unknown_labels:
        raise ValueError(f"{TARGET} must be Normal or Suspicious; invalid labels: {unknown_labels}")
    df[TARGET] = labels.map(label_map)

    df[GROUP] = df[GROUP].fillna("").astype(str).str.strip()
    if (df[GROUP] == "").any():
        raise ValueError(f"Verified rows must have a non-empty {GROUP} value.")

    for column in NSL_KDD_FEATURE_NAMES:
        if column in CATEGORICAL:
            values = df[column].fillna("").astype(str).str.strip()
            df[column] = values.str.upper() if column == "flag" else values.str.lower()
        else:
            df[column] = pd.to_numeric(df[column], errors="coerce")

    features = df[NSL_KDD_FEATURE_NAMES]
    if features.isna().any().any():
        raise ValueError("Verified rows contain blank or non-numeric feature values.")
    numeric = features.select_dtypes(include=[np.number]).to_numpy(dtype=np.float64)
    if not np.isfinite(numeric).all():
        raise ValueError("Verified rows contain infinite feature values.")

    group_counts = df.groupby(TARGET)[GROUP].nunique()
    insufficient = {label: int(group_counts.get(label, 0)) for label in label_map.values() if group_counts.get(label, 0) < 3}
    if insufficient:
        raise ValueError(
            "Need at least three distinct capture groups containing each class to make "
            f"group-separated train/validation/test splits; insufficient: {insufficient}"
        )
    return df


def split_by_capture_group(df: pd.DataFrame, seed: int):
    y = df[TARGET].to_numpy()
    groups = df[GROUP].to_numpy()
    indices = np.arange(len(df))

    for attempt in range(100):
        first = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=seed + attempt)
        train_idx, hold_idx = next(first.split(indices, y, groups))
        second = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=seed + 1000 + attempt)
        val_rel, test_rel = next(second.split(hold_idx, y[hold_idx], groups[hold_idx]))
        val_idx, test_idx = hold_idx[val_rel], hold_idx[test_rel]
        if all(set(y[idx]) == {"Normal", "Suspicious"} for idx in (train_idx, val_idx, test_idx)):
            return train_idx, val_idx, test_idx

    raise ValueError(
        "Could not split capture groups so both classes appear in train, validation, and test. "
        "Collect more independently labeled capture groups for both classes."
    )


def _metrics(model, X, y, encoder):
    probs = model.predict_proba(X)
    pred = probs.argmax(axis=1)
    labels = np.arange(len(encoder.classes_))
    return {
        "accuracy": float(accuracy_score(y, pred)),
        "precision_macro": float(precision_score(y, pred, average="macro", zero_division=0)),
        "recall_macro": float(recall_score(y, pred, average="macro", zero_division=0)),
        "f1_macro": float(f1_score(y, pred, average="macro", zero_division=0)),
        "per_class": classification_report(
            y, pred, labels=labels, target_names=list(encoder.classes_),
            zero_division=0, output_dict=True,
        ),
    }, confusion_matrix(y, pred, labels=labels)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, help="CSV filled from the live-flow template")
    parser.add_argument("--output", type=Path, default=OUTPUT_ROOT, help="Separate experiment output directory")
    args = parser.parse_args()

    df = load_verified_rows(Path(args.data))
    train_idx, val_idx, test_idx = split_by_capture_group(df, config.SEED)
    train_df, val_df, test_df = (df.iloc[idx] for idx in (train_idx, val_idx, test_idx))

    encoder = LabelEncoder().fit(train_df[TARGET])
    y_train = encoder.transform(train_df[TARGET])
    y_val = encoder.transform(val_df[TARGET])
    y_test = encoder.transform(test_df[TARGET])

    X_train_df = pd.get_dummies(train_df[NSL_KDD_FEATURE_NAMES]).astype(np.float32)
    X_val_df = pd.get_dummies(val_df[NSL_KDD_FEATURE_NAMES]).reindex(
        columns=X_train_df.columns, fill_value=0
    ).astype(np.float32)
    X_test_df = pd.get_dummies(test_df[NSL_KDD_FEATURE_NAMES]).reindex(
        columns=X_train_df.columns, fill_value=0
    ).astype(np.float32)

    scaler = StandardScaler().fit(X_train_df.values)
    X_train = scaler.transform(X_train_df.values).astype(np.float32)
    X_val = scaler.transform(X_val_df.values).astype(np.float32)
    X_test = scaler.transform(X_test_df.values).astype(np.float32)

    candidates = {}
    validation = {}
    for name in ("random_forest", "xgboost"):
        if name == "random_forest":
            model = REGISTRY[name].train(SimpleNamespace(X_train=X_train, y_train=y_train))
        else:
            from xgboost import XGBClassifier

            model = XGBClassifier(random_state=config.SEED, **config.XGBOOST)
            weights = compute_sample_weight("balanced", y_train)
            model.fit(
                X_train, y_train, sample_weight=weights,
                eval_set=[(X_val, y_val)], verbose=False,
            )
        metrics, matrix = _metrics(model, X_val, y_val, encoder)
        candidates[name] = model
        validation[name] = metrics
        print(f"{name} validation macro-F1: {metrics['f1_macro']:.4f}")

        validation_dir = args.output / "results" / "validation"
        validation_dir.mkdir(parents=True, exist_ok=True)
        (validation_dir / f"{name}_metrics.json").write_text(
            json.dumps(metrics, indent=2), encoding="utf-8"
        )
        pd.DataFrame(
            matrix, index=encoder.classes_, columns=encoder.classes_
        ).to_csv(validation_dir / f"{name}_confusion_matrix.csv")

    selected_name = max(validation, key=lambda name: validation[name]["f1_macro"])
    selected_model = candidates[selected_name]
    test_metrics, test_matrix = _metrics(selected_model, X_test, y_test, encoder)

    model_dir = args.output / "artifacts" / selected_name
    REGISTRY[selected_name].save(selected_model, model_dir)
    joblib.dump(
        {
            "scaler": scaler,
            "label_encoder": encoder,
            "feature_names": list(X_train_df.columns),
            "input_features": list(NSL_KDD_FEATURE_NAMES),
            "metadata_columns": [TARGET, VERIFIED, GROUP],
        },
        args.output / "artifacts" / "preprocess.joblib",
    )

    results_dir = args.output / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    (results_dir / "held_out_test_metrics.json").write_text(
        json.dumps(test_metrics, indent=2), encoding="utf-8"
    )
    pd.DataFrame(
        test_matrix, index=encoder.classes_, columns=encoder.classes_
    ).to_csv(results_dir / "held_out_test_confusion_matrix.csv")
    report = {
        "experiment": "verified live-flow binary classification",
        "selected_model": selected_name,
        "selection_metric": "validation macro-F1",
        "verified_rows": int(len(df)),
        "train_rows": int(len(train_df)),
        "validation_rows": int(len(val_df)),
        "held_out_test_rows": int(len(test_df)),
        "distinct_capture_groups": int(df[GROUP].nunique()),
        "classes": list(encoder.classes_),
        "baseline_artifacts_modified": False,
        "label_source": "CSV labels marked verified; model predictions are never used as labels",
        "validation_metrics": validation,
        "held_out_test_metrics": test_metrics,
    }
    (results_dir / "experiment_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(f"Selected {selected_name} by validation macro-F1.")
    print(f"Held-out test macro-F1: {test_metrics['f1_macro']:.4f}")
    print(f"Experimental artifacts and report saved under {args.output}")


if __name__ == "__main__":
    main()
