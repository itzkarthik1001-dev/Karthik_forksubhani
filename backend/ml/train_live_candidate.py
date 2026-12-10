"""Train the bounded live-candidate model set from KDDTrain+ only."""

import argparse
import copy
import json
import sys
from pathlib import Path
from dataclasses import dataclass

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.compose import ColumnTransformer
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, OneHotEncoder, StandardScaler
from sklearn.utils.class_weight import compute_sample_weight
from torch.utils.data import DataLoader, TensorDataset
from xgboost import XGBClassifier
from sklearn.ensemble import RandomForestClassifier

if __package__:
    from .live_candidate import (
        LIVE_CANDIDATE_ARTIFACTS_DIR,
        LIVE_CANDIDATE_FEATURE_NAMES,
        LIVE_CANDIDATE_RESULTS_DIR,
    )
    from .models.lstm_model import LSTMNet
    from .models.transformer_model import TabTransformer
    from .models.deep_common import TorchClassifier, device
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from ml.live_candidate import (
        LIVE_CANDIDATE_ARTIFACTS_DIR,
        LIVE_CANDIDATE_FEATURE_NAMES,
        LIVE_CANDIDATE_RESULTS_DIR,
    )
    from ml.models.lstm_model import LSTMNet
    from ml.models.transformer_model import TabTransformer
    from ml.models.deep_common import TorchClassifier, device


DATA_DIR = Path(__file__).resolve().parents[1] / "data"
TRAIN_DEFAULT = DATA_DIR / "KDDTrain+.txt"
TEST_DEFAULT = DATA_DIR / "KDDTest+.txt"

NSL_COLUMNS = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in","num_compromised",
    "root_shell","su_attempted","num_root","num_file_creations","num_shells",
    "num_access_files","num_outbound_cmds","is_host_login","is_guest_login","count",
    "srv_count","serror_rate","srv_serror_rate","rerror_rate","srv_rerror_rate",
    "same_srv_rate","diff_srv_rate","srv_diff_host_rate","dst_host_count",
    "dst_host_srv_count","dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate","dst_host_serror_rate",
    "dst_host_srv_serror_rate","dst_host_rerror_rate","dst_host_srv_rerror_rate",
]

ATTACK_CATEGORIES = {
    "normal": "Normal",
    "back": "DoS", "land": "DoS", "neptune": "DoS", "pod": "DoS", "smurf": "DoS",
    "teardrop": "DoS", "apache2": "DoS", "udpstorm": "DoS", "processtable": "DoS",
    "mailbomb": "DoS",
    "satan": "Probe", "ipsweep": "Probe", "nmap": "Probe", "portsweep": "Probe",
    "mscan": "Probe", "saint": "Probe",
    "guess_passwd": "R2L", "ftp_write": "R2L", "imap": "R2L", "phf": "R2L",
    "multihop": "R2L", "warezmaster": "R2L", "warezclient": "R2L", "spy": "R2L",
    "xlock": "R2L", "xsnoop": "R2L", "snmpguess": "R2L", "snmpgetattack": "R2L",
    "httptunnel": "R2L", "sendmail": "R2L", "named": "R2L", "worm": "R2L",
    "xlock": "R2L", "xsnoop": "R2L",
    "buffer_overflow": "U2R", "loadmodule": "U2R", "perl": "U2R", "rootkit": "U2R",
    "ps": "U2R", "xterm": "U2R", "sqlattack": "U2R",
}


@dataclass
class LiveData:
    X_train: np.ndarray
    X_val: np.ndarray
    X_test: np.ndarray
    y_train: np.ndarray
    y_val: np.ndarray
    y_test: np.ndarray
    class_names: list
    n_features: int

    @property
    def n_classes(self):
        return len(self.class_names)

    def class_weights(self):
        from sklearn.utils.class_weight import compute_class_weight
        classes = np.unique(self.y_train)
        weights = compute_class_weight("balanced", classes=classes, y=self.y_train)
        return np.asarray([weights[np.where(classes == i)[0][0]] if i in classes else 1.0
                           for i in range(len(self.class_names))], dtype=np.float32)


def read_nsl(path: Path) -> pd.DataFrame:
    df = pd.read_csv(path, header=None)
    df = df.iloc[:, :43].copy()
    df.columns = NSL_COLUMNS + ["Label", "difficulty"]
    return df


def map_category(raw_label):
    label = str(raw_label).strip().lower()
    category = ATTACK_CATEGORIES.get(label)
    if category is None:
        raise ValueError(f"Unknown NSL-KDD label encountered: {raw_label}")
    return category


def prepare(train_path: Path, test_path: Path, seed: int = 42):
    train_df = read_nsl(train_path)
    train_df["Category"] = train_df["Label"].map(map_category)

    X_train_full = train_df[LIVE_CANDIDATE_FEATURE_NAMES].copy()
    y_full = train_df["Category"].astype(str)

    X_train, X_val, y_train, y_val = train_test_split(
        X_train_full, y_full, test_size=0.20, random_state=seed,
        stratify=y_full,
    )

    protocol_encoder = OneHotEncoder(handle_unknown="ignore", sparse_output=False)
    land_scaler = StandardScaler()

    X_train_protocol = protocol_encoder.fit_transform(
        X_train[["protocol_type"]].astype(str).to_numpy()
    )
    X_val_protocol = protocol_encoder.transform(
        X_val[["protocol_type"]].astype(str).to_numpy()
    )

    land_train = pd.to_numeric(X_train["land"], errors="raise").to_numpy(dtype=np.float32).reshape(-1, 1)
    land_val = pd.to_numeric(X_val["land"], errors="raise").to_numpy(dtype=np.float32).reshape(-1, 1)
    land_scaler.fit(land_train)

    X_tr = np.concatenate([X_train_protocol, land_scaler.transform(land_train)], axis=1).astype(np.float32)
    X_va = np.concatenate([X_val_protocol, land_scaler.transform(land_val)], axis=1).astype(np.float32)

    label_encoder = LabelEncoder()
    y_tr = label_encoder.fit_transform(y_train)
    y_va = label_encoder.transform(y_val)

    # KDDTest+ is not read until training-split encoders/scalers and labels are fitted.
    test_df = read_nsl(test_path)
    test_df["Category"] = test_df["Label"].map(map_category)
    X_test_protocol = protocol_encoder.transform(
        test_df[["protocol_type"]].astype(str).to_numpy()
    )
    land_test = pd.to_numeric(test_df["land"], errors="raise").to_numpy(dtype=np.float32).reshape(-1, 1)
    X_te = np.concatenate([X_test_protocol, land_scaler.transform(land_test)], axis=1).astype(np.float32)
    y_te = label_encoder.transform(test_df["Category"])

    preprocess = {
        "pipeline": "live_candidate",
        "logical_bundle": "live_candidate",
        "feature_names": list(LIVE_CANDIDATE_FEATURE_NAMES),
        "class_order": [str(label) for label in label_encoder.classes_],
        "protocol_encoder": protocol_encoder,
        "land_scaler": land_scaler,
        "label_encoder": label_encoder,
        "training_only": str(train_path),
        "test_path_used_only_for_final_evaluation": str(test_path),
        "categorical_features": ["protocol_type"],
        "numeric_features": ["land"],
        "zero_filling": False,
        "unavailable_features_excluded": True,
    }

    d = LiveData(
        X_tr, X_va, X_te, y_tr, y_va, y_te,
        [str(c) for c in label_encoder.classes_],
        X_tr.shape[1],
    )
    return d, preprocess


def fit_deep(name, d, epochs=8):
    dev = device()
    torch.manual_seed(42)
    if name == "lstm":
        net = LSTMNet(len(d.class_names), hidden=32, layers=1, dropout=0.1, bidirectional=True)
    else:
        net = TabTransformer(d.n_features, d.n_classes, d_model=16, heads=2, layers=1, ff=32, dropout=0.1)
    net.to(dev)

    weights = torch.tensor(d.class_weights(), device=dev)
    loss_fn = nn.CrossEntropyLoss(weight=weights)
    optimizer = torch.optim.AdamW(net.parameters(), lr=1e-3, weight_decay=1e-4)
    train_loader = DataLoader(
        TensorDataset(torch.tensor(d.X_train), torch.tensor(d.y_train, dtype=torch.long)),
        batch_size=1024, shuffle=True,
    )
    val_loader = DataLoader(
        TensorDataset(torch.tensor(d.X_val), torch.tensor(d.y_val, dtype=torch.long)),
        batch_size=2048, shuffle=False,
    )
    best_loss = float("inf")
    best_state = None
    bad_epochs = 0
    for epoch in range(1, epochs + 1):
        net.train()
        train_loss = 0.0
        for xb, yb in train_loader:
            xb, yb = xb.to(dev), yb.to(dev)
            optimizer.zero_grad()
            loss = loss_fn(net(xb), yb)
            loss.backward()
            nn.utils.clip_grad_norm_(net.parameters(), 1.0)
            optimizer.step()
            train_loss += loss.item() * len(xb)

        net.eval()
        val_loss = 0.0
        correct = 0
        with torch.no_grad():
            for xb, yb in val_loader:
                xb, yb = xb.to(dev), yb.to(dev)
                out = net(xb)
                val_loss += loss_fn(out, yb).item() * len(xb)
                correct += (out.argmax(1) == yb).sum().item()
        val_loss /= len(d.X_val)
        train_loss /= len(d.X_train)
        val_acc = correct / len(d.X_val)
        print(f"{name} epoch {epoch:02d}/{epochs} | train loss {train_loss:.4f} | val loss {val_loss:.4f} | val acc {val_acc:.4f}")

        if val_loss < best_loss - 1e-4:
            best_loss = val_loss
            best_state = copy.deepcopy(net.state_dict())
            bad_epochs = 0
        else:
            bad_epochs += 1
            if bad_epochs >= 3:
                print(f"{name} early stopping")
                break
    net.load_state_dict(best_state)
    return TorchClassifier(net)


def evaluate_model(name, model, d, out_dir: Path, phase: str):
    X = d.X_val if phase == "validation" else d.X_test
    y = d.y_val if phase == "validation" else d.y_test
    probs = model.predict_proba(X)
    pred = probs.argmax(axis=1)
    labels = list(range(len(d.class_names)))
    report = classification_report(
        y, pred, labels=labels, target_names=d.class_names, zero_division=0, output_dict=True
    )
    cm = confusion_matrix(y, pred, labels=labels)
    metrics = {
        "model": name,
        "phase": phase,
        "accuracy": float(accuracy_score(y, pred)),
        "precision_macro": float(report["macro avg"]["precision"]),
        "recall_macro": float(report["macro avg"]["recall"]),
        "f1_macro": float(f1_score(y, pred, average="macro", zero_division=0)),
        "f1_weighted": float(f1_score(y, pred, average="weighted", zero_division=0)),
        "per_class": report,
    }
    phase_dir = out_dir / name
    phase_dir.mkdir(parents=True, exist_ok=True)
    (phase_dir / f"{phase}_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    pd.DataFrame(cm, index=d.class_names, columns=d.class_names).to_csv(
        phase_dir / f"{phase}_confusion_matrix.csv"
    )
    print(f"\n=== {name} {phase} ===")
    print(classification_report(y, pred, labels=labels, target_names=d.class_names, zero_division=0))
    print(pd.DataFrame(cm, index=d.class_names, columns=d.class_names))
    return metrics


def save_model(name, model, d, out_dir: Path):
    model_dir = out_dir / name
    model_dir.mkdir(parents=True, exist_ok=True)
    if name in ("lstm", "transformer"):
        if name == "lstm":
            payload = {
                "state_dict": model.net.state_dict(),
                "n_classes": d.n_classes if hasattr(d, "n_classes") else len(d.class_names),
                "architecture": "lstm",
                "class_order": list(d.class_names),
                "params": {"hidden": 32, "layers": 1, "dropout": 0.1, "bidirectional": True},
            }
        else:
            payload = {
                "state_dict": model.net.state_dict(),
                "n_classes": len(d.class_names),
                "n_features": d.n_features,
                "architecture": "transformer",
                "class_order": list(d.class_names),
                "params": {"d_model": 16, "heads": 2, "layers": 1, "ff": 32, "dropout": 0.1},
            }
        torch.save(payload, model_dir / "model.pt")
    else:
        joblib.dump(model, model_dir / "model.joblib", compress=3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", type=Path, default=TRAIN_DEFAULT)
    parser.add_argument("--test", type=Path, default=TEST_DEFAULT)
    parser.add_argument("--epochs", type=int, default=8)
    parser.add_argument("--models", nargs="+", default=["random_forest", "xgboost", "lstm", "transformer"])
    args = parser.parse_args()

    print(f"Loading training-only source: {args.train}")
    print(f"KDDTest+ will be read only after preprocessing and model fitting: {args.test}")
    d, preprocess = prepare(args.train, args.test)
    LIVE_CANDIDATE_ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    LIVE_CANDIDATE_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(preprocess, LIVE_CANDIDATE_ARTIFACTS_DIR / "preprocess.joblib")

    print(f"Training split={len(d.X_train)} validation split={len(d.X_val)} "
          f"features={d.n_features} classes={d.class_names}")
    print("Live-candidate features:", LIVE_CANDIDATE_FEATURE_NAMES)

    for name in args.models:
        print(f"\n########## Training live_candidate/{name} ##########")
        if name == "random_forest":
            model = RandomForestClassifier(
                n_estimators=150, max_depth=12, min_samples_leaf=2,
                class_weight="balanced_subsample", n_jobs=-1, random_state=42,
            )
            model.fit(d.X_train, d.y_train)
        elif name == "xgboost":
            weights = compute_sample_weight("balanced", d.y_train)
            model = XGBClassifier(
                n_estimators=250, max_depth=5, learning_rate=0.05,
                subsample=0.8, colsample_bytree=0.8, reg_lambda=1.0,
                tree_method="hist", n_jobs=-1, random_state=42,
                early_stopping_rounds=15,
            )
            model.fit(d.X_train, d.y_train, sample_weight=weights,
                      eval_set=[(d.X_val, d.y_val)], verbose=False)
        elif name in ("lstm", "transformer"):
            model = fit_deep(name, d, epochs=args.epochs)
        else:
            raise ValueError(f"Unsupported model: {name}")

        save_model(name, model, d, LIVE_CANDIDATE_ARTIFACTS_DIR)
        evaluate_model(name, model, d, LIVE_CANDIDATE_RESULTS_DIR, "validation")
        evaluate_model(name, model, d, LIVE_CANDIDATE_RESULTS_DIR, "test")

    report = {
        "pipeline": "live_candidate",
        "logical_bundle": "live_candidate",
        "features": LIVE_CANDIDATE_FEATURE_NAMES,
        "training_source": str(args.train),
        "final_test_source": str(args.test),
        "test_used_in_fit_or_selection": False,
        "test_used_only_for_final_evaluation": True,
        "zero_filling": False,
        "active_detector_changed": False,
        "new_artifacts": str(LIVE_CANDIDATE_ARTIFACTS_DIR),
        "new_results": str(LIVE_CANDIDATE_RESULTS_DIR),
    }
    (LIVE_CANDIDATE_RESULTS_DIR / "training_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("\nlive_candidate training complete.")
    print(f"Artifacts: {LIVE_CANDIDATE_ARTIFACTS_DIR}")
    print(f"Results: {LIVE_CANDIDATE_RESULTS_DIR}")


if __name__ == "__main__":
    main()
