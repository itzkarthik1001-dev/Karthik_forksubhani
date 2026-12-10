"""Loading, cleaning, splitting and scaling the dataset."""
from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.utils.class_weight import compute_class_weight


@dataclass
class Data:
    X_train: np.ndarray
    X_val: np.ndarray
    X_test: np.ndarray
    y_train: np.ndarray
    y_val: np.ndarray
    y_test: np.ndarray
    feature_names: list
    class_names: list
    scaler: StandardScaler
    label_encoder: LabelEncoder

    @property
    def n_features(self):
        return self.X_train.shape[1]

    @property
    def n_classes(self):
        return len(self.class_names)

    def class_weights(self):
        """'Balanced' weights so rare classes (e.g. rare attacks) are not ignored."""
        classes = np.arange(self.n_classes)
        present = np.unique(self.y_train)
        w = np.ones(self.n_classes, dtype=np.float32)
        w[present] = compute_class_weight("balanced", classes=present, y=self.y_train)
        return w


def _clean(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df.columns = df.columns.str.strip()
    df = df.replace([np.inf, -np.inf], np.nan).dropna().drop_duplicates()
    return df


def prepare(path: str, target: str, test_size=0.2, val_size=0.1, seed=42) -> Data:
    df = _clean(pd.read_csv(path))
    if target not in df.columns:
        raise ValueError(f"Target column '{target}' not found. Columns: {list(df.columns)[:10]}...")

    X = pd.get_dummies(df.drop(columns=[target])).astype(np.float32)
    le = LabelEncoder()
    y = le.fit_transform(df[target].astype(str))

    X_tr, X_te, y_tr, y_te = train_test_split(
        X.values, y, test_size=test_size, stratify=y, random_state=seed)
    X_tr, X_va, y_tr, y_va = train_test_split(
        X_tr, y_tr, test_size=val_size, stratify=y_tr, random_state=seed)

    scaler = StandardScaler().fit(X_tr)   # fit on train only -> no leakage
    f = lambda a: scaler.transform(a).astype(np.float32)
    return Data(f(X_tr), f(X_va), f(X_te), y_tr, y_va, y_te,
                list(X.columns), [str(c) for c in le.classes_], scaler, le)


def save_preprocessing(d: Data, out_dir: str):
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    joblib.dump({"scaler": d.scaler, "label_encoder": d.label_encoder,
                 "feature_names": d.feature_names}, Path(out_dir) / "preprocess.joblib")


def transform_new(df: pd.DataFrame, pre: dict, target: str = None) -> np.ndarray:
    """Apply the training-time preprocessing to new data (for prediction)."""
    df = _clean(df)
    if target and target in df.columns:
        df = df.drop(columns=[target])
    X = pd.get_dummies(df).reindex(columns=pre["feature_names"], fill_value=0).astype(np.float32)
    return pre["scaler"].transform(X.values).astype(np.float32)


def transform_features(df: pd.DataFrame, pre: dict, target: str = None) -> np.ndarray:
    """Apply training-time preprocessing without dropping rows on single-flow inference."""
    clean_df = df.copy()
    clean_df.columns = clean_df.columns.str.strip()
    if target and target in clean_df.columns:
        clean_df = clean_df.drop(columns=[target])
    clean_df = clean_df.replace([np.inf, -np.inf], np.nan)
    for col in clean_df.select_dtypes(include=[np.number]).columns:
        clean_df[col] = clean_df[col].fillna(0.0)
    for col in clean_df.select_dtypes(exclude=[np.number]).columns:
        clean_df[col] = clean_df[col].fillna("")
    X = pd.get_dummies(clean_df).reindex(columns=pre["feature_names"], fill_value=0).astype(np.float32)
    return pre["scaler"].transform(X.values).astype(np.float32)
