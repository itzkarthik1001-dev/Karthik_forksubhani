from pathlib import Path

import joblib
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

if __package__:
    from .. import config
else:
    import config


def train(d):
    model = XGBClassifier(random_state=config.SEED, **config.XGBOOST)
    w = compute_sample_weight("balanced", d.y_train)
    model.fit(d.X_train, d.y_train, sample_weight=w,
              eval_set=[(d.X_val, d.y_val)], verbose=50)
    return model


def save(model, out_dir):
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    joblib.dump(model, Path(out_dir) / "model.joblib")


def load(out_dir):
    return joblib.load(Path(out_dir) / "model.joblib")
