from pathlib import Path

import joblib
from sklearn.ensemble import RandomForestClassifier

if __package__:
    from .. import config
else:
    import config


def train(d):
    model = RandomForestClassifier(random_state=config.SEED, **config.RANDOM_FOREST)
    model.fit(d.X_train, d.y_train)
    return model


def save(model, out_dir):
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    joblib.dump(model, Path(out_dir) / "model.joblib", compress=3)  # RF files get big


def load(out_dir):
    return joblib.load(Path(out_dir) / "model.joblib")
