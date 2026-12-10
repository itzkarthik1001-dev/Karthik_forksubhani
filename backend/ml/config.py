"""Central configuration. Edit values here or override a few from the CLI (see train.py)."""

from pathlib import Path

ML_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ML_DIR.parent

DATA_PATH = str(BACKEND_DIR / "data" / "dataset.csv")  # CSV with feature columns + one label column
TARGET = "Label"                                       # name of the label column
TEST_SIZE = 0.2
VAL_SIZE = 0.1                                         # fraction of the training part used for early stopping
SEED = 42
ARTIFACTS_DIR = str(ML_DIR / "artifacts")
RESULTS_DIR = str(ML_DIR / "results")

XGBOOST = dict(
    n_estimators=600, learning_rate=0.05, max_depth=6,
    subsample=0.8, colsample_bytree=0.8, min_child_weight=1,
    reg_lambda=1.0, tree_method="hist", early_stopping_rounds=30, n_jobs=-1,
)

RANDOM_FOREST = dict(
    n_estimators=300, max_depth=None, min_samples_leaf=1,
    class_weight="balanced_subsample", n_jobs=-1,
)

# Shared by LSTM and Transformer
DEEP = dict(epochs=30, batch_size=512, lr=1e-3, weight_decay=1e-4, patience=6)

LSTM = dict(hidden=64, layers=2, dropout=0.3, bidirectional=True)

TRANSFORMER = dict(d_model=32, heads=4, layers=2, ff=64, dropout=0.1)
