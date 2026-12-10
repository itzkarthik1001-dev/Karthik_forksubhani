"""Train and evaluate one or more models.

Examples (run from the repository root):
    python ml/train.py --data data/dataset.csv --target Label --models all
    python ml/train.py --models xgboost random_forest
    python ml/train.py --models lstm transformer
"""
import argparse
import sys
from pathlib import Path

import pandas as pd

if __package__:
    from . import config
    from .data import prepare, save_preprocessing
    from .evaluate import evaluate
    from .models import REGISTRY
else:
    sys.path.insert(0, str(Path(__file__).parent))  # lets `import config` work from anywhere
    import config
    from data import prepare, save_preprocessing
    from evaluate import evaluate
    from models import REGISTRY


def save_model(name, model, d, out_dir):
    mod = REGISTRY[name]
    if name == "lstm":
        mod.save(model, out_dir, d.n_classes)
    elif name == "transformer":
        mod.save(model, out_dir, d.n_classes, d.n_features)
    else:
        mod.save(model, out_dir)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", default=config.DATA_PATH)
    p.add_argument("--target", default=config.TARGET)
    p.add_argument("--models", nargs="+", default=["all"],
                   choices=["all", *REGISTRY.keys()])
    p.add_argument("--epochs", type=int, help="override deep-learning epochs")
    args = p.parse_args()

    if args.epochs:
        config.DEEP["epochs"] = args.epochs
    names = list(REGISTRY) if "all" in args.models else args.models

    print("Loading and preprocessing data...")
    d = prepare(args.data, args.target, config.TEST_SIZE, config.VAL_SIZE, config.SEED)
    print(f"train={len(d.X_train)} val={len(d.X_val)} test={len(d.X_test)} "
          f"features={d.n_features} classes={d.class_names}")
    save_preprocessing(d, config.ARTIFACTS_DIR)

    rows = []
    for name in names:
        print(f"\n########## Training {name} ##########")
        model = REGISTRY[name].train(d)
        save_model(name, model, d, Path(config.ARTIFACTS_DIR) / name)
        rows.append(evaluate(model, d.X_test, d.y_test, d.class_names, name, config.RESULTS_DIR))

    summary = pd.DataFrame(rows).set_index("model").round(4)
    Path(config.RESULTS_DIR).mkdir(parents=True, exist_ok=True)
    summary.to_csv(Path(config.RESULTS_DIR) / "summary.csv")
    print("\n=== Summary ===")
    print(summary)


if __name__ == "__main__":
    main()
