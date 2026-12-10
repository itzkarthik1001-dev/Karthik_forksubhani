# ML models: XGBoost, Random Forest, LSTM, Transformer

A training / evaluation / prediction pipeline for tabular classification (e.g. network-flow
data for intrusion detection). All four models share the same preprocessing and metrics, so
results are directly comparable.

## Setup
```bash
pip install -r ml/requirements.txt
```

## Data
Put your CSV at `data/dataset.csv` (or pass `--data`). It needs numeric/categorical feature
columns plus one label column (default name `Label`, change with `--target` or in `ml/config.py`).
Cleaning is automatic: column names are stripped, `inf`/NaN rows and duplicates are dropped,
categorical columns are one-hot encoded, and features are standardised (fit on train only).

## Train
Run from the repository root:
```bash
python ml/train.py --models all                       # all four models
python ml/train.py --models xgboost random_forest     # classical models only
python ml/train.py --models lstm transformer --epochs 20
```
Outputs:
- `ml/artifacts/preprocess.joblib` – scaler, label encoder, feature names
- `ml/artifacts/<model>/` – the trained model
- `ml/results/<model>/metrics.json` and `confusion_matrix.csv`
- `ml/results/summary.csv` – side-by-side comparison (accuracy, macro/weighted F1, ...)

## Predict
```bash
python ml/predict.py --model xgboost --input new_data.csv --output predictions.csv
```
From a backend (e.g. Flask/FastAPI):
```python
from predict import load_artifacts, predict_df
model, pre = load_artifacts("xgboost")
result = predict_df(df, model, pre)   # prediction, decision status, confidence, and class scores
```
The result also includes one `score_<class>` column for every saved encoder class,
in the encoder's class order. Scores are rejected if the model's output indices do
not align with that saved order.

## How the models work
| Model | Notes |
|---|---|
| XGBoost | Gradient-boosted trees, early stopping on a validation split, balanced sample weights |
| Random Forest | 300 trees, `balanced_subsample` class weights |
| LSTM | Bidirectional; each feature is one time step of the sequence |
| Transformer | FT-Transformer style: each feature is a token, a [CLS] token is classified |

Class imbalance (rare attack types) is handled with balanced weights in every model. Tune
hyperparameters in `ml/config.py`. Models run on GPU automatically if PyTorch can see one.
