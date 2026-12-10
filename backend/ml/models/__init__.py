from . import xgboost_model, random_forest_model, lstm_model, transformer_model

REGISTRY = {
    "xgboost": xgboost_model,
    "random_forest": random_forest_model,
    "lstm": lstm_model,
    "transformer": transformer_model,
}
