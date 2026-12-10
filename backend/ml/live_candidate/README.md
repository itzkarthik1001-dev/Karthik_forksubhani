# Live candidate bundle

The canonical logical and physical bundle is `backend/ml/live_candidate/`.
It contains a separate NSL-KDD five-class pipeline using the live-extractable
source fields `protocol_type` and `land`; fitted preprocessing expands these
to four model inputs.

KDDTrain+ is the fitting and selection source. KDDTest+ is reserved for final
evaluation. The encoder and scaler are fitted on the training portion and
reused for validation and final evaluation.

The artifacts are experimental candidates for passive comparison. Their
weak NSL-KDD evaluation metrics are not guaranteed live-detection performance.
This bundle does not replace or activate the existing 41-feature primary
detector.

The saved label encoder order is `DoS`, `Normal`, `Probe`, `R2L`, `U2R`;
model output indices are decoded through that encoder. Live results display
each predicted category, all five model-specific class scores, the source
feature values, and the transformed values passed to the model. No live
decision threshold is validated, so these results are labeled
`Uncertain / experimental` and never contribute to consolidated alerts.
