# Live-flow training data

Use `live_flow_labels_template.csv` for a separate experimental binary model. Each data row must contain the 41 feature values returned by `FlowFeatureExtractor.extract()`, followed by:

- `Label`: exactly `Normal` or `Suspicious`
- `label_verified`: `true` only after independent verification; otherwise `false`
- `capture_group`: a non-sensitive ID for the capture/session/scenario that produced the row

The three trailing columns are review metadata, not model features. Do not add IP addresses, usernames, payloads, credentials, or other identifying data to this template.

## Labeling rules

- Label a flow `Normal` only when it comes from a known, authorized benign activity or a reviewed benign capture.
- Label a flow `Suspicious` only when independent evidence supports that label, such as ground truth from an authorized lab scenario or analyst review of the capture and relevant logs.
- Never use this model's prediction, another model's prediction, or the absence of an alert as ground truth.
- Leave uncertain rows unverified (`label_verified=false`) and exclude them from training. Do not force a label to increase the sample count.
- Keep each row to one flow and copy its feature values directly from the same extractor used by the application. Do not manually estimate fields or reconstruct them from IP addresses.

## Feature values and capture groups

- Use the exact column names and order in the template. Numeric columns must contain numeric values; categorical values must match the extractor output (for example `tcp`, a service name, and a TCP flag).
- Keep all rows from the same capture/session/scenario under one `capture_group`. A later evaluation should split by group so near-duplicate flows from one capture cannot appear in both training and evaluation sets.
- Collect only on systems and traffic you are authorized to monitor. Prefer isolated, controlled lab captures and retain the evidence needed to verify labels separately from this feature CSV.

The template is intentionally header-only: placeholder rows must not accidentally be treated as labeled training examples. The existing NSL-KDD models and benchmark results are separate and must not be overwritten by this experiment.
