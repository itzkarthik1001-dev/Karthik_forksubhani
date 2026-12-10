++# NIDS — Network Intrusion Detection and Traffic Analysis

Final-year student project for network intrusion detection and explainable traffic analysis using the **NSL-KDD** dataset (41 features, 5 classes: Normal, DoS, Probe, R2L, U2R).

## Project Components

- **`frontend/`** — Static HTML/CSS/Vanilla JS web interface (see [frontend/README.md](frontend/README.md) and [frontend/API_CONTRACT.md](frontend/API_CONTRACT.md)).
- **`scripts/`** — Utility scripts (kept separate).
- **Backend / ML** — To be built separately in Python (Flask + scikit-learn / PyTorch).

## Quick Start (Frontend)

```bash
cd frontend
python -m http.server 8000
```

Visit `http://localhost:8000` in your browser.
