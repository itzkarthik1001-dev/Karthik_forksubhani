"""LSTM: each feature is one time step (sequence length = n_features, 1 value per step)."""
from pathlib import Path

import torch
import torch.nn as nn

if __package__:
    from .. import config
else:
    import config
from .deep_common import TorchClassifier, device, fit


class LSTMNet(nn.Module):
    def __init__(self, n_classes, hidden, layers, dropout, bidirectional):
        super().__init__()
        self.bi = bidirectional
        self.lstm = nn.LSTM(1, hidden, num_layers=layers, batch_first=True,
                            dropout=dropout if layers > 1 else 0.0, bidirectional=bidirectional)
        out_dim = hidden * (2 if bidirectional else 1)
        self.head = nn.Sequential(nn.LayerNorm(out_dim), nn.Dropout(dropout),
                                  nn.Linear(out_dim, 64), nn.ReLU(), nn.Linear(64, n_classes))

    def forward(self, x):                      # x: (batch, n_features)
        _, (h, _) = self.lstm(x.unsqueeze(-1))  # (batch, n_features, 1)
        last = torch.cat([h[-2], h[-1]], dim=1) if self.bi else h[-1]
        return self.head(last)


def train(d):
    net = LSTMNet(d.n_classes, **config.LSTM)
    return fit(net, d)


def save(model, out_dir, n_classes):
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    torch.save({"state_dict": model.net.state_dict(), "n_classes": n_classes,
                "params": config.LSTM}, Path(out_dir) / "model.pt")


def load(out_dir):
    ckpt = torch.load(Path(out_dir) / "model.pt", map_location=device())
    net = LSTMNet(ckpt["n_classes"], **ckpt["params"])
    net.load_state_dict(ckpt["state_dict"])
    return TorchClassifier(net)
