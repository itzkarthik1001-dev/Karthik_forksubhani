"""Transformer for tabular data (FT-Transformer style).

Each feature becomes a token (value * learned vector + bias), a [CLS] token is prepended,
and a Transformer encoder lets every feature attend to every other one.
"""
from pathlib import Path

import torch
import torch.nn as nn

if __package__:
    from .. import config
else:
    import config
from .deep_common import TorchClassifier, device, fit


class TabTransformer(nn.Module):
    def __init__(self, n_features, n_classes, d_model, heads, layers, ff, dropout):
        super().__init__()
        self.weight = nn.Parameter(torch.randn(n_features, d_model) * 0.02)
        self.bias = nn.Parameter(torch.zeros(n_features, d_model))
        self.cls = nn.Parameter(torch.zeros(1, 1, d_model))
        enc = nn.TransformerEncoderLayer(d_model, heads, ff, dropout,
                                         batch_first=True, norm_first=True)
        self.encoder = nn.TransformerEncoder(enc, layers, enable_nested_tensor=False)
        self.head = nn.Sequential(nn.LayerNorm(d_model), nn.Linear(d_model, n_classes))

    def forward(self, x):                                   # x: (batch, n_features)
        tokens = x.unsqueeze(-1) * self.weight + self.bias   # (batch, n_features, d_model)
        tokens = torch.cat([self.cls.expand(len(x), -1, -1), tokens], dim=1)
        return self.head(self.encoder(tokens)[:, 0])         # use the [CLS] output


def train(d):
    net = TabTransformer(d.n_features, d.n_classes, **config.TRANSFORMER)
    return fit(net, d)


def save(model, out_dir, n_classes, n_features):
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    torch.save({"state_dict": model.net.state_dict(), "n_classes": n_classes,
                "n_features": n_features, "params": config.TRANSFORMER},
               Path(out_dir) / "model.pt")


def load(out_dir):
    ckpt = torch.load(Path(out_dir) / "model.pt", map_location=device())
    net = TabTransformer(ckpt["n_features"], ckpt["n_classes"], **ckpt["params"])
    net.load_state_dict(ckpt["state_dict"])
    return TorchClassifier(net)
