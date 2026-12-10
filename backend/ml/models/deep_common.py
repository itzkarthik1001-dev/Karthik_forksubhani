"""Shared PyTorch training loop + sklearn-style wrapper for the deep models."""
import copy

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

if __package__:
    from .. import config
else:
    import config


def device():
    return torch.device("cuda" if torch.cuda.is_available() else "cpu")


class TorchClassifier:
    """Gives a torch network the same predict_proba/predict API as sklearn models."""

    def __init__(self, net):
        self.net = net.to(device())

    @torch.no_grad()
    def predict_proba(self, X, batch_size=2048):
        self.net.eval()
        out = []
        for i in range(0, len(X), batch_size):
            xb = torch.as_tensor(X[i:i + batch_size], dtype=torch.float32, device=device())
            out.append(torch.softmax(self.net(xb), dim=1).cpu().numpy())
        return np.concatenate(out)

    def predict(self, X):
        return self.predict_proba(X).argmax(axis=1)


def fit(net, d):
    cfg = config.DEEP
    dev = device()
    torch.manual_seed(config.SEED)
    net.to(dev)

    loss_fn = nn.CrossEntropyLoss(weight=torch.tensor(d.class_weights(), device=dev))
    opt = torch.optim.AdamW(net.parameters(), lr=cfg["lr"], weight_decay=cfg["weight_decay"])
    sched = torch.optim.lr_scheduler.ReduceLROnPlateau(opt, factor=0.5, patience=2)

    def loader(X, y, shuffle):
        ds = TensorDataset(torch.tensor(X), torch.tensor(y, dtype=torch.long))
        return DataLoader(ds, batch_size=cfg["batch_size"], shuffle=shuffle)

    train_dl, val_dl = loader(d.X_train, d.y_train, True), loader(d.X_val, d.y_val, False)
    best, best_state, bad = float("inf"), None, 0

    for epoch in range(1, cfg["epochs"] + 1):
        net.train()
        tr_loss = 0.0
        for xb, yb in train_dl:
            xb, yb = xb.to(dev), yb.to(dev)
            opt.zero_grad()
            loss = loss_fn(net(xb), yb)
            loss.backward()
            nn.utils.clip_grad_norm_(net.parameters(), 1.0)
            opt.step()
            tr_loss += loss.item() * len(xb)

        net.eval()
        va_loss, correct = 0.0, 0
        with torch.no_grad():
            for xb, yb in val_dl:
                xb, yb = xb.to(dev), yb.to(dev)
                out = net(xb)
                va_loss += loss_fn(out, yb).item() * len(xb)
                correct += (out.argmax(1) == yb).sum().item()
        va_loss /= len(d.X_val)
        sched.step(va_loss)
        print(f"epoch {epoch:02d} | train loss {tr_loss/len(d.X_train):.4f} | "
              f"val loss {va_loss:.4f} | val acc {correct/len(d.X_val):.4f}")

        if va_loss < best - 1e-4:
            best, best_state, bad = va_loss, copy.deepcopy(net.state_dict()), 0
        else:
            bad += 1
            if bad >= cfg["patience"]:
                print("early stopping")
                break

    net.load_state_dict(best_state)
    return TorchClassifier(net)
