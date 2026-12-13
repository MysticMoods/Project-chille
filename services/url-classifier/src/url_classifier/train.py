"""Training, temperature calibration, and ONNX export for HybridUrlClassifier."""

from __future__ import annotations

import argparse
import json
import math
import time
from collections import Counter
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
from sklearn.metrics import f1_score
from torch.utils.data import DataLoader, TensorDataset

from .constants import CLASSES, CLASS_TO_ID, FEATURE_NAMES, MAX_URL_LEN, NUM_STRUCTURAL_FEATURES, VOCAB_SIZE
from .features import extract_url_features
from .model import HybridUrlClassifier, TemperatureScaledOnnxWrapper, count_parameters, dummy_inputs

PROJECT_DIR = Path(__file__).resolve().parents[2]
DEFAULT_DATA_DIR = PROJECT_DIR / "data" / "processed"
DEFAULT_ARTIFACTS_DIR = PROJECT_DIR / "artifacts"


def load_split_tensors(jsonl_path: Path) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
    """Load a processed JSONL split and encode into (char_ids, structural, labels) tensors."""
    char_rows: list[list[int]] = []
    struct_rows: list[list[float]] = []
    label_rows: list[int] = []

    with jsonl_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            label_id = CLASS_TO_ID.get(obj["label"])
            if label_id is None:
                continue
            enc = extract_url_features(obj["url"])
            char_rows.append(enc.char_ids)
            struct_rows.append(enc.structural)
            label_rows.append(label_id)

    return (
        torch.tensor(char_rows, dtype=torch.long),
        torch.tensor(struct_rows, dtype=torch.float32),
        torch.tensor(label_rows, dtype=torch.long),
    )


def fit_temperature(logits: torch.Tensor, labels: torch.Tensor) -> float:
    """Fit post-hoc temperature scaling on validation logits using NLL minimization."""
    log_temp = nn.Parameter(torch.zeros(1))
    optimizer = torch.optim.LBFGS([log_temp], lr=0.05, max_iter=50)
    criterion = nn.CrossEntropyLoss()

    def closure() -> torch.Tensor:
        optimizer.zero_grad()
        temp = torch.exp(log_temp).clamp(0.3, 5.0)
        loss = criterion(logits / temp, labels)
        loss.backward()
        return loss

    optimizer.step(closure)
    return float(torch.exp(log_temp).clamp(0.3, 5.0).item())


def train_and_export(
    data_dir: Path = DEFAULT_DATA_DIR,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
    epochs: int = 5,
    batch_size: int = 512,
    lr: float = 2e-3,
    seed: int = 42,
) -> dict[str, object]:
    """Train HybridUrlClassifier, calibrate temperature, and export self-contained ONNX."""
    torch.manual_seed(seed)
    np.random.seed(seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    t0 = time.perf_counter()
    train_c, train_s, train_y = load_split_tensors(data_dir / "train.jsonl")
    val_c, val_s, val_y = load_split_tensors(data_dir / "val.jsonl")

    # Inverse-sqrt class weighting balances rare threat classes without unstable gradients
    counts = Counter(train_y.tolist())
    total = len(train_y)
    weights = torch.tensor(
        [math.sqrt(total / max(counts.get(i, 1), 1)) for i in range(len(CLASSES))],
        dtype=torch.float32,
        device=device,
    )
    weights = weights / weights.mean()

    train_loader = DataLoader(TensorDataset(train_c, train_s, train_y), batch_size=batch_size, shuffle=True)
    val_loader = DataLoader(TensorDataset(val_c, val_s, val_y), batch_size=batch_size * 2, shuffle=False)

    model = HybridUrlClassifier().to(device)
    param_count = count_parameters(model)
    print(f"Training HybridUrlClassifier ({param_count:,} params) on {device} | train={len(train_y)}, val={len(val_y)}")

    criterion = nn.CrossEntropyLoss(weight=weights, label_smoothing=0.03)
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs)

    best_val_f1 = -1.0
    best_state: dict[str, torch.Tensor] | None = None

    for epoch in range(1, epochs + 1):
        model.train()
        total_loss = 0.0
        for c_b, s_b, y_b in train_loader:
            c_b, s_b, y_b = c_b.to(device), s_b.to(device), y_b.to(device)
            optimizer.zero_grad()
            logits = model(c_b, s_b)
            loss = criterion(logits, y_b)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 2.0)
            optimizer.step()
            total_loss += float(loss.item()) * len(y_b)
        scheduler.step()

        # Validation
        model.eval()
        val_preds: list[int] = []
        val_targets: list[int] = []
        with torch.no_grad():
            for c_b, s_b, y_b in val_loader:
                logits = model(c_b.to(device), s_b.to(device))
                val_preds.extend(logits.argmax(dim=1).cpu().tolist())
                val_targets.extend(y_b.tolist())

        val_f1 = float(f1_score(val_targets, val_preds, average="macro"))
        avg_loss = total_loss / max(len(train_y), 1)
        print(f"  Epoch {epoch:02d}/{epochs:02d} | train_loss={avg_loss:.4f} | val_macro_f1={val_f1:.4f}", flush=True)

        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

    assert best_state is not None
    model.cpu()
    model.load_state_dict(best_state)
    model.eval()

    # Collect validation logits on CPU for temperature calibration
    val_logits_list: list[torch.Tensor] = []
    with torch.no_grad():
        for c_b, s_b, _ in val_loader:
            val_logits_list.append(model(c_b, s_b))
    val_logits = torch.cat(val_logits_list, dim=0)
    temperature = fit_temperature(val_logits, val_y)
    print(f"Calibrated temperature: {temperature:.4f} | best_val_macro_f1={best_val_f1:.4f}")

    # Export self-contained ONNX model (probabilities output)
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    onnx_path = artifacts_dir / "url_triage.onnx"
    pt_path = artifacts_dir / "url_triage.pt"

    torch.save({"state_dict": best_state, "temperature": temperature}, pt_path)

    wrapper = TemperatureScaledOnnxWrapper(model, temperature=temperature)
    wrapper.eval()
    sample_c, sample_s = dummy_inputs(batch_size=1)
    torch.onnx.export(
        wrapper,
        (sample_c, sample_s),
        str(onnx_path),
        input_names=["char_ids", "structural"],
        output_names=["probabilities"],
        dynamic_axes={
            "char_ids": {0: "batch"},
            "structural": {0: "batch"},
            "probabilities": {0: "batch"},
        },
        opset_version=17,
        dynamo=False,
    )

    onnx_size_kb = round(onnx_path.stat().st_size / 1024.0, 2)
    elapsed_s = round(time.perf_counter() - t0, 2)

    meta = {
        "model_name": "HybridUrlClassifier",
        "version": "1.0.0",
        "classes": list(CLASSES),
        "max_url_len": MAX_URL_LEN,
        "vocab_size": VOCAB_SIZE,
        "num_structural_features": NUM_STRUCTURAL_FEATURES,
        "feature_names": list(FEATURE_NAMES),
        "param_count": param_count,
        "temperature": temperature,
        "best_val_macro_f1": round(best_val_f1, 4),
        "onnx_size_kb": onnx_size_kb,
        "train_samples": int(len(train_y)),
        "val_samples": int(len(val_y)),
        "train_seconds": elapsed_s,
    }
    (artifacts_dir / "model_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"[EXPORTED] {onnx_path} ({onnx_size_kb} KB) in {elapsed_s}s")
    return meta


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and export HybridUrlClassifier to ONNX.")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--artifacts-dir", type=Path, default=DEFAULT_ARTIFACTS_DIR)
    parser.add_argument("--epochs", type=int, default=5)
    parser.add_argument("--batch-size", type=int, default=512)
    parser.add_argument("--lr", type=float, default=2e-3)
    args = parser.parse_args()
    train_and_export(
        data_dir=args.data_dir,
        artifacts_dir=args.artifacts_dir,
        epochs=args.epochs,
        batch_size=args.batch_size,
        lr=args.lr,
    )


if __name__ == "__main__":
    main()
