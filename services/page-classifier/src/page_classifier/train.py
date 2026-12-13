"""GPU FP16 training, temperature calibration, ONNX export, and INT8 quantization."""

from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import time
from collections import Counter
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parents[4]
os.environ.setdefault("HF_HOME", str(_PROJECT_ROOT / ".cache" / "huggingface"))
os.environ.setdefault("TORCH_HOME", str(_PROJECT_ROOT / ".cache" / "torch"))

import numpy as np
import torch
import torch.nn as nn
from onnxruntime.quantization import QuantType, quantize_dynamic
from sklearn.metrics import f1_score
from torch.utils.data import DataLoader, TensorDataset
from transformers import AutoTokenizer

from .constants import (
    BASE_MODEL_NAME,
    DOM_FEATURE_NAMES,
    MAX_SEQ_LEN,
    NUM_DOM_FEATURES,
    PAGE_CLASSES,
    PAGE_CLASS_TO_ID,
)
from .dom_features import PageInput, extract_dom_structural_features, format_page_text
from .model import HybridPageClassifier, TemperatureScaledPageOnnx, dummy_page_inputs

PROJECT_DIR = Path(__file__).resolve().parents[2]
DEFAULT_DATA_DIR = PROJECT_DIR / "data" / "processed"
DEFAULT_ARTIFACTS_DIR = PROJECT_DIR / "artifacts"


def load_page_split(
    jsonl_path: Path,
    tokenizer: AutoTokenizer,
    max_len: int = MAX_SEQ_LEN,
) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor]:
    """Load processed JSONL split and tokenize texts + extract 18-dim DOM features."""
    texts: list[str] = []
    dom_rows: list[list[float]] = []
    labels: list[int] = []

    with jsonl_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            lbl_id = PAGE_CLASS_TO_ID.get(str(obj.get("label")))
            if lbl_id is None:
                continue

            page = PageInput(
                url=str(obj.get("url") or ""),
                final_url=str(obj.get("final_url") or obj.get("url") or ""),
                title=str(obj.get("title") or ""),
                headings=list(obj.get("headings") or []),
                visible_text=str(obj.get("visible_text") or ""),
                cta_texts=list(obj.get("cta_texts") or []),
                form_actions=list(obj.get("form_actions") or []),
                input_types=list(obj.get("input_types") or []),
                input_names=list(obj.get("input_names") or []),
                hidden_iframe_count=int(obj.get("hidden_iframe_count") or 0),
                redirect_depth=int(obj.get("redirect_depth") or 0),
            )
            texts.append(format_page_text(page))
            dom_rows.append(extract_dom_structural_features(page))
            labels.append(lbl_id)

    enc = tokenizer(
        texts,
        padding="max_length",
        truncation=True,
        max_length=max_len,
        return_tensors="pt",
    )
    return (
        enc["input_ids"].to(torch.long),
        enc["attention_mask"].to(torch.long),
        torch.tensor(dom_rows, dtype=torch.float32),
        torch.tensor(labels, dtype=torch.long),
    )


def fit_temperature(logits: torch.Tensor, labels: torch.Tensor) -> float:
    log_temp = nn.Parameter(torch.zeros(1))
    opt = torch.optim.LBFGS([log_temp], lr=0.05, max_iter=50)
    criterion = nn.CrossEntropyLoss()

    def closure() -> torch.Tensor:
        opt.zero_grad()
        t = torch.exp(log_temp).clamp(0.3, 5.0)
        loss = criterion(logits / t, labels)
        loss.backward()
        return loss

    opt.step(closure)
    return float(torch.exp(log_temp).clamp(0.3, 5.0).item())


def train_and_export(
    data_dir: Path = DEFAULT_DATA_DIR,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
    model_name: str = BASE_MODEL_NAME,
    epochs: int = 4,
    batch_size: int = 32,
    backbone_lr: float = 3e-5,
    head_lr: float = 8e-4,
    seed: int = 42,
) -> dict[str, object]:
    """Fine-tune MiniLM + DOM fusion head on RTX 3050 GPU and export INT8 ONNX."""
    torch.manual_seed(seed)
    np.random.seed(seed)
    use_cuda = torch.cuda.is_available()
    device = torch.device("cuda" if use_cuda else "cpu")

    t0 = time.perf_counter()
    tokenizer = AutoTokenizer.from_pretrained(model_name)
    train_ids, train_mask, train_dom, train_y = load_page_split(data_dir / "train.jsonl", tokenizer)
    val_ids, val_mask, val_dom, val_y = load_page_split(data_dir / "val.jsonl", tokenizer)

    counts = Counter(train_y.tolist())
    total = len(train_y)
    weights = torch.tensor(
        [math.sqrt(total / max(counts.get(i, 1), 1)) for i in range(len(PAGE_CLASSES))],
        dtype=torch.float32,
        device=device,
    )
    weights = weights / weights.mean()

    train_loader = DataLoader(
        TensorDataset(train_ids, train_mask, train_dom, train_y),
        batch_size=batch_size,
        shuffle=True,
    )
    val_loader = DataLoader(
        TensorDataset(val_ids, val_mask, val_dom, val_y),
        batch_size=batch_size * 2,
        shuffle=False,
    )

    model = HybridPageClassifier(model_name=model_name, from_pretrained=True).to(device)
    param_count = sum(p.numel() for p in model.parameters() if p.requires_grad)
    print(
        f"Training HybridPageClassifier ({param_count:,} params, backbone={model_name}) "
        f"on {device} | train={len(train_y)}, val={len(val_y)}",
        flush=True,
    )

    # Differential LR: gentle fine-tuning for pretrained MiniLM, higher LR for DOM/fusion head
    optimizer = torch.optim.AdamW(
        [
            {"params": model.backbone.parameters(), "lr": backbone_lr, "weight_decay": 0.01},
            {"params": model.dom_mlp.parameters(), "lr": head_lr, "weight_decay": 1e-4},
            {"params": model.classifier.parameters(), "lr": head_lr, "weight_decay": 1e-4},
        ]
    )
    total_steps = max(len(train_loader) * epochs, 1)
    scheduler = torch.optim.lr_scheduler.OneCycleLR(
        optimizer,
        max_lr=[backbone_lr, head_lr, head_lr],
        total_steps=total_steps,
        pct_start=0.15,
    )
    criterion = nn.CrossEntropyLoss(weight=weights, label_smoothing=0.03)
    scaler = torch.amp.GradScaler("cuda", enabled=use_cuda)

    best_val_f1 = -1.0
    best_state: dict[str, torch.Tensor] | None = None

    for epoch in range(1, epochs + 1):
        model.train()
        total_loss = 0.0
        for b_ids, b_mask, b_dom, b_y in train_loader:
            b_ids = b_ids.to(device)
            b_mask = b_mask.to(device)
            b_dom = b_dom.to(device)
            b_y = b_y.to(device)

            optimizer.zero_grad(set_to_none=True)
            with torch.amp.autocast("cuda", enabled=use_cuda):
                logits = model(b_ids, b_mask, b_dom)
                loss = criterion(logits, b_y)
            scaler.scale(loss).backward()
            scaler.unscale_(optimizer)
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.5)
            scaler.step(optimizer)
            scaler.update()
            scheduler.step()
            total_loss += float(loss.item()) * len(b_y)

        model.eval()
        val_preds: list[int] = []
        val_targets: list[int] = []
        with torch.no_grad():
            for b_ids, b_mask, b_dom, b_y in val_loader:
                with torch.amp.autocast("cuda", enabled=use_cuda):
                    logits = model(b_ids.to(device), b_mask.to(device), b_dom.to(device))
                val_preds.extend(logits.argmax(dim=1).cpu().tolist())
                val_targets.extend(b_y.tolist())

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

    # Temperature calibration on CPU val logits
    val_logits_list: list[torch.Tensor] = []
    with torch.no_grad():
        for b_ids, b_mask, b_dom, _ in val_loader:
            val_logits_list.append(model(b_ids, b_mask, b_dom))
    val_logits = torch.cat(val_logits_list, dim=0)
    temperature = fit_temperature(val_logits, val_y)
    print(f"Calibrated temperature: {temperature:.4f} | best_val_macro_f1={best_val_f1:.4f}", flush=True)

    # Export ONNX FP32 + INT8 quantized ONNX + vocab.txt for TypeScript WordPiece tokenizer
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    fp32_onnx = artifacts_dir / "page_intent_fp32.onnx"
    int8_onnx = artifacts_dir / "page_intent_int8.onnx"
    pt_path = artifacts_dir / "page_intent.pt"

    torch.save({"state_dict": best_state, "temperature": temperature, "model_name": model_name}, pt_path)

    wrapper = TemperatureScaledPageOnnx(model, temperature=temperature)
    wrapper.eval()
    s_ids, s_mask, s_dom = dummy_page_inputs(batch_size=1)
    torch.onnx.export(
        wrapper,
        (s_ids, s_mask, s_dom),
        str(fp32_onnx),
        input_names=["input_ids", "attention_mask", "dom_features"],
        output_names=["probabilities"],
        dynamic_axes={
            "input_ids": {0: "batch"},
            "attention_mask": {0: "batch"},
            "dom_features": {0: "batch"},
            "probabilities": {0: "batch"},
        },
        opset_version=17,
        dynamo=False,
    )

    quantize_dynamic(
        model_input=str(fp32_onnx),
        model_output=str(int8_onnx),
        op_types_to_quantize=["MatMul", "Gemm"],
        weight_type=QuantType.QUInt8,
    )

    # Write WordPiece vocab.txt sorted by token ID for zero-dependency TypeScript tokenizer
    vocab_pairs = sorted(tokenizer.get_vocab().items(), key=lambda kv: kv[1])
    (artifacts_dir / "vocab.txt").write_text(
        "\n".join(tok for tok, _ in vocab_pairs) + "\n",
        encoding="utf-8",
    )

    fp32_mb = round(fp32_onnx.stat().st_size / (1024 * 1024), 2)
    int8_mb = round(int8_onnx.stat().st_size / (1024 * 1024), 2)
    elapsed_s = round(time.perf_counter() - t0, 2)

    meta = {
        "model_name": "HybridPageClassifier",
        "backbone": model_name,
        "version": "1.0.0",
        "classes": list(PAGE_CLASSES),
        "max_seq_len": MAX_SEQ_LEN,
        "num_dom_features": NUM_DOM_FEATURES,
        "dom_feature_names": list(DOM_FEATURE_NAMES),
        "param_count": param_count,
        "temperature": temperature,
        "best_val_macro_f1": round(best_val_f1, 4),
        "fp32_onnx_mb": fp32_mb,
        "int8_onnx_mb": int8_mb,
        "train_samples": int(len(train_y)),
        "val_samples": int(len(val_y)),
        "train_seconds": elapsed_s,
        "device_used": str(device),
    }
    (artifacts_dir / "model_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"[EXPORTED] FP32={fp32_mb} MB | INT8={int8_mb} MB -> {int8_onnx} ({elapsed_s}s)")
    return meta


def main() -> None:
    parser = argparse.ArgumentParser(description="Fine-tune MiniLM + DOM classifier on GPU and export INT8 ONNX.")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--artifacts-dir", type=Path, default=DEFAULT_ARTIFACTS_DIR)
    parser.add_argument("--epochs", type=int, default=4)
    parser.add_argument("--batch-size", type=int, default=32)
    args = parser.parse_args()
    train_and_export(
        data_dir=args.data_dir,
        artifacts_dir=args.artifacts_dir,
        epochs=args.epochs,
        batch_size=args.batch_size,
    )


if __name__ == "__main__":
    main()
