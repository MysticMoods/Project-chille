"""Evaluate exported ONNX model: accuracy, PR-AUC, FPR@95% recall, slices, parity, and latency."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np
import onnxruntime as ort
import torch
from sklearn.metrics import average_precision_score, classification_report, f1_score, roc_auc_score

from .constants import CLASSES
from .features import extract_url_features
from .model import HybridUrlClassifier, TemperatureScaledOnnxWrapper
from .train import DEFAULT_ARTIFACTS_DIR, DEFAULT_DATA_DIR, load_split_tensors

# Adversarial & hard-negative slice probes (never seen in synthetic training domains)
SLICE_PROBES: list[tuple[str, str, str]] = [
    ("benign_oauth", "https://accounts.google.com/o/oauth2/v2/auth?client_id=123&redirect_uri=https://app.example.org/cb&response_type=code", "benign"),
    ("benign_apk_github", "https://github.com/signalapp/Signal-Android/releases/download/v7.0.0/Signal-Android-universal-release-7.0.0.apk", "benign"),
    ("benign_deep_docs", "https://docs.python.org/3/library/urllib.parse.html", "benign"),
    ("benign_wiki_article", "https://en.wikipedia.org/wiki/Transport_Layer_Security", "benign"),
    ("homograph_paypal", "https://p\u0430ypal.com/signin/verify", "threat"),
    ("brand_spoof_kyc", "https://sbi-kyc-urgent-verify99.xyz/login/otp", "threat"),
    ("raw_ip_apk", "http://185.220.101.42:8080/dl/patch_update.apk", "threat"),
    ("open_redirect", "https://click-track88.top/out?redirect=https://evil-drop.icu/claim&uid=99a8f", "threat"),
]


def evaluate_model(
    data_dir: Path = DEFAULT_DATA_DIR,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
) -> dict[str, object]:
    """Run full ONNX evaluation, PyTorch parity check, and latency benchmark."""
    onnx_path = artifacts_dir / "url_triage.onnx"
    pt_path = artifacts_dir / "url_triage.pt"
    test_path = data_dir / "test.jsonl"

    test_c, test_s, test_y = load_split_tensors(test_path)
    sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])

    # 1. Verify PyTorch vs ONNX parity on first 64 test samples
    ckpt = torch.load(pt_path, map_location="cpu", weights_only=True)
    base = HybridUrlClassifier()
    base.load_state_dict(ckpt["state_dict"])
    base.eval()
    wrapper = TemperatureScaledOnnxWrapper(base, temperature=ckpt["temperature"])
    wrapper.eval()

    with torch.no_grad():
        pt_probs = wrapper(test_c[:64], test_s[:64]).numpy()
    ort_probs_64 = sess.run(
        None,
        {"char_ids": test_c[:64].numpy(), "structural": test_s[:64].numpy()},
    )[0]
    max_parity_diff = float(np.max(np.abs(pt_probs - ort_probs_64)))

    # 2. Full test-set inference via ONNX Runtime
    all_probs = sess.run(
        None,
        {"char_ids": test_c.numpy(), "structural": test_s.numpy()},
    )[0]
    preds = np.argmax(all_probs, axis=1)
    y_true = test_y.numpy()

    macro_f1 = float(f1_score(y_true, preds, average="macro"))
    report = classification_report(y_true, preds, target_names=list(CLASSES), digits=4, output_dict=True)
    print("\n=== Classification Report (Test Set, eTLD+1 Disjoint) ===")
    print(classification_report(y_true, preds, target_names=list(CLASSES), digits=4))

    # Binary threat metrics: threat = anything != benign (class 0)
    y_bin = (y_true != 0).astype(int)
    p_threat = 1.0 - all_probs[:, 0]
    pr_auc = float(average_precision_score(y_bin, p_threat))
    roc_auc = float(roc_auc_score(y_bin, p_threat))

    # FPR at 95% recall
    threat_scores_pos = np.sort(p_threat[y_bin == 1])
    thresh_95 = float(threat_scores_pos[max(0, int(0.05 * len(threat_scores_pos)))])
    fpr_at_95 = float(np.mean(p_threat[y_bin == 0] >= thresh_95))

    # 3. Single-URL CPU latency benchmark (500 single-item calls)
    n_bench = min(500, len(test_c))
    latencies_ms: list[float] = []
    # Warmup
    for i in range(10):
        sess.run(None, {"char_ids": test_c[i : i + 1].numpy(), "structural": test_s[i : i + 1].numpy()})
    for i in range(n_bench):
        c_one = test_c[i : i + 1].numpy()
        s_one = test_s[i : i + 1].numpy()
        t_start = time.perf_counter()
        sess.run(None, {"char_ids": c_one, "structural": s_one})
        latencies_ms.append((time.perf_counter() - t_start) * 1000.0)

    p50_ms = float(np.percentile(latencies_ms, 50))
    p95_ms = float(np.percentile(latencies_ms, 95))

    # 4. Slice probes
    print("=== Adversarial & Hard-Negative Slice Probes ===")
    slice_results: list[dict[str, object]] = []
    for name, url, expected_kind in SLICE_PROBES:
        enc = extract_url_features(url)
        probs = sess.run(
            None,
            {
                "char_ids": np.array([enc.char_ids], dtype=np.int64),
                "structural": np.array([enc.structural], dtype=np.float32),
            },
        )[0][0]
        pred_cls = CLASSES[int(np.argmax(probs))]
        threat_prob = float(1.0 - probs[0])
        actual_kind = "benign" if pred_cls == "benign" else "threat"
        ok = actual_kind == expected_kind
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:20s} -> {pred_cls:20s} (P_threat={threat_prob:.3f})")
        slice_results.append({"name": name, "pred": pred_cls, "threat_prob": round(threat_prob, 4), "ok": ok})

    metrics = {
        "test_samples": int(len(y_true)),
        "macro_f1": round(macro_f1, 4),
        "binary_pr_auc": round(pr_auc, 4),
        "binary_roc_auc": round(roc_auc, 4),
        "fpr_at_95_recall": round(fpr_at_95, 4),
        "threshold_at_95_recall": round(thresh_95, 4),
        "onnx_parity_max_diff": max_parity_diff,
        "cpu_latency_p50_ms": round(p50_ms, 3),
        "cpu_latency_p95_ms": round(p95_ms, 3),
        "per_class": report,
        "slices": slice_results,
    }
    (artifacts_dir / "eval_report.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(
        f"\n[SUMMARY] Macro-F1={macro_f1:.4f} | PR-AUC={pr_auc:.4f} | ROC-AUC={roc_auc:.4f} | "
        f"FPR@95R={fpr_at_95:.4f} | ParityDiff={max_parity_diff:.2e} | CPU p50={p50_ms:.2f}ms p95={p95_ms:.2f}ms"
    )
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate exported ONNX URL Triage model.")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--artifacts-dir", type=Path, default=DEFAULT_ARTIFACTS_DIR)
    args = parser.parse_args()
    evaluate_model(data_dir=args.data_dir, artifacts_dir=args.artifacts_dir)


if __name__ == "__main__":
    main()
