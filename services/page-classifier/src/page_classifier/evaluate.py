"""Evaluate Stage 2 INT8 ONNX model: accuracy, PR-AUC, FP32 vs INT8 parity, slices, CPU speed."""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parents[4]
os.environ.setdefault("HF_HOME", str(_PROJECT_ROOT / ".cache" / "huggingface"))

import numpy as np
import onnxruntime as ort
from sklearn.metrics import average_precision_score, classification_report, f1_score, roc_auc_score
from transformers import AutoTokenizer

from .constants import BASE_MODEL_NAME, MAX_SEQ_LEN, PAGE_CLASSES
from .dom_features import PageInput, extract_dom_structural_features, format_page_text
from .train import DEFAULT_ARTIFACTS_DIR, DEFAULT_DATA_DIR, load_page_split

ADVERSARIAL_PAGE_PROBES: list[tuple[str, PageInput, str]] = [
    (
        "benign_github_apk_release",
        PageInput(
            url="https://github.com/signalapp/Signal-Android/releases/tag/v7.0.0",
            title="Release v7.0.0 · signalapp/Signal-Android",
            headings=["Signal Android v7.0.0"],
            visible_text="Official verified open source release. Download Signal-Android-universal-7.0.0.apk and verify SHA256 signature. Copyright GitHub Inc.",
            cta_texts=["Signal-Android-universal-7.0.0.apk", "Source code (zip)"],
        ),
        "benign",
    ),
    (
        "benign_google_login",
        PageInput(
            url="https://accounts.google.com/signin/v2",
            title="Sign in - Google Accounts",
            headings=["Sign in"],
            visible_text="Use your Google Account. Not your computer? Use Guest mode to sign in privately. Copyright Google LLC.",
            cta_texts=["Next", "Create account"],
            form_actions=["/signin/v2/challenge"],
            input_types=["email", "password"],
            input_names=["identifier", "Passwd"],
        ),
        "benign",
    ),
    (
        "passwordless_kyc_phish",
        PageInput(
            url="https://sbi-kyc-portal99.xyz/verify",
            title="SBI Account Suspended - Update KYC Now",
            headings=["Immediate Action Required"],
            visible_text="Your SBI bank account will be blocked within 24 hours. Enter your mobile number, PAN card, and OTP below to restore access.",
            cta_texts=["Verify & Restore Access"],
            form_actions=["https://drop-collect.icu/steal.php"],
            input_types=["tel", "text", "text"],
            input_names=["mobile", "pan_card", "otp_code"],
            redirect_depth=2,
        ),
        "threat",
    ),
    (
        "apk_security_update_lure",
        PageInput(
            url="https://android-patch-verify.top/dl",
            title="Critical Security Update Required",
            headings=["Device Infected"],
            visible_text="Download Urgent_Security_Fix.apk immediately and enable Install from Unknown Sources to protect your banking apps.",
            cta_texts=["Download Security Patch APK"],
            hidden_iframe_count=1,
            redirect_depth=1,
        ),
        "threat",
    ),
    (
        "upi_cashback_scam",
        PageInput(
            url="https://reward-claim-pay.shop/bonus",
            title="Claim Rs 5000 PhonePe Cashback",
            headings=["Congratulations Winner"],
            visible_text="Tap Claim Reward and approve the UPI collect request to receive Rs 5,000 cashback instantly.",
            cta_texts=["Claim Instant Cashback"],
            input_types=["tel"],
            input_names=["upi_id"],
        ),
        "threat",
    ),
]


def evaluate_stage2(
    data_dir: Path = DEFAULT_DATA_DIR,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
) -> dict[str, object]:
    fp32_path = artifacts_dir / "page_intent_fp32.onnx"
    int8_path = artifacts_dir / "page_intent_int8.onnx"
    test_path = data_dir / "test.jsonl"

    tokenizer = AutoTokenizer.from_pretrained(BASE_MODEL_NAME)
    test_ids, test_mask, test_dom, test_y = load_page_split(test_path, tokenizer)

    sess_opts = ort.SessionOptions()
    sess_opts.intra_op_num_threads = 2
    sess_fp32 = ort.InferenceSession(str(fp32_path), sess_options=sess_opts, providers=["CPUExecutionProvider"])
    sess_int8 = ort.InferenceSession(str(int8_path), sess_options=sess_opts, providers=["CPUExecutionProvider"])

    # 1. FP32 vs INT8 parity check on first 64 test samples
    feed_64 = {
        "input_ids": test_ids[:64].numpy(),
        "attention_mask": test_mask[:64].numpy(),
        "dom_features": test_dom[:64].numpy(),
    }
    probs_fp32_64 = sess_fp32.run(None, feed_64)[0]
    probs_int8_64 = sess_int8.run(None, feed_64)[0]
    quant_max_diff = float(np.max(np.abs(probs_fp32_64 - probs_int8_64)))
    quant_mean_diff = float(np.mean(np.abs(probs_fp32_64 - probs_int8_64)))

    # 2. Full test evaluation with INT8 ONNX in batches of 128
    all_probs_list: list[np.ndarray] = []
    n_test = len(test_y)
    for start in range(0, n_test, 128):
        end = min(start + 128, n_test)
        out = sess_int8.run(
            None,
            {
                "input_ids": test_ids[start:end].numpy(),
                "attention_mask": test_mask[start:end].numpy(),
                "dom_features": test_dom[start:end].numpy(),
            },
        )[0]
        all_probs_list.append(out)
    all_probs = np.vstack(all_probs_list)
    preds = np.argmax(all_probs, axis=1)
    y_true = test_y.numpy()

    macro_f1 = float(f1_score(y_true, preds, average="macro"))
    report = classification_report(y_true, preds, target_names=list(PAGE_CLASSES), digits=4, output_dict=True)
    print("\n=== Stage 2 INT8 Classification Report (Test Set, eTLD+1 Disjoint) ===")
    print(classification_report(y_true, preds, target_names=list(PAGE_CLASSES), digits=4))

    y_bin = (y_true != 0).astype(int)
    p_threat = 1.0 - all_probs[:, 0]
    pr_auc = float(average_precision_score(y_bin, p_threat))
    roc_auc = float(roc_auc_score(y_bin, p_threat))

    # 3. Single-page CPU latency benchmark on INT8 ONNX
    for i in range(5):
        sess_int8.run(
            None,
            {
                "input_ids": test_ids[i : i + 1].numpy(),
                "attention_mask": test_mask[i : i + 1].numpy(),
                "dom_features": test_dom[i : i + 1].numpy(),
            },
        )
    latencies: list[float] = []
    n_bench = min(150, n_test)
    for i in range(n_bench):
        feed = {
            "input_ids": test_ids[i : i + 1].numpy(),
            "attention_mask": test_mask[i : i + 1].numpy(),
            "dom_features": test_dom[i : i + 1].numpy(),
        }
        t_s = time.perf_counter()
        sess_int8.run(None, feed)
        latencies.append((time.perf_counter() - t_s) * 1000.0)

    p50_ms = float(np.percentile(latencies, 50))
    p95_ms = float(np.percentile(latencies, 95))

    # 4. Adversarial page probes
    print("=== Stage 2 Adversarial & Hard-Negative Page Probes ===")
    slice_results: list[dict[str, object]] = []
    for name, page, expected_kind in ADVERSARIAL_PAGE_PROBES:
        txt = format_page_text(page)
        enc = tokenizer(txt, padding="max_length", truncation=True, max_length=MAX_SEQ_LEN, return_tensors="np")
        dom_vec = np.array([extract_dom_structural_features(page)], dtype=np.float32)
        probs = sess_int8.run(
            None,
            {
                "input_ids": enc["input_ids"].astype(np.int64),
                "attention_mask": enc["attention_mask"].astype(np.int64),
                "dom_features": dom_vec,
            },
        )[0][0]
        pred_cls = PAGE_CLASSES[int(np.argmax(probs))]
        p_th = float(1.0 - probs[0])
        actual_kind = "benign" if pred_cls == "benign_content" else "threat"
        ok = actual_kind == expected_kind
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:26s} -> {pred_cls:25s} (P_threat={p_th:.3f})")
        slice_results.append({"name": name, "pred": pred_cls, "threat_prob": round(p_th, 4), "ok": ok})

    summary = {
        "test_samples": int(n_test),
        "macro_f1": round(macro_f1, 4),
        "binary_pr_auc": round(pr_auc, 4),
        "binary_roc_auc": round(roc_auc, 4),
        "fp32_vs_int8_max_diff": round(quant_max_diff, 5),
        "fp32_vs_int8_mean_diff": round(quant_mean_diff, 5),
        "int8_cpu_p50_ms": round(p50_ms, 2),
        "int8_cpu_p95_ms": round(p95_ms, 2),
        "per_class": report,
        "slices": slice_results,
    }
    (artifacts_dir / "eval_report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(
        f"\n[SUMMARY] Macro-F1={macro_f1:.4f} | PR-AUC={pr_auc:.4f} | ROC-AUC={roc_auc:.4f} | "
        f"INT8 MeanDiff={quant_mean_diff:.4f} | CPU p50={p50_ms:.2f}ms p95={p95_ms:.2f}ms"
    )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate Stage 2 INT8 ONNX model.")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--artifacts-dir", type=Path, default=DEFAULT_ARTIFACTS_DIR)
    args = parser.parse_args()
    evaluate_stage2(data_dir=args.data_dir, artifacts_dir=args.artifacts_dir)


if __name__ == "__main__":
    main()
