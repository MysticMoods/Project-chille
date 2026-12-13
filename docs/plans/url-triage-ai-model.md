# Plan: Stage 1 — Fast URL Triage & Understanding AI Model

## Goal
Build, train, evaluate, and integrate a lightweight neural + structural URL triage model (`<10ms` inference) into Project Chille's dispatcher so uncached links are understood and scored immediately—before or alongside headless Chromium detonation.

## Architecture Decisions
- **Training stack (`services/url-classifier/`):** Python 3.14 managed with `uv`, PyTorch (GPU training on RTX 3050), exported to **ONNX** (`artifacts/url_triage.onnx`) so runtime has zero PyTorch/JVM dependency.
- **Model design:** Hybrid **Char-CNN/BiGRU (256-char URL sequence) + 28 lexical/structural features** (entropy, punycode/mixed-script homographs, subdomain depth, TLD risk, query/redirect params, executable extensions, auth-token signals) outputting 4-class calibrated probabilities:
  1. `benign`
  2. `phishing_credential`
  3. `malware_delivery`
  4. `suspicious_redirect`
- **Data strategy:**
  - `download_datasets.py`: fetches open benign (Tranco) + phishing/malware feeds (URLhaus / OpenPhish / public HuggingFace URL datasets) with **eTLD+1-disjoint** train/val/test splits (prevents domain memorization).
  - `generate_synthetic.py`: generates adversarial examples + hard benign negatives (homographs, brand spoofs, APK lures, redirect chains, legitimate OAuth/login URLs) for offline reproducibility and edge-case coverage.
- **Dispatcher integration (`services/dispatcher/`):** Runs `url_triage.onnx` in Node via `onnxruntime-node` right after whitelist/cache lookup in `src/routes/inspect.ts`, attaching `ai_triage` signals and optionally returning a provisional high-confidence verdict if sandbox detonation exceeds the hold window.

## Checkable Implementation Steps
- [x] **1. Scaffold `services/url-classifier/` with `uv`:** Initialize `pyproject.toml` (PyTorch CPU, scikit-learn, onnx, onnxruntime, pytest), config, and deterministic 32-feature + character tokenizer module (`features.py`).
- [x] **2. Build dataset pipeline:** Implement `generate_synthetic.py` (offline adversarial + benign hard-negatives) and `download_datasets.py` (public feeds + Kaggle CSV adapter) with eTLD+1-disjoint splitting into `data/processed/{train,val,test}.jsonl`.
- [x] **3. Implement & train hybrid URL model:** Build PyTorch `HybridUrlClassifier` (`model.py`), train (`train.py`) with class weighting and temperature calibration, and export to `artifacts/url_triage.onnx` + `artifacts/model_meta.json`.
- [x] **4. Evaluate & verify ONNX parity:** Run `evaluate.py` (PR-AUC, F1, FPR@95% recall, slice tests on homographs/APKs/auth URLs, PyTorch-vs-ONNX numerical parity, CPU latency benchmark `<10ms`).
- [x] **5. Integrate ONNX inference into Dispatcher:** Add `onnxruntime-node` inference wrapper (`services/dispatcher/src/ml/url-classifier.ts`), wire into `services/dispatcher/src/routes/inspect.ts` and `src/types/index.ts`, and preserve existing tests.
- [x] **6. Test end-to-end:** Add Python unit tests (`services/url-classifier/tests/`) and Dispatcher tests (`services/dispatcher/test/`), then run both suites to verify pass status and latency.
