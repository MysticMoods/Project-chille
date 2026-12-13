# Project Chille — URL Triage & Understanding Model (`services/url-classifier`)

Lightweight hybrid neural + structural URL classifier (`HybridUrlClassifier`, ~171K params) exported to ONNX for sub-10ms CPU inference in `services/dispatcher`.

## Classes
- `benign`
- `phishing_credential`
- `malware_delivery`
- `suspicious_redirect`

## Quickstart

### 1. Add Kaggle Datasets (Optional)
Drop any CSV file(s) with `url` and `type`/`label`/`status` columns into:
```
services/url-classifier/data/raw/kaggle/
```

### 2. Download Public Feeds & Build Domain-Disjoint Splits
```bash
cd services/url-classifier
uv run python -m url_classifier.download_datasets --max-per-feed 15000
uv run python -m url_classifier.dataset --synthetic-per-class 4000
```

### 3. Train, Calibrate & Export ONNX
```bash
uv run python -m url_classifier.train --epochs 5 --batch-size 512
```
Outputs `artifacts/url_triage.onnx`, `artifacts/url_triage.pt`, and `artifacts/model_meta.json`.

### 4. Evaluate & Benchmark
```bash
uv run python -m url_classifier.evaluate
```

### 5. Run Unit Tests
```bash
uv run pytest -v
```
