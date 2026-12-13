# Plan: Stage 2 — Pretrained Semantic Page & DOM Understanding Model

## Goal
Build, GPU-train (RTX 3050), quantize to ONNX INT8, and integrate a fast semantic webpage & DOM intent classifier (`<15ms` CPU inference) into `services/sandbox-worker/`, combining a strong pretrained Transformer (`sentence-transformers/all-MiniLM-L6-v2`) with 18 Chille DOM/URL structural signals.

## Storage & Environment Rules
- All caches (`UV_CACHE_DIR`, `HF_HOME`, `TORCH_HOME`), virtual environments, datasets, and artifacts reside strictly under `/mnt/Projects/Project-chille/`.
- Training runs on GPU (`torch==2.6.0+cu124`, RTX 3050 4 GB VRAM, FP16 AMP).

## Architecture
- **Backbone:** `sentence-transformers/all-MiniLM-L6-v2` (22.7M params, 6 layers, 384d mean-pooled text representation over `[title | url_host_path | headings | cta_buttons | form_fields | body_snippet]`, `max_len=192`).
- **DOM/URL Fusion Head:** Concatenates `384d` semantic embedding with `18` deterministic DOM/URL structural features (`has_password_input`, `has_otp_input`, `has_payment_or_upi_input`, `external_form_action`, `brand_domain_mismatch`, `has_apk_mention`, `hidden_iframe_count`, `urgency_keyword_score`, `redirect_depth`, etc.) into a residual MLP (`402 -> 160 -> 4` classes).
- **4 Intent Classes:**
  1. `benign_content`
  2. `credential_phishing`
  3. `malware_apk_lure`
  4. `financial_or_support_scam`
- **Export:** FP32 ONNX + **INT8 dynamically quantized ONNX** (`artifacts/page_intent_int8.onnx`, ~23 MB) + exported `vocab.txt` & `model_meta.json` for zero-Python TypeScript inference.

## Data Pipeline (Real Webpages + Synthetic Chille Scenarios)
1. **Phishing DOM Snapshots (`nyuuzyou/phishing-snapshots` shards on HuggingFace):** Real captured phishing HTML/text/forms/redirect chains (only text+DOM columns extracted to keep disk lean).
2. **Scam & Phishing Text Corpora (`kirco567/ScamWeb-Dataset` preview, `ealvaradob/phishing-dataset` `texts.json`, `zefang-liu/phishing-email-dataset`):** Broadens social-engineering phrasing and financial/support scams.
3. **Real Benign Webpages (Concurrent Tranco Live Scraper):** Fetches 1,500–2,000 real benign websites from our Tranco list and extracts `<title>`, body text, forms, and links via `BeautifulSoup` (hard negatives including real login/docs/banking portals).
4. **Chille Synthetic DOM & APK-Lure Generator:** Generates diverse mobile APK dropper pages, UPI/QR payment traps, KYC scams, and benign Android release/OAuth pages with `eTLD+1`-disjoint splitting.

## Checkable Implementation Steps
- [x] **1. Scaffold `services/page-classifier/` & GPU `uv` env:** Configure `pyproject.toml` (`torch==2.6.0+cu124`, `transformers`, `pyarrow`, `beautifulsoup4`, `onnx`, `onnxruntime`, `scikit-learn`, `pytest`) with caches under `/mnt/Projects/Project-chille/.cache/` and verify RTX 3050 CUDA works.
- [x] **2. Build Stage 2 DOM feature extractor & data pipeline:** Implement `dom_features.py`, `download_web_data.py` (HF datasets + Tranco benign webpage scraper), and `dataset.py` (with `eTLD+1`-disjoint splits).
- [x] **3. Implement & GPU-train `HybridPageClassifier`:** Fine-tune `all-MiniLM-L6-v2` + 18 DOM features on RTX 3050 (`train.py`) with FP16 AMP, temperature calibration, ONNX FP32 export, and INT8 quantization.
- [x] **4. Evaluate & verify ONNX INT8 parity + latency:** Run `evaluate.py` (Macro-F1, PR-AUC, adversarial page probes, FP32-vs-INT8 parity, CPU latency benchmark).
- [x] **5. Integrate into `services/sandbox-worker/`:** Implement pure-TS WordPiece tokenizer + DOM summary extractor + `onnxruntime-node` inference (`src/ml/page-classifier.ts`), wire into `src/detonation/detonator.ts`, and preserve existing tests.
- [x] **6. Test end-to-end:** Run Python `pytest` and `services/sandbox-worker` unit tests to verify INT8 ONNX inference and integration.
