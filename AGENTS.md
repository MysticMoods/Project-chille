# AGENTS.md — Project Chille

Proactive mobile link inspection and threat containment platform.

## Architecture & Key Paths
- `android/`: Kotlin + Jetpack Compose app (`NotificationScoutService`, `ClipboardScout`, `ChilleVpnService`, `DnsHoldEngine`, `DispatcherClient`, `ThreatRepository`, `ThreatAlertActivity`, `SafeViewActivity`).
- `services/dispatcher/`: Node 24 TypeScript Express service (`canonicalizer.ts`, `whitelist.ts`, `bloom-filter.ts`, `lru-cache.ts`, `worker-pool.ts`, `src/ml/url-classifier.ts` running `url_triage.onnx` via `onnxruntime-node`).
- `services/sandbox-worker/`: Node 24 TypeScript headless Chromium CDP worker (`detonator.ts`, `browser-pool.ts`, `redirect-tracker.ts`, `download-interceptor.ts`, `active-explorer.ts`, `intent-verifier.ts`, `crash-triage.ts`, `src/ml/page-classifier.ts` running `page_intent_int8.onnx` via `onnxruntime-node`).
- `services/threat-analyzer/`: Zero-JVM pure-Python AXML/APK/archive/PDF/ICS/mobileconfig analyzer (`analyze.py`).
- `services/url-classifier/`: `uv` Python 3.12 training/evaluation pipeline for Stage 1 URL triage (`HybridUrlClassifier` -> `artifacts/url_triage.onnx`).
- `services/page-classifier/`: `uv` Python 3.12 GPU training & INT8 quantization pipeline for Stage 2 page/DOM intent (`HybridPageClassifier` / `all-MiniLM-L6-v2` -> `artifacts/page_intent_int8.onnx` + `artifacts/vocab.txt`).
- `tests/` & `tests/mock-server/`: Dual HTTP/HTTPS mock attacker server and E2E/live-fire/chaos test suites.

## Local Rules & Gotchas
- Keep all Python `.venv`s, `UV_CACHE_DIR`, `HF_HOME`, and datasets inside `/mnt/Projects/Project-chille/` (`/` partition is tight).
- Dispatcher pre-registers workers via `INITIAL_WORKERS` (not `WORKER_URLS`).
- Sandbox Worker resolves Python analyzer via `THREAT_ANALYZER_PATH`.
- On this host, port `8000` may be occupied by an external container; run local tests on alternate ports (`8010`/`8011`) when needed.
- Never remove `android/app/chille-release.keystore` or `tests/mock-server/artifacts/*.apk` (needed for release builds & tests).

## Verification Commands
- Full 9-suite gauntlet: `./test_all.sh`
- Stage 1 URL ML tests: `cd services/url-classifier && uv run pytest -v`
- Stage 2 Page ML tests: `cd services/page-classifier && HF_HOME=../../.cache/huggingface uv run pytest -v`
- Dispatcher build & tests: `cd services/dispatcher && npm run build && npm test`
- Sandbox Worker build & tests: `cd services/sandbox-worker && npm run build && npm test`
- Android unit tests & APKs: `cd android && ./gradlew testDebugUnitTest assembleDebug assembleRelease`
- Docker build: `docker compose config --quiet && docker compose build`
