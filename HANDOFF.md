# HANDOFF.md — Project Chille

## Current State
- **All 9 suites in `./test_all.sh` pass** (Mock Server 26, Threat Analyzer 34, Sandbox Worker 20, Dispatcher 22, Wire Protocol 4, Android Unit 3/13 Gradle tests, E2E Fleet 6, Live-Fire 6, Chaos Fuzzing 4).
- **Stage 1 URL AI (`services/url-classifier/artifacts/url_triage.onnx`, 682 KB):** Hybrid Char-CNN + 32 structural features trained on 106,379 domain-disjoint URLs (`Macro-F1=0.8712`, `PR-AUC=0.9819`, `<0.5ms` CPU). Integrated into `services/dispatcher/src/ml/url-classifier.ts`.
- **Stage 2 Page/DOM AI (`services/page-classifier/artifacts/page_intent_int8.onnx`, 57 MB + `vocab.txt`):** `all-MiniLM-L6-v2` + 18 DOM features fine-tuned on RTX 3050 GPU and INT8 quantized (`Macro-F1=0.9875`, `PR-AUC=0.9997`, ~20ms CPU). Integrated into `services/sandbox-worker/src/ml/page-classifier.ts` and `detonator.ts`.
- **Android Client (`android/`):** Wired `ai_triage` (provisional block on `risk_score >= 85` during `202` pending) and `ai_page_intent` into `Models.kt`, `ThreatRepository.kt`, scouts, `DnsHoldEngine.kt`, `ThreatAlertActivity.kt`, and `network_security_config.xml`. Verified `testDebugUnitTest` (13/13) and `connectedDebugAndroidTest` (3/3 on `chille_test` AVD) against live fleet (`9080/8011/8010`).
- **Docker & CI:** Updated `docker/Dockerfile.dispatcher` (`node:22-bookworm-slim` for glibc `onnxruntime-node`), `docker/Dockerfile.worker`, `docker-compose.yml`, and `.github/workflows/ci.yml` to package ONNX models.

## Next Step
- Connect a physical Android device or start `chille_test` emulator for manual VPN/notification UI walkthroughs if desired, or optionally fine-tune Stage 1 on RTX 3050 with OAuth hard negatives to further reduce `FPR@95R`.
