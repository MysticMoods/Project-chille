package com.project.chille

import com.google.gson.Gson
import com.project.chille.db.ThreatRepository
import com.project.chille.network.InspectionResponse
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class AiModelParsingTest {

    private val gson = Gson()

    @Before
    fun resetRepo() {
        ThreatRepository.clear()
    }

    @Test
    fun pending202WithHighConfidenceAiTriageTriggersProvisionalBlock() {
        val json = """
            {
              "job_id": "job-1",
              "status": "PENDING",
              "url": "https://sbi-kyc-urgent.xyz/login",
              "canonical_url": "https://sbi-kyc-urgent.xyz/login",
              "url_hash": "abc123",
              "source_action": "TIMEOUT_PENDING",
              "cached": false,
              "verdict": null,
              "ai_triage": {
                "model_version": "HybridUrlClassifier-1.0.0",
                "predicted_class": "phishing_credential",
                "threat_probability": 0.998,
                "risk_score": 100,
                "verdict": "CRITICAL_MALICIOUS",
                "signals": ["Brand keyword (sbi) outside registered domain (sbi-kyc-urgent.xyz)"],
                "inference_ms": 0.5
              },
              "latency_ms": 51
            }
        """.trimIndent()

        val resp = gson.fromJson(json, InspectionResponse::class.java)
        assertNotNull(resp.ai_triage)
        val action = ThreatRepository.recordInspectionResult("sbi-kyc-urgent.xyz", resp)
        assertEquals("AI_PROVISIONAL_BLOCK", action)
        assertTrue(ThreatRepository.isKnownMalicious("sbi-kyc-urgent.xyz"))

        val rec = ThreatRepository.getThreatRecord("sbi-kyc-urgent.xyz")
        assertNotNull(rec)
        assertEquals(100, rec?.score)
        assertTrue(rec?.aiSummary?.contains("URL AI: phishing_credential (100%)") == true)
    }

    @Test
    fun pending202WithLowScoreAiTriageStaysPending() {
        val json = """
            {
              "job_id": "job-2",
              "status": "PENDING",
              "url": "https://example-unknown.org/page",
              "canonical_url": "https://example-unknown.org/page",
              "url_hash": "def456",
              "source_action": "TIMEOUT_PENDING",
              "cached": false,
              "verdict": null,
              "ai_triage": {
                "model_version": "HybridUrlClassifier-1.0.0",
                "predicted_class": "benign",
                "threat_probability": 0.12,
                "risk_score": 12,
                "verdict": "SAFE",
                "signals": [],
                "inference_ms": 0.4
              },
              "latency_ms": 48
            }
        """.trimIndent()

        val resp = gson.fromJson(json, InspectionResponse::class.java)
        val action = ThreatRepository.recordInspectionResult("example-unknown.org", resp)
        assertNull(action)
        assertFalse(ThreatRepository.isKnownMalicious("example-unknown.org"))
    }

    @Test
    fun completed200ParsesStage2PageIntentAndStoresSummary() {
        val json = """
            {
              "job_id": "job-3",
              "status": "COMPLETED",
              "url": "https://patch-drop.top/dl",
              "canonical_url": "https://patch-drop.top/dl",
              "url_hash": "ghi789",
              "source_action": "DETONATED",
              "cached": false,
              "verdict": {
                "url": "https://patch-drop.top/dl",
                "canonical_url": "https://patch-drop.top/dl",
                "url_hash": "ghi789",
                "final_url": "https://patch-drop.top/dl",
                "verdict": "CRITICAL_MALICIOUS",
                "score": 88,
                "reasons": ["AI Page Intent detected social-engineering APK/malware lure"],
                "scanned_at": "2026-12-13T12:00:00Z",
                "scan_duration_ms": 1850,
                "cached": false,
                "worker_id": "sbc-1",
                "threat_details": null,
                "ai_page_intent": {
                  "model_version": "HybridPageClassifier-MiniLM-INT8-1.0.0",
                  "predicted_class": "malware_apk_lure",
                  "threat_probability": 0.996,
                  "risk_score": 100,
                  "inference_ms": 19.4
                }
              },
              "ai_triage": {
                "model_version": "HybridUrlClassifier-1.0.0",
                "predicted_class": "malware_delivery",
                "threat_probability": 0.94,
                "risk_score": 94,
                "verdict": "CRITICAL_MALICIOUS",
                "signals": ["High-abuse TLD (.top)"],
                "inference_ms": 0.4
              },
              "latency_ms": 1860
            }
        """.trimIndent()

        val resp = gson.fromJson(json, InspectionResponse::class.java)
        val action = ThreatRepository.recordInspectionResult("patch-drop.top", resp)
        assertEquals("MALICIOUS", action)

        val rec = ThreatRepository.getThreatRecord("patch-drop.top")
        assertNotNull(rec)
        assertEquals(88, rec?.score)
        assertTrue(rec?.aiSummary?.contains("Page AI: malware_apk_lure (100%)") == true)
        assertTrue(rec?.aiSummary?.contains("URL AI: malware_delivery (94%)") == true)
    }
}
