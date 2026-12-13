package com.project.chille.network

import com.google.gson.JsonElement

enum class ThreatVerdict {
    SAFE,
    SUSPICIOUS,
    MALICIOUS,
    CRITICAL_MALICIOUS,
    ANALYSIS_ERROR,
    UNKNOWN
}

data class AiPageIntent(
    val model_version: String,
    val predicted_class: String,
    val threat_probability: Double,
    val risk_score: Int,
    val probabilities: Map<String, Double>? = null,
    val inference_ms: Double? = null
)

data class AiTriageSummary(
    val model_version: String,
    val predicted_class: String,
    val threat_probability: Double,
    val risk_score: Int,
    val verdict: String,
    val probabilities: Map<String, Double>? = null,
    val signals: List<String>? = null,
    val inference_ms: Double? = null
)

data class DetonationVerdict(
    val url: String,
    val canonical_url: String,
    val url_hash: String,
    val final_url: String?,
    val verdict: String,
    val score: Int,
    val reasons: List<String>?,
    val scanned_at: String?,
    val scan_duration_ms: Long,
    val cached: Boolean,
    val worker_id: String?,
    val threat_details: ThreatDetails?,
    val ai_page_intent: AiPageIntent? = null,
    val risk_score: Int? = null,
    val threat_reasons: List<String>? = null
)

data class ThreatDetails(
    val redirect_chain: JsonElement? = null,
    val downloads: List<DownloadItem>? = null,
    val intent_hijacks: List<IntentHijack>? = null,
    val auth_tripwire_detected: Boolean? = null,
    val botwall_detected: Boolean? = null,
    val crashed_renderer: Boolean? = null
)

data class DownloadItem(
    val filename: String,
    val risk_score: Int,
    val category: String,
    val package_name: String?
)

data class IntentHijack(
    val target_scheme: String,
    val package_name: String?,
    val action: String?
)

data class InspectionRequest(
    val url: String,
    val source: String, // "notification" | "clipboard" | "manual"
    val device_id: String? = null,
    val hold_timeout_ms: Long = 1500,
    val bypass_cache: Boolean = false
)

data class InspectionResponse(
    val job_id: String,
    val status: String, // "COMPLETED" | "PENDING" | "ERROR"
    val url: String,
    val canonical_url: String,
    val url_hash: String,
    val source_action: String,
    val cached: Boolean,
    val verdict: DetonationVerdict?,
    val ai_triage: AiTriageSummary? = null,
    val latency_ms: Long,
    val message: String?
)

data class VerdictQueryResponse(
    val status: String,
    val verdict: DetonationVerdict?
)
