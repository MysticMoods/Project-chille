package com.project.chille.db

import com.project.chille.network.AiPageIntent
import com.project.chille.network.AiTriageSummary
import com.project.chille.network.InspectionResponse
import java.util.concurrent.ConcurrentHashMap
import kotlin.math.roundToInt

data class CachedDomainRecord(
    val domain: String,
    val isMalicious: Boolean,
    val score: Int,
    val reason: String?,
    val timestamp: Long,
    val aiSummary: String? = null
)

/**
 * On-Device Threat Repository holding fast RAM and persistent cache.
 * Evaluated synchronously (< 1ms) by the Gatekeeper DNS interceptor loop.
 */
object ThreatRepository {

    const val AI_PROVISIONAL_BLOCK_THRESHOLD = 85

    // Fast in-memory sets for 0ms lookup
    private val maliciousDomains = ConcurrentHashMap<String, CachedDomainRecord>()
    private val safeDomains = ConcurrentHashMap<String, Long>()

    // Global Whitelist (top benign domains)
    private val defaultWhitelist = setOf(
        "google.com",
        "youtube.com",
        "cloudflare.com",
        "apple.com",
        "microsoft.com",
        "github.com",
        "wikipedia.org",
        "amazon.com"
    )

    init {
        for (domain in defaultWhitelist) {
            safeDomains[domain] = System.currentTimeMillis()
        }
    }

    fun isKnownSafe(domain: String): Boolean {
        val clean = domain.trim().lowercase().trimEnd('.')
        if (safeDomains.containsKey(clean)) return true

        // Subdomain check
        for (safe in safeDomains.keys) {
            if (clean.endsWith(".$safe")) return true
        }
        return false
    }

    fun isKnownMalicious(domain: String): Boolean {
        val clean = domain.trim().lowercase().trimEnd('.')
        if (maliciousDomains.containsKey(clean)) return true

        for (bad in maliciousDomains.keys) {
            if (clean.endsWith(".$bad")) return true
        }
        return false
    }

    fun getThreatRecord(domain: String): CachedDomainRecord? {
        val clean = domain.trim().lowercase().trimEnd('.')
        maliciousDomains[clean]?.let { return it }

        for ((bad, record) in maliciousDomains) {
            if (clean.endsWith(".$bad")) return record
        }
        return null
    }

    fun markMalicious(domain: String, score: Int, reason: String?, aiSummary: String? = null) {
        val clean = domain.trim().lowercase().trimEnd('.')
        maliciousDomains[clean] = CachedDomainRecord(
            domain = clean,
            isMalicious = true,
            score = score,
            reason = reason,
            timestamp = System.currentTimeMillis(),
            aiSummary = aiSummary
        )
        safeDomains.remove(clean)
    }

    fun markSafe(domain: String) {
        val clean = domain.trim().lowercase().trimEnd('.')
        safeDomains[clean] = System.currentTimeMillis()
        maliciousDomains.remove(clean)
    }

    /**
     * Records a Dispatcher inspection response (full sandbox verdict or high-confidence provisional AI triage).
     * Returns the action taken: "MALICIOUS", "AI_PROVISIONAL_BLOCK", "SAFE", or null if still pending.
     */
    fun recordInspectionResult(domain: String, response: InspectionResponse): String? {
        val v = response.verdict
        if (v != null) {
            val effectiveScore = if (v.score > 0) v.score else (v.risk_score ?: 0)
            val primaryReason = v.reasons?.firstOrNull() ?: v.threat_reasons?.firstOrNull()
            val aiSummary = formatAiSummary(response.ai_triage, v.ai_page_intent)

            return if (v.verdict == "MALICIOUS" || v.verdict == "CRITICAL_MALICIOUS") {
                markMalicious(domain, effectiveScore, primaryReason, aiSummary)
                "MALICIOUS"
            } else if (v.verdict == "SAFE") {
                markSafe(domain)
                "SAFE"
            } else {
                null
            }
        }

        val triage = response.ai_triage
        if (triage != null &&
            triage.predicted_class != "benign" &&
            triage.risk_score >= AI_PROVISIONAL_BLOCK_THRESHOLD
        ) {
            val signalReason = triage.signals?.firstOrNull()
                ?: "High-confidence AI URL triage: ${triage.predicted_class}"
            val aiSummary = formatAiSummary(triage, null)
            markMalicious(domain, triage.risk_score, signalReason, aiSummary)
            return "AI_PROVISIONAL_BLOCK"
        }

        return null
    }

    fun formatAiSummary(triage: AiTriageSummary?, pageIntent: AiPageIntent?): String? {
        val parts = mutableListOf<String>()
        if (pageIntent != null && pageIntent.predicted_class != "benign_content") {
            val pct = (pageIntent.threat_probability * 100.0).roundToInt()
            parts.add("Page AI: ${pageIntent.predicted_class} ($pct%)")
        }
        if (triage != null && triage.predicted_class != "benign") {
            val pct = (triage.threat_probability * 100.0).roundToInt()
            parts.add("URL AI: ${triage.predicted_class} ($pct%)")
        }
        return if (parts.isEmpty()) null else parts.joinToString(" • ")
    }

    fun clear() {
        maliciousDomains.clear()
        safeDomains.clear()
        for (domain in defaultWhitelist) {
            safeDomains[domain] = System.currentTimeMillis()
        }
    }
}
