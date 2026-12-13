package com.project.chille.gatekeeper

import android.content.Context
import android.content.Intent
import android.util.Log
import com.project.chille.db.ThreatRepository
import com.project.chille.network.DispatcherClient
import com.project.chille.ui.ThreatAlertActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.security.MessageDigest

class DnsHoldEngine(
    private val context: Context,
    private val scope: CoroutineScope,
    private val dispatcherClient: DispatcherClient,
    private val upstreamDns: String = "1.1.1.1",
    private val protectSocket: (DatagramSocket) -> Unit
) {

    /**
     * Evaluates an incoming DNS query against the threat matrix and returns the response bytes,
     * or null if the response is forwarded directly to upstream asynchronously.
     */
    suspend fun handleQuery(query: DnsQuery, sendToTun: (ByteArray) -> Unit) {
        val domain = query.domain

        // 1. Instant Block for Known Threats (< 0.1ms)
        if (ThreatRepository.isKnownMalicious(domain)) {
            Log.w(TAG, "[INSTANT NXDOMAIN] Blocked malicious domain query: $domain")
            val nxdomainPacket = NxdomainSynthesizer.synthesize(query)
            sendToTun(nxdomainPacket)
            triggerThreatAlert(domain)
            return
        }

        // 2. Instant Resolution for Known Safe / Whitelisted Domains (< 1ms)
        if (ThreatRepository.isKnownSafe(domain)) {
            forwardUpstreamAsync(query, sendToTun)
            return
        }

        // 3. Domain is UNKNOWN: Hold for up to 1500ms while checking Dispatcher
        Log.i(TAG, "[DNS HOLD] Unknown domain: $domain - Holding query for up to 1500ms")
        val domainHash = sha256("http://$domain/")

        val verdict = withTimeoutOrNull(1500) {
            // Poll dispatcher every 150ms for verdict
            var v = dispatcherClient.queryVerdictByHash(domainHash)
            var elapsed = 0L
            while (v == null && elapsed < 1400) {
                delay(150)
                elapsed += 150
                v = dispatcherClient.queryVerdictByHash(domainHash)
            }
            v
        }

        if (verdict != null && (verdict.verdict == "MALICIOUS" || verdict.verdict == "CRITICAL_MALICIOUS")) {
            val score = if (verdict.score > 0) verdict.score else (verdict.risk_score ?: 90)
            val reason = verdict.reasons?.firstOrNull() ?: verdict.threat_reasons?.firstOrNull()
            val aiSummary = ThreatRepository.formatAiSummary(null, verdict.ai_page_intent)
            Log.w(TAG, "[DNS HOLD RESOLVED -> MALICIOUS] Blocking $domain, Score: $score")
            ThreatRepository.markMalicious(domain, score, reason, aiSummary)
            val nxdomainPacket = NxdomainSynthesizer.synthesize(query)
            sendToTun(nxdomainPacket)
            triggerThreatAlert(domain)
        } else {
            // If Safe or Timeout: forward upstream
            if (verdict != null && verdict.verdict == "SAFE") {
                ThreatRepository.markSafe(domain)
            } else {
                Log.d(TAG, "[DNS HOLD TIMEOUT] Hold expired for $domain, failing open to preserve network connectivity")
            }
            forwardUpstreamAsync(query, sendToTun)
        }
    }

    private fun forwardUpstreamAsync(query: DnsQuery, sendToTun: (ByteArray) -> Unit) {
        scope.launch(Dispatchers.IO) {
            var socket: DatagramSocket? = null
            try {
                socket = DatagramSocket()
                protectSocket(socket) // Protect socket from being routed back into TUN
                socket.soTimeout = 2000

                // Forward original DNS payload to upstream DNS (e.g. 1.1.1.1:53)
                val upstreamIp = InetAddress.getByName(upstreamDns)
                val sendPacket = DatagramPacket(
                    query.rawPacket,
                    query.dnsOffset,
                    query.dnsLength,
                    upstreamIp,
                    53
                )
                socket.send(sendPacket)

                // Receive upstream DNS reply
                val recvBuf = ByteArray(1500)
                val recvPacket = DatagramPacket(recvBuf, recvBuf.size)
                socket.receive(recvPacket)

                // Wrap upstream DNS reply in synthetic IPv4/UDP frame directed back to client
                val dnsReplyLen = recvPacket.length
                val udpLen = 8 + dnsReplyLen
                val totalLen = 20 + udpLen
                val replyFrame = ByteArray(totalLen)

                // IPv4 Header
                replyFrame[0] = 0x45.toByte()
                replyFrame[2] = (totalLen ushr 8).toByte()
                replyFrame[3] = (totalLen and 0xFF).toByte()
                replyFrame[6] = 0x40.toByte() // Don't fragment
                replyFrame[8] = 64.toByte() // TTL
                replyFrame[9] = 17.toByte() // UDP
                System.arraycopy(query.dstIp, 0, replyFrame, 12, 4) // Src = 10.254.1.2
                System.arraycopy(query.srcIp, 0, replyFrame, 16, 4) // Dst = 10.254.1.1

                // UDP Header
                replyFrame[20] = 0x00.toByte()
                replyFrame[21] = 53.toByte() // Src Port = 53
                replyFrame[22] = (query.srcPort ushr 8).toByte()
                replyFrame[23] = (query.srcPort and 0xFF).toByte()
                replyFrame[24] = (udpLen ushr 8).toByte()
                replyFrame[25] = (udpLen and 0xFF).toByte()

                // DNS Payload
                System.arraycopy(recvBuf, 0, replyFrame, 28, dnsReplyLen)

                sendToTun(replyFrame)
            } catch (e: Exception) {
                Log.e(TAG, "Upstream DNS resolution error for ${query.domain}", e)
            } finally {
                socket?.close()
            }
        }
    }

    private fun triggerThreatAlert(domain: String) {
        val record = ThreatRepository.getThreatRecord(domain)
        val intent = Intent(context, ThreatAlertActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra("domain", domain)
            putExtra("risk_score", record?.score ?: 90)
            putExtra("reason", record?.reason ?: "Drive-by malware detected by Project Chille")
            if (!record?.aiSummary.isNullOrBlank()) {
                putExtra("ai_summary", record?.aiSummary)
            }
        }
        context.startActivity(intent)
    }

    private fun sha256(input: String): String {
        val md = MessageDigest.getInstance("SHA-256")
        val bytes = md.digest(input.toByteArray())
        return bytes.joinToString("") { "%02x".format(it) }
    }

    companion object {
        private const val TAG = "DnsHoldEngine"
    }
}
