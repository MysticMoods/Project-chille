package com.project.chille.scout

import android.app.Notification
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import com.project.chille.db.ThreatRepository
import com.project.chille.network.DispatcherClient
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.net.URI

class NotificationScoutService : NotificationListenerService() {

    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val dispatcherClient = DispatcherClient()

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        super.onNotificationPosted(sbn)
        if (sbn == null) return

        val pkgName = sbn.packageName ?: ""
        // Do not intercept own app notifications
        if (pkgName == packageName) return

        val extras = sbn.notification?.extras ?: return

        // Extract title, text, big text into transient memory
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)
        val text = extras.getCharSequence(Notification.EXTRA_TEXT)
        val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)

        val extractedUrls = mutableListOf<String>()
        extractedUrls.addAll(UrlExtractor.extractUrls(title))
        extractedUrls.addAll(UrlExtractor.extractUrls(text))
        extractedUrls.addAll(UrlExtractor.extractUrls(bigText))

        if (extractedUrls.isEmpty()) return

        Log.d(TAG, "Scout discovered ${extractedUrls.size} link(s) from notification: [REDACTED_PKG]")

        // Proactively inspect each link via Dispatcher
        for (rawUrl in extractedUrls) {
            serviceScope.launch {
                try {
                    val domain = URI(rawUrl).host ?: return@launch
                    // If domain is already known, skip remote dispatch
                    if (ThreatRepository.isKnownSafe(domain) || ThreatRepository.isKnownMalicious(domain)) {
                        return@launch
                    }

                    val response = dispatcherClient.inspectLink(
                        url = rawUrl,
                        source = "notification",
                        holdTimeoutMs = 3000
                    )

                    if (response != null) {
                        val action = ThreatRepository.recordInspectionResult(domain, response)
                        if (action == "MALICIOUS" || action == "AI_PROVISIONAL_BLOCK") {
                            Log.w(TAG, "[THREAT DETECTED IN NOTIFICATION ($action)] Domain: $domain")
                        }
                    }
                } catch (e: Exception) {
                    Log.e(TAG, "Scout dispatch failed", e)
                }
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        serviceScope.cancel()
    }

    companion object {
        private const val TAG = "ChilleScout"
    }
}
