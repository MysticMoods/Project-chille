package com.project.chille.scout

import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.util.Log
import com.project.chille.db.ThreatRepository
import com.project.chille.network.DispatcherClient
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.net.URI

class ClipboardScout(
    private val context: Context,
    private val scope: CoroutineScope,
    private val dispatcherClient: DispatcherClient
) {
    private val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    private val clipListener = ClipboardManager.OnPrimaryClipChangedListener { onPrimaryClipChanged() }

    fun start() {
        clipboard.addPrimaryClipChangedListener(clipListener)
    }

    fun stop() {
        clipboard.removePrimaryClipChangedListener(clipListener)
    }

    private fun onPrimaryClipChanged() {
        if (!clipboard.hasPrimaryClip()) return

        val description = clipboard.primaryClipDescription ?: return
        if (!description.hasMimeType(ClipDescription.MIMETYPE_TEXT_PLAIN) &&
            !description.hasMimeType(ClipDescription.MIMETYPE_TEXT_HTML)) {
            return
        }

        val clip = clipboard.primaryClip ?: return
        if (clip.itemCount == 0) return

        val item = clip.getItemAt(0)
        val text = item.text ?: item.coerceToText(context) ?: return

        val urls = UrlExtractor.extractUrls(text)
        if (urls.isEmpty()) return

        Log.d(TAG, "Clipboard Scout captured ${urls.size} candidate link(s)")

        for (url in urls) {
            scope.launch(Dispatchers.IO) {
                try {
                    val domain = URI(url).host ?: return@launch
                    if (ThreatRepository.isKnownSafe(domain) || ThreatRepository.isKnownMalicious(domain)) {
                        return@launch
                    }

                    val response = dispatcherClient.inspectLink(
                        url = url,
                        source = "clipboard",
                        holdTimeoutMs = 2000
                    )

                    if (response != null) {
                        val action = ThreatRepository.recordInspectionResult(domain, response)
                        if (action == "MALICIOUS" || action == "AI_PROVISIONAL_BLOCK") {
                            Log.w(TAG, "[THREAT IN CLIPBOARD ($action)] Domain: $domain")
                        }
                    }
                } catch (e: Exception) {
                    Log.e(TAG, "Clipboard Scout dispatch failed", e)
                }
            }
        }
    }

    companion object {
        private const val TAG = "ClipboardScout"
    }
}
