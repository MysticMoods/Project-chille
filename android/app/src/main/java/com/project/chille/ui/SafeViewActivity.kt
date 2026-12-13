package com.project.chille.ui

import android.annotation.SuppressLint
import android.os.Bundle
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView

class SafeViewActivity : ComponentActivity() {

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val targetUrl = intent.getStringExtra("target_url") ?: "about:blank"

        setContent {
            MaterialTheme {
                Column(modifier = Modifier.fillMaxSize()) {
                    // Safe View Banner
                    Surface(
                        color = Color(0xFF0F766E),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "Project Chille - Isolated Safe View (Scripts & Downloads Blocked)",
                            color = Color.White,
                            modifier = Modifier.padding(12.dp)
                        )
                    }

                    AndroidView(
                        factory = { ctx ->
                            WebView(ctx).apply {
                                // Hardened Sandbox configuration
                                settings.javaScriptEnabled = false // Disable JS to prevent exploits
                                settings.allowFileAccess = false
                                settings.allowContentAccess = false
                                settings.setGeolocationEnabled(false)

                                // Block drive-by downloads completely
                                setDownloadListener { _, _, _, _, _ ->
                                    // Blocked
                                }

                                webViewClient = object : WebViewClient() {
                                    override fun shouldOverrideUrlLoading(
                                        view: WebView?,
                                        request: WebResourceRequest?
                                    ): Boolean {
                                        // Restrict navigation inside Safe View
                                        return false
                                    }
                                }

                                loadUrl(targetUrl)
                            }
                        },
                        modifier = Modifier.fillMaxSize()
                    )
                }
            }
        }
    }
}
