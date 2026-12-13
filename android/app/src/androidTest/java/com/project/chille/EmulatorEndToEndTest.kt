package com.project.chille

import android.content.Intent
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.project.chille.db.ThreatRepository
import com.project.chille.network.DispatcherClient
import com.project.chille.ui.MainActivity
import com.project.chille.ui.ThreatAlertActivity
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class EmulatorEndToEndTest {

    @Before
    fun setUp() {
        ThreatRepository.clear()
    }

    @Test
    fun mainDashboardLaunchesCleanly() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                assertFalseOrNotFinishing(activity.isFinishing)
            }
        }
    }

    @Test
    fun liveDispatcherAndAiPipelineWorksFromEmulator() = runBlocking {
        // Host Dispatcher runs on port 8010 during emulator live tests (10.0.2.2 reaches host loopback)
        val client = DispatcherClient(baseUrl = "http://10.0.2.2:8010")

        // 1. Whitelisted URL -> instant SAFE
        val safeResp = client.inspectLink("https://google.com/search?q=chille", source = "manual", holdTimeoutMs = 1500)
        assertNotNull("Expected response from Dispatcher at 10.0.2.2:8010", safeResp)
        assertEquals("SAFE", safeResp?.verdict?.verdict)

        // 2. Uncached phishing URL with 40ms hold -> 202 PENDING + Stage 1 AI triage provisional block
        val aiResp = client.inspectLink("https://sbi-kyc-urgent-verify99.xyz/login/otp", source = "notification", holdTimeoutMs = 40)
        assertNotNull("Expected 202 response with Stage 1 ai_triage", aiResp)
        assertNotNull("Expected ai_triage populated", aiResp?.ai_triage)
        val action = ThreatRepository.recordInspectionResult("sbi-kyc-urgent-verify99.xyz", aiResp!!)
        assertEquals("AI_PROVISIONAL_BLOCK", action)
        assertTrue(ThreatRepository.isKnownMalicious("sbi-kyc-urgent-verify99.xyz"))

        // 3. Mock server drive-by APK scenario -> full Sandbox + Threat Analyzer + Stage 2 AI
        val detResp = client.inspectLink("http://127.0.0.1:9080/scenarios/drive-by", source = "clipboard", holdTimeoutMs = 8000)
        assertNotNull("Expected sandbox detonation verdict", detResp?.verdict)
        assertEquals("CRITICAL_MALICIOUS", detResp?.verdict?.verdict)
        assertNotNull("Expected Stage 2 ai_page_intent forwarded to Android", detResp?.verdict?.ai_page_intent)
        val detAction = ThreatRepository.recordInspectionResult("127.0.0.1", detResp!!)
        assertEquals("MALICIOUS", detAction)
    }

    @Test
    fun threatAlertActivityRendersAiSummaryCard() {
        val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
        val intent = Intent(ctx, ThreatAlertActivity::class.java).apply {
            putExtra("domain", "sbi-kyc-urgent-verify99.xyz")
            putExtra("risk_score", 99)
            putExtra("reason", "Brand keyword (sbi) outside registered domain")
            putExtra("ai_summary", "Page AI: credential_phishing (99%) • URL AI: phishing_credential (100%)")
        }
        ActivityScenario.launch<ThreatAlertActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                assertFalseOrNotFinishing(activity.isFinishing)
            }
        }
    }

    private fun assertFalseOrNotFinishing(finishing: Boolean) {
        assertTrue("Activity should remain active", !finishing)
    }
}
