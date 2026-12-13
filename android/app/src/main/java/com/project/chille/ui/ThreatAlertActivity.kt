package com.project.chille.ui

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

class ThreatAlertActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val domain = intent.getStringExtra("domain") ?: "unknown-target.com"
        val riskScore = intent.getIntExtra("risk_score", 90)
        val reason = intent.getStringExtra("reason") ?: "Malicious drive-by payload detected by Project Chille"
        val aiSummary = intent.getStringExtra("ai_summary")

        setContent {
            MaterialTheme {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Color(0xCC000000)),
                    contentAlignment = Alignment.Center
                ) {
                    ThreatCard(
                        domain = domain,
                        riskScore = riskScore,
                        reason = reason,
                        aiSummary = aiSummary,
                        onDismiss = { finish() },
                        onOpenSafeView = {
                            val safeIntent = Intent(this@ThreatAlertActivity, SafeViewActivity::class.java).apply {
                                putExtra("target_url", "http://$domain")
                            }
                            startActivity(safeIntent)
                            finish()
                        }
                    )
                }
            }
        }
    }
}

@Composable
fun ThreatCard(
    domain: String,
    riskScore: Int,
    reason: String,
    aiSummary: String? = null,
    onDismiss: () -> Unit,
    onOpenSafeView: () -> Unit
) {
    Card(
        modifier = Modifier
            .fillMaxWidth(0.9f)
            .padding(16.dp),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF1E1E2E))
    ) {
        Column(
            modifier = Modifier.padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Text(
                text = "THREAT CONTAINED",
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold,
                color = Color(0xFFEF4444)
            )

            Text(
                text = "Project Chille blocked access to:",
                fontSize = 14.sp,
                color = Color(0xFF94A3B8)
            )

            Text(
                text = domain,
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold,
                color = Color.White
            )

            // Risk Score Badge
            Row(
                modifier = Modifier
                    .background(Color(0x33EF4444), RoundedCornerShape(8.dp))
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "RISK SCORE: $riskScore / 100",
                    fontWeight = FontWeight.Bold,
                    color = Color(0xFFEF4444),
                    fontSize = 14.sp
                )
            }

            Text(
                text = reason,
                fontSize = 13.sp,
                color = Color(0xFFCBD5E1)
            )

            if (!aiSummary.isNullOrBlank()) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(Color(0x2238BDF8), RoundedCornerShape(8.dp))
                        .padding(horizontal = 12.dp, vertical = 8.dp)
                ) {
                    Text(
                        text = aiSummary,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                        color = Color(0xFF7DD3FC)
                    )
                }
            }

            Spacer(modifier = Modifier.height(8.dp))

            // Keep Blocked Button (Primary Default)
            Button(
                onClick = onDismiss,
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFEF4444)),
                shape = RoundedCornerShape(10.dp)
            ) {
                Text(text = "Keep Blocked (Recommended)", fontWeight = FontWeight.Bold)
            }

            // Safe View Streaming Button (Secondary)
            OutlinedButton(
                onClick = onOpenSafeView,
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = Color(0xFF38BDF8)),
                shape = RoundedCornerShape(10.dp)
            ) {
                Text(text = "Preview in Isolated Safe View")
            }
        }
    }
}
