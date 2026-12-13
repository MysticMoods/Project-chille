package com.project.chille.ui

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.provider.Settings
import android.text.TextUtils
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.project.chille.gatekeeper.ChilleVpnService
import com.project.chille.scout.NotificationScoutService

class MainActivity : ComponentActivity() {

    private var isVpnActive by mutableStateOf(false)
    private var isScoutPermissionGranted by mutableStateOf(false)

    private val vpnLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startGatekeeperService()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        updatePermissionStates()

        setContent {
            MaterialTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = Color(0xFF0F172A)
                ) {
                    DashboardScreen(
                        isVpnActive = isVpnActive,
                        isScoutActive = isScoutPermissionGranted,
                        onToggleVpn = { toggleVpn() },
                        onRequestScoutPermission = { requestNotificationPermission() }
                    )
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        updatePermissionStates()
    }

    private fun updatePermissionStates() {
        isScoutPermissionGranted = isNotificationServiceEnabled(this)
    }

    private fun toggleVpn() {
        if (isVpnActive) {
            val stopIntent = Intent(this, ChilleVpnService::class.java).apply {
                action = ChilleVpnService.ACTION_STOP
            }
            startService(stopIntent)
            isVpnActive = false
        } else {
            val vpnIntent = VpnService.prepare(this)
            if (vpnIntent != null) {
                vpnLauncher.launch(vpnIntent)
            } else {
                startGatekeeperService()
            }
        }
    }

    private fun startGatekeeperService() {
        val startIntent = Intent(this, ChilleVpnService::class.java)
        startService(startIntent)
        isVpnActive = true
    }

    private fun requestNotificationPermission() {
        val intent = Intent(Settings.ACTION_NOTIFICATION_LISTENER_DETAIL_SETTINGS).apply {
            putExtra(
                Settings.EXTRA_NOTIFICATION_LISTENER_COMPONENT_NAME,
                ComponentName(this@MainActivity, NotificationScoutService::class.java).flattenToString()
            )
        }
        startActivity(intent)
    }

    private fun isNotificationServiceEnabled(context: Context): Boolean {
        val pkgName = context.packageName
        val flat = Settings.Secure.getString(context.contentResolver, "enabled_notification_listeners")
        if (!TextUtils.isEmpty(flat)) {
            val names = flat.split(":")
            for (name in names) {
                val cn = ComponentName.unflattenFromString(name)
                if (cn != null && TextUtils.equals(pkgName, cn.packageName)) {
                    return true
                }
            }
        }
        return false
    }
}

@Composable
fun DashboardScreen(
    isVpnActive: Boolean,
    isScoutActive: Boolean,
    onToggleVpn: () -> Unit,
    onRequestScoutPermission: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(20.dp)
    ) {
        Spacer(modifier = Modifier.height(20.dp))

        Text(
            text = "PROJECT CHILLE",
            fontSize = 28.sp,
            fontWeight = FontWeight.Bold,
            color = Color(0xFF38BDF8)
        )
        Text(
            text = "Proactive Mobile Threat Containment",
            fontSize = 14.sp,
            color = Color(0xFF94A3B8)
        )

        Spacer(modifier = Modifier.height(20.dp))

        // Gatekeeper VPN Card
        StatusCard(
            title = "The Gatekeeper (DNS Loopback)",
            description = "Intercepts UDP Port 53 & resets Port 853 DoT with zero external proxying",
            isActive = isVpnActive,
            actionButtonText = if (isVpnActive) "Stop Protection" else "Activate Gatekeeper",
            onAction = onToggleVpn,
            buttonColor = if (isVpnActive) Color(0xFFEF4444) else Color(0xFF10B981)
        )

        // Scout Notification Card
        StatusCard(
            title = "The Scout (Notification / Clipboard)",
            description = "Captures links proactively with transient memory zeroing (Zero Log Invariant)",
            isActive = isScoutActive,
            actionButtonText = if (isScoutActive) "Scout Active" else "Grant Permission",
            onAction = onRequestScoutPermission,
            buttonColor = if (isScoutActive) Color(0xFF3B82F6) else Color(0xFFF59E0B)
        )
    }
}

@Composable
fun StatusCard(
    title: String,
    description: String,
    isActive: Boolean,
    actionButtonText: String,
    onAction: () -> Unit,
    buttonColor: Color
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF1E293B))
    ) {
        Column(
            modifier = Modifier.padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(text = title, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = Color.White)
                Badge(
                    containerColor = if (isActive) Color(0xFF10B981) else Color(0xFF64748B)
                ) {
                    Text(text = if (isActive) "ACTIVE" else "STANDBY", color = Color.White)
                }
            }
            Text(text = description, fontSize = 13.sp, color = Color(0xFF94A3B8))
            Button(
                onClick = onAction,
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(containerColor = buttonColor),
                shape = RoundedCornerShape(8.dp)
            ) {
                Text(text = actionButtonText, fontWeight = FontWeight.Bold)
            }
        }
    }
}
