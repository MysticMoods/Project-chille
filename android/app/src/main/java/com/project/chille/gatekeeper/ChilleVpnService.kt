package com.project.chille.gatekeeper

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import com.project.chille.network.DispatcherClient
import com.project.chille.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException

class ChilleVpnService : VpnService() {

    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var vpnInterface: ParcelFileDescriptor? = null
    private var packetLoopJob: Job? = null
    private var isRunning = false

    private lateinit var dnsHoldEngine: DnsHoldEngine
    private val dispatcherClient = DispatcherClient()

    override fun onCreate() {
        super.onCreate()
        dnsHoldEngine = DnsHoldEngine(
            context = applicationContext,
            scope = serviceScope,
            dispatcherClient = dispatcherClient,
            upstreamDns = "1.1.1.1",
            protectSocket = { socket -> protect(socket) }
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return START_NOT_STICKY
        }

        startForegroundService()
        startVpn()
        return START_STICKY
    }

    private fun startVpn() {
        if (isRunning) return
        isRunning = true

        try {
            // Establish targeted DNS loopback TUN interface (Zero-Leakage)
            val builder = Builder()
                .setSession("ProjectChilleGatekeeper")
                .setMtu(1500)
                .addAddress("10.254.1.1", 32)
                .addDnsServer("10.254.1.2")
                // Route strictly locked to synthetic DNS server address (Never routes personal data)
                .addRoute("10.254.1.2", 32)
                .setBlocking(true)

            vpnInterface = builder.establish()
            if (vpnInterface == null) {
                Log.e(TAG, "Failed to establish TUN interface")
                stopSelf()
                return
            }

            Log.i(TAG, "[GATEKEEPER ACTIVE] TUN interface established at 10.254.1.1/32 -> DNS: 10.254.1.2")

            val fd = vpnInterface!!.fileDescriptor
            val inputStream = FileInputStream(fd)
            val outputStream = FileOutputStream(fd)

            packetLoopJob = serviceScope.launch(Dispatchers.IO) {
                val buffer = ByteArray(1500)
                while (isRunning) {
                    try {
                        val length = inputStream.read(buffer)
                        if (length > 0) {
                            processPacket(buffer, length, outputStream)
                        }
                    } catch (e: IOException) {
                        if (isRunning) {
                            Log.e(TAG, "TUN packet read error", e)
                        }
                        break
                    }
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error starting Gatekeeper VPN", e)
            stopSelf()
        }
    }

    private fun processPacket(buffer: ByteArray, length: Int, outputStream: FileOutputStream) {
        // 1. Check for Port 853 Private DNS (DoT) connection attempt
        val resetPacket = DoTResetSynthesizer.synthesizeReset(buffer, length)
        if (resetPacket != null) {
            synchronized(outputStream) {
                try {
                    outputStream.write(resetPacket)
                } catch (e: IOException) {
                    Log.e(TAG, "Error writing TCP RST packet to TUN", e)
                }
            }
            return
        }

        // 2. Check for UDP Port 53 DNS Query
        val dnsQuery = DnsPacketParser.parse(buffer, length)
        if (dnsQuery != null) {
            serviceScope.launch {
                dnsHoldEngine.handleQuery(dnsQuery) { responseBytes ->
                    synchronized(outputStream) {
                        try {
                            outputStream.write(responseBytes)
                        } catch (e: IOException) {
                            Log.e(TAG, "Error writing DNS reply to TUN", e)
                        }
                    }
                }
            }
        }
    }

    private fun stopVpn() {
        isRunning = false
        packetLoopJob?.cancel()
        try {
            vpnInterface?.close()
        } catch (e: Exception) {
            Log.e(TAG, "Error closing TUN interface", e)
        }
        vpnInterface = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        Log.i(TAG, "[GATEKEEPER STOPPED] Loopback TUN released cleanly")
    }

    override fun onDestroy() {
        super.onDestroy()
        stopVpn()
        serviceScope.cancel()
    }

    private fun startForegroundService() {
        val channelId = "chille_gatekeeper_channel"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                channelId,
                "Project Chille Protection",
                NotificationManager.IMPORTANCE_LOW
            )
            val manager = getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(channel)
        }

        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )

        val notification = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, channelId)
                .setContentTitle("Project Chille Active")
                .setContentText("Proactive zero-leakage threat containment running")
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(pendingIntent)
                .build()
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
                .setContentTitle("Project Chille Active")
                .setContentText("Proactive zero-leakage threat containment running")
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(pendingIntent)
                .build()
        }

        startForeground(1001, notification)
    }

    companion object {
        const val ACTION_STOP = "com.project.chille.STOP_VPN"
        private const val TAG = "ChilleVpn"
    }
}
