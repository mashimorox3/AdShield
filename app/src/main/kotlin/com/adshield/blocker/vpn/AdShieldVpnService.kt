package com.adshield.blocker.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.media.AudioManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.adshield.blocker.MainActivity
import com.adshield.blocker.data.AdShieldRepository
import com.adshield.blocker.dns.BlockDecision
import com.adshield.blocker.dns.DnsCache
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Battery-optimized Local-only Android VpnService that intercepts DNS packets (IPv4 & IPv6):
 * - Replies to blocked ad/tracker domains in <0.1ms with 1-hour sinkhole TTL
 * - Serves repeated clean queries directly from an in-memory LRU TTL DnsCache (saving radio wakeups)
 * - Runs on low-priority background threads with dynamic 0..4 worker pool (0 threads when idle)
 */
class AdShieldVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null
    private var readerThread: Thread? = null
    private var forwardExecutor: ThreadPoolExecutor? = null
    private var appResolver: AppAttributionResolver? = null
    private var audioManager: AudioManager? = null
    private var screenReceiverRegistered = false
    private val isRunning = AtomicBoolean(false)
    private val writeLock = Any()
    private val dnsCache = DnsCache(maxEntries = 1500)

    // Event-driven screen-off tracking (zero WakeLocks, zero timers)
    @Volatile
    private var screenOffAtElapsedMs: Long = 0L

    private val screenStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    screenOffAtElapsedMs = SystemClock.elapsedRealtime()
                    AdShieldRepository.flushStats()
                }
                Intent.ACTION_SCREEN_ON, Intent.ACTION_USER_PRESENT -> {
                    screenOffAtElapsedMs = 0L
                    AdShieldRepository.setScreenOffFreezeActive(false)
                }
            }
        }
    }

    @Volatile
    private var cachedUpstreamIp: String? = null
    @Volatile
    private var cachedUpstreamAddress: InetAddress? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        AdShieldRepository.init(this)
        return when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                stopSelf()
                START_NOT_STICKY
            }
            ACTION_RESTART -> {
                stopVpn()
                startVpn()
                START_STICKY
            }
            ACTION_CLEAR_CACHE -> {
                dnsCache.clear()
                cachedUpstreamIp = null
                cachedUpstreamAddress = null
                START_STICKY
            }
            else -> {
                if (!isRunning.get()) {
                    startVpn()
                }
                START_STICKY
            }
        }
    }

    override fun onRevoke() {
        stopVpn()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun startVpn() {
        // Ensure WireGuard region VPN is off (Android allows only 1 active VPN)
        WireGuardManager.disconnectIfActive()

        createNotificationChannel()
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        try {
            val builder = Builder()
                .setSession("AdShield Local DNS")
                .setMtu(1500)
                // IPv4 virtual tunnel & DNS sinkhole endpoint
                .addAddress(VPN_IPV4_ADDRESS, 32)
                .addDnsServer(VPN_IPV4_DNS)
                .addRoute(VPN_IPV4_DNS, 32)
                // IPv6 virtual tunnel & DNS sinkhole endpoint (prevents carrier IPv6 DNS leaks)
                .addAddress(VPN_IPV6_ADDRESS, 128)
                .addDnsServer(VPN_IPV6_DNS)
                .addRoute(VPN_IPV6_DNS, 128)

            // Never route our own app through the VPN so upstream DNS sockets don't loop
            runCatching { builder.addDisallowedApplication(packageName) }

            // Zero-latency direct bypass for user-whitelisted apps + Priority Messaging/Social/Banking apps
            for (pkg in AdShieldRepository.resolveEffectiveVpnBypassPackages(this)) {
                runCatching { builder.addDisallowedApplication(pkg) }
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            val fd = builder.establish()
            if (fd == null) {
                Log.e(TAG, "VpnService.Builder.establish() returned null")
                stopVpn()
                stopSelf()
                return
            }

            dnsCache.clear()
            appResolver = AppAttributionResolver(this)
            audioManager = getSystemService(Context.AUDIO_SERVICE) as? AudioManager
            registerScreenStateReceiver()
            tunInterface = fd
            isRunning.set(true)
            AdShieldRepository.setVpnRunning(true)

            // Dynamic pool: 0 core threads when idle, scales up to 4 lightweight threads under load
            forwardExecutor = ThreadPoolExecutor(
                0,
                4,
                20L,
                TimeUnit.SECONDS,
                LinkedBlockingQueue(64),
                ThreadPoolExecutor.DiscardOldestPolicy()
            )
            readerThread = Thread({
                Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND)
                runPacketLoop(fd)
            }, "AdShield-VpnReader").apply {
                isDaemon = true
                start()
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start local VPN", e)
            stopVpn()
            stopSelf()
        }
    }

    private fun stopVpn() {
        isRunning.set(false)
        AdShieldRepository.setVpnRunning(false)
        AdShieldRepository.flushStats()

        dnsCache.clear()
        unregisterScreenStateReceiver()
        screenOffAtElapsedMs = 0L
        AdShieldRepository.setScreenOffFreezeActive(false)
        appResolver?.clearCache()
        appResolver = null
        audioManager = null
        runCatching { tunInterface?.close() }
        tunInterface = null

        readerThread?.interrupt()
        readerThread = null

        forwardExecutor?.shutdownNow()
        forwardExecutor = null

        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    private fun runPacketLoop(tunFd: ParcelFileDescriptor) {
        val inputStream = FileInputStream(tunFd.fileDescriptor)
        val outputStream = FileOutputStream(tunFd.fileDescriptor)
        val buffer = ByteArray(4096)

        while (isRunning.get() && !Thread.currentThread().isInterrupted) {
            val length = try {
                inputStream.read(buffer)
            } catch (_: Exception) {
                break
            }
            if (length <= 0) continue

            val request = DnsPacket.parseIpPacket(buffer, length) ?: continue
            val domain = request.domain

            when (AdShieldRepository.blocklist.evaluate(domain)) {
                BlockDecision.BLOCKED_AD -> {
                    val blockedDns = DnsPacket.buildBlockedDnsResponse(request)
                    val responsePacket = DnsPacket.buildUdpResponsePacket(request, blockedDns)
                    writeToTun(outputStream, responsePacket)
                    val attr = appResolver?.resolve(request)
                    AdShieldRepository.recordDnsQuery(
                        domain = domain,
                        blocked = true,
                        source = "Quảng cáo",
                        attribution = attr,
                        isBackgroundTracker = false
                    )
                    continue
                }
                BlockDecision.BLOCKED_BACKGROUND_TRACKER -> {
                    val blockedDns = DnsPacket.buildBlockedDnsResponse(request)
                    val responsePacket = DnsPacket.buildUdpResponsePacket(request, blockedDns)
                    writeToTun(outputStream, responsePacket)
                    val attr = appResolver?.resolve(request)
                    AdShieldRepository.recordBackgroundTrackerBlocked(domain, attribution = attr)
                    continue
                }
                BlockDecision.ALLOWED_PUSH_SAFE -> Unit
                BlockDecision.ALLOWED -> {
                    // Screen-Off Deep Freeze: block non-essential background wakeups while locked,
                    // keeping Push/Messaging/Banking, Keep-Alive multitasking apps, and active audio 100% open
                    val frozenAttr = checkScreenOffFreeze(request, domain)
                    if (frozenAttr != null) {
                        val frozenDns = DnsPacket.buildBlockedDnsResponse(
                            request = request,
                            ttlSeconds = DnsPacket.SCREEN_OFF_FREEZE_TTL_SECONDS
                        )
                        val responsePacket = DnsPacket.buildUdpResponsePacket(request, frozenDns)
                        writeToTun(outputStream, responsePacket)
                        AdShieldRepository.recordDnsQuery(
                            domain = domain,
                            blocked = true,
                            source = "Khóa màn hình",
                            attribution = frozenAttr,
                            isBackgroundTracker = true
                        )
                        continue
                    }
                }
            }

            // Battery Saver: serve directly from in-memory TTL cache without waking radio
            val cachedResponse = dnsCache.get(
                domain = domain,
                qType = request.qType,
                txId0 = request.dnsPayload[0],
                txId1 = request.dnsPayload[1]
            )
            if (cachedResponse != null) {
                val responsePacket = DnsPacket.buildUdpResponsePacket(request, cachedResponse)
                writeToTun(outputStream, responsePacket)
                val attr = if (AdShieldRepository.dnsLoggingEnabled.value) appResolver?.resolve(request) else null
                AdShieldRepository.recordCacheHit(domain, attribution = attr)
                continue
            }

            val attr = if (AdShieldRepository.dnsLoggingEnabled.value) appResolver?.resolve(request) else null
            AdShieldRepository.recordDnsQuery(domain, blocked = false, source = "VPN", attribution = attr)
            val executor = forwardExecutor ?: continue
            runCatching {
                executor.execute {
                    forwardDnsQuery(request, outputStream)
                }
            }
        }
    }

    private fun registerScreenStateReceiver() {
        if (screenReceiverRegistered) return
        val powerManager = getSystemService(Context.POWER_SERVICE) as? PowerManager
        screenOffAtElapsedMs = if (powerManager?.isInteractive == false) {
            SystemClock.elapsedRealtime()
        } else {
            0L
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
        }
        ContextCompat.registerReceiver(
            this,
            screenStateReceiver,
            filter,
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        screenReceiverRegistered = true
    }

    private fun unregisterScreenStateReceiver() {
        if (!screenReceiverRegistered) return
        runCatching { unregisterReceiver(screenStateReceiver) }
        screenReceiverRegistered = false
    }

    /**
     * Returns non-null [AppAttribution] if the query should be frozen while the screen is locked,
     * or null if it should be allowed through normally.
     */
    private fun checkScreenOffFreeze(
        request: DnsPacket.ParsedUdpDnsRequest,
        domain: String
    ): AppAttribution? {
        if (!AdShieldRepository.screenOffDeepFreeze.value) return null
        val offAt = screenOffAtElapsedMs
        if (offAt <= 0L) return null
        if (SystemClock.elapsedRealtime() - offAt < SCREEN_OFF_GRACE_MS) return null

        AdShieldRepository.setScreenOffFreezeActive(true)

        // 1. Always allow Push Notification, Messaging & Banking Safe-List domains with 0 delay
        if (AdShieldRepository.blocklist.isProtectedPushOrMessagingDomain(domain)) {
            return null
        }

        // 2. Keep media/music streaming alive when user is listening with screen off
        if (audioManager?.isMusicActive == true) {
            return null
        }

        // 3. Always allow user's Keep-Alive multitasking apps and priority realtime packages
        val attr = appResolver?.resolve(request)
            ?: AppAttributionResolver.inferFromDomain(domain)
        val pkg = attr.packageName
        if (pkg != null) {
            if (pkg in AdShieldRepository.keepAliveApps.value) return null
            if (AdShieldRepository.isPriorityRealtimePackage(pkg)) return null
        }

        return attr
    }

    private fun resolveUpstreamAddress(ip: String): InetAddress {
        val currentIp = cachedUpstreamIp
        val currentAddr = cachedUpstreamAddress
        if (currentIp == ip && currentAddr != null) return currentAddr
        val resolved = InetAddress.getByName(ip)
        cachedUpstreamIp = ip
        cachedUpstreamAddress = resolved
        return resolved
    }

    private fun forwardDnsQuery(
        request: DnsPacket.ParsedUdpDnsRequest,
        outputStream: FileOutputStream
    ) {
        if (!isRunning.get()) return
        val upstreamIp = AdShieldRepository.upstreamDns.value
        var socket: DatagramSocket? = null
        try {
            socket = DatagramSocket()
            if (!protect(socket)) {
                Log.w(TAG, "Failed to protect upstream UDP socket")
                return
            }
            socket.soTimeout = UPSTREAM_TIMEOUT_MS
            val upstreamAddress = resolveUpstreamAddress(upstreamIp)
            val sendPacket = DatagramPacket(
                request.dnsPayload,
                request.dnsPayload.size,
                upstreamAddress,
                DnsPacket.DNS_PORT
            )
            socket.send(sendPacket)

            val recvBuffer = ByteArray(2048)
            val recvPacket = DatagramPacket(recvBuffer, recvBuffer.size)
            socket.receive(recvPacket)

            val dnsResponse = recvBuffer.copyOf(recvPacket.length)
            dnsCache.put(request.domain, request.qType, dnsResponse)
            val responseIpPacket = DnsPacket.buildUdpResponsePacket(request, dnsResponse)
            writeToTun(outputStream, responseIpPacket)
        } catch (_: Exception) {
            // Timeout or socket closed during shutdown; client will retry gracefully
        } finally {
            runCatching { socket?.close() }
        }
    }

    private fun writeToTun(outputStream: FileOutputStream, packet: ByteArray) {
        if (!isRunning.get()) return
        synchronized(writeLock) {
            runCatching {
                outputStream.write(packet)
            }
        }
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            "AdShield VPN Bảo vệ",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Hiển thị trạng thái chặn quảng cáo cục bộ của AdShield"
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, AdShieldVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("AdShield đang bảo vệ (Tiết kiệm pin)")
            .setContentText("Lọc DNS cục bộ + Cache (${AdShieldRepository.blocklistSize.value} domain)")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .setSilent(true)
            .setContentIntent(openIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Tắt VPN", stopIntent)
            .build()
    }

    companion object {
        private const val TAG = "AdShieldVpnService"
        private const val CHANNEL_ID = "adshield_vpn_channel"
        private const val NOTIFICATION_ID = 1001
        private const val UPSTREAM_TIMEOUT_MS = 3000
        private const val SCREEN_OFF_GRACE_MS = 15_000L

        private const val VPN_IPV4_ADDRESS = "10.111.222.1"
        private const val VPN_IPV4_DNS = "10.111.222.2"
        private const val VPN_IPV6_ADDRESS = "fd00:1:fd00:1:fd00:1:fd00:1"
        private const val VPN_IPV6_DNS = "fd00:1:fd00:1:fd00:1:fd00:2"

        const val ACTION_START = "com.adshield.blocker.action.START_VPN"
        const val ACTION_STOP = "com.adshield.blocker.action.STOP_VPN"
        const val ACTION_RESTART = "com.adshield.blocker.action.RESTART_VPN"
        const val ACTION_CLEAR_CACHE = "com.adshield.blocker.action.CLEAR_DNS_CACHE"

        fun start(context: Context) {
            val intent = Intent(context, AdShieldVpnService::class.java).apply {
                action = ACTION_START
            }
            context.startForegroundService(intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, AdShieldVpnService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }

        fun restartIfRunning(context: Context) {
            if (AdShieldRepository.vpnRunning.value) {
                val intent = Intent(context, AdShieldVpnService::class.java).apply {
                    action = ACTION_RESTART
                }
                context.startForegroundService(intent)
            }
        }

        fun clearCacheIfRunning(context: Context) {
            if (AdShieldRepository.vpnRunning.value) {
                val intent = Intent(context, AdShieldVpnService::class.java).apply {
                    action = ACTION_CLEAR_CACHE
                }
                context.startService(intent)
            }
        }
    }
}
