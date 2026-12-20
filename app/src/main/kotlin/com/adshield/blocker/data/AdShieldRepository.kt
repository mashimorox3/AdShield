package com.adshield.blocker.data

import android.content.Context
import android.os.SystemClock
import com.adshield.blocker.R
import com.adshield.blocker.dns.DomainBlocklist
import com.adshield.blocker.vpn.AppAttribution
import com.adshield.blocker.vpn.AppAttributionResolver
import com.adshield.blocker.vpn.RegionVpnProfile
import com.adshield.blocker.vpn.WireGuardConfigHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.flow.updateAndGet
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong

data class DnsLogEntry(
    val id: Long,
    val timestampMillis: Long,
    val domain: String,
    val blocked: Boolean,
    val isBackgroundTracker: Boolean = false,
    val source: String = "VPN",
    val appName: String = "Hệ thống",
    val packageName: String? = null
)

data class AppBlockStats(
    val key: String,
    val appName: String,
    val packageName: String?,
    val isExactUid: Boolean,
    val adsBlocked: Long,
    val backgroundBlocked: Long,
    val lastSeenMillis: Long,
    val topDomains: List<Pair<String, Long>>
) {
    val totalBlocked: Long get() = adsBlocked + backgroundBlocked
}

data class UpstreamDnsOption(
    val name: String,
    val ip: String,
    val description: String
)

object AdShieldRepository {
    val dnsOptions = listOf(
        UpstreamDnsOption("Cloudflare", "1.1.1.1", "Nhanh nhất, bảo mật"),
        UpstreamDnsOption("AdGuard DNS", "94.140.14.14", "Chặn QC thêm ở tầng DNS"),
        UpstreamDnsOption("Quad9", "9.9.9.9", "Chặn mã độc & lừa đảo"),
        UpstreamDnsOption("Google", "8.8.8.8", "Ổn định cao")
    )

    private const val ONLINE_BLOCKLIST_FILENAME = "online_blocklist.txt"
    private const val REGION_PROFILES_FILENAME = "vpn_profiles.json"
    private const val APP_STATS_FILENAME = "app_stats.json"
    private const val ONLINE_BLOCKLIST_URL =
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
    private const val MAX_LOG_ENTRIES = 120
    private const val MAX_TRACKED_APPS = 200
    private const val MAX_DOMAINS_PER_APP = 20
    private const val STATS_EMIT_INTERVAL_MS = 1000L

    private class MutableAppStat(
        val key: String,
        var appName: String,
        var packageName: String?,
        var isExactUid: Boolean,
        var adsBlocked: Long = 0L,
        var backgroundBlocked: Long = 0L,
        var lastSeenMillis: Long = 0L,
        val domainCounts: HashMap<String, Long> = HashMap()
    ) {
        fun recordDomain(domain: String) {
            val prev = domainCounts[domain]
            if (prev != null) {
                domainCounts[domain] = prev + 1L
            } else if (domainCounts.size < MAX_DOMAINS_PER_APP) {
                domainCounts[domain] = 1L
            }
        }

        fun toSnapshot(): AppBlockStats {
            val top = domainCounts.entries
                .sortedByDescending { it.value }
                .take(8)
                .map { it.key to it.value }
            return AppBlockStats(
                key = key,
                appName = appName,
                packageName = packageName,
                isExactUid = isExactUid,
                adsBlocked = adsBlocked,
                backgroundBlocked = backgroundBlocked,
                lastSeenMillis = lastSeenMillis,
                topDomains = top
            )
        }
    }

    lateinit var prefs: AdShieldPreferences
        private set

    val blocklist = DomainBlocklist()

    private var appContext: Context? = null
    private val logSequence = AtomicLong(0L)

    // Lock-free hot counters to avoid StateFlow & disk overhead on every DNS packet
    private val rawBlockedCount = AtomicLong(0L)
    private val rawBackgroundBlockedCount = AtomicLong(0L)
    private val rawAllowedCount = AtomicLong(0L)
    private val rawCacheHitsCount = AtomicLong(0L)
    private val lastStatsEmitElapsed = AtomicLong(0L)

    private val appStatsLock = Any()
    private val appStatsMap = HashMap<String, MutableAppStat>()
    @Volatile
    private var appStatsDirty = false

    private val _vpnRunning = MutableStateFlow(false)
    val vpnRunning: StateFlow<Boolean> = _vpnRunning.asStateFlow()

    private val _blockedCount = MutableStateFlow(0L)
    val blockedCount: StateFlow<Long> = _blockedCount.asStateFlow()

    private val _backgroundBlockedCount = MutableStateFlow(0L)
    val backgroundBlockedCount: StateFlow<Long> = _backgroundBlockedCount.asStateFlow()

    private val _allowedCount = MutableStateFlow(0L)
    val allowedCount: StateFlow<Long> = _allowedCount.asStateFlow()

    private val _cacheHitsCount = MutableStateFlow(0L)
    val cacheHitsCount: StateFlow<Long> = _cacheHitsCount.asStateFlow()

    private val _appStats = MutableStateFlow<List<AppBlockStats>>(emptyList())
    val appStats: StateFlow<List<AppBlockStats>> = _appStats.asStateFlow()

    private val _blocklistSize = MutableStateFlow(0)
    val blocklistSize: StateFlow<Int> = _blocklistSize.asStateFlow()

    private val _isUpdatingBlocklist = MutableStateFlow(false)
    val isUpdatingBlocklist: StateFlow<Boolean> = _isUpdatingBlocklist.asStateFlow()

    private val _lastUpdateMessage = MutableStateFlow<String?>(null)
    val lastUpdateMessage: StateFlow<String?> = _lastUpdateMessage.asStateFlow()

    private val _upstreamDns = MutableStateFlow(AdShieldPreferences.DEFAULT_UPSTREAM_DNS)
    val upstreamDns: StateFlow<String> = _upstreamDns.asStateFlow()

    private val _dnsLoggingEnabled = MutableStateFlow(false)
    val dnsLoggingEnabled: StateFlow<Boolean> = _dnsLoggingEnabled.asStateFlow()

    private val _wireGuardAdBlockDns = MutableStateFlow(true)
    val wireGuardAdBlockDns: StateFlow<Boolean> = _wireGuardAdBlockDns.asStateFlow()

    private val _blockBackgroundTrackers = MutableStateFlow(true)
    val blockBackgroundTrackers: StateFlow<Boolean> = _blockBackgroundTrackers.asStateFlow()

    private val _protectPushMessaging = MutableStateFlow(true)
    val protectPushMessaging: StateFlow<Boolean> = _protectPushMessaging.asStateFlow()

    private val _screenOffDeepFreeze = MutableStateFlow(true)
    val screenOffDeepFreeze: StateFlow<Boolean> = _screenOffDeepFreeze.asStateFlow()

    private val _autoBypassPriorityApps = MutableStateFlow(true)
    val autoBypassPriorityApps: StateFlow<Boolean> = _autoBypassPriorityApps.asStateFlow()

    private val _keepAliveApps = MutableStateFlow<Set<String>>(emptySet())
    val keepAliveApps: StateFlow<Set<String>> = _keepAliveApps.asStateFlow()

    private val _screenOffFreezeActive = MutableStateFlow(false)
    val screenOffFreezeActive: StateFlow<Boolean> = _screenOffFreezeActive.asStateFlow()

    private val _regionProfiles = MutableStateFlow<List<RegionVpnProfile>>(emptyList())
    val regionProfiles: StateFlow<List<RegionVpnProfile>> = _regionProfiles.asStateFlow()

    private val _selectedRegionProfileId = MutableStateFlow<String?>(null)
    val selectedRegionProfileId: StateFlow<String?> = _selectedRegionProfileId.asStateFlow()

    private val _whitelistedApps = MutableStateFlow<Set<String>>(emptySet())
    val whitelistedApps: StateFlow<Set<String>> = _whitelistedApps.asStateFlow()

    private val _customBlockedDomains = MutableStateFlow<Set<String>>(emptySet())
    val customBlockedDomains: StateFlow<Set<String>> = _customBlockedDomains.asStateFlow()

    private val _customAllowedDomains = MutableStateFlow<Set<String>>(emptySet())
    val customAllowedDomains: StateFlow<Set<String>> = _customAllowedDomains.asStateFlow()

    private val _dnsLogs = MutableStateFlow<List<DnsLogEntry>>(emptyList())
    val dnsLogs: StateFlow<List<DnsLogEntry>> = _dnsLogs.asStateFlow()

    @Synchronized
    fun init(context: Context) {
        if (appContext != null) return
        val app = context.applicationContext
        appContext = app
        prefs = AdShieldPreferences(app)

        rawBlockedCount.set(prefs.totalBlockedCount)
        _blockedCount.value = prefs.totalBlockedCount
        _upstreamDns.value = prefs.upstreamDns
        _dnsLoggingEnabled.value = prefs.dnsLoggingEnabled
        _wireGuardAdBlockDns.value = prefs.wireGuardAdBlockDns
        _blockBackgroundTrackers.value = prefs.blockBackgroundTrackers
        _protectPushMessaging.value = prefs.protectPushMessaging
        _screenOffDeepFreeze.value = prefs.screenOffDeepFreeze
        _autoBypassPriorityApps.value = prefs.autoBypassPriorityApps
        _keepAliveApps.value = prefs.keepAliveApps
        _selectedRegionProfileId.value = prefs.selectedRegionProfileId
        _whitelistedApps.value = prefs.whitelistedApps
        _customBlockedDomains.value = prefs.customBlockedDomains
        _customAllowedDomains.value = prefs.customAllowedDomains

        loadRegionProfilesFromDisk()
        loadAppStatsFromDisk()
        reloadBlocklistFromDisk()
    }

    fun reloadBlocklistFromDisk() {
        val ctx = appContext ?: return
        val combined = HashSet<String>(4096)

        runCatching {
            ctx.resources.openRawResource(R.raw.default_blocklist).use { stream ->
                combined.addAll(DomainBlocklist.parseStream(stream))
            }
        }

        val onlineFile = File(ctx.filesDir, ONLINE_BLOCKLIST_FILENAME)
        if (onlineFile.exists()) {
            runCatching {
                onlineFile.inputStream().use { stream ->
                    combined.addAll(DomainBlocklist.parseStream(stream, maxDomains = 150_000))
                }
            }
        }

        val telemetry = HashSet<String>(256)
        runCatching {
            ctx.resources.openRawResource(R.raw.telemetry_blocklist).use { stream ->
                telemetry.addAll(DomainBlocklist.parseStream(stream))
            }
        }

        blocklist.updateBaseBlocklist(combined)
        blocklist.updateTelemetryBlocklist(telemetry)
        blocklist.updateShieldSettings(_blockBackgroundTrackers.value, _protectPushMessaging.value)
        blocklist.updateCustomRules(_customBlockedDomains.value, _customAllowedDomains.value)
        _blocklistSize.value = blocklist.totalBlockedDomains
    }

    suspend fun downloadOnlineBlocklist(): Result<Int> = withContext(Dispatchers.IO) {
        val ctx = appContext ?: return@withContext Result.failure(IllegalStateException("Chưa khởi tạo"))
        if (_isUpdatingBlocklist.value) {
            return@withContext Result.failure(IllegalStateException("Đang cập nhật..."))
        }
        _isUpdatingBlocklist.value = true
        _lastUpdateMessage.value = null
        try {
            val conn = (URL(ONLINE_BLOCKLIST_URL).openConnection() as HttpURLConnection).apply {
                connectTimeout = 15_000
                readTimeout = 30_000
                requestMethod = "GET"
                setRequestProperty("User-Agent", "AdShield-Android/1.4")
            }
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code")
            }
            val parsed = conn.inputStream.use { stream ->
                DomainBlocklist.parseStream(stream, maxDomains = 150_000)
            }
            conn.disconnect()

            val onlineFile = File(ctx.filesDir, ONLINE_BLOCKLIST_FILENAME)
            onlineFile.bufferedWriter().use { writer ->
                for (domain in parsed) {
                    writer.write(domain)
                    writer.newLine()
                }
            }
            prefs.lastBlocklistUpdate = System.currentTimeMillis()
            reloadBlocklistFromDisk()
            val total = blocklist.totalBlockedDomains
            _lastUpdateMessage.value = "Đã cập nhật thành công ($total domain)"
            Result.success(total)
        } catch (e: Exception) {
            _lastUpdateMessage.value = "Lỗi cập nhật: ${e.message ?: "Không thể kết nối"}"
            Result.failure(e)
        } finally {
            _isUpdatingBlocklist.value = false
        }
    }

    fun setVpnRunning(running: Boolean) {
        _vpnRunning.value = running
        syncStatsToUiNow()
    }

    fun recordDnsQuery(
        domain: String,
        blocked: Boolean,
        source: String = "VPN",
        attribution: AppAttribution? = null,
        isBackgroundTracker: Boolean = false
    ) {
        if (blocked) {
            val next = rawBlockedCount.incrementAndGet()
            if (isBackgroundTracker) {
                rawBackgroundBlockedCount.incrementAndGet()
            }
            val resolvedAttr = attribution ?: AppAttributionResolver.inferFromDomain(domain)
            recordPerAppBlock(resolvedAttr, domain, isBackgroundTracker)

            if (::prefs.isInitialized && next % 50L == 0L) {
                prefs.totalBlockedCount = next
                saveAppStatsToDisk()
            }
        } else {
            rawAllowedCount.incrementAndGet()
        }
        maybeEmitStatsToUi()

        if (_dnsLoggingEnabled.value) {
            val appLabel = attribution?.appName
                ?: if (blocked) AppAttributionResolver.inferFromDomain(domain).appName else "Hệ thống"
            appendLogEntry(
                domain = domain,
                blocked = blocked,
                isBackgroundTracker = isBackgroundTracker,
                source = source,
                appName = appLabel,
                packageName = attribution?.packageName
            )
        }
    }

    fun recordBackgroundTrackerBlocked(domain: String, attribution: AppAttribution? = null) {
        recordDnsQuery(
            domain = domain,
            blocked = true,
            source = "Chạy ngầm",
            attribution = attribution,
            isBackgroundTracker = true
        )
    }

    fun recordCacheHit(domain: String, attribution: AppAttribution? = null) {
        rawCacheHitsCount.incrementAndGet()
        rawAllowedCount.incrementAndGet()
        maybeEmitStatsToUi()
        if (_dnsLoggingEnabled.value) {
            appendLogEntry(
                domain = domain,
                blocked = false,
                isBackgroundTracker = false,
                source = "Cache",
                appName = attribution?.appName ?: "Hệ thống",
                packageName = attribution?.packageName
            )
        }
    }

    private fun recordPerAppBlock(
        attribution: AppAttribution,
        domain: String,
        isBackgroundTracker: Boolean
    ) {
        val now = System.currentTimeMillis()
        synchronized(appStatsLock) {
            val existing = appStatsMap[attribution.key]
            val stat = if (existing != null) {
                existing.appName = attribution.appName
                existing.lastSeenMillis = now
                existing
            } else {
                if (appStatsMap.size >= MAX_TRACKED_APPS) {
                    val oldestKey = appStatsMap.values.minByOrNull { it.lastSeenMillis }?.key
                    if (oldestKey != null) appStatsMap.remove(oldestKey)
                }
                MutableAppStat(
                    key = attribution.key,
                    appName = attribution.appName,
                    packageName = attribution.packageName,
                    isExactUid = attribution.isExactUid,
                    lastSeenMillis = now
                ).also { appStatsMap[attribution.key] = it }
            }

            if (isBackgroundTracker) {
                stat.backgroundBlocked++
            } else {
                stat.adsBlocked++
            }
            stat.recordDomain(domain)
            appStatsDirty = true
        }
    }

    private fun buildSortedAppStatsSnapshot(): List<AppBlockStats> {
        synchronized(appStatsLock) {
            return appStatsMap.values
                .map { it.toSnapshot() }
                .sortedWith(
                    compareByDescending<AppBlockStats> { it.totalBlocked }
                        .thenByDescending { it.lastSeenMillis }
                )
        }
    }

    private fun maybeEmitStatsToUi() {
        val now = SystemClock.elapsedRealtime()
        val prev = lastStatsEmitElapsed.get()
        if (now - prev >= STATS_EMIT_INTERVAL_MS && lastStatsEmitElapsed.compareAndSet(prev, now)) {
            _blockedCount.value = rawBlockedCount.get()
            _backgroundBlockedCount.value = rawBackgroundBlockedCount.get()
            _allowedCount.value = rawAllowedCount.get()
            _cacheHitsCount.value = rawCacheHitsCount.get()
            if (appStatsDirty) {
                appStatsDirty = false
                _appStats.value = buildSortedAppStatsSnapshot()
            }
        }
    }

    fun syncStatsToUiNow() {
        _blockedCount.value = rawBlockedCount.get()
        _backgroundBlockedCount.value = rawBackgroundBlockedCount.get()
        _allowedCount.value = rawAllowedCount.get()
        _cacheHitsCount.value = rawCacheHitsCount.get()
        appStatsDirty = false
        _appStats.value = buildSortedAppStatsSnapshot()
    }

    private fun appendLogEntry(
        domain: String,
        blocked: Boolean,
        isBackgroundTracker: Boolean,
        source: String,
        appName: String,
        packageName: String?
    ) {
        val entry = DnsLogEntry(
            id = logSequence.incrementAndGet(),
            timestampMillis = System.currentTimeMillis(),
            domain = domain,
            blocked = blocked,
            isBackgroundTracker = isBackgroundTracker,
            source = source,
            appName = appName,
            packageName = packageName
        )
        _dnsLogs.update { current ->
            val next = ArrayList<DnsLogEntry>(minOf(current.size + 1, MAX_LOG_ENTRIES))
            next.add(entry)
            val takeCount = minOf(current.size, MAX_LOG_ENTRIES - 1)
            for (i in 0 until takeCount) {
                next.add(current[i])
            }
            next
        }
    }

    fun flushStats() {
        syncStatsToUiNow()
        if (::prefs.isInitialized) {
            prefs.totalBlockedCount = rawBlockedCount.get()
        }
        saveAppStatsToDisk()
    }

    fun clearAppStats() {
        synchronized(appStatsLock) {
            appStatsMap.clear()
            appStatsDirty = false
        }
        rawBackgroundBlockedCount.set(0L)
        _backgroundBlockedCount.value = 0L
        _appStats.value = emptyList()
        saveAppStatsToDisk()
    }

    private fun loadAppStatsFromDisk() {
        val ctx = appContext ?: return
        val file = File(ctx.filesDir, APP_STATS_FILENAME)
        if (!file.exists()) return
        runCatching {
            val array = JSONArray(file.readText())
            var totalBg = 0L
            synchronized(appStatsLock) {
                appStatsMap.clear()
                for (i in 0 until array.length()) {
                    val obj = array.getJSONObject(i)
                    val domains = HashMap<String, Long>()
                    val domObj = obj.optJSONObject("domains")
                    if (domObj != null) {
                        val keys = domObj.keys()
                        while (keys.hasNext()) {
                            val d = keys.next()
                            domains[d] = domObj.optLong(d, 1L)
                        }
                    }
                    val bg = obj.optLong("backgroundBlocked", 0L)
                    totalBg += bg
                    val stat = MutableAppStat(
                        key = obj.getString("key"),
                        appName = obj.getString("appName"),
                        packageName = obj.optString("packageName").ifBlank { null },
                        isExactUid = obj.optBoolean("isExactUid", false),
                        adsBlocked = obj.optLong("adsBlocked", 0L),
                        backgroundBlocked = bg,
                        lastSeenMillis = obj.optLong("lastSeenMillis", 0L),
                        domainCounts = domains
                    )
                    appStatsMap[stat.key] = stat
                }
            }
            rawBackgroundBlockedCount.set(totalBg)
            _backgroundBlockedCount.value = totalBg
            _appStats.value = buildSortedAppStatsSnapshot()
        }
    }

    private fun saveAppStatsToDisk() {
        val ctx = appContext ?: return
        val snapshot = buildSortedAppStatsSnapshot()
        runCatching {
            val array = JSONArray()
            for (item in snapshot) {
                val domObj = JSONObject()
                for ((d, c) in item.topDomains) {
                    domObj.put(d, c)
                }
                array.put(
                    JSONObject().apply {
                        put("key", item.key)
                        put("appName", item.appName)
                        put("packageName", item.packageName ?: "")
                        put("isExactUid", item.isExactUid)
                        put("adsBlocked", item.adsBlocked)
                        put("backgroundBlocked", item.backgroundBlocked)
                        put("lastSeenMillis", item.lastSeenMillis)
                        put("domains", domObj)
                    }
                )
            }
            File(ctx.filesDir, APP_STATS_FILENAME).writeText(array.toString())
        }
    }

    fun setDnsLoggingEnabled(enabled: Boolean) {
        _dnsLoggingEnabled.value = enabled
        if (::prefs.isInitialized) prefs.dnsLoggingEnabled = enabled
    }

    fun clearLogs() {
        _dnsLogs.value = emptyList()
    }

    fun setUpstreamDns(ip: String) {
        _upstreamDns.value = ip
        if (::prefs.isInitialized) prefs.upstreamDns = ip
    }

    fun setWireGuardAdBlockDns(enabled: Boolean) {
        _wireGuardAdBlockDns.value = enabled
        if (::prefs.isInitialized) prefs.wireGuardAdBlockDns = enabled
    }

    fun setBlockBackgroundTrackers(enabled: Boolean) {
        _blockBackgroundTrackers.value = enabled
        if (::prefs.isInitialized) prefs.blockBackgroundTrackers = enabled
        blocklist.updateShieldSettings(enabled, _protectPushMessaging.value)
        _blocklistSize.value = blocklist.totalBlockedDomains
    }

    fun setProtectPushMessaging(enabled: Boolean) {
        _protectPushMessaging.value = enabled
        if (::prefs.isInitialized) prefs.protectPushMessaging = enabled
        blocklist.updateShieldSettings(_blockBackgroundTrackers.value, enabled)
        _blocklistSize.value = blocklist.totalBlockedDomains
    }

    fun setScreenOffDeepFreeze(enabled: Boolean) {
        _screenOffDeepFreeze.value = enabled
        if (::prefs.isInitialized) prefs.screenOffDeepFreeze = enabled
    }

    fun setAutoBypassPriorityApps(enabled: Boolean) {
        _autoBypassPriorityApps.value = enabled
        if (::prefs.isInitialized) prefs.autoBypassPriorityApps = enabled
    }

    fun setScreenOffFreezeActive(active: Boolean) {
        _screenOffFreezeActive.value = active
    }

    fun toggleKeepAliveApp(packageName: String) {
        val updated = _keepAliveApps.updateAndGet { current ->
            if (packageName in current) current - packageName else current + packageName
        }
        if (::prefs.isInitialized) prefs.keepAliveApps = updated
    }

    val messagingSocialPackages = setOf(
        "com.zing.zalo",
        "com.facebook.orca",
        "com.facebook.katana",
        "org.telegram.messenger",
        "org.telegram.messenger.web",
        "com.whatsapp",
        "com.viber.voip",
        "com.instagram.android",
        "com.google.android.gm",
        "com.discord",
        "jp.naver.line.android",
        "org.thoughtcrime.securesms",
        "com.skype.raider",
        "com.microsoft.teams"
    )

    val bankingWalletPackages = setOf(
        "com.VCB",
        "vn.com.techcombank.bb.app",
        "com.mbmobile",
        "com.vnpay.bidv",
        "com.vnpay.Agribank3g",
        "mobile.acb.com.vn",
        "com.vnpay.vpbankonline",
        "com.tpb.mb.gprsandroid",
        "com.sacombank.ewallet",
        "vn.com.sacombank.sacombankpay",
        "com.vnpay.sacombank",
        "com.vib.myvib2",
        "com.vnpay.hdbank",
        "com.shb.mbanking",
        "vn.com.msb.smartBanking",
        "vn.com.ocb.awe",
        "com.vnpay.eximbank",
        "com.lpb.lienviet24h",
        "vn.com.seabank.mb1",
        "xyz.be.cake",
        "vn.timo.plus",
        "com.mservice.momotransfer",
        "vn.com.vng.zalopay",
        "com.vnpay.vnpaywallet",
        "com.beeasy.toppay",
        "com.airpay.vn",
        "com.bplus.vtpay",
        "com.vnptit.vneid",
        "com.vnid"
    )

    private val bankingPackageKeywords = listOf(
        "bank", "vnpay", "momo", "zalopay", "napas", "smartbanking", "digibank", "ewallet"
    )

    fun isMessagingOrSocialPackage(pkg: String): Boolean = pkg in messagingSocialPackages

    fun isBankingOrWalletPackage(pkg: String): Boolean {
        if (pkg in bankingWalletPackages) return true
        val lower = pkg.lowercase()
        return bankingPackageKeywords.any { lower.contains(it) }
    }

    fun isPriorityRealtimePackage(pkg: String): Boolean =
        isMessagingOrSocialPackage(pkg) || isBankingOrWalletPackage(pkg)

    /**
     * Collects all packages that should bypass Local VPN completely (0ms latency):
     * user's explicit whitelisted apps + (if autoBypassPriorityApps is ON) installed
     * Messaging, Social & Banking/E-Wallet apps discovered via launcher <queries>.
     */
    fun resolveEffectiveVpnBypassPackages(context: Context): Set<String> {
        val result = HashSet<String>(_whitelistedApps.value)
        if (!_autoBypassPriorityApps.value) return result

        // Add known packages directly (addDisallowedApplication ignores uninstalled ones)
        result.addAll(messagingSocialPackages)
        result.addAll(bankingWalletPackages)

        // Also include any other installed banking/wallet apps matched by keyword via launcher <queries>
        runCatching {
            val pm = context.packageManager
            val launcherIntent = android.content.Intent(android.content.Intent.ACTION_MAIN).apply {
                addCategory(android.content.Intent.CATEGORY_LAUNCHER)
            }
            pm.queryIntentActivities(launcherIntent, 0).forEach { ri ->
                val pkg = ri.activityInfo?.packageName ?: return@forEach
                if (isPriorityRealtimePackage(pkg)) {
                    result.add(pkg)
                }
            }
        }
        return result
    }

    fun addWhitelistedApps(packages: Collection<String>) {
        val updated = _whitelistedApps.updateAndGet { it + packages }
        if (::prefs.isInitialized) prefs.whitelistedApps = updated
    }

    fun setSelectedRegionProfile(profileId: String?) {
        _selectedRegionProfileId.value = profileId
        if (::prefs.isInitialized) prefs.selectedRegionProfileId = profileId
    }

    fun addRegionProfile(name: String, countryCode: String, configText: String): Result<RegionVpnProfile> {
        val validation = WireGuardConfigHelper.validateConfig(configText)
        if (validation.isFailure) {
            return Result.failure(
                IllegalArgumentException(
                    "Cấu hình WireGuard không hợp lệ: ${validation.exceptionOrNull()?.message ?: "Sai định dạng"}"
                )
            )
        }
        val cleanName = name.trim().ifBlank { "Server $countryCode" }
        val profile = RegionVpnProfile(
            id = UUID.randomUUID().toString(),
            name = cleanName,
            countryCode = countryCode,
            configText = configText.trim(),
            endpointPreview = WireGuardConfigHelper.extractEndpointPreview(configText)
        )
        val updated = _regionProfiles.updateAndGet { it + profile }
        saveRegionProfilesToDisk(updated)
        if (_selectedRegionProfileId.value == null) {
            setSelectedRegionProfile(profile.id)
        }
        return Result.success(profile)
    }

    fun deleteRegionProfile(profileId: String) {
        val updated = _regionProfiles.updateAndGet { list -> list.filterNot { it.id == profileId } }
        saveRegionProfilesToDisk(updated)
        if (_selectedRegionProfileId.value == profileId) {
            setSelectedRegionProfile(updated.firstOrNull()?.id)
        }
    }

    private fun loadRegionProfilesFromDisk() {
        val ctx = appContext ?: return
        val file = File(ctx.filesDir, REGION_PROFILES_FILENAME)
        if (!file.exists()) {
            _regionProfiles.value = emptyList()
            return
        }
        runCatching {
            val array = JSONArray(file.readText())
            val list = ArrayList<RegionVpnProfile>(array.length())
            for (i in 0 until array.length()) {
                val obj = array.getJSONObject(i)
                list.add(
                    RegionVpnProfile(
                        id = obj.getString("id"),
                        name = obj.getString("name"),
                        countryCode = obj.getString("countryCode"),
                        configText = obj.getString("configText"),
                        endpointPreview = obj.optString("endpointPreview", "WireGuard Server")
                    )
                )
            }
            _regionProfiles.value = list
        }
    }

    private fun saveRegionProfilesToDisk(profiles: List<RegionVpnProfile>) {
        val ctx = appContext ?: return
        runCatching {
            val array = JSONArray()
            for (p in profiles) {
                array.put(
                    JSONObject().apply {
                        put("id", p.id)
                        put("name", p.name)
                        put("countryCode", p.countryCode)
                        put("configText", p.configText)
                        put("endpointPreview", p.endpointPreview)
                    }
                )
            }
            File(ctx.filesDir, REGION_PROFILES_FILENAME).writeText(array.toString())
        }
    }

    fun toggleWhitelistedApp(packageName: String) {
        val updated = _whitelistedApps.updateAndGet { current ->
            if (packageName in current) current - packageName else current + packageName
        }
        if (::prefs.isInitialized) prefs.whitelistedApps = updated
    }

    fun addCustomBlockedDomain(raw: String): Boolean {
        val norm = DomainBlocklist.normalizeDomain(raw) ?: return false
        val newBlocked = _customBlockedDomains.updateAndGet { it + norm }
        val newAllowed = _customAllowedDomains.updateAndGet { it - norm }
        persistCustomRules(newBlocked, newAllowed)
        return true
    }

    fun removeCustomBlockedDomain(domain: String) {
        val newBlocked = _customBlockedDomains.updateAndGet { it - domain }
        persistCustomRules(newBlocked, _customAllowedDomains.value)
    }

    fun addCustomAllowedDomain(raw: String): Boolean {
        val norm = DomainBlocklist.normalizeDomain(raw) ?: return false
        val newAllowed = _customAllowedDomains.updateAndGet { it + norm }
        val newBlocked = _customBlockedDomains.updateAndGet { it - norm }
        persistCustomRules(newBlocked, newAllowed)
        return true
    }

    fun removeCustomAllowedDomain(domain: String) {
        val newAllowed = _customAllowedDomains.updateAndGet { it - domain }
        persistCustomRules(_customBlockedDomains.value, newAllowed)
    }

    private fun persistCustomRules(blocked: Set<String>, allowed: Set<String>) {
        if (::prefs.isInitialized) {
            prefs.customBlockedDomains = blocked
            prefs.customAllowedDomains = allowed
        }
        blocklist.updateCustomRules(blocked, allowed)
        _blocklistSize.value = blocklist.totalBlockedDomains
    }
}
