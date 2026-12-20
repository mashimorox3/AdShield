package com.adshield.blocker.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import android.system.OsConstants
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

data class AppAttribution(
    val key: String,             // Unique grouping key (packageName or synthetic source key)
    val appName: String,         // Display name (e.g. "Chrome", "Subway Surfers", "Hệ thống Xiaomi")
    val packageName: String?,    // Android packageName when resolved directly from UID
    val isExactUid: Boolean      // True when matched directly via OS UID, false when via netd/domain hint
)

/**
 * Resolves which Android app originated a UDP DNS packet using:
 * 1) Android 10+ ConnectivityManager.getConnectionOwnerUid() with an in-memory UID cache
 * 2) Domain/SDK fallback attribution when Android's system DNS daemon (netd) proxies the query
 */
class AppAttributionResolver(context: Context) {

    private val appContext = context.applicationContext
    private val connectivityManager =
        appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
    private val packageManager = appContext.packageManager

    private val uidCache = ConcurrentHashMap<Int, AppAttribution>()

    fun resolve(request: DnsPacket.ParsedUdpDnsRequest): AppAttribution {
        val uid = lookupOwnerUid(request)
        if (uid >= Process.FIRST_APPLICATION_UID) {
            return resolveUidToApp(uid)
        }
        return inferFromDomain(request.domain)
    }

    private fun lookupOwnerUid(request: DnsPacket.ParsedUdpDnsRequest): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return Process.INVALID_UID
        val cm = connectivityManager ?: return Process.INVALID_UID
        return runCatching {
            val local = InetSocketAddress(InetAddress.getByAddress(request.srcIp), request.srcPort)
            val remote = InetSocketAddress(InetAddress.getByAddress(request.dstIp), request.dstPort)
            cm.getConnectionOwnerUid(OsConstants.IPPROTO_UDP, local, remote)
        }.getOrDefault(Process.INVALID_UID)
    }

    private fun resolveUidToApp(uid: Int): AppAttribution {
        uidCache[uid]?.let { return it }

        val resolved = runCatching {
            val packages = packageManager.getPackagesForUid(uid)
            val primaryPkg = packages?.firstOrNull()
            if (primaryPkg != null) {
                val label = runCatching {
                    val info = packageManager.getApplicationInfo(primaryPkg, 0)
                    packageManager.getApplicationLabel(info).toString().ifBlank { primaryPkg }
                }.getOrDefault(primaryPkg)
                AppAttribution(
                    key = primaryPkg,
                    appName = label,
                    packageName = primaryPkg,
                    isExactUid = true
                )
            } else {
                AppAttribution(
                    key = "uid:$uid",
                    appName = "Ứng dụng (UID $uid)",
                    packageName = null,
                    isExactUid = true
                )
            }
        }.getOrElse {
            AppAttribution(
                key = "uid:$uid",
                appName = "Ứng dụng (UID $uid)",
                packageName = null,
                isExactUid = true
            )
        }

        uidCache[uid] = resolved
        return resolved
    }

    fun clearCache() {
        uidCache.clear()
    }

    companion object {
        val YOUTUBE_TAB_ATTRIBUTION = AppAttribution(
            key = "adshield:youtube-tab",
            appName = "Tab YouTube (AdShield)",
            packageName = null,
            isExactUid = true
        )

        /**
         * Fallback attribution when Android's netd system daemon proxies the DNS query
         * on behalf of an app or system component.
         */
        fun inferFromDomain(rawDomain: String): AppAttribution {
            val d = rawDomain.lowercase()
            return when {
                d.contains("xiaomi") || d.contains("miui") ->
                    synthetic("sdk:xiaomi", "Hệ thống Xiaomi / MIUI")
                d.contains("samsung") ->
                    synthetic("sdk:samsung", "Hệ thống Samsung")
                d.contains("oppomobile") || d.contains("heytap") || d.contains("nearme") || d.contains("oneplus") ->
                    synthetic("sdk:oppo", "Hệ thống Oppo / Realme / OnePlus")
                d.contains("vivo.com") ->
                    synthetic("sdk:vivo", "Hệ thống Vivo")
                d.contains("hicloud") || d.contains("huawei") ->
                    synthetic("sdk:huawei", "Hệ thống Huawei")
                d.contains("unity3d") || d.contains("unityads") ->
                    synthetic("sdk:unity", "Game (Unity Ads / Telemetry)")
                d.contains("applovin") || d.contains("applvn") ->
                    synthetic("sdk:applovin", "Game (AppLovin MAX)")
                d.contains("ironsrc") || d.contains("supersonic") || d.contains("ssacdn") ->
                    synthetic("sdk:ironsource", "Game (ironSource / LevelPlay)")
                d.contains("vungle") || d.contains("liftoff") ->
                    synthetic("sdk:vungle", "Game (Vungle / Liftoff)")
                d.contains("mintegral") || d.contains("rayjump") || d.contains("mobvista") ->
                    synthetic("sdk:mintegral", "Game (Mintegral)")
                d.contains("tiktok") || d.contains("byteoversea") || d.contains("pangle") || d.contains("pglstatp") ->
                    synthetic("sdk:bytedance", "TikTok / Pangle SDK")
                d.contains("facebook") || d.contains("fbcdn") ->
                    synthetic("sdk:meta", "Meta / Facebook Audience")
                d.contains("zalo") || d.contains("adtima") ->
                    synthetic("sdk:zalo", "Zalo / Adtima Ads")
                d.contains("admicro") || d.contains("eclick") || d.contains("anthill") ->
                    synthetic("sdk:vn-ads", "Mạng QC Việt Nam (Admicro/Eclick)")
                d.contains("doubleclick") || d.contains("googlesyndication") || d.contains("admob") || d.contains("googleadservices") || d.contains("adservice.google") ->
                    synthetic("sdk:google-ads", "Google Ads / AdMob")
                d.contains("app-measurement") || d.contains("firebase") || d.contains("crashlytics") || d.contains("google-analytics") ->
                    synthetic("sdk:firebase", "Theo dõi Firebase / Analytics")
                d.contains("appsflyer") || d.contains("adjust") || d.contains("kochava") || d.contains("singular") || d.contains("tenjin") || d.contains("branch.io") ->
                    synthetic("sdk:attribution", "SDK Theo dõi ngầm (AppsFlyer/Adjust)")
                d.contains("mixpanel") || d.contains("amplitude") || d.contains("sentry") || d.contains("datadog") || d.contains("bugsnag") || d.contains("newrelic") || d.contains("segment") ->
                    synthetic("sdk:analytics", "SDK Phân tích ngầm (Analytics)")
                else ->
                    synthetic("system:netd", "Hệ thống DNS Android (netd)")
            }
        }

        private fun synthetic(key: String, label: String) = AppAttribution(
            key = key,
            appName = label,
            packageName = null,
            isExactUid = false
        )
    }
}
