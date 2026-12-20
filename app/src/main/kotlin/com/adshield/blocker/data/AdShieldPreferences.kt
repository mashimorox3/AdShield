package com.adshield.blocker.data

import android.content.Context
import android.content.SharedPreferences

class AdShieldPreferences(context: Context) {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    var upstreamDns: String
        get() = prefs.getString(KEY_UPSTREAM_DNS, DEFAULT_UPSTREAM_DNS) ?: DEFAULT_UPSTREAM_DNS
        set(value) = prefs.edit().putString(KEY_UPSTREAM_DNS, value).apply()

    var dnsLoggingEnabled: Boolean
        get() = prefs.getBoolean(KEY_DNS_LOGGING_ENABLED, false)
        set(value) = prefs.edit().putBoolean(KEY_DNS_LOGGING_ENABLED, value).apply()

    var wireGuardAdBlockDns: Boolean
        get() = prefs.getBoolean(KEY_WG_ADBLOCK_DNS, true)
        set(value) = prefs.edit().putBoolean(KEY_WG_ADBLOCK_DNS, value).apply()

    var blockBackgroundTrackers: Boolean
        get() = prefs.getBoolean(KEY_BLOCK_BG_TRACKERS, true)
        set(value) = prefs.edit().putBoolean(KEY_BLOCK_BG_TRACKERS, value).apply()

    var protectPushMessaging: Boolean
        get() = prefs.getBoolean(KEY_PROTECT_PUSH_MSG, true)
        set(value) = prefs.edit().putBoolean(KEY_PROTECT_PUSH_MSG, value).apply()

    var screenOffDeepFreeze: Boolean
        get() = prefs.getBoolean(KEY_SCREEN_OFF_FREEZE, true)
        set(value) = prefs.edit().putBoolean(KEY_SCREEN_OFF_FREEZE, value).apply()

    var autoBypassPriorityApps: Boolean
        get() = prefs.getBoolean(KEY_AUTO_BYPASS_PRIORITY, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_BYPASS_PRIORITY, value).apply()

    var keepAliveApps: Set<String>
        get() = prefs.getStringSet(KEY_KEEP_ALIVE_APPS, emptySet())?.toSet() ?: emptySet()
        set(value) = prefs.edit().putStringSet(KEY_KEEP_ALIVE_APPS, value.toSet()).apply()

    var selectedRegionProfileId: String?
        get() = prefs.getString(KEY_SELECTED_REGION_PROFILE, null)
        set(value) = prefs.edit().putString(KEY_SELECTED_REGION_PROFILE, value).apply()

    var totalBlockedCount: Long
        get() = prefs.getLong(KEY_TOTAL_BLOCKED, 0L)
        set(value) = prefs.edit().putLong(KEY_TOTAL_BLOCKED, value).apply()

    var lastBlocklistUpdate: Long
        get() = prefs.getLong(KEY_LAST_LIST_UPDATE, 0L)
        set(value) = prefs.edit().putLong(KEY_LAST_LIST_UPDATE, value).apply()

    var whitelistedApps: Set<String>
        get() = prefs.getStringSet(KEY_WHITELISTED_APPS, emptySet())?.toSet() ?: emptySet()
        set(value) = prefs.edit().putStringSet(KEY_WHITELISTED_APPS, value.toSet()).apply()

    var customBlockedDomains: Set<String>
        get() = prefs.getStringSet(KEY_CUSTOM_BLOCKED, emptySet())?.toSet() ?: emptySet()
        set(value) = prefs.edit().putStringSet(KEY_CUSTOM_BLOCKED, value.toSet()).apply()

    var customAllowedDomains: Set<String>
        get() = prefs.getStringSet(KEY_CUSTOM_ALLOWED, emptySet())?.toSet() ?: emptySet()
        set(value) = prefs.edit().putStringSet(KEY_CUSTOM_ALLOWED, value.toSet()).apply()

    companion object {
        private const val PREFS_NAME = "adshield_prefs"
        const val DEFAULT_UPSTREAM_DNS = "1.1.1.1"
        private const val KEY_UPSTREAM_DNS = "upstream_dns"
        private const val KEY_DNS_LOGGING_ENABLED = "dns_logging_enabled"
        private const val KEY_WG_ADBLOCK_DNS = "wg_adblock_dns"
        private const val KEY_BLOCK_BG_TRACKERS = "block_bg_trackers"
        private const val KEY_PROTECT_PUSH_MSG = "protect_push_msg"
        private const val KEY_SCREEN_OFF_FREEZE = "screen_off_deep_freeze"
        private const val KEY_AUTO_BYPASS_PRIORITY = "auto_bypass_priority_apps"
        private const val KEY_KEEP_ALIVE_APPS = "keep_alive_apps"
        private const val KEY_SELECTED_REGION_PROFILE = "selected_region_profile"
        private const val KEY_TOTAL_BLOCKED = "total_blocked"
        private const val KEY_LAST_LIST_UPDATE = "last_list_update"
        private const val KEY_WHITELISTED_APPS = "whitelisted_apps"
        private const val KEY_CUSTOM_BLOCKED = "custom_blocked_domains"
        private const val KEY_CUSTOM_ALLOWED = "custom_allowed_domains"
    }
}
