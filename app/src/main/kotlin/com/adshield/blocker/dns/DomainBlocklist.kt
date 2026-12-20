package com.adshield.blocker.dns

import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.util.concurrent.atomic.AtomicReference

enum class BlockDecision {
    ALLOWED,
    ALLOWED_PUSH_SAFE,
    BLOCKED_AD,
    BLOCKED_BACKGROUND_TRACKER
}

/**
 * Fast, thread-safe domain blocklist supporting:
 * - Ad & malware domains (exact + parent suffix matching)
 * - Background telemetry & silent tracker domains (toggleable)
 * - Protected Push Notification & Messaging Safe-List (FCM, Zalo, Messenger, Telegram, WhatsApp...)
 * - Custom user allow/block overrides
 */
class DomainBlocklist {

    private data class Snapshot(
        val adBlocked: Set<String> = emptySet(),
        val telemetryBlocked: Set<String> = emptySet(),
        val customBlocked: Set<String> = emptySet(),
        val customAllowed: Set<String> = emptySet(),
        val blockBackgroundTrackers: Boolean = true,
        val protectPushMessaging: Boolean = true
    )

    private val snapshotRef = AtomicReference(Snapshot())

    val totalBlockedDomains: Int
        get() {
            val s = snapshotRef.get()
            val telemetryCount = if (s.blockBackgroundTrackers) s.telemetryBlocked.size else 0
            return s.adBlocked.size + telemetryCount + s.customBlocked.size
        }

    fun updateBaseBlocklist(domains: Set<String>) {
        while (true) {
            val current = snapshotRef.get()
            val updated = current.copy(adBlocked = domains)
            if (snapshotRef.compareAndSet(current, updated)) return
        }
    }

    fun updateTelemetryBlocklist(domains: Set<String>) {
        while (true) {
            val current = snapshotRef.get()
            val updated = current.copy(telemetryBlocked = domains)
            if (snapshotRef.compareAndSet(current, updated)) return
        }
    }

    fun updateShieldSettings(blockBackgroundTrackers: Boolean, protectPushMessaging: Boolean) {
        while (true) {
            val current = snapshotRef.get()
            val updated = current.copy(
                blockBackgroundTrackers = blockBackgroundTrackers,
                protectPushMessaging = protectPushMessaging
            )
            if (snapshotRef.compareAndSet(current, updated)) return
        }
    }

    fun updateCustomRules(customBlocked: Set<String>, customAllowed: Set<String>) {
        val normBlocked = customBlocked.mapNotNull { normalizeDomain(it) }.toSet()
        val normAllowed = customAllowed.mapNotNull { normalizeDomain(it) }.toSet()
        while (true) {
            val current = snapshotRef.get()
            val updated = current.copy(customBlocked = normBlocked, customAllowed = normAllowed)
            if (snapshotRef.compareAndSet(current, updated)) return
        }
    }

    fun isBlocked(rawDomain: String): Boolean {
        val decision = evaluate(rawDomain)
        return decision == BlockDecision.BLOCKED_AD ||
            decision == BlockDecision.BLOCKED_BACKGROUND_TRACKER
    }

    fun evaluate(rawDomain: String): BlockDecision {
        val domain = normalizeDomain(rawDomain) ?: return BlockDecision.ALLOWED
        val snap = snapshotRef.get()

        // 1. User's explicit domain allowlist always wins
        if (matchesAnySuffix(domain, snap.customAllowed)) {
            return BlockDecision.ALLOWED
        }
        // 2. User's explicit domain blocklist
        if (matchesAnySuffix(domain, snap.customBlocked)) {
            return BlockDecision.BLOCKED_AD
        }
        // 3. Protected Push Notification & Messaging Safe-List (keeps FCM, Zalo, Messenger, Telegram, WhatsApp alive)
        if (snap.protectPushMessaging && isProtectedPushOrMessagingDomain(domain)) {
            return BlockDecision.ALLOWED_PUSH_SAFE
        }
        // 4. Background Telemetry & Silent Tracker Shield
        if (snap.blockBackgroundTrackers && matchesAnySuffix(domain, snap.telemetryBlocked)) {
            return BlockDecision.BLOCKED_BACKGROUND_TRACKER
        }
        // 5. Core Ad Blocklist (built-in + online hosts)
        if (matchesAnySuffix(domain, snap.adBlocked)) {
            return BlockDecision.BLOCKED_AD
        }
        return BlockDecision.ALLOWED
    }

    fun isProtectedPushOrMessagingDomain(rawDomain: String): Boolean {
        val domain = normalizeDomain(rawDomain) ?: return false
        if (domain in PUSH_MESSAGING_SAFE_EXACT) return true
        return matchesAnySuffix(domain, PUSH_MESSAGING_SAFE_SUFFIXES)
    }

    private fun matchesAnySuffix(domain: String, set: Set<String>): Boolean {
        if (set.isEmpty()) return false
        if (set.contains(domain)) return true
        var dotIdx = domain.indexOf('.')
        while (dotIdx != -1 && dotIdx < domain.length - 1) {
            val parent = domain.substring(dotIdx + 1)
            if (set.contains(parent)) return true
            dotIdx = domain.indexOf('.', dotIdx + 1)
        }
        return false
    }

    companion object {
        // Exact hosts for push & messaging where parent domain may also host separate ad subdomains
        val PUSH_MESSAGING_SAFE_EXACT = setOf(
            // Google FCM & Android Push
            "mtalk.google.com",
            "mtalk4.google.com",
            "alt1-mtalk.google.com",
            "alt2-mtalk.google.com",
            "alt3-mtalk.google.com",
            "alt4-mtalk.google.com",
            "alt5-mtalk.google.com",
            "alt6-mtalk.google.com",
            "alt7-mtalk.google.com",
            "alt8-mtalk.google.com",
            "fcm.googleapis.com",
            "fcmregistrations.googleapis.com",
            "firebaseinstallations.googleapis.com",
            "android.clients.google.com",
            // Meta / Messenger / Instagram Push & Chat
            "mqtt-mini.facebook.com",
            "edge-mqtt.facebook.com",
            "chat-e2ee.facebook.com",
            "edge-chat.instagram.com",
            // Zalo core messaging & push (keeps sp.zaloapp.com ad host blockable)
            "msg.zaloapp.com",
            "s-msg.zaloapp.com",
            "push.zaloapp.com",
            "api.zaloapp.com",
            // Gmail
            "mail.google.com",
            // OEM Push Notification Channels
            "push.xiaomi.com",
            "mipush.xiaomi.com",
            "push-api.cloud.huawei.com",
            "push.heytap.com"
        )

        // Safe domain suffixes dedicated to messaging, push delivery, banking & e-wallets
        val PUSH_MESSAGING_SAFE_SUFFIXES = setOf(
            // Messaging & Social
            "zalo.me",
            "zadn.vn",
            "zdn.vn",
            "messenger.com",
            "whatsapp.net",
            "whatsapp.com",
            "telegram.org",
            "t.me",
            "viber.com",
            "signal.org",
            "discord.com",
            "discord.gg",
            "line.me",
            "gmail.com",
            // Vietnamese & International Banking, E-Wallets & eID (0ms reliability)
            "vietcombank.com.vn",
            "techcombank.com.vn",
            "mbbank.com.vn",
            "bidv.com.vn",
            "agribank.com.vn",
            "acb.com.vn",
            "vpbank.com.vn",
            "tpb.vn",
            "sacombank.com.vn",
            "vib.com.vn",
            "hdbank.com.vn",
            "shb.com.vn",
            "msb.com.vn",
            "ocb.com.vn",
            "eximbank.com.vn",
            "lpbank.com.vn",
            "seabank.com.vn",
            "cake.vn",
            "timo.vn",
            "momo.vn",
            "zalopay.vn",
            "vnpay.vn",
            "vnpayment.vn",
            "napas.com.vn",
            "viettelmoney.vn",
            "vneid.gov.vn"
        )

        private val IGNORED_HOSTS = setOf(
            "localhost",
            "localhost.localdomain",
            "local",
            "broadcasthost",
            "ip6-localhost",
            "ip6-loopback",
            "ip6-localnet",
            "ip6-mcastprefix",
            "ip6-allnodes",
            "ip6-allrouters",
            "ip6-allhosts",
            "0.0.0.0"
        )

        fun normalizeDomain(input: String): String? {
            var d = input.trim().lowercase()
            if (d.isEmpty() || d.startsWith("#") || d.startsWith("!")) return null
            if (d.startsWith("||")) d = d.removePrefix("||")
            if (d.endsWith("^")) d = d.removeSuffix("^")
            if (d.startsWith("*.")) d = d.removePrefix("*.")
            if (d.endsWith(".")) d = d.removeSuffix(".")
            val hashIdx = d.indexOf('#')
            if (hashIdx >= 0) d = d.substring(0, hashIdx).trim()
            if (d.isEmpty() || !d.contains('.')) return null
            if (d in IGNORED_HOSTS) return null
            if (d.any { it == '/' || it == ' ' || it == '\t' || it == '*' || it == ':' }) return null
            return d
        }

        fun parseStream(inputStream: InputStream, maxDomains: Int = 150_000): Set<String> {
            val result = HashSet<String>(1024)
            BufferedReader(InputStreamReader(inputStream)).use { reader ->
                var line = reader.readLine()
                while (line != null && result.size < maxDomains) {
                    parseLine(line)?.let { result.add(it) }
                    line = reader.readLine()
                }
            }
            return result
        }

        fun parseLine(rawLine: String): String? {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith("!")) return null
            if (trimmed.startsWith("0.0.0.0") || trimmed.startsWith("127.0.0.1")) {
                val parts = trimmed.split(Regex("\\s+"))
                if (parts.size >= 2) {
                    return normalizeDomain(parts[1])
                }
                return null
            }
            return normalizeDomain(trimmed)
        }
    }
}
