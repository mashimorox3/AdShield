package com.adshield.blocker.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class DomainBlocklistTest {

    @Test
    fun blocksExactAndSubdomainMatches() {
        val blocklist = DomainBlocklist()
        blocklist.updateBaseBlocklist(setOf("doubleclick.net", "unityads.unity3d.com"))

        assertTrue(blocklist.isBlocked("doubleclick.net"))
        assertTrue(blocklist.isBlocked("googleads.g.doubleclick.net"))
        assertTrue(blocklist.isBlocked("auction.unityads.unity3d.com"))
        assertFalse(blocklist.isBlocked("youtube.com"))
        assertFalse(blocklist.isBlocked("notdoubleclick.net"))
    }

    @Test
    fun customAllowOverridesBlocklist() {
        val blocklist = DomainBlocklist()
        blocklist.updateBaseBlocklist(setOf("applovin.com"))
        blocklist.updateCustomRules(
            customBlocked = setOf("custom-ads.example.com"),
            customAllowed = setOf("applovin.com")
        )

        assertFalse(blocklist.isBlocked("rt.applovin.com"))
        assertTrue(blocklist.isBlocked("sub.custom-ads.example.com"))
    }

    @Test
    fun blocksBackgroundTrackersWhileProtectingPushAndMessaging() {
        val blocklist = DomainBlocklist()
        blocklist.updateBaseBlocklist(setOf("sp.zaloapp.com", "mtalk.google.com", "chat.zalo.me"))
        blocklist.updateTelemetryBlocklist(setOf("data.mistat.xiaomi.com", "app.adjust.com", "app-measurement.com"))
        blocklist.updateShieldSettings(blockBackgroundTrackers = true, protectPushMessaging = true)

        // Background trackers are blocked
        assertEquals(BlockDecision.BLOCKED_BACKGROUND_TRACKER, blocklist.evaluate("data.mistat.xiaomi.com"))
        assertEquals(BlockDecision.BLOCKED_BACKGROUND_TRACKER, blocklist.evaluate("app.adjust.com"))
        assertEquals(BlockDecision.BLOCKED_BACKGROUND_TRACKER, blocklist.evaluate("app-measurement.com"))

        // Push, Messaging & Banking channels remain strictly protected even if present in base blocklist
        assertEquals(BlockDecision.ALLOWED_PUSH_SAFE, blocklist.evaluate("mtalk.google.com"))
        assertEquals(BlockDecision.ALLOWED_PUSH_SAFE, blocklist.evaluate("fcm.googleapis.com"))
        assertEquals(BlockDecision.ALLOWED_PUSH_SAFE, blocklist.evaluate("chat.zalo.me"))
        assertEquals(BlockDecision.ALLOWED_PUSH_SAFE, blocklist.evaluate("msg.zaloapp.com"))
        assertEquals(BlockDecision.ALLOWED_PUSH_SAFE, blocklist.evaluate("mqtt-mini.facebook.com"))
        assertEquals(BlockDecision.ALLOWED_PUSH_SAFE, blocklist.evaluate("api.telegram.org"))
        assertEquals(BlockDecision.ALLOWED_PUSH_SAFE, blocklist.evaluate("digibank.vietcombank.com.vn"))
        assertEquals(BlockDecision.ALLOWED_PUSH_SAFE, blocklist.evaluate("api.mbbank.com.vn"))
        assertEquals(BlockDecision.ALLOWED_PUSH_SAFE, blocklist.evaluate("payment.momo.vn"))
        assertEquals(BlockDecision.ALLOWED_PUSH_SAFE, blocklist.evaluate("vnpay.vn"))

        // Ad subdomain on zaloapp.com is still blocked
        assertEquals(BlockDecision.BLOCKED_AD, blocklist.evaluate("sp.zaloapp.com"))
    }

    @Test
    fun parsesHostsAndAdGuardSyntax() {
        val sample = """
            # Comment line
            0.0.0.0 localhost
            0.0.0.0 googleads.g.doubleclick.net
            127.0.0.1 ads.unity3d.com
            ||pagead2.googlesyndication.com^
            *.vungle.com
        """.trimIndent()

        val parsed = DomainBlocklist.parseStream(ByteArrayInputStream(sample.toByteArray()))
        assertFalse(parsed.contains("localhost"))
        assertTrue(parsed.contains("googleads.g.doubleclick.net"))
        assertTrue(parsed.contains("ads.unity3d.com"))
        assertTrue(parsed.contains("pagead2.googlesyndication.com"))
        assertTrue(parsed.contains("vungle.com"))
    }
}
