package com.adshield.blocker.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class AppAttributionResolverTest {

    @Test
    fun infersSdkAndVendorSourcesFromDomains() {
        val xiaomi = AppAttributionResolver.inferFromDomain("data.mistat.xiaomi.com")
        assertEquals("sdk:xiaomi", xiaomi.key)
        assertFalse(xiaomi.isExactUid)

        val unity = AppAttributionResolver.inferFromDomain("auction.unityads.unity3d.com")
        assertEquals("sdk:unity", unity.key)

        val tiktok = AppAttributionResolver.inferFromDomain("log-va.tiktokv.com")
        assertEquals("sdk:bytedance", tiktok.key)

        val zalo = AppAttributionResolver.inferFromDomain("sp.zaloapp.com")
        assertEquals("sdk:zalo", zalo.key)

        val fallback = AppAttributionResolver.inferFromDomain("unknown-tracker.example.org")
        assertEquals("system:netd", fallback.key)
    }
}
