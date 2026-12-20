package com.adshield.blocker.dns

import com.adshield.blocker.vpn.DnsPacket
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsCacheTest {

    private fun buildSampleResponse(domain: String, ttlSeconds: Int): ByteArray {
        val out = ByteArrayOutputStream()
        // TxID = 0xAA, 0xBB; Flags = 0x8180 (QR=1, RD=1, RA=1, NOERROR); QD=1, AN=1
        out.write(byteArrayOf(0xAA.toByte(), 0xBB.toByte(), 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 1, 0, 0, 0, 0))
        for (label in domain.split('.')) {
            val b = label.toByteArray(Charsets.US_ASCII)
            out.write(b.size)
            out.write(b)
        }
        out.write(0x00)
        // QTYPE=A, QCLASS=IN
        out.write(byteArrayOf(0, 1, 0, 1))
        // Answer: pointer 0xC00C, TYPE=A, CLASS=IN, TTL, RDLEN=4, IP=1.2.3.4
        out.write(byteArrayOf(0xC0.toByte(), 0x0C, 0, 1, 0, 1))
        out.write((ttlSeconds ushr 24) and 0xFF)
        out.write((ttlSeconds ushr 16) and 0xFF)
        out.write((ttlSeconds ushr 8) and 0xFF)
        out.write(ttlSeconds and 0xFF)
        out.write(byteArrayOf(0, 4, 1, 2, 3, 4))
        return out.toByteArray()
    }

    @Test
    fun cachesResponsePatchesTxIdAndExpiresByTtl() {
        var now = 1_000_000L
        val cache = DnsCache(maxEntries = 100, clockMillis = { now })

        val resp = buildSampleResponse("example.com", ttlSeconds = 120)
        assertEquals(120, DnsCache.extractMinTtlSeconds(resp))

        cache.put("example.com", DnsPacket.QTYPE_A, resp)

        val hit = cache.get("example.com", DnsPacket.QTYPE_A, 0x12, 0x34)
        assertNotNull(hit)
        assertEquals(0x12.toByte(), hit!![0])
        assertEquals(0x34.toByte(), hit[1])

        // Advance past 120s TTL
        now += 121_000L
        assertNull(cache.get("example.com", DnsPacket.QTYPE_A, 0x56, 0x78))
    }
}
