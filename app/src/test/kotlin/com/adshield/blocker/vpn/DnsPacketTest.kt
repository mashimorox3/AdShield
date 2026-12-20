package com.adshield.blocker.vpn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsPacketTest {

    private fun buildSampleDnsQuery(domain: String, qType: Int): ByteArray {
        val out = ByteArrayOutputStream()
        // TxID = 0x1234, Flags = 0x0100 (RD=1), QD=1, AN=0, NS=0, AR=0
        out.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (label in domain.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)
        out.write((qType ushr 8) and 0xFF)
        out.write(qType and 0xFF)
        out.write(0x00)
        out.write(0x01) // IN
        return out.toByteArray()
    }

    private fun wrapInIpv4Udp(dnsPayload: ByteArray): ByteArray {
        val udpLen = 8 + dnsPayload.size
        val totalLen = 20 + udpLen
        val pkt = ByteArray(totalLen)
        pkt[0] = 0x45
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[8] = 64
        pkt[9] = 17 // UDP
        // src = 10.111.222.1, dst = 10.111.222.2
        pkt[12] = 10; pkt[13] = 111; pkt[14] = 222.toByte(); pkt[15] = 1
        pkt[16] = 10; pkt[17] = 111; pkt[18] = 222.toByte(); pkt[19] = 2
        // srcPort = 54321, dstPort = 53
        pkt[20] = (54321 ushr 8).toByte(); pkt[21] = (54321 and 0xFF).toByte()
        pkt[22] = 0; pkt[23] = 53
        pkt[24] = ((udpLen ushr 8) and 0xFF).toByte(); pkt[25] = (udpLen and 0xFF).toByte()
        System.arraycopy(dnsPayload, 0, pkt, 28, dnsPayload.size)
        return pkt
    }

    @Test
    fun parsesIpv4DnsQueryAndBuildsBlockedResponse() {
        val query = buildSampleDnsQuery("googleads.g.doubleclick.net", DnsPacket.QTYPE_A)
        val ipPacket = wrapInIpv4Udp(query)

        val parsed = DnsPacket.parseIpPacket(ipPacket, ipPacket.size)
        assertNotNull(parsed)
        assertEquals(4, parsed!!.ipVersion)
        assertEquals("googleads.g.doubleclick.net", parsed.domain)
        assertEquals(DnsPacket.QTYPE_A, parsed.qType)
        assertEquals(54321, parsed.srcPort)
        assertEquals(53, parsed.dstPort)

        val blockedDns = DnsPacket.buildBlockedDnsResponse(parsed)
        // TxID preserved
        assertEquals(0x12.toByte(), blockedDns[0])
        assertEquals(0x34.toByte(), blockedDns[1])
        // QR=1, RD=1 -> 0x81, RA=1, RCODE=0 -> 0x80
        assertEquals(0x81.toByte(), blockedDns[2])
        assertEquals(0x80.toByte(), blockedDns[3])
        // ANCOUNT = 1
        assertEquals(1, blockedDns[7].toInt() and 0xFF)
        // Last 4 bytes = 0.0.0.0
        assertArrayEquals(
            byteArrayOf(0, 0, 0, 0),
            blockedDns.copyOfRange(blockedDns.size - 4, blockedDns.size)
        )

        val responseIp = DnsPacket.buildUdpResponsePacket(parsed, blockedDns)
        // IPv4 header checksum validates to 0
        assertEquals(0, DnsPacket.computeChecksum(responseIp, 0, 20))
        // Swapped src/dst IPs
        assertArrayEquals(parsed.dstIp, responseIp.copyOfRange(12, 16))
        assertArrayEquals(parsed.srcIp, responseIp.copyOfRange(16, 20))
    }

    @Test
    fun buildsShortTtlForScreenOffFreezeResponses() {
        val query = buildSampleDnsQuery("sync.example-game.com", DnsPacket.QTYPE_A)
        val ipPacket = wrapInIpv4Udp(query)
        val parsed = DnsPacket.parseIpPacket(ipPacket, ipPacket.size)!!

        val frozenDns = DnsPacket.buildBlockedDnsResponse(parsed, DnsPacket.SCREEN_OFF_FREEZE_TTL_SECONDS)
        // Last 10 bytes of A answer: TTL(4) + RDLEN(2) + IP(4)
        val ttlOffset = frozenDns.size - 10
        val ttl = ((frozenDns[ttlOffset].toInt() and 0xFF) shl 24) or
            ((frozenDns[ttlOffset + 1].toInt() and 0xFF) shl 16) or
            ((frozenDns[ttlOffset + 2].toInt() and 0xFF) shl 8) or
            (frozenDns[ttlOffset + 3].toInt() and 0xFF)
        assertEquals(15, ttl)
    }

    @Test
    fun buildsNxdomainForHttpsTypeQueries() {
        val query = buildSampleDnsQuery("ads.unity3d.com", 65) // HTTPS/SVCB
        val ipPacket = wrapInIpv4Udp(query)
        val parsed = DnsPacket.parseIpPacket(ipPacket, ipPacket.size)!!

        val blockedDns = DnsPacket.buildBlockedDnsResponse(parsed)
        // RCODE = 3 (NXDOMAIN)
        assertEquals(3, blockedDns[3].toInt() and 0x0F)
        // ANCOUNT = 0
        assertEquals(0, blockedDns[7].toInt() and 0xFF)
    }
}
