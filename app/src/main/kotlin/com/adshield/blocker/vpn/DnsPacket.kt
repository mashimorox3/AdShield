package com.adshield.blocker.vpn

import java.io.ByteArrayOutputStream

/**
 * Pure Kotlin IPv4/IPv6 + UDP + DNS packet parser and builder for Local VPN DNS filtering.
 */
object DnsPacket {

    const val PROTOCOL_UDP = 17
    const val DNS_PORT = 53
    const val QTYPE_A = 1
    const val QTYPE_AAAA = 28
    const val DEFAULT_BLOCK_TTL_SECONDS = 3600
    const val SCREEN_OFF_FREEZE_TTL_SECONDS = 15

    data class ParsedUdpDnsRequest(
        val ipVersion: Int,          // 4 or 6
        val srcIp: ByteArray,        // 4 bytes (IPv4) or 16 bytes (IPv6)
        val dstIp: ByteArray,        // 4 bytes (IPv4) or 16 bytes (IPv6)
        val srcPort: Int,
        val dstPort: Int,
        val dnsPayload: ByteArray,
        val domain: String,
        val qType: Int,
        val qClass: Int,
        val questionEndOffset: Int
    )

    /**
     * Parses a raw IPv4 or IPv6 packet from the TUN interface.
     * Returns null if the packet is not a valid UDP DNS query to port 53.
     */
    fun parseIpPacket(packet: ByteArray, length: Int): ParsedUdpDnsRequest? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIpv4Packet(packet, length)
            6 -> parseIpv6Packet(packet, length)
            else -> null
        }
    }

    private fun parseIpv4Packet(packet: ByteArray, length: Int): ParsedUdpDnsRequest? {
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8 + 12) return null

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != PROTOCOL_UDP) return null

        val totalLen = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
        val effectiveLen = minOf(length, totalLen)
        if (effectiveLen < ihl + 8 + 12) return null

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)

        return parseUdpAndDns(
            ipVersion = 4,
            srcIp = srcIp,
            dstIp = dstIp,
            packet = packet,
            udpOffset = ihl,
            packetEnd = effectiveLen
        )
    }

    private fun parseIpv6Packet(packet: ByteArray, length: Int): ParsedUdpDnsRequest? {
        if (length < 40 + 8 + 12) return null
        val nextHeader = packet[6].toInt() and 0xFF
        if (nextHeader != PROTOCOL_UDP) return null

        val payloadLen = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
        val effectiveLen = minOf(length, 40 + payloadLen)
        if (effectiveLen < 40 + 8 + 12) return null

        val srcIp = packet.copyOfRange(8, 24)
        val dstIp = packet.copyOfRange(24, 40)

        return parseUdpAndDns(
            ipVersion = 6,
            srcIp = srcIp,
            dstIp = dstIp,
            packet = packet,
            udpOffset = 40,
            packetEnd = effectiveLen
        )
    }

    private fun parseUdpAndDns(
        ipVersion: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        packet: ByteArray,
        udpOffset: Int,
        packetEnd: Int
    ): ParsedUdpDnsRequest? {
        val srcPort = ((packet[udpOffset].toInt() and 0xFF) shl 8) or (packet[udpOffset + 1].toInt() and 0xFF)
        val dstPort = ((packet[udpOffset + 2].toInt() and 0xFF) shl 8) or (packet[udpOffset + 3].toInt() and 0xFF)
        val udpLen = ((packet[udpOffset + 4].toInt() and 0xFF) shl 8) or (packet[udpOffset + 5].toInt() and 0xFF)

        if (dstPort != DNS_PORT) return null
        val dnsStart = udpOffset + 8
        val dnsEnd = minOf(packetEnd, udpOffset + udpLen)
        if (dnsEnd - dnsStart < 12) return null

        val dnsPayload = packet.copyOfRange(dnsStart, dnsEnd)
        val parsedQuestion = parseDnsQuestion(dnsPayload) ?: return null

        return ParsedUdpDnsRequest(
            ipVersion = ipVersion,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            dnsPayload = dnsPayload,
            domain = parsedQuestion.domain,
            qType = parsedQuestion.qType,
            qClass = parsedQuestion.qClass,
            questionEndOffset = parsedQuestion.questionEndOffset
        )
    }

    data class DnsQuestion(
        val domain: String,
        val qType: Int,
        val qClass: Int,
        val questionEndOffset: Int
    )

    fun parseDnsQuestion(dns: ByteArray): DnsQuestion? {
        if (dns.size < 12) return null
        val flags = ((dns[2].toInt() and 0xFF) shl 8) or (dns[3].toInt() and 0xFF)
        val isResponse = (flags and 0x8000) != 0
        if (isResponse) return null

        val qdCount = ((dns[4].toInt() and 0xFF) shl 8) or (dns[5].toInt() and 0xFF)
        if (qdCount < 1) return null

        var pos = 12
        val labels = mutableListOf<String>()
        while (pos < dns.size) {
            val labelLen = dns[pos].toInt() and 0xFF
            if (labelLen == 0) {
                pos++
                break
            }
            // Reject compression pointers in query QNAME
            if ((labelLen and 0xC0) != 0) return null
            if (pos + 1 + labelLen > dns.size) return null
            val label = String(dns, pos + 1, labelLen, Charsets.US_ASCII)
            labels.add(label)
            pos += 1 + labelLen
        }

        if (labels.isEmpty() || pos + 4 > dns.size) return null
        val qType = ((dns[pos].toInt() and 0xFF) shl 8) or (dns[pos + 1].toInt() and 0xFF)
        val qClass = ((dns[pos + 2].toInt() and 0xFF) shl 8) or (dns[pos + 3].toInt() and 0xFF)
        val domain = labels.joinToString(".").lowercase()

        return DnsQuestion(
            domain = domain,
            qType = qType,
            qClass = qClass,
            questionEndOffset = pos + 4
        )
    }

    /**
     * Synthesizes a DNS response that sinkholes the queried domain:
     * - A (IPv4) -> 0.0.0.0
     * - AAAA (IPv6) -> ::
     * - Other types (HTTPS/SVCB/etc.) -> NXDOMAIN
     *
     * Use [ttlSeconds] = 3600 for permanent ad/tracker blocks (saves battery),
     * or a short [ttlSeconds] = 15 for temporary screen-off freezes so apps recover immediately on unlock.
     */
    fun buildBlockedDnsResponse(
        request: ParsedUdpDnsRequest,
        ttlSeconds: Int = DEFAULT_BLOCK_TTL_SECONDS
    ): ByteArray {
        val query = request.dnsPayload
        val out = ByteArrayOutputStream(request.questionEndOffset + 32)

        // Transaction ID
        out.write(query[0].toInt() and 0xFF)
        out.write(query[1].toInt() and 0xFF)

        val rdBit = query[2].toInt() and 0x01
        val isSinkholeIpType = request.qType == QTYPE_A || request.qType == QTYPE_AAAA

        // Flags byte 1: QR=1 (0x80) | RD
        out.write(0x80 or rdBit)
        // Flags byte 2: RA=1 (0x80) | RCODE (0=NOERROR for A/AAAA, 3=NXDOMAIN for others)
        out.write(if (isSinkholeIpType) 0x80 else 0x83)

        // QDCOUNT = 1
        out.write(0x00)
        out.write(0x01)
        // ANCOUNT = 1 (A/AAAA) or 0 (NXDOMAIN)
        out.write(0x00)
        out.write(if (isSinkholeIpType) 0x01 else 0x00)
        // NSCOUNT = 0, ARCOUNT = 0
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)

        // Original Question section
        out.write(query, 12, request.questionEndOffset - 12)

        if (isSinkholeIpType) {
            // Answer Name: compression pointer to offset 12 (0xC00C)
            out.write(0xC0)
            out.write(0x0C)
            // TYPE
            out.write((request.qType ushr 8) and 0xFF)
            out.write(request.qType and 0xFF)
            // CLASS
            out.write((request.qClass ushr 8) and 0xFF)
            out.write(request.qClass and 0xFF)
            // TTL in seconds (3600s for ad blocks, 15s for temporary screen-off deep freeze)
            out.write((ttlSeconds ushr 24) and 0xFF)
            out.write((ttlSeconds ushr 16) and 0xFF)
            out.write((ttlSeconds ushr 8) and 0xFF)
            out.write(ttlSeconds and 0xFF)
            if (request.qType == QTYPE_A) {
                // RDLENGTH = 4, RDATA = 0.0.0.0
                out.write(0x00); out.write(0x04)
                out.write(0); out.write(0); out.write(0); out.write(0)
            } else {
                // RDLENGTH = 16, RDATA = ::
                out.write(0x00); out.write(0x10)
                repeat(16) { out.write(0) }
            }
        }

        return out.toByteArray()
    }

    /**
     * Wraps a DNS response payload into a complete IPv4 or IPv6 UDP packet with swapped
     * source/destination IP & ports and valid IP + UDP checksums.
     */
    fun buildUdpResponsePacket(
        request: ParsedUdpDnsRequest,
        dnsResponsePayload: ByteArray
    ): ByteArray {
        return when (request.ipVersion) {
            4 -> buildIpv4UdpPacket(
                srcIp = request.dstIp,
                dstIp = request.srcIp,
                srcPort = request.dstPort,
                dstPort = request.srcPort,
                payload = dnsResponsePayload
            )
            6 -> buildIpv6UdpPacket(
                srcIp = request.dstIp,
                dstIp = request.srcIp,
                srcPort = request.dstPort,
                dstPort = request.srcPort,
                payload = dnsResponsePayload
            )
            else -> throw IllegalArgumentException("Unsupported IP version: ${request.ipVersion}")
        }
    }

    private fun buildIpv4UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val packet = ByteArray(totalLen)

        // IPv4 Header (20 bytes)
        packet[0] = 0x45.toByte() // Version 4, IHL 5 (20 bytes)
        packet[1] = 0x00
        packet[2] = ((totalLen ushr 8) and 0xFF).toByte()
        packet[3] = (totalLen and 0xFF).toByte()
        // Identification from DNS txId if available
        if (payload.size >= 2) {
            packet[4] = payload[0]
            packet[5] = payload[1]
        }
        packet[6] = 0x40 // Don't fragment
        packet[7] = 0x00
        packet[8] = 64.toByte() // TTL
        packet[9] = PROTOCOL_UDP.toByte()
        packet[10] = 0x00
        packet[11] = 0x00
        System.arraycopy(srcIp, 0, packet, 12, 4)
        System.arraycopy(dstIp, 0, packet, 16, 4)

        val ipChecksum = computeChecksum(packet, 0, 20)
        packet[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        packet[11] = (ipChecksum and 0xFF).toByte()

        // UDP Header (8 bytes)
        packet[20] = ((srcPort ushr 8) and 0xFF).toByte()
        packet[21] = (srcPort and 0xFF).toByte()
        packet[22] = ((dstPort ushr 8) and 0xFF).toByte()
        packet[23] = (dstPort and 0xFF).toByte()
        packet[24] = ((udpLen ushr 8) and 0xFF).toByte()
        packet[25] = (udpLen and 0xFF).toByte()
        packet[26] = 0x00
        packet[27] = 0x00

        System.arraycopy(payload, 0, packet, 28, payload.size)

        val udpChecksum = computeIpv4UdpChecksum(srcIp, dstIp, packet, 20, udpLen)
        packet[26] = ((udpChecksum ushr 8) and 0xFF).toByte()
        packet[27] = (udpChecksum and 0xFF).toByte()

        return packet
    }

    private fun buildIpv6UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 40 + udpLen
        val packet = ByteArray(totalLen)

        // IPv6 Header (40 bytes)
        packet[0] = 0x60.toByte() // Version 6
        packet[1] = 0x00
        packet[2] = 0x00
        packet[3] = 0x00
        packet[4] = ((udpLen ushr 8) and 0xFF).toByte()
        packet[5] = (udpLen and 0xFF).toByte()
        packet[6] = PROTOCOL_UDP.toByte() // Next Header = UDP
        packet[7] = 64.toByte() // Hop Limit
        System.arraycopy(srcIp, 0, packet, 8, 16)
        System.arraycopy(dstIp, 0, packet, 24, 16)

        // UDP Header (8 bytes)
        packet[40] = ((srcPort ushr 8) and 0xFF).toByte()
        packet[41] = (srcPort and 0xFF).toByte()
        packet[42] = ((dstPort ushr 8) and 0xFF).toByte()
        packet[43] = (dstPort and 0xFF).toByte()
        packet[44] = ((udpLen ushr 8) and 0xFF).toByte()
        packet[45] = (udpLen and 0xFF).toByte()
        packet[46] = 0x00
        packet[47] = 0x00

        System.arraycopy(payload, 0, packet, 48, payload.size)

        val udpChecksum = computeIpv6UdpChecksum(srcIp, dstIp, packet, 40, udpLen)
        packet[46] = ((udpChecksum ushr 8) and 0xFF).toByte()
        packet[47] = (udpChecksum and 0xFF).toByte()

        return packet
    }

    fun computeChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = accumulateWords(0L, data, offset, length)
        return finalizeChecksum(sum)
    }

    private fun computeIpv4UdpChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        packet: ByteArray,
        udpOffset: Int,
        udpLen: Int
    ): Int {
        var sum = 0L
        sum = accumulateWords(sum, srcIp, 0, 4)
        sum = accumulateWords(sum, dstIp, 0, 4)
        sum += PROTOCOL_UDP.toLong()
        sum += udpLen.toLong()
        sum = accumulateWords(sum, packet, udpOffset, udpLen)
        val res = finalizeChecksum(sum)
        return if (res == 0) 0xFFFF else res
    }

    private fun computeIpv6UdpChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        packet: ByteArray,
        udpOffset: Int,
        udpLen: Int
    ): Int {
        var sum = 0L
        sum = accumulateWords(sum, srcIp, 0, 16)
        sum = accumulateWords(sum, dstIp, 0, 16)
        sum += ((udpLen ushr 16) and 0xFFFF).toLong()
        sum += (udpLen and 0xFFFF).toLong()
        sum += PROTOCOL_UDP.toLong()
        sum = accumulateWords(sum, packet, udpOffset, udpLen)
        val res = finalizeChecksum(sum)
        return if (res == 0) 0xFFFF else res
    }

    private fun accumulateWords(initialSum: Long, data: ByteArray, offset: Int, length: Int): Long {
        var sum = initialSum
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            val word = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) {
            val word = (data[i].toInt() and 0xFF) shl 8
            sum += word
        }
        return sum
    }

    private fun finalizeChecksum(initialSum: Long): Int {
        var sum = initialSum
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }
}
