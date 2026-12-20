package com.adshield.blocker.dns

/**
 * Lightweight, thread-safe LRU DNS response cache that eliminates repeated upstream
 * UDP requests and radio wakeups, dramatically reducing battery consumption.
 */
class DnsCache(
    private val maxEntries: Int = 1500,
    private val clockMillis: () -> Long = { System.currentTimeMillis() }
) {
    private data class Key(val domain: String, val qType: Int)
    private data class Entry(val payload: ByteArray, val expiresAtMillis: Long)

    private val map = object : LinkedHashMap<Key, Entry>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Key, Entry>?): Boolean {
            return size > maxEntries
        }
    }

    @Synchronized
    fun get(domain: String, qType: Int, txId0: Byte, txId1: Byte): ByteArray? {
        val key = Key(domain, qType)
        val entry = map[key] ?: return null
        if (clockMillis() >= entry.expiresAtMillis) {
            map.remove(key)
            return null
        }
        val copy = entry.payload.copyOf()
        if (copy.size >= 2) {
            copy[0] = txId0
            copy[1] = txId1
        }
        return copy
    }

    @Synchronized
    fun put(domain: String, qType: Int, dnsResponse: ByteArray) {
        if (dnsResponse.size < 12) return
        // Only cache valid responses (QR=1) with NOERROR (RCODE=0) and not truncated (TC=0)
        val flags0 = dnsResponse[2].toInt() and 0xFF
        val flags1 = dnsResponse[3].toInt() and 0xFF
        val isResponse = (flags0 and 0x80) != 0
        val isTruncated = (flags0 and 0x02) != 0
        val rcode = flags1 and 0x0F
        if (!isResponse || isTruncated || rcode != 0) return

        val ttlSeconds = extractMinTtlSeconds(dnsResponse).coerceIn(MIN_TTL_SECONDS, MAX_TTL_SECONDS)
        val expiresAt = clockMillis() + ttlSeconds * 1000L
        map[Key(domain, qType)] = Entry(dnsResponse.copyOf(), expiresAt)
    }

    @Synchronized
    fun clear() {
        map.clear()
    }

    @Synchronized
    fun size(): Int = map.size

    companion object {
        const val MIN_TTL_SECONDS = 60
        const val MAX_TTL_SECONDS = 3600
        private const val DEFAULT_TTL_SECONDS = 300

        /**
         * Safely walks the DNS question + answer records to read the minimum answer TTL.
         */
        fun extractMinTtlSeconds(dns: ByteArray): Int {
            if (dns.size < 12) return DEFAULT_TTL_SECONDS
            val qdCount = ((dns[4].toInt() and 0xFF) shl 8) or (dns[5].toInt() and 0xFF)
            val anCount = ((dns[6].toInt() and 0xFF) shl 8) or (dns[7].toInt() and 0xFF)
            if (anCount <= 0) return DEFAULT_TTL_SECONDS

            var pos = 12
            // Skip question section
            repeat(qdCount) {
                pos = skipDnsName(dns, pos)
                if (pos < 0 || pos + 4 > dns.size) return DEFAULT_TTL_SECONDS
                pos += 4 // QTYPE + QCLASS
            }

            var minTtl = Int.MAX_VALUE
            repeat(anCount) {
                pos = skipDnsName(dns, pos)
                if (pos < 0 || pos + 10 > dns.size) {
                    return if (minTtl == Int.MAX_VALUE) DEFAULT_TTL_SECONDS else minTtl
                }
                // TYPE (2), CLASS (2), TTL (4), RDLENGTH (2)
                val ttl = ((dns[pos + 4].toInt() and 0xFF) shl 24) or
                    ((dns[pos + 5].toInt() and 0xFF) shl 16) or
                    ((dns[pos + 6].toInt() and 0xFF) shl 8) or
                    (dns[pos + 7].toInt() and 0xFF)
                val rdLen = ((dns[pos + 8].toInt() and 0xFF) shl 8) or
                    (dns[pos + 9].toInt() and 0xFF)
                if (ttl in 1 until minTtl) {
                    minTtl = ttl
                }
                pos += 10 + rdLen
                if (pos > dns.size) {
                    return if (minTtl == Int.MAX_VALUE) DEFAULT_TTL_SECONDS else minTtl
                }
            }

            return if (minTtl == Int.MAX_VALUE) DEFAULT_TTL_SECONDS else minTtl
        }

        private fun skipDnsName(dns: ByteArray, start: Int): Int {
            var pos = start
            var steps = 0
            while (pos < dns.size && steps < 128) {
                val len = dns[pos].toInt() and 0xFF
                if (len == 0) return pos + 1
                if ((len and 0xC0) == 0xC0) {
                    // 2-byte compression pointer terminates the name
                    return if (pos + 2 <= dns.size) pos + 2 else -1
                }
                pos += 1 + len
                steps++
            }
            return -1
        }
    }
}
