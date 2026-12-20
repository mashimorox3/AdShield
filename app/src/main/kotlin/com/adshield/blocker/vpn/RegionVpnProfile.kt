package com.adshield.blocker.vpn

import com.wireguard.config.Config
import com.wireguard.config.Interface
import java.io.BufferedReader
import java.io.StringReader
import java.net.InetAddress

data class RegionCountry(
    val code: String,
    val flag: String,
    val nameVi: String
)

data class RegionVpnProfile(
    val id: String,
    val name: String,
    val countryCode: String,
    val configText: String,
    val endpointPreview: String
) {
    val country: RegionCountry
        get() = RegionCountries.byCode(countryCode)
}

object RegionCountries {
    val all = listOf(
        RegionCountry("US", "\uD83C\uDDFA\uD83C\uDDF8", "Hoa Kỳ"),
        RegionCountry("SG", "\uD83C\uDDF8\uD83C\uDDEC", "Singapore"),
        RegionCountry("JP", "\uD83C\uDDEF\uD83C\uDDF5", "Nhật Bản"),
        RegionCountry("KR", "\uD83C\uDDF0\uD83C\uDDF7", "Hàn Quốc"),
        RegionCountry("DE", "\uD83C\uDDE9\uD83C\uDDEA", "Đức"),
        RegionCountry("GB", "\uD83C\uDDEC\uD83C\uDDE7", "Vương quốc Anh"),
        RegionCountry("NL", "\uD83C\uDDF3\uD83C\uDDF1", "Hà Lan"),
        RegionCountry("AU", "\uD83C\uDDE6\uD83C\uDDFA", "Úc"),
        RegionCountry("VN", "\uD83C\uDDFB\uD83C\uDDF3", "Việt Nam"),
        RegionCountry("OTHER", "\uD83C\uDF0D", "Quốc gia khác")
    )

    fun byCode(code: String): RegionCountry =
        all.firstOrNull { it.code.equals(code, ignoreCase = true) } ?: all.last()

    /**
     * Attempts to guess a country code from a WireGuard filename or profile name.
     */
    fun guessCountryCode(hint: String): String {
        val u = hint.uppercase()
        return when {
            u.contains("US") || u.contains("USA") || u.contains("AMERICA") -> "US"
            u.contains("SG") || u.contains("SINGAPORE") -> "SG"
            u.contains("JP") || u.contains("JAPAN") || u.contains("TOKYO") -> "JP"
            u.contains("KR") || u.contains("KOREA") || u.contains("SEOUL") -> "KR"
            u.contains("DE") || u.contains("GERMANY") || u.contains("FRANKFURT") -> "DE"
            u.contains("UK") || u.contains("GB") || u.contains("LONDON") -> "GB"
            u.contains("NL") || u.contains("NETHERLANDS") || u.contains("AMSTERDAM") -> "NL"
            u.contains("AU") || u.contains("AUSTRALIA") || u.contains("SYDNEY") -> "AU"
            u.contains("VN") || u.contains("VIETNAM") -> "VN"
            else -> "OTHER"
        }
    }
}

object WireGuardConfigHelper {
    private val ADGUARD_DNS_SERVERS = listOf("94.140.14.14", "94.140.15.15")

    fun extractEndpointPreview(configText: String): String {
        configText.lineSequence().forEach { line ->
            val trimmed = line.trim()
            if (trimmed.startsWith("Endpoint", ignoreCase = true)) {
                val value = trimmed.substringAfter('=', "").trim()
                if (value.isNotEmpty()) return value
            }
        }
        return "WireGuard Server"
    }

    /**
     * Validates a raw WireGuard .conf string using the official WireGuard Config parser.
     */
    fun validateConfig(configText: String): Result<Config> = runCatching {
        Config.parse(BufferedReader(StringReader(configText)))
    }

    /**
     * Parses the profile config and optionally overrides DNS with AdGuard Ad-Blocking DNS
     * and applies user-whitelisted (excluded) apps cleanly.
     */
    fun buildTunnelConfig(
        configText: String,
        injectAdBlockDns: Boolean,
        excludedApps: Set<String>
    ): Config {
        val base = Config.parse(BufferedReader(StringReader(configText)))
        val oldIface = base.`interface`

        val ifaceBuilder = Interface.Builder()
            .setKeyPair(oldIface.keyPair)
            .addAddresses(oldIface.addresses)

        oldIface.listenPort.ifPresent { ifaceBuilder.setListenPort(it) }
        oldIface.mtu.ifPresent { ifaceBuilder.setMtu(it) }

        if (injectAdBlockDns) {
            for (dnsIp in ADGUARD_DNS_SERVERS) {
                ifaceBuilder.addDnsServer(InetAddress.getByName(dnsIp))
            }
        } else {
            ifaceBuilder.addDnsServers(oldIface.dnsServers)
            ifaceBuilder.addDnsSearchDomains(oldIface.dnsSearchDomains)
        }

        // Preserve included/excluded apps, adding AdShield's whitelisted apps if not in include-only mode
        if (oldIface.includedApplications.isNotEmpty()) {
            ifaceBuilder.includeApplications(oldIface.includedApplications)
        } else {
            val allExcluded = HashSet<String>(oldIface.excludedApplications)
            allExcluded.addAll(excludedApps)
            if (allExcluded.isNotEmpty()) {
                ifaceBuilder.excludeApplications(allExcluded)
            }
        }

        return Config.Builder()
            .setInterface(ifaceBuilder.build())
            .addPeers(base.peers)
            .build()
    }
}
