package com.adshield.blocker.vpn

import android.content.Context
import android.content.Intent
import com.adshield.blocker.data.AdShieldRepository
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext

enum class WireGuardState {
    DISCONNECTED,
    CONNECTING,
    CONNECTED
}

data class TunnelTrafficStats(
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L
)

/**
 * Manages the official WireGuard GoBackend tunnel for low-power, encrypted country switching
 * with built-in AdGuard DNS ad-blocking support.
 */
object WireGuardManager {

    private var backend: GoBackend? = null
    private var activeTunnel: AdShieldWgTunnel? = null

    private val _state = MutableStateFlow(WireGuardState.DISCONNECTED)
    val state: StateFlow<WireGuardState> = _state.asStateFlow()

    private val _activeProfile = MutableStateFlow<RegionVpnProfile?>(null)
    val activeProfile: StateFlow<RegionVpnProfile?> = _activeProfile.asStateFlow()

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError.asStateFlow()

    private class AdShieldWgTunnel(private val tunnelName: String) : Tunnel {
        override fun getName(): String = tunnelName
        override fun onStateChange(newState: Tunnel.State) {
            _state.value = when (newState) {
                Tunnel.State.UP -> WireGuardState.CONNECTED
                Tunnel.State.DOWN -> {
                    _activeProfile.value = null
                    WireGuardState.DISCONNECTED
                }
                Tunnel.State.TOGGLE -> WireGuardState.CONNECTING
            }
        }
    }

    @Synchronized
    private fun ensureBackend(context: Context): GoBackend {
        val existing = backend
        if (existing != null) return existing
        return GoBackend(context.applicationContext).also { backend = it }
    }

    fun prepareVpnPermission(context: Context): Intent? {
        return GoBackend.VpnService.prepare(context)
    }

    suspend fun connect(context: Context, profile: RegionVpnProfile): Result<Unit> =
        withContext(Dispatchers.IO) {
            _lastError.value = null
            _state.value = WireGuardState.CONNECTING

            try {
                // Stop Local DNS VPN first since Android permits only one active VPN at a time
                if (AdShieldRepository.vpnRunning.value) {
                    AdShieldVpnService.stop(context)
                    delay(250)
                }

                val wgBackend = ensureBackend(context)

                // Disconnect previous WireGuard tunnel if switching countries
                activeTunnel?.let { prev ->
                    runCatching { wgBackend.setState(prev, Tunnel.State.DOWN, null) }
                }

                val config = WireGuardConfigHelper.buildTunnelConfig(
                    configText = profile.configText,
                    injectAdBlockDns = AdShieldRepository.wireGuardAdBlockDns.value,
                    excludedApps = AdShieldRepository.whitelistedApps.value
                )

                // WireGuard tunnel names must be alphanumeric/underscore/dash, <= 15 chars
                val safeName = "wg_${profile.countryCode.lowercase().take(5)}"
                val tunnel = AdShieldWgTunnel(safeName)
                activeTunnel = tunnel

                val newState = wgBackend.setState(tunnel, Tunnel.State.UP, config)
                if (newState == Tunnel.State.UP) {
                    _activeProfile.value = profile
                    _state.value = WireGuardState.CONNECTED
                    AdShieldRepository.setSelectedRegionProfile(profile.id)
                    Result.success(Unit)
                } else {
                    _activeProfile.value = null
                    _state.value = WireGuardState.DISCONNECTED
                    val err = IllegalStateException("Không thể kích hoạt đường hầm WireGuard")
                    _lastError.value = err.message
                    Result.failure(err)
                }
            } catch (e: Exception) {
                _activeProfile.value = null
                _state.value = WireGuardState.DISCONNECTED
                val msg = e.message ?: "Lỗi kết nối WireGuard"
                _lastError.value = msg
                Result.failure(e)
            }
        }

    suspend fun disconnect(): Unit = withContext(Dispatchers.IO) {
        disconnectIfActive()
    }

    fun disconnectIfActive() {
        val wgBackend = backend ?: return
        val tunnel = activeTunnel ?: return
        runCatching {
            wgBackend.setState(tunnel, Tunnel.State.DOWN, null)
        }
        activeTunnel = null
        _activeProfile.value = null
        _state.value = WireGuardState.DISCONNECTED
    }

    fun getTrafficStats(): TunnelTrafficStats {
        val wgBackend = backend ?: return TunnelTrafficStats()
        val tunnel = activeTunnel ?: return TunnelTrafficStats()
        return runCatching {
            val stats = wgBackend.getStatistics(tunnel)
            TunnelTrafficStats(rxBytes = stats.totalRx(), txBytes = stats.totalTx())
        }.getOrDefault(TunnelTrafficStats())
    }
}
