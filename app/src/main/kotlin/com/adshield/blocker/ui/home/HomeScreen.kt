package com.adshield.blocker.ui.home

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BatterySaver
import androidx.compose.material.icons.filled.CloudDownload
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.NotificationsActive
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.adshield.blocker.BuildConfig
import com.adshield.blocker.data.AdShieldRepository
import com.adshield.blocker.ui.ota.OtaUpdateCard
import com.adshield.blocker.ui.theme.ShieldEmerald
import com.adshield.blocker.vpn.AdShieldVpnService
import com.adshield.blocker.vpn.WireGuardManager
import com.adshield.blocker.vpn.WireGuardState
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun HomeScreen(
    onOpenRegionTab: () -> Unit,
    onOpenStatsTab: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val lifecycleOwner = LocalLifecycleOwner.current

    val localVpnRunning by AdShieldRepository.vpnRunning.collectAsState()
    val wgState by WireGuardManager.state.collectAsState()
    val activeRegion by WireGuardManager.activeProfile.collectAsState()
    val regionProfiles by AdShieldRepository.regionProfiles.collectAsState()

    val blockedCount by AdShieldRepository.blockedCount.collectAsState()
    val backgroundBlockedCount by AdShieldRepository.backgroundBlockedCount.collectAsState()
    val cacheHitsCount by AdShieldRepository.cacheHitsCount.collectAsState()
    val blocklistSize by AdShieldRepository.blocklistSize.collectAsState()
    val isUpdatingList by AdShieldRepository.isUpdatingBlocklist.collectAsState()
    val updateMessage by AdShieldRepository.lastUpdateMessage.collectAsState()
    val selectedDns by AdShieldRepository.upstreamDns.collectAsState()
    val blockBackgroundTrackers by AdShieldRepository.blockBackgroundTrackers.collectAsState()
    val protectPushMessaging by AdShieldRepository.protectPushMessaging.collectAsState()
    val screenOffDeepFreeze by AdShieldRepository.screenOffDeepFreeze.collectAsState()
    val autoBypassPriorityApps by AdShieldRepository.autoBypassPriorityApps.collectAsState()

    val isProtected = localVpnRunning || wgState == WireGuardState.CONNECTED

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                AdShieldRepository.syncStatsToUiNow()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            AdShieldVpnService.start(context)
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) {
        val prepareIntent = VpnService.prepare(context)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            AdShieldVpnService.start(context)
        }
    }

    fun toggleProtection() {
        if (wgState == WireGuardState.CONNECTED) {
            scope.launch { WireGuardManager.disconnect() }
            return
        }
        if (localVpnRunning) {
            AdShieldVpnService.stop(context)
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val hasPostNotif = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!hasPostNotif) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                return
            }
        }
        val prepareIntent = VpnService.prepare(context)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            AdShieldVpnService.start(context)
        }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "AdShield",
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "v${BuildConfig.VERSION_NAME}",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = ShieldEmerald
                    )
                }
                Text(
                    text = "Chặn QC Game, App, Chạy ngầm & VPN chuyển vùng",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Icon(
                imageVector = Icons.Filled.Shield,
                contentDescription = null,
                tint = if (isProtected) ShieldEmerald else MaterialTheme.colorScheme.outline,
                modifier = Modifier.size(32.dp)
            )
        }

        // Main VPN Power Shield Card (zero idle GPU animation for battery life)
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
            )
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 22.dp, horizontal = 16.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                ShieldPowerButton(
                    active = isProtected,
                    onClick = { toggleProtection() }
                )
                Spacer(modifier = Modifier.height(14.dp))
                Text(
                    text = when {
                        wgState == WireGuardState.CONNECTED ->
                            "${activeRegion?.country?.flag ?: "\uD83C\uDF0D"} ĐANG CHUYỂN VÙNG (${activeRegion?.country?.nameVi ?: "WireGuard"})"
                        localVpnRunning -> "ĐANG BẢO VỆ (TIẾT KIỆM PIN)"
                        else -> "ĐANG TẮT"
                    },
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = if (isProtected) ShieldEmerald else MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = when {
                        wgState == WireGuardState.CONNECTED ->
                            "WireGuard đang mã hóa kết nối qua ${activeRegion?.name ?: "server"} + chặn quảng cáo DNS"
                        localVpnRunning ->
                            "Lọc DNS cục bộ ($selectedDns) · Bộ đệm Cache + TTL 1 giờ tiết kiệm pin tối đa"
                        else ->
                            "Nhấn nút trên để bật chặn quảng cáo tiết kiệm pin"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center
                )
            }
        }

        // Stats row
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            StatMiniCard(
                label = "DNS đã chặn",
                value = blockedCount.toString(),
                accent = ShieldEmerald,
                modifier = Modifier.weight(1f)
            )
            StatMiniCard(
                label = "DNS Cache",
                value = cacheHitsCount.toString(),
                accent = MaterialTheme.colorScheme.primary,
                modifier = Modifier.weight(1f)
            )
            StatMiniCard(
                label = "Chặn ngầm",
                value = backgroundBlockedCount.toString(),
                accent = MaterialTheme.colorScheme.tertiary,
                modifier = Modifier.weight(1f)
            )
        }

        // Background Activity Shield & Push Notification Safe-List Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainerLow
            )
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.NotificationsActive,
                        contentDescription = null,
                        tint = ShieldEmerald
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Chặn chạy ngầm & Giữ thông báo",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "Đã chặn $backgroundBlockedCount kết nối theo dõi ngầm · Tiết kiệm pin & 4G",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                HorizontalDivider()

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text(
                            text = "Chặn thao tác ngầm & theo dõi",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Medium
                        )
                        Text(
                            text = "Chặn SDK tracking, analytics và telemetry chạy ngầm (Xiaomi, Samsung, Oppo, TikTok, game...)",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = blockBackgroundTrackers,
                        onCheckedChange = {
                            AdShieldRepository.setBlockBackgroundTrackers(it)
                            AdShieldVpnService.clearCacheIfRunning(context)
                        }
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text(
                            text = "Đóng băng mạng nền khi khóa màn hình",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Medium
                        )
                        Text(
                            text = "Sau 15s khóa màn hình sẽ chặn app/game thừa chạy ngầm (giữ nguyên nhạc đang phát, app Đa nhiệm & thông báo)",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = screenOffDeepFreeze,
                        onCheckedChange = {
                            AdShieldRepository.setScreenOffDeepFreeze(it)
                        }
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text(
                            text = "Đi thẳng 0ms cho MXH, Tin nhắn & Ngân hàng",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Medium
                        )
                        Text(
                            text = "Tự miễn VPN cho Zalo, Messenger, Telegram, VCB, Techcombank, MB, BIDV, MoMo, ZaloPay... nhận tin & OTP không độ trễ",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = autoBypassPriorityApps,
                        onCheckedChange = {
                            AdShieldRepository.setAutoBypassPriorityApps(it)
                            AdShieldVpnService.restartIfRunning(context)
                        }
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text(
                            text = "Bảo vệ DNS đẩy thông báo & Ngân hàng",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Medium
                        )
                        Text(
                            text = "Safe-List luôn mở FCM Push, Zalo, Messenger, Telegram, WhatsApp, 25+ Ngân hàng VN, MiPush...",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = protectPushMessaging,
                        onCheckedChange = {
                            AdShieldRepository.setProtectPushMessaging(it)
                            AdShieldVpnService.clearCacheIfRunning(context)
                        }
                    )
                }

                OutlinedButton(
                    onClick = onOpenStatsTab,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Xem thống kê QC & chạy ngầm theo từng App")
                }
            }
        }

        // Battery Saver Summary Badge
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainerLow
            )
        ) {
            Row(
                modifier = Modifier.padding(14.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Icon(
                    imageVector = Icons.Filled.BatterySaver,
                    contentDescription = null,
                    tint = ShieldEmerald
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Tối ưu pin đang hoạt động",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Bộ đệm DNS Cache giảm đánh thức sóng 4G/Wi-Fi, TTL chặn 1 giờ, luồng nền 0 thread khi rảnh.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        // Region VPN Quick Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainerLow
            )
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.Public,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "VPN chuyển vùng quốc gia (WireGuard)",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = if (wgState == WireGuardState.CONNECTED && activeRegion != null) {
                                "Đang kết nối: ${activeRegion!!.country.flag} ${activeRegion!!.name}"
                            } else {
                                "Đã lưu ${regionProfiles.size} máy chủ · Đổi IP sang Mỹ, Nhật, Singapore..."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                OutlinedButton(
                    onClick = onOpenRegionTab,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Chọn quốc gia / Quản lý máy chủ VPN")
                }
            }
        }

        // Blocklist update card
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainerLow
            )
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.CloudDownload,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Bộ lọc Domain quảng cáo",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "Đang nạp $blocklistSize domain (tích hợp sẵn + online)",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                OutlinedButton(
                    onClick = {
                        scope.launch {
                            AdShieldRepository.downloadOnlineBlocklist()
                            AdShieldVpnService.clearCacheIfRunning(context)
                        }
                    },
                    enabled = !isUpdatingList,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    if (isUpdatingList) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp
                        )
                        Spacer(modifier = Modifier.size(8.dp))
                        Text("Đang tải danh sách StevenBlack Hosts...")
                    } else {
                        Text("Tải & Cập nhật bộ lọc mở rộng (100k+ domain)")
                    }
                }

                updateMessage?.let { msg ->
                    Text(
                        text = msg,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
            }
        }

        // Upstream DNS selector card
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainerLow
            )
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.Dns,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        text = "Máy chủ DNS (Chế độ Local VPN)",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    AdShieldRepository.dnsOptions.forEach { option ->
                        FilterChip(
                            selected = selectedDns == option.ip,
                            onClick = {
                                AdShieldRepository.setUpstreamDns(option.ip)
                                AdShieldVpnService.clearCacheIfRunning(context)
                            },
                            label = { Text("${option.name} (${option.ip})") }
                        )
                    }
                }
            }
        }

        // App Version Info & Self-Updating OTA Card
        OtaUpdateCard()

        Spacer(modifier = Modifier.height(8.dp))
    }
}

@Composable
private fun ShieldPowerButton(
    active: Boolean,
    onClick: () -> Unit
) {
    val bgColor by animateColorAsState(
        targetValue = if (active) ShieldEmerald else MaterialTheme.colorScheme.surfaceVariant,
        animationSpec = tween(250),
        label = "powerBg"
    )
    val iconColor by animateColorAsState(
        targetValue = if (active) Color.White else MaterialTheme.colorScheme.onSurfaceVariant,
        animationSpec = tween(250),
        label = "powerIcon"
    )

    // Static outer halo (no continuous infinite GPU frames -> better battery life)
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier.size(136.dp)
    ) {
        if (active) {
            Box(
                modifier = Modifier
                    .size(134.dp)
                    .clip(CircleShape)
                    .background(ShieldEmerald.copy(alpha = 0.20f))
            )
        }
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(114.dp)
                .clip(CircleShape)
                .background(bgColor)
                .clickable(onClick = onClick)
        ) {
            Icon(
                imageVector = Icons.Filled.PowerSettingsNew,
                contentDescription = if (active) "Tắt VPN" else "Bật chặn quảng cáo",
                tint = iconColor,
                modifier = Modifier.size(50.dp)
            )
        }
    }
}

@Composable
private fun StatMiniCard(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 12.dp, horizontal = 10.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(
                text = value,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                color = accent
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center
            )
        }
    }
}
