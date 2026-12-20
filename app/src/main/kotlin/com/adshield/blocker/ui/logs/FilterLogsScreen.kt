package com.adshield.blocker.ui.logs

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.adshield.blocker.data.AdShieldRepository
import com.adshield.blocker.data.AppBlockStats
import com.adshield.blocker.ui.theme.ShieldDanger
import com.adshield.blocker.ui.theme.ShieldEmerald
import com.adshield.blocker.ui.theme.ShieldWarning
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun FilterLogsScreen(modifier: Modifier = Modifier) {
    var selectedTab by remember { mutableIntStateOf(0) }

    LaunchedEffect(Unit) {
        AdShieldRepository.syncStatsToUiNow()
    }

    Column(modifier = modifier.fillMaxSize()) {
        PrimaryTabRow(selectedTabIndex = selectedTab) {
            Tab(
                selected = selectedTab == 0,
                onClick = { selectedTab = 0 },
                text = { Text("Theo App", maxLines = 1) }
            )
            Tab(
                selected = selectedTab == 1,
                onClick = { selectedTab = 1 },
                text = { Text("Nhật ký DNS", maxLines = 1) }
            )
            Tab(
                selected = selectedTab == 2,
                onClick = { selectedTab = 2 },
                text = { Text("Tùy chỉnh", maxLines = 1) }
            )
        }

        when (selectedTab) {
            0 -> PerAppStatsTab()
            1 -> LiveDnsLogsTab()
            2 -> CustomRulesTab()
        }
    }
}

@Composable
private fun PerAppStatsTab() {
    val stats by AdShieldRepository.appStats.collectAsState()
    val timeFormatter = remember { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }
    var expandedKey by remember { mutableStateOf<String?>(null) }

    val totalAds = remember(stats) { stats.sumOf { it.adsBlocked } }
    val totalBg = remember(stats) { stats.sumOf { it.backgroundBlocked } }
    val maxTotal = remember(stats) { stats.maxOfOrNull { it.totalBlocked }?.coerceAtLeast(1L) ?: 1L }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Summary card
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
            )
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "Thống kê theo nguồn ứng dụng",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                    if (stats.isNotEmpty()) {
                        TextButton(onClick = { AdShieldRepository.clearAppStats() }) {
                            Text("Đặt lại")
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    SummaryPill(
                        label = "Quảng cáo",
                        value = totalAds.toString(),
                        color = ShieldDanger,
                        modifier = Modifier.weight(1f)
                    )
                    SummaryPill(
                        label = "Chạy ngầm",
                        value = totalBg.toString(),
                        color = ShieldWarning,
                        modifier = Modifier.weight(1f)
                    )
                    SummaryPill(
                        label = "Nguồn / App",
                        value = stats.size.toString(),
                        color = ShieldEmerald,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        if (stats.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "Chưa có dữ liệu thống kê.\nHãy bật VPN ở tab Bảo vệ rồi dùng game, app hoặc tab YouTube — hệ thống sẽ tự tổng hợp app nào phát sinh quảng cáo & chạy ngầm nhiều nhất.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.padding(horizontal = 16.dp)
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(stats, key = { it.key }) { item ->
                    AppStatsCard(
                        item = item,
                        maxTotal = maxTotal,
                        expanded = expandedKey == item.key,
                        lastSeenFormatted = if (item.lastSeenMillis > 0L) {
                            timeFormatter.format(Date(item.lastSeenMillis))
                        } else {
                            ""
                        },
                        onToggleExpand = {
                            expandedKey = if (expandedKey == item.key) null else item.key
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun SummaryPill(
    label: String,
    value: String,
    color: Color,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        color = color.copy(alpha = 0.12f)
    ) {
        Column(
            modifier = Modifier.padding(vertical = 8.dp, horizontal = 6.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(
                text = value,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = color
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun AppStatsCard(
    item: AppBlockStats,
    maxTotal: Long,
    expanded: Boolean,
    lastSeenFormatted: String,
    onToggleExpand: () -> Unit
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onToggleExpand),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
        )
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .padding(end = 8.dp)
                ) {
                    Text(
                        text = item.appName,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    val subtitle = buildString {
                        if (!item.packageName.isNullOrBlank()) {
                            append(item.packageName)
                        } else if (item.isExactUid) {
                            append("Xác định theo UID")
                        } else {
                            append("Nhận diện qua SDK / DNS hệ thống")
                        }
                        if (lastSeenFormatted.isNotEmpty()) {
                            append(" · ")
                            append(lastSeenFormatted)
                        }
                    }
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                Icon(
                    imageVector = if (expanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                    contentDescription = if (expanded) "Thu gọn" else "Xem chi tiết tên miền",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                if (item.adsBlocked > 0) {
                    MiniCountBadge(
                        text = "QC: ${item.adsBlocked}",
                        color = ShieldDanger
                    )
                }
                if (item.backgroundBlocked > 0) {
                    MiniCountBadge(
                        text = "Chạy ngầm: ${item.backgroundBlocked}",
                        color = ShieldWarning
                    )
                }
                Text(
                    text = "Tổng: ${item.totalBlocked}",
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            LinearProgressIndicator(
                progress = { (item.totalBlocked.toFloat() / maxTotal.toFloat()).coerceIn(0.04f, 1f) },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(5.dp)
                    .clip(RoundedCornerShape(4.dp)),
                color = if (item.backgroundBlocked > item.adsBlocked) ShieldWarning else ShieldDanger
            )

            AnimatedVisibility(visible = expanded) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 4.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    HorizontalDivider()
                    Text(
                        text = "Tên miền bị chặn nhiều nhất từ nguồn này:",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 4.dp)
                    )
                    item.topDomains.forEach { (domain, count) ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "$domain ($count)",
                                style = MaterialTheme.typography.bodySmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            if (domain.contains('.')) {
                                TextButton(
                                    onClick = { AdShieldRepository.addCustomAllowedDomain(domain) }
                                ) {
                                    Text("Cho phép", style = MaterialTheme.typography.labelSmall)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun MiniCountBadge(text: String, color: Color) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = color.copy(alpha = 0.14f)
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            color = color,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
        )
    }
}

@Composable
private fun LiveDnsLogsTab() {
    val logs by AdShieldRepository.dnsLogs.collectAsState()
    val loggingEnabled by AdShieldRepository.dnsLoggingEnabled.collectAsState()
    // 0 = All, 1 = Ads only, 2 = Background Trackers only
    var filterMode by remember { mutableIntStateOf(0) }
    val timeFormatter = remember { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }

    val displayed = remember(logs, filterMode) {
        when (filterMode) {
            1 -> logs.filter { it.blocked && !it.isBackgroundTracker }
            2 -> logs.filter { it.blocked && it.isBackgroundTracker }
            else -> logs
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Card(
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainerLow
            )
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Ghi nhật ký DNS trực tiếp",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = if (loggingEnabled) "Đang ghi chi tiết từng truy vấn + tên app" else "Đang tắt để tiết kiệm pin (tab Theo App vẫn tự thống kê)",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(
                    checked = loggingEnabled,
                    onCheckedChange = { AdShieldRepository.setDnsLoggingEnabled(it) }
                )
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                FilterChip(
                    selected = filterMode == 0,
                    onClick = { filterMode = 0 },
                    label = { Text("Tất cả (${logs.size})") }
                )
                FilterChip(
                    selected = filterMode == 1,
                    onClick = { filterMode = 1 },
                    label = { Text("QC") }
                )
                FilterChip(
                    selected = filterMode == 2,
                    onClick = { filterMode = 2 },
                    label = { Text("Ngầm") }
                )
            }
            TextButton(onClick = { AdShieldRepository.clearLogs() }) {
                Text("Xóa")
            }
        }

        if (displayed.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = if (loggingEnabled) {
                        "Chưa có truy vấn nào phù hợp bộ lọc."
                    } else {
                        "Nhật ký chi tiết đang tắt để tiết kiệm pin.\nBật công tắc phía trên nếu bạn muốn xem từng dòng truy vấn theo thời gian thực."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f)
            ) {
                items(displayed, key = { it.id }) { entry ->
                    val dotColor = when {
                        entry.blocked && entry.isBackgroundTracker -> ShieldWarning
                        entry.blocked -> ShieldDanger
                        else -> ShieldEmerald
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(10.dp)
                                .clip(CircleShape)
                                .background(dotColor)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = entry.domain,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = "${timeFormatter.format(Date(entry.timestampMillis))} · ${entry.appName} · ${entry.source}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        if (entry.domain.contains('.')) {
                            if (entry.blocked) {
                                IconButton(onClick = {
                                    AdShieldRepository.addCustomAllowedDomain(entry.domain)
                                }) {
                                    Icon(
                                        imageVector = Icons.Filled.CheckCircle,
                                        contentDescription = "Cho phép domain này",
                                        tint = ShieldEmerald
                                    )
                                }
                            } else {
                                IconButton(onClick = {
                                    AdShieldRepository.addCustomBlockedDomain(entry.domain)
                                }) {
                                    Icon(
                                        imageVector = Icons.Filled.Block,
                                        contentDescription = "Chặn domain này",
                                        tint = ShieldDanger
                                    )
                                }
                            }
                        }
                    }
                    HorizontalDivider()
                }
            }
        }
    }
}

@Composable
private fun CustomRulesTab() {
    val customBlocked by AdShieldRepository.customBlockedDomains.collectAsState()
    val customAllowed by AdShieldRepository.customAllowedDomains.collectAsState()
    var domainInput by remember { mutableStateOf("") }
    var feedback by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        OutlinedTextField(
            value = domainInput,
            onValueChange = { domainInput = it },
            modifier = Modifier.fillMaxWidth(),
            placeholder = { Text("Nhập tên miền (vd: ads.example.com)") },
            singleLine = true,
            shape = RoundedCornerShape(14.dp)
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Button(
                onClick = {
                    val ok = AdShieldRepository.addCustomBlockedDomain(domainInput)
                    feedback = if (ok) {
                        domainInput = ""
                        "Đã thêm vào danh sách chặn"
                    } else {
                        "Tên miền không hợp lệ"
                    }
                },
                modifier = Modifier.weight(1f)
            ) {
                Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                Text(" Chặn thêm")
            }

            OutlinedButton(
                onClick = {
                    val ok = AdShieldRepository.addCustomAllowedDomain(domainInput)
                    feedback = if (ok) {
                        domainInput = ""
                        "Đã thêm vào danh sách cho phép"
                    } else {
                        "Tên miền không hợp lệ"
                    }
                },
                modifier = Modifier.weight(1f)
            ) {
                Icon(Icons.Filled.CheckCircle, contentDescription = null, modifier = Modifier.size(18.dp))
                Text(" Cho phép")
            }
        }

        feedback?.let {
            Text(
                text = it,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.primary
            )
        }

        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            item {
                Text(
                    text = "Danh sách chặn thủ công (${customBlocked.size})",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = ShieldDanger,
                    modifier = Modifier.padding(top = 6.dp, bottom = 4.dp)
                )
            }
            if (customBlocked.isEmpty()) {
                item {
                    Text(
                        text = "Chưa có tên miền chặn thủ công",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                items(customBlocked.sorted()) { domain ->
                    RuleItemRow(
                        domain = domain,
                        onDelete = { AdShieldRepository.removeCustomBlockedDomain(domain) }
                    )
                }
            }

            item {
                Text(
                    text = "Danh sách cho phép / Whitelist (${customAllowed.size})",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = ShieldEmerald,
                    modifier = Modifier.padding(top = 14.dp, bottom = 4.dp)
                )
            }
            if (customAllowed.isEmpty()) {
                item {
                    Text(
                        text = "Chưa có tên miền nào trong Whitelist",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                items(customAllowed.sorted()) { domain ->
                    RuleItemRow(
                        domain = domain,
                        onDelete = { AdShieldRepository.removeCustomAllowedDomain(domain) }
                    )
                }
            }
        }
    }
}

@Composable
private fun RuleItemRow(
    domain: String,
    onDelete: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = domain,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.weight(1f),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        IconButton(onClick = onDelete) {
            Icon(
                imageVector = Icons.Filled.Delete,
                contentDescription = "Xóa",
                tint = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
    HorizontalDivider()
}
