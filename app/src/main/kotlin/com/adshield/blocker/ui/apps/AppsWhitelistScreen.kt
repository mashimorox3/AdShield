package com.adshield.blocker.ui.apps

import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BatterySaver
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.adshield.blocker.data.AdShieldRepository
import com.adshield.blocker.ui.theme.ShieldEmerald
import com.adshield.blocker.vpn.AdShieldVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private data class InstalledAppItem(
    val label: String,
    val packageName: String,
    val isSystem: Boolean,
    val priorityTag: String?
)

@Composable
fun AppsWhitelistScreen(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val whitelisted by AdShieldRepository.whitelistedApps.collectAsState()
    val keepAliveApps by AdShieldRepository.keepAliveApps.collectAsState()
    val autoBypassPriority by AdShieldRepository.autoBypassPriorityApps.collectAsState()

    var selectedSubTab by remember { mutableIntStateOf(0) }
    var searchQuery by remember { mutableStateOf("") }
    var apps by remember { mutableStateOf<List<InstalledAppItem>>(emptyList()) }
    var loading by remember { mutableStateOf(true) }

    LaunchedEffect(Unit) {
        apps = withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val myPkg = context.packageName
            val launcherIntent = Intent(Intent.ACTION_MAIN).apply {
                addCategory(Intent.CATEGORY_LAUNCHER)
            }
            val seen = HashSet<String>()
            pm.queryIntentActivities(launcherIntent, 0)
                .asSequence()
                .mapNotNull { resolveInfo ->
                    val appInfo = resolveInfo.activityInfo?.applicationInfo ?: return@mapNotNull null
                    val pkg = appInfo.packageName
                    if (pkg == myPkg || !seen.add(pkg)) return@mapNotNull null
                    val isSys = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                    val label = resolveInfo.loadLabel(pm).toString().ifBlank { pkg }
                    val tag = when {
                        AdShieldRepository.isBankingOrWalletPackage(pkg) -> "Ngân hàng / Ví"
                        AdShieldRepository.isMessagingOrSocialPackage(pkg) -> "Nhắn tin / MXH"
                        else -> null
                    }
                    InstalledAppItem(
                        label = label,
                        packageName = pkg,
                        isSystem = isSys,
                        priorityTag = tag
                    )
                }
                .sortedWith(compareBy<InstalledAppItem> { it.isSystem }.thenBy { it.label.lowercase() })
                .toList()
        }
        loading = false
    }

    val filteredApps = remember(apps, searchQuery, whitelisted, keepAliveApps, selectedSubTab, autoBypassPriority) {
        val q = searchQuery.trim().lowercase()
        val list = if (q.isEmpty()) apps else apps.filter {
            it.label.lowercase().contains(q) || it.packageName.lowercase().contains(q)
        }
        if (selectedSubTab == 0) {
            list.sortedByDescending {
                it.packageName in whitelisted || (autoBypassPriority && it.priorityTag != null)
            }
        } else {
            list.sortedByDescending { it.packageName in keepAliveApps }
        }
    }

    fun openAndroidBatterySettings(pkg: String) {
        runCatching {
            val intent = Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.fromParts("package", pkg, null)
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
        }
    }

    Column(modifier = modifier.fillMaxSize()) {
        PrimaryTabRow(selectedTabIndex = selectedSubTab) {
            Tab(
                selected = selectedSubTab == 0,
                onClick = { selectedSubTab = 0 },
                text = { Text("Miễn VPN (0ms)", maxLines = 1) }
            )
            Tab(
                selected = selectedSubTab == 1,
                onClick = { selectedSubTab = 1 },
                text = { Text("Đa nhiệm (Giữ nền)", maxLines = 1) }
            )
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 16.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Card(
                shape = RoundedCornerShape(14.dp),
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                )
            ) {
                Text(
                    text = if (selectedSubTab == 0) {
                        "Bật công tắc để ứng dụng đi thẳng ngoài VPN (0ms, không chặn QC). App Nhắn tin, MXH & Ngân hàng được tự bảo vệ 0ms. Chạm biểu tượng Pin cạnh mỗi app để mở mục Hạn chế chạy nền của Android."
                    } else {
                        "Đánh dấu các ứng dụng bạn thường để chạy đa nhiệm khi khóa màn hình (tải file, bản đồ, công việc...) để AdShield KHÔNG đóng băng mạng nền của chúng khi khóa máy."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(12.dp)
                )
            }

            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                modifier = Modifier.fillMaxWidth(),
                placeholder = { Text("Tìm game, ngân hàng hoặc ứng dụng...") },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                singleLine = true,
                shape = RoundedCornerShape(14.dp)
            )

            if (loading) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f),
                    contentAlignment = Alignment.Center
                ) {
                    CircularProgressIndicator()
                }
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f)
                ) {
                    items(filteredApps, key = { it.packageName }) { app ->
                        val isAutoProtected = autoBypassPriority && app.priorityTag != null
                        val isChecked = if (selectedSubTab == 0) {
                            app.packageName in whitelisted || isAutoProtected
                        } else {
                            app.packageName in keepAliveApps
                        }

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(
                                modifier = Modifier
                                    .weight(1f)
                                    .padding(end = 8.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp)
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Text(
                                        text = app.label,
                                        style = MaterialTheme.typography.bodyLarge,
                                        fontWeight = FontWeight.Medium,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f, fill = false)
                                    )
                                    app.priorityTag?.let { tag ->
                                        Surface(
                                            shape = RoundedCornerShape(6.dp),
                                            color = ShieldEmerald.copy(alpha = 0.14f)
                                        ) {
                                            Text(
                                                text = tag,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = ShieldEmerald,
                                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                            )
                                        }
                                    }
                                }
                                Text(
                                    text = if (selectedSubTab == 0 && isAutoProtected && app.packageName !in whitelisted) {
                                        "${app.packageName} · Tự động đi thẳng 0ms"
                                    } else {
                                        app.packageName
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }

                            Row(verticalAlignment = Alignment.CenterVertically) {
                                IconButton(
                                    onClick = { openAndroidBatterySettings(app.packageName) }
                                ) {
                                    Icon(
                                        imageVector = Icons.Filled.BatterySaver,
                                        contentDescription = "Cài đặt hạn chế pin hệ thống",
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                                Switch(
                                    checked = isChecked,
                                    enabled = !(selectedSubTab == 0 && isAutoProtected && app.packageName !in whitelisted),
                                    onCheckedChange = {
                                        if (selectedSubTab == 0) {
                                            AdShieldRepository.toggleWhitelistedApp(app.packageName)
                                            AdShieldVpnService.restartIfRunning(context)
                                        } else {
                                            AdShieldRepository.toggleKeepAliveApp(app.packageName)
                                        }
                                    }
                                )
                            }
                        }
                        HorizontalDivider()
                    }
                }
            }
        }
    }
}
