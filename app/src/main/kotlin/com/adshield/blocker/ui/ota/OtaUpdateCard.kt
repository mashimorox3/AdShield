package com.adshield.blocker.ui.ota

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.SystemUpdate
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.adshield.blocker.BuildConfig
import com.adshield.blocker.ota.OtaUiState
import com.adshield.blocker.ota.OtaUpdateManager
import com.adshield.blocker.ui.theme.ShieldDanger
import com.adshield.blocker.ui.theme.ShieldEmerald
import kotlinx.coroutines.launch

@Composable
fun OtaUpdateCard(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val sourceUrl by OtaUpdateManager.sourceUrl.collectAsState()
    val state by OtaUpdateManager.uiState.collectAsState()

    var showConfigDialog by remember { mutableStateOf(false) }
    var draftSource by remember { mutableStateOf("") }
    var installHint by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(Unit) {
        OtaUpdateManager.autoCheckIfDue(context)
    }

    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
        )
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(
                        imageVector = Icons.Filled.SystemUpdate,
                        contentDescription = null,
                        tint = ShieldEmerald
                    )
                    Column {
                        Text(
                            text = "Cập nhật OTA & Thông tin",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "AdShield v${BuildConfig.VERSION_NAME} (Build ${BuildConfig.VERSION_CODE})",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                TextButton(
                    onClick = {
                        draftSource = sourceUrl
                        showConfigDialog = true
                    }
                ) {
                    Text("Nguồn OTA")
                }
            }

            Text(
                text = "Nguồn: ${sourceUrl.ifBlank { OtaUpdateManager.DEFAULT_OTA_SOURCE }} · Tự xóa APK sau khi cài",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            when (val s = state) {
                is OtaUiState.Idle -> {
                    OutlinedButton(
                        onClick = { scope.launch { OtaUpdateManager.checkForUpdate(context) } },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Kiểm tra bản cập nhật mới")
                    }
                }
                is OtaUiState.Checking -> {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                        Text("Đang kiểm tra phiên bản mới...", style = MaterialTheme.typography.bodySmall)
                    }
                }
                is OtaUiState.UpToDate -> {
                    Text(
                        text = "Bạn đang dùng phiên bản mới nhất (v${BuildConfig.VERSION_NAME}).",
                        style = MaterialTheme.typography.bodySmall,
                        color = ShieldEmerald
                    )
                    OutlinedButton(
                        onClick = { scope.launch { OtaUpdateManager.checkForUpdate(context) } },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Kiểm tra lại")
                    }
                }
                is OtaUiState.UpdateAvailable -> {
                    Text(
                        text = "Có bản mới: v${s.release.versionName}" +
                            if (s.release.versionCode > 0) " (Build ${s.release.versionCode})" else "",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = ShieldEmerald
                    )
                    if (s.release.changelog.isNotBlank()) {
                        Text(
                            text = s.release.changelog,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Button(
                        onClick = { OtaUpdateManager.downloadAndPrepareInstall(context, s.release) },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Tải & Cập nhật v${s.release.versionName}")
                    }
                }
                is OtaUiState.Downloading -> {
                    Text(
                        text = "Đang tải AdShield-v${s.release.versionName}.apk (${(s.progress * 100).toInt()}%)...",
                        style = MaterialTheme.typography.bodySmall
                    )
                    LinearProgressIndicator(
                        progress = { s.progress },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(5.dp)
                    )
                    TextButton(onClick = { OtaUpdateManager.cancelDownload() }) {
                        Text("Hủy tải")
                    }
                }
                is OtaUiState.ReadyToInstall -> {
                    Text(
                        text = "Đã tải xong AdShield-v${s.release.versionName}.apk!",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                        color = ShieldEmerald
                    )
                    Button(
                        onClick = {
                            val started = OtaUpdateManager.launchApkInstaller(context, s.apkFile)
                            installHint = if (started) {
                                null
                            } else {
                                "Vui lòng bật \"Cho phép từ nguồn này\" cho AdShield rồi quay lại bấm Cài đặt ngay."
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Cài đặt ngay v${s.release.versionName}")
                    }
                }
                is OtaUiState.Error -> {
                    Text(
                        text = s.message,
                        style = MaterialTheme.typography.bodySmall,
                        color = ShieldDanger
                    )
                    OutlinedButton(
                        onClick = { scope.launch { OtaUpdateManager.checkForUpdate(context) } },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Thử lại")
                    }
                }
            }

            installHint?.let { hint ->
                Text(
                    text = hint,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }
        }
    }

    if (showConfigDialog) {
        AlertDialog(
            onDismissRequest = { showConfigDialog = false },
            title = { Text("Cấu hình nguồn cập nhật OTA") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "Hỗ trợ 2 cách (tự nhận diện):",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "• GitHub Releases: nhập dạng username/repo\n• Wi-Fi LAN từ máy tính: nhập dạng 192.168.1.x:8765 hoặc link update.json",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    OutlinedTextField(
                        value = draftSource,
                        onValueChange = { draftSource = it },
                        label = { Text("GitHub repo hoặc URL update.json") },
                        placeholder = { Text("Mặc định: ${OtaUpdateManager.DEFAULT_OTA_SOURCE}") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    TextButton(
                        onClick = { draftSource = OtaUpdateManager.DEFAULT_OTA_SOURCE }
                    ) {
                        Text("Dùng nguồn GitHub mặc định (${OtaUpdateManager.DEFAULT_OTA_SOURCE})")
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        OtaUpdateManager.saveSourceUrl(context, draftSource)
                        showConfigDialog = false
                        scope.launch { OtaUpdateManager.checkForUpdate(context) }
                    }
                ) {
                    Text("Lưu & Kiểm tra")
                }
            },
            dismissButton = {
                TextButton(onClick = { showConfigDialog = false }) { Text("Hủy") }
            }
        )
    }
}
