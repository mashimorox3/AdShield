package com.adshield.blocker.ui.vpn

import android.app.Activity
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.adshield.blocker.data.AdShieldRepository
import com.adshield.blocker.ui.theme.ShieldDanger
import com.adshield.blocker.ui.theme.ShieldEmerald
import com.adshield.blocker.vpn.RegionCountries
import com.adshield.blocker.vpn.RegionVpnProfile
import com.adshield.blocker.vpn.WireGuardConfigHelper
import com.adshield.blocker.vpn.WireGuardManager
import com.adshield.blocker.vpn.WireGuardState
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun RegionVpnScreen(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val wgState by WireGuardManager.state.collectAsState()
    val activeProfile by WireGuardManager.activeProfile.collectAsState()
    val lastError by WireGuardManager.lastError.collectAsState()
    val profiles by AdShieldRepository.regionProfiles.collectAsState()
    val adBlockDnsEnabled by AdShieldRepository.wireGuardAdBlockDns.collectAsState()

    var selectedCountryFilter by remember { mutableStateOf<String?>(null) }
    var pendingConnectProfile by remember { mutableStateOf<RegionVpnProfile?>(null) }

    // Add/Import dialog state
    var showAddDialog by remember { mutableStateOf(false) }
    var draftName by remember { mutableStateOf("") }
    var draftCountryCode by remember { mutableStateOf("US") }
    var draftConfigText by remember { mutableStateOf("") }
    var draftError by remember { mutableStateOf<String?>(null) }
    var scanNotice by remember { mutableStateOf<String?>(null) }

    fun startQrScan() {
        scanNotice = null
        runCatching {
            val options = GmsBarcodeScannerOptions.Builder()
                .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
                .enableAutoZoom()
                .build()
            val scanner = GmsBarcodeScanning.getClient(context, options)
            scanner.startScan()
                .addOnSuccessListener { barcode ->
                    val raw = barcode.rawValue?.trim().orEmpty()
                    if (raw.isEmpty()) {
                        scanNotice = "Mã QR trống hoặc không đọc được nội dung."
                        return@addOnSuccessListener
                    }
                    val endpoint = WireGuardConfigHelper.extractEndpointPreview(raw)
                    draftName = if (endpoint != "WireGuard Server") {
                        "WG ${endpoint.substringBefore(':')}"
                    } else {
                        "Server QR"
                    }
                    draftCountryCode = RegionCountries.guessCountryCode(raw)
                        .let { if (it == "OTHER") "US" else it }
                    draftConfigText = raw
                    draftError = null
                    showAddDialog = true
                }
                .addOnFailureListener { err ->
                    scanNotice = "Không thể mở máy quét QR (${err.message ?: "hãy thử Nhập file .conf"})."
                }
        }.onFailure { err ->
            scanNotice = "Thiết bị chưa sẵn sàng quét QR (${err.message ?: "hãy dùng Nhập file .conf"})."
        }
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val profile = pendingConnectProfile
        pendingConnectProfile = null
        if (result.resultCode == Activity.RESULT_OK && profile != null) {
            scope.launch { WireGuardManager.connect(context, profile) }
        }
    }

    val importFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            val content = context.contentResolver.openInputStream(uri)?.bufferedReader()?.use {
                it.readText()
            } ?: ""
            var fileName = "Server"
            context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0 && cursor.moveToFirst()) {
                    fileName = cursor.getString(idx).substringBeforeLast('.')
                }
            }
            draftName = fileName
            draftCountryCode = RegionCountries.guessCountryCode(fileName)
            draftConfigText = content
            draftError = null
            showAddDialog = true
        }.onFailure { err ->
            draftError = "Không thể đọc tệp: ${err.message}"
        }
    }

    fun requestConnect(profile: RegionVpnProfile) {
        val prep = WireGuardManager.prepareVpnPermission(context)
        if (prep != null) {
            pendingConnectProfile = profile
            vpnPermissionLauncher.launch(prep)
        } else {
            scope.launch { WireGuardManager.connect(context, profile) }
        }
    }

    val filteredProfiles = remember(profiles, selectedCountryFilter) {
        val code = selectedCountryFilter
        if (code == null) profiles else profiles.filter { it.countryCode.equals(code, ignoreCase = true) }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column {
                Text(
                    text = "VPN Chuyển vùng",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Lõi WireGuard chính chủ · Siêu tiết kiệm pin",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Icon(
                imageVector = Icons.Filled.Public,
                contentDescription = null,
                tint = if (wgState == WireGuardState.CONNECTED) ShieldEmerald else MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(28.dp)
            )
        }

        // Active WireGuard Status Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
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
                    Column(modifier = Modifier.weight(1f)) {
                        val active = activeProfile
                        Text(
                            text = when (wgState) {
                                WireGuardState.CONNECTED -> "${active?.country?.flag ?: "\uD83C\uDF0D"} Đang kết nối: ${active?.country?.nameVi ?: "Nước ngoài"}"
                                WireGuardState.CONNECTING -> "Đang kết nối WireGuard..."
                                WireGuardState.DISCONNECTED -> "Chưa bật VPN chuyển vùng"
                            },
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = if (wgState == WireGuardState.CONNECTED) ShieldEmerald else MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = when (wgState) {
                                WireGuardState.CONNECTED -> "${active?.name ?: ""} · ${active?.endpointPreview ?: ""}"
                                WireGuardState.CONNECTING -> "Vui lòng đợi trong giây lát..."
                                WireGuardState.DISCONNECTED -> "Chọn 1 máy chủ bên dưới để đổi IP sang nước khác"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    when (wgState) {
                        WireGuardState.CONNECTING -> CircularProgressIndicator(
                            modifier = Modifier.size(24.dp),
                            strokeWidth = 2.dp
                        )
                        WireGuardState.CONNECTED -> Button(
                            onClick = { scope.launch { WireGuardManager.disconnect() } },
                            colors = ButtonDefaults.buttonColors(containerColor = ShieldDanger)
                        ) {
                            Text("Ngắt")
                        }
                        WireGuardState.DISCONNECTED -> Unit
                    }
                }

                // AdBlock inside WireGuard toggle
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        modifier = Modifier.weight(1f),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Shield,
                            contentDescription = null,
                            tint = ShieldEmerald,
                            modifier = Modifier.size(18.dp)
                        )
                        Column {
                            Text(
                                text = "Chặn quảng cáo khi chuyển vùng",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                text = "Tự dùng AdGuard DNS (94.140.14.14) trong VPN",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    Switch(
                        checked = adBlockDnsEnabled,
                        onCheckedChange = { AdShieldRepository.setWireGuardAdBlockDns(it) }
                    )
                }

                lastError?.let { err ->
                    Text(
                        text = "Lỗi: $err",
                        style = MaterialTheme.typography.bodySmall,
                        color = ShieldDanger
                    )
                }
            }
        }

        // Import / QR Scan / Paste buttons
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = { startQrScan() },
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Filled.QrCodeScanner, contentDescription = null, modifier = Modifier.size(20.dp))
                Text(" Quét mã QR WireGuard")
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = { importFileLauncher.launch(arrayOf("*/*")) },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Filled.FileOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                    Text(" Nhập file .conf")
                }
                OutlinedButton(
                    onClick = {
                        draftName = ""
                        draftCountryCode = "US"
                        draftConfigText = ""
                        draftError = null
                        showAddDialog = true
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                    Text(" Dán cấu hình")
                }
            }

            scanNotice?.let { notice ->
                Text(
                    text = notice,
                    style = MaterialTheme.typography.bodySmall,
                    color = ShieldDanger
                )
            }
        }

        // Country filter chips (when profiles exist)
        if (profiles.isNotEmpty()) {
            val presentCodes = remember(profiles) { profiles.map { it.countryCode }.distinct() }
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                FilterChip(
                    selected = selectedCountryFilter == null,
                    onClick = { selectedCountryFilter = null },
                    label = { Text("Tất cả (${profiles.size})") }
                )
                presentCodes.forEach { code ->
                    val c = RegionCountries.byCode(code)
                    FilterChip(
                        selected = selectedCountryFilter == code,
                        onClick = {
                            selectedCountryFilter = if (selectedCountryFilter == code) null else code
                        },
                        label = { Text("${c.flag} ${c.nameVi}") }
                    )
                }
            }
        }

        // Profile list or setup guide
        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            if (filteredProfiles.isEmpty()) {
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                        )
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(
                                text = "Chưa có máy chủ chuyển vùng nào",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "Cách thêm nhanh trong 1 phút (miễn phí & bảo mật):",
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                text = "1. Lấy file cấu hình WireGuard (.conf) theo quốc gia (Mỹ, Nhật, Hà Lan, Singapore...) từ ProtonVPN Free, Cloudflare WARP hoặc VPS cá nhân.\n" +
                                    "2. Bấm \"Nhập file .conf\" hoặc \"Dán cấu hình\" ở trên và chọn quốc gia.\n" +
                                    "3. Chạm \"Kết nối\" — AdShield sẽ vừa đổi IP sang nước đó vừa tự chặn quảng cáo và giữ nguyên Whitelist ứng dụng.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            } else {
                items(filteredProfiles, key = { it.id }) { profile ->
                    val isThisActive = wgState == WireGuardState.CONNECTED && activeProfile?.id == profile.id
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(
                            containerColor = if (isThisActive) {
                                MaterialTheme.colorScheme.primaryContainer
                            } else {
                                MaterialTheme.colorScheme.surfaceContainerLow
                            }
                        )
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(
                                modifier = Modifier
                                    .weight(1f)
                                    .padding(end = 8.dp)
                            ) {
                                Text(
                                    text = "${profile.country.flag} ${profile.name}",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = "${profile.country.nameVi} · ${profile.endpointPreview}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                if (isThisActive) {
                                    OutlinedButton(onClick = { scope.launch { WireGuardManager.disconnect() } }) {
                                        Text("Ngắt")
                                    }
                                } else {
                                    Button(
                                        onClick = { requestConnect(profile) },
                                        enabled = wgState != WireGuardState.CONNECTING
                                    ) {
                                        Text("Kết nối")
                                    }
                                }
                                IconButton(
                                    onClick = {
                                        if (isThisActive) {
                                            scope.launch { WireGuardManager.disconnect() }
                                        }
                                        AdShieldRepository.deleteRegionProfile(profile.id)
                                    }
                                ) {
                                    Icon(
                                        imageVector = Icons.Filled.Delete,
                                        contentDescription = "Xóa server",
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showAddDialog) {
        AlertDialog(
            onDismissRequest = { showAddDialog = false },
            title = { Text("Thêm máy chủ WireGuard") },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    OutlinedTextField(
                        value = draftName,
                        onValueChange = { draftName = it },
                        label = { Text("Tên hiển thị (vd: Nhật Bản - Tokyo)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    Text(
                        text = "Chọn quốc gia:",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        RegionCountries.all.forEach { country ->
                            FilterChip(
                                selected = draftCountryCode == country.code,
                                onClick = { draftCountryCode = country.code },
                                label = { Text("${country.flag} ${country.nameVi}") }
                            )
                        }
                    }

                    OutlinedTextField(
                        value = draftConfigText,
                        onValueChange = { draftConfigText = it },
                        label = { Text("Nội dung cấu hình WireGuard (.conf)") },
                        placeholder = {
                            Text("[Interface]\nPrivateKey = ...\nAddress = ...\n\n[Peer]\nPublicKey = ...\nEndpoint = ...\nAllowedIPs = 0.0.0.0/0")
                        },
                        minLines = 5,
                        maxLines = 8,
                        modifier = Modifier.fillMaxWidth()
                    )

                    draftError?.let { err ->
                        Text(
                            text = err,
                            style = MaterialTheme.typography.bodySmall,
                            color = ShieldDanger
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val res = AdShieldRepository.addRegionProfile(
                            name = draftName,
                            countryCode = draftCountryCode,
                            configText = draftConfigText
                        )
                        if (res.isSuccess) {
                            showAddDialog = false
                            draftError = null
                        } else {
                            draftError = res.exceptionOrNull()?.message ?: "Cấu hình không hợp lệ"
                        }
                    }
                ) {
                    Text("Lưu máy chủ")
                }
            },
            dismissButton = {
                TextButton(onClick = { showAddDialog = false }) {
                    Text("Hủy")
                }
            }
        )
    }
}
