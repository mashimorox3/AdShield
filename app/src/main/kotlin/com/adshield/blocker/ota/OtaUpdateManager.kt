package com.adshield.blocker.ota

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import com.adshield.blocker.BuildConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL

data class OtaReleaseInfo(
    val versionCode: Int,
    val versionName: String,
    val apkUrl: String,
    val changelog: String
)

sealed class OtaUiState {
    data object Idle : OtaUiState()
    data object Checking : OtaUiState()
    data class UpToDate(val checkedAtMillis: Long) : OtaUiState()
    data class UpdateAvailable(val release: OtaReleaseInfo) : OtaUiState()
    data class Downloading(val release: OtaReleaseInfo, val progress: Float) : OtaUiState()
    data class ReadyToInstall(val release: OtaReleaseInfo, val apkFile: File) : OtaUiState()
    data class Error(val message: String) : OtaUiState()
}

/**
 * Self-updating OTA client supporting:
 * 1) GitHub Releases (`owner/repo`, `https://github.com/owner/repo`, or GitHub Releases API URL)
 * 2) Direct JSON manifest URL (`http://192.168.x.x:8765/update.json` over Wi-Fi LAN or HTTPS)
 */
object OtaUpdateManager {

    private const val PREFS_NAME = "adshield_ota_prefs"
    private const val KEY_SOURCE = "ota_source_url"
    private const val KEY_LAST_AUTO_CHECK = "ota_last_auto_check"
    private const val AUTO_CHECK_INTERVAL_MS = 6L * 60L * 60L * 1000L
    private const val APP_NAME_PREFIX = "AdShield"
    const val DEFAULT_OTA_SOURCE = "mashimorox3/AdShield"

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var downloadJob: Job? = null

    private val _sourceUrl = MutableStateFlow(DEFAULT_OTA_SOURCE)
    val sourceUrl: StateFlow<String> = _sourceUrl.asStateFlow()

    private val _uiState = MutableStateFlow<OtaUiState>(OtaUiState.Idle)
    val uiState: StateFlow<OtaUiState> = _uiState.asStateFlow()

    @Volatile
    private var initialized = false

    @Synchronized
    fun init(context: Context) {
        if (initialized) return
        val appCtx = context.applicationContext
        val prefs = appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val saved = prefs.getString(KEY_SOURCE, null)?.trim().orEmpty()
        _sourceUrl.value = saved.ifBlank { DEFAULT_OTA_SOURCE }
        initialized = true
        // Auto-delete previously downloaded OTA APK files right after app launches post-install
        scope.launch {
            if (downloadJob?.isActive != true) {
                cleanupDownloadedApks(File(appCtx.cacheDir, "updates"))
            }
        }
    }

    fun cleanupDownloadedApks(updatesDir: File): Int {
        if (!updatesDir.exists() || !updatesDir.isDirectory) return 0
        var deleted = 0
        updatesDir.listFiles()?.forEach { file ->
            if (file.isFile && file.name.endsWith(".apk", ignoreCase = true)) {
                if (runCatching { file.delete() }.getOrDefault(false)) {
                    deleted++
                }
            }
        }
        return deleted
    }

    fun saveSourceUrl(context: Context, rawSource: String) {
        init(context)
        val clean = rawSource.trim().ifBlank { DEFAULT_OTA_SOURCE }
        _sourceUrl.value = clean
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_SOURCE, clean)
            .apply()
    }

    fun autoCheckIfDue(context: Context) {
        init(context)
        val src = _sourceUrl.value
        if (src.isBlank()) return
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val lastCheck = prefs.getLong(KEY_LAST_AUTO_CHECK, 0L)
        val now = System.currentTimeMillis()
        if (now - lastCheck < AUTO_CHECK_INTERVAL_MS) return
        prefs.edit().putLong(KEY_LAST_AUTO_CHECK, now).apply()
        scope.launch { checkForUpdate(context, silentIfUpToDate = true) }
    }

    suspend fun checkForUpdate(
        context: Context,
        silentIfUpToDate: Boolean = false
    ) = withContext(Dispatchers.IO) {
        init(context)
        val rawSource = _sourceUrl.value.trim()
        if (rawSource.isEmpty()) {
            if (!silentIfUpToDate) {
                _uiState.value = OtaUiState.Error(
                    "Chưa cài đặt nguồn OTA. Hãy nhập GitHub (vd: user/repo) hoặc link Wi-Fi LAN (vd: http://192.168.1.x:8765/update.json)."
                )
            }
            return@withContext
        }

        if (!silentIfUpToDate) {
            _uiState.value = OtaUiState.Checking
        }

        try {
            val endpoint = normalizeEndpointUrl(rawSource)
            val jsonText = fetchText(endpoint)
            val release = parseReleaseJson(
                jsonText = jsonText,
                packageName = BuildConfig.APPLICATION_ID,
                appNamePrefix = APP_NAME_PREFIX
            ) ?: throw IllegalStateException("Không tìm thấy gói APK phù hợp cho $APP_NAME_PREFIX")

            val newer = isNewerRelease(
                currentVersionCode = BuildConfig.VERSION_CODE,
                currentVersionName = BuildConfig.VERSION_NAME,
                remoteVersionCode = release.versionCode,
                remoteVersionName = release.versionName
            )

            if (newer) {
                _uiState.value = OtaUiState.UpdateAvailable(release)
            } else if (!silentIfUpToDate) {
                _uiState.value = OtaUiState.UpToDate(System.currentTimeMillis())
            }
        } catch (e: Exception) {
            if (!silentIfUpToDate) {
                _uiState.value = OtaUiState.Error("Lỗi kiểm tra cập nhật: ${e.message ?: "Không kết nối được"}")
            }
        }
    }

    fun downloadAndPrepareInstall(context: Context, release: OtaReleaseInfo) {
        if (downloadJob?.isActive == true) return
        val appCtx = context.applicationContext
        downloadJob = scope.launch {
            val updatesDir = File(appCtx.cacheDir, "updates").apply { mkdirs() }
            // Clean previous cached APKs so cache doesn't grow
            updatesDir.listFiles()?.forEach { runCatching { it.delete() } }

            val targetFile = File(updatesDir, "${APP_NAME_PREFIX}-v${release.versionName}.apk")
            _uiState.value = OtaUiState.Downloading(release, 0.02f)

            try {
                val conn = (URL(release.apkUrl).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 15_000
                    readTimeout = 45_000
                    instanceFollowRedirects = true
                    setRequestProperty("User-Agent", "$APP_NAME_PREFIX-OTA/${BuildConfig.VERSION_NAME}")
                }
                val code = conn.responseCode
                if (code !in 200..299) {
                    throw IllegalStateException("HTTP $code")
                }
                val totalLen = conn.contentLengthLong
                var downloaded = 0L
                var lastEmit = 0L
                val buf = ByteArray(32 * 1024)

                conn.inputStream.use { input ->
                    FileOutputStream(targetFile).use { out ->
                        while (true) {
                            coroutineContext.ensureActive()
                            val n = input.read(buf)
                            if (n == -1) break
                            out.write(buf, 0, n)
                            downloaded += n
                            if (totalLen > 0L && downloaded - lastEmit >= 128 * 1024L) {
                                lastEmit = downloaded
                                val frac = (downloaded.toFloat() / totalLen.toFloat()).coerceIn(0f, 1f)
                                _uiState.value = OtaUiState.Downloading(release, frac)
                            }
                        }
                        out.flush()
                    }
                }
                conn.disconnect()

                if (!targetFile.exists() || targetFile.length() < 100_000L) {
                    throw IllegalStateException("File APK tải về không hợp lệ")
                }
                _uiState.value = OtaUiState.ReadyToInstall(release, targetFile)
            } catch (_: CancellationException) {
                targetFile.delete()
                _uiState.value = OtaUiState.UpdateAvailable(release)
            } catch (e: Exception) {
                targetFile.delete()
                _uiState.value = OtaUiState.Error("Lỗi tải bản cập nhật: ${e.message ?: "Không xác định"}")
            } finally {
                downloadJob = null
            }
        }
    }

    fun cancelDownload() {
        downloadJob?.cancel()
        downloadJob = null
    }

    /**
     * Launches Android's system package installer for the downloaded APK.
     * Returns false if the user still needs to enable "Install unknown apps" permission first.
     */
    fun launchApkInstaller(context: Context, apkFile: File): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            val settingsIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}")
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(settingsIntent)
            return false
        }

        val apkUri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            apkFile
        )
        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(apkUri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(installIntent)
        return true
    }

    private fun fetchText(url: String): String {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 12_000
            readTimeout = 20_000
            instanceFollowRedirects = true
            setRequestProperty("Accept", "application/vnd.github+json, application/json")
            setRequestProperty("User-Agent", "$APP_NAME_PREFIX-OTA/${BuildConfig.VERSION_NAME}")
        }
        val code = conn.responseCode
        if (code !in 200..299) {
            conn.disconnect()
            throw IllegalStateException("HTTP $code")
        }
        return conn.inputStream.bufferedReader().use { it.readText() }.also { conn.disconnect() }
    }

    /**
     * Converts user input into a fetchable endpoint:
     * - `owner/repo` -> `https://api.github.com/repos/owner/repo/releases/latest`
     * - `https://github.com/owner/repo` -> `https://api.github.com/repos/owner/repo/releases/latest`
     * - Direct HTTP/HTTPS JSON URL -> kept as-is (auto-appends `/update.json` if bare LAN host:port)
     */
    fun normalizeEndpointUrl(raw: String): String {
        val trimmed = raw.trim().trimEnd('/')
        if (trimmed.matches(Regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"))) {
            return "https://api.github.com/repos/$trimmed/releases/latest"
        }
        val ghMatch = Regex("^https?://github\\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:/releases.*)?$").find(trimmed)
        if (ghMatch != null) {
            return "https://api.github.com/repos/${ghMatch.groupValues[1]}/releases/latest"
        }
        if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
            val path = runCatching { java.net.URI(trimmed).path }.getOrNull()
            if (path.isNullOrBlank() || path == "/") {
                return "$trimmed/update.json"
            }
            return trimmed
        }
        // Bare LAN IP:port like `192.168.1.5:8765`
        return "http://$trimmed/update.json"
    }

    /**
     * Parses either:
     * - GitHub Releases API JSON (`tag_name`, `body`, `assets[].browser_download_url`)
     * - Multi-app manifest JSON (`{ "apps": { "<packageName>": { ... } } }`)
     * - Single-app flat manifest JSON (`{ "versionCode": ..., "versionName": ..., "apkUrl": ... }`)
     */
    fun parseReleaseJson(
        jsonText: String,
        packageName: String,
        appNamePrefix: String
    ): OtaReleaseInfo? {
        val root = JSONObject(jsonText)

        // 1. Multi-app manifest format (used by start-ota-server.ps1 or shared update.json)
        val appsObj = root.optJSONObject("apps")
        if (appsObj != null) {
            val appEntry = appsObj.optJSONObject(packageName)
                ?: appsObj.optJSONObject(appNamePrefix.lowercase())
                ?: return null
            return parseFlatManifest(appEntry)
        }

        // 2. Single-app flat manifest format
        if (root.has("apkUrl")) {
            return parseFlatManifest(root)
        }

        // 3. GitHub Releases API format
        if (root.has("tag_name") && root.has("assets")) {
            val tag = root.optString("tag_name", "").trim()
            val body = root.optString("body", "").trim()
            val assets = root.optJSONArray("assets") ?: return null
            var bestAssetUrl: String? = null
            var fallbackApkUrl: String? = null
            for (i in 0 until assets.length()) {
                val asset = assets.optJSONObject(i) ?: continue
                val name = asset.optString("name", "")
                val dlUrl = asset.optString("browser_download_url", "")
                if (name.endsWith(".apk", ignoreCase = true) && dlUrl.isNotBlank()) {
                    if (name.contains(appNamePrefix, ignoreCase = true)) {
                        bestAssetUrl = dlUrl
                        break
                    }
                    if (fallbackApkUrl == null) fallbackApkUrl = dlUrl
                }
            }
            val apkUrl = bestAssetUrl ?: fallbackApkUrl ?: return null
            val versionName = extractVersionName(tag)
            return OtaReleaseInfo(
                versionCode = 0,
                versionName = versionName,
                apkUrl = apkUrl,
                changelog = body.ifBlank { "Phiên bản mới từ GitHub Releases ($tag)" }
            )
        }

        return null
    }

    private fun parseFlatManifest(obj: JSONObject): OtaReleaseInfo? {
        val apkUrl = obj.optString("apkUrl", "").trim()
        if (apkUrl.isEmpty()) return null
        return OtaReleaseInfo(
            versionCode = obj.optInt("versionCode", 0),
            versionName = extractVersionName(obj.optString("versionName", "0.0.0")),
            apkUrl = apkUrl,
            changelog = obj.optString("changelog", "").trim()
        )
    }

    fun extractVersionName(raw: String): String {
        val match = Regex("(\\d+(?:\\.\\d+)*)").find(raw)
        return match?.groupValues?.get(1) ?: raw.trim().removePrefix("v").removePrefix("V")
    }

    fun isNewerRelease(
        currentVersionCode: Int,
        currentVersionName: String,
        remoteVersionCode: Int,
        remoteVersionName: String
    ): Boolean {
        if (remoteVersionCode > 0 && currentVersionCode > 0) {
            if (remoteVersionCode > currentVersionCode) return true
            if (remoteVersionCode < currentVersionCode) return false
        }
        return compareSemVer(remoteVersionName, currentVersionName) > 0
    }

    fun compareSemVer(a: String, b: String): Int {
        val partsA = extractVersionName(a).split('.').map { it.toIntOrNull() ?: 0 }
        val partsB = extractVersionName(b).split('.').map { it.toIntOrNull() ?: 0 }
        val maxLen = maxOf(partsA.size, partsB.size)
        for (i in 0 until maxLen) {
            val va = partsA.getOrElse(i) { 0 }
            val vb = partsB.getOrElse(i) { 0 }
            if (va != vb) return va.compareTo(vb)
        }
        return 0
    }
}
