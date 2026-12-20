package com.adshield.blocker.ota

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class OtaUpdateManagerTest {

    @Test
    fun normalizesGitHubAndLanEndpoints() {
        assertEquals(
            "https://api.github.com/repos/myuser/myrepo/releases/latest",
            OtaUpdateManager.normalizeEndpointUrl("myuser/myrepo")
        )
        assertEquals(
            "https://api.github.com/repos/myuser/myrepo/releases/latest",
            OtaUpdateManager.normalizeEndpointUrl("https://github.com/myuser/myrepo")
        )
        assertEquals(
            "http://192.168.1.10:8765/update.json",
            OtaUpdateManager.normalizeEndpointUrl("192.168.1.10:8765")
        )
        assertEquals(
            "http://192.168.1.10:8765/update.json",
            OtaUpdateManager.normalizeEndpointUrl("http://192.168.1.10:8765")
        )
    }

    @Test
    fun comparesVersionsAccurately() {
        assertTrue(OtaUpdateManager.isNewerRelease(12, "2.1.0", 13, "2.1.1"))
        assertTrue(OtaUpdateManager.isNewerRelease(12, "2.1.0", 0, "2.10.0"))
        assertFalse(OtaUpdateManager.isNewerRelease(12, "2.1.0", 12, "2.1.0"))
        assertFalse(OtaUpdateManager.isNewerRelease(12, "2.1.0", 11, "2.0.9"))
    }

    @Test
    fun parsesMultiAppJsonAndGitHubReleaseJson() {
        val lanJson = """
            {
              "apps": {
                "com.adshield.blocker": {
                  "versionCode": 15,
                  "versionName": "2.2.0",
                  "apkUrl": "http://192.168.1.10:8765/apk/AdShield-v2.2.0.apk",
                  "changelog": "Fix bugs"
                }
              }
            }
        """.trimIndent()
        val lanRelease = OtaUpdateManager.parseReleaseJson(lanJson, "com.adshield.blocker", "AdShield")
        assertNotNull(lanRelease)
        assertEquals(15, lanRelease!!.versionCode)
        assertEquals("2.2.0", lanRelease.versionName)

        val ghJson = """
            {
              "tag_name": "v2.3.0",
              "body": "New release notes",
              "assets": [
                { "name": "TubeLite-v1.3.0.apk", "browser_download_url": "https://example.com/TubeLite.apk" },
                { "name": "AdShield-v2.3.0.apk", "browser_download_url": "https://example.com/AdShield.apk" }
              ]
            }
        """.trimIndent()
        val ghRelease = OtaUpdateManager.parseReleaseJson(ghJson, "com.adshield.blocker", "AdShield")
        assertNotNull(ghRelease)
        assertEquals("2.3.0", ghRelease!!.versionName)
        assertEquals("https://example.com/AdShield.apk", ghRelease.apkUrl)
    }

    @Test
    fun cleansUpDownloadedApkFilesOnly() {
        val tempDir = Files.createTempDirectory("adshield_ota_test").toFile()
        try {
            val apk1 = File(tempDir, "AdShield-v2.1.0.apk").apply { writeText("fake-apk") }
            val keepFile = File(tempDir, "notes.txt").apply { writeText("keep") }

            val deleted = OtaUpdateManager.cleanupDownloadedApks(tempDir)
            assertEquals(1, deleted)
            assertFalse(apk1.exists())
            assertTrue(keepFile.exists())
            assertEquals("mashimorox3/AdShield", OtaUpdateManager.DEFAULT_OTA_SOURCE)
        } finally {
            tempDir.deleteRecursively()
        }
    }
}
