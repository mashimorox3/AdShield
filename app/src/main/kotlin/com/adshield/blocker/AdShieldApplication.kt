package com.adshield.blocker

import android.app.Application
import com.adshield.blocker.data.AdShieldRepository
import com.adshield.blocker.ota.OtaUpdateManager

class AdShieldApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        AdShieldRepository.init(this)
        OtaUpdateManager.init(this)
    }
}
