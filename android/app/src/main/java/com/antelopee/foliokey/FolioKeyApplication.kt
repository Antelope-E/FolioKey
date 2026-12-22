package com.antelopee.foliokey

import android.app.Application
import com.antelopee.foliokey.security.CrashLogHandler

class FolioKeyApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        CrashLogHandler.install(this)
    }
}
