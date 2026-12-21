package com.follow.clash

import android.app.Application
import android.content.Context
import com.follow.clash.common.GlobalState
import com.follow.clash.core.mobile.WorkerLoader

class FlClashApplication : Application() {
    override fun attachBaseContext(base: Context?) {
        super.attachBaseContext(base)
        GlobalState.init(this)
        WorkerLoader.launch = {
            val options = storedState.shared.vpnOptions
            if (options?.enable == true && options.rootTun) RootWorker.launch(this) else null
        }
    }

    override fun onCreate() {
        super.onCreate()
        UsageCollector.launch()
    }
}
