package com.follow.clash.service

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.Build
import android.os.IBinder
import com.follow.clash.common.RunId
import com.follow.clash.service.models.VpnOptions
import com.follow.clash.service.modules.ServiceModules

class ProxyService : Service(), ManagedService, RunResources {
    private val modules = ServiceModules(this)
    private val runs = ManagedRuns(this)
    private val binder = LocalBinder()
    @Volatile private var rootActive = false

    override fun onDestroy() {
        rootActive = false
        try {
            runs.end()
        } finally {
            super.onDestroy()
        }
    }

    override fun onLowMemory() {
        lowCoreMemory()
        super.onLowMemory()
    }

    override fun onTrimMemory(level: Int) {
        trimCoreMemory(level)
        super.onTrimMemory(level)
    }

    inner class LocalBinder : Binder() {
        val service: ProxyService
            get() = this@ProxyService
    }

    override fun onBind(intent: Intent): IBinder = binder

    override fun start(run: RunId, options: VpnOptions, admitted: () -> Boolean) {
        runs.start(run, options, admitted)
        if (options.enable && options.rootTun) {
            val intent = Intent(this, ProxyService::class.java)
            rootActive = true
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    startForegroundService(intent)
                } else {
                    startService(intent)
                }
            } catch (error: Exception) {
                rootActive = false
                runs.end()
                stopSelf()
                throw error
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (rootActive) modules.foreground() else stopSelf()
        return START_NOT_STICKY
    }

    override fun holds(run: RunId): Boolean = runs.holds(run)

    override fun stop() {
        rootActive = false
        try {
            runs.end()
        } finally {
            stopSelf()
        }
    }

    override fun startModules() = modules.start()

    override fun stopModules() = modules.stop()

    override fun openTunnel(options: VpnOptions): Tunnel? =
        if (options.enable && options.rootTun) RootTunnel.open(this, options) else null

    internal fun onTunnelLost(tunnel: Tunnel) {
        runs.endIfAttached(tunnel)?.let(::notifyVpnRevoked)
    }
}
