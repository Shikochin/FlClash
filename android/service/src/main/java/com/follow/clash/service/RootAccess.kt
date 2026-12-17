package com.follow.clash.service

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.IBinder
import android.os.ParcelFileDescriptor
import com.follow.clash.common.GlobalState
import com.follow.clash.service.models.VpnOptions
import com.google.gson.Gson
import rikka.shizuku.Shizuku
import rikka.sui.Sui
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class RootJob(
    val inputStream: InputStream,
    val outputStream: OutputStream,
    val destroy: () -> Unit,
    val backend: String = "su",
)

object RootAccess {
    private class PermissionRequest(
        val code: Int,
        val response: CompletableFuture<Boolean>,
        val listener: Shizuku.OnRequestPermissionResultListener,
    )

    private val app get() = GlobalState.application
    private val prefs get() = app.getSharedPreferences("ebpf", Context.MODE_PRIVATE)
    private val requestId = AtomicInteger(4200)
    private val suiLock = Any()
    private val suProbeLock = Any()
    private var permissionRequest: PermissionRequest? = null
    private val suiAvailable by lazy {
        val found = Sui.init(app.packageName)
        if (found) {
            val ready = CompletableFuture<Unit>()
            val listener = Shizuku.OnBinderReceivedListener { ready.complete(Unit) }
            Shizuku.addBinderReceivedListenerSticky(listener)
            try {
                runCatching { ready.get(2, TimeUnit.SECONDS) }
            } finally {
                Shizuku.removeBinderReceivedListener(listener)
            }
        }
        found
    }

    private fun suiGranted(): Boolean {
        if (!suiAvailable) return false
        return runCatching {
            Shizuku.pingBinder() && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED &&
                Shizuku.getUid() == 0
        }.getOrDefault(false)
    }

    private fun suGranted(): Boolean = synchronized(suProbeLock) {
        val job = try {
            ProcessBuilder("su", "-c", "/system/bin/id -u").redirectErrorStream(true).start()
        } catch (_: java.io.IOException) {
            return false
        }
        return try {
            job.outputStream.close()
            job.waitFor(8, TimeUnit.SECONDS) && job.exitValue() == 0 &&
                job.inputStream.bufferedReader().useLines { lines ->
                    lines.any { it.trim() == "0" }
                }
        } finally {
            job.destroy()
        }
    }

    fun status(): Map<String, Any> {
        val sui = suiGranted()
        val su = !sui && suGranted()
        val backend = if (sui) "sui" else if (su) "su" else "sui"
        return mapOf(
            "granted" to (sui || su),
            "explained" to prefs.getBoolean("$backend.explained", false),
            "sui" to sui,
        )
    }

    fun record(backend: String, success: Boolean) {
        if (backend == "su") {
            prefs.edit().putBoolean("su.granted", success).apply()
        }
    }

    @Synchronized
    fun request(activity: Activity?): Boolean {
        if (suiGranted() || suGranted()) return true
        if (activity == null || !suiAvailable) return false
        val sui = runCatching { requestSui() }
            .onFailure { GlobalState.log("Root permission (Sui): ${it.javaClass.simpleName}") }
            .getOrDefault(false)
        if (sui) {
            prefs.edit().putBoolean("sui.explained", true).apply()
        }
        return sui
    }

    private fun requestSui(): Boolean {
        val pending = synchronized(suiLock) {
            if (permissionRequest != null) return false
            if (!Shizuku.pingBinder()) return false
            val code = requestId.incrementAndGet()
            val response = CompletableFuture<Boolean>()
            val listener = Shizuku.OnRequestPermissionResultListener { id, result ->
                if (id == code) {
                    synchronized(suiLock) {
                        if (permissionRequest?.code == code) permissionRequest = null
                    }
                    response.complete(result == PackageManager.PERMISSION_GRANTED)
                }
            }
            PermissionRequest(code, response, listener).also { permissionRequest = it }
        }
        Shizuku.addRequestPermissionResultListener(pending.listener)
        return try {
            Shizuku.requestPermission(pending.code)
            pending.response.get(90, TimeUnit.SECONDS) && suiGranted()
        } finally {
            synchronized(suiLock) {
                if (permissionRequest?.code == pending.code) permissionRequest = null
            }
            Shizuku.removeRequestPermissionResultListener(pending.listener)
        }
    }

    fun cancelRequest() {
        val pending = synchronized(suiLock) {
            permissionRequest?.also { permissionRequest = null } ?: return
        }
        Shizuku.removeRequestPermissionResultListener(pending.listener)
        pending.response.complete(false)
    }

    fun worker(socket: String): RootJob = start(socket, null)

    internal fun start(socket: String, options: VpnOptions?): RootJob {
        if (suiGranted()) {
            try {
                return openSui(socket, options)
            } catch (error: Exception) {
                GlobalState.log("Sui root start failed: ${error.javaClass.simpleName}")
                if (!suGranted()) throw error
            }
        }
        check(suGranted()) { "Root permission required" }
        val args = command(app, socket, options)
        val process = try {
            ProcessBuilder("su", "-c", args).redirectErrorStream(true).start()
        } catch (error: java.io.IOException) {
            record("su", false)
            throw error
        }
        return RootJob(process.inputStream, process.outputStream, { process.destroy() }, backend = "su")
    }

    internal fun command(context: Context, socket: String, options: VpnOptions?): String {
        val info = context.applicationInfo
        val helper = "${info.nativeLibraryDir}/libflroot.so"
        require(helper.matches(Regex("/[A-Za-z0-9_./=+~-]+/libflroot[.]so")))
        require(socket.matches(Regex("[a-f0-9-]{36}")))
        if (options == null) return "exec '$helper' --worker $socket ${info.uid}"
        require(options.rootTun && options.enable)
        return RootPolicy(options, info.uid) { name ->
            try {
                context.packageManager.getApplicationInfo(name, 0).uid
            } catch (_: PackageManager.NameNotFoundException) {
                null
            }
        }.script(helper, socket)
    }

    @Volatile private var binding: CompletableFuture<IRootProxy>? = null

    @Synchronized
    private fun service(): IRootProxy {
        val existing = binding?.getNow(null)
        if (existing != null && existing.asBinder().isBinderAlive) return existing
        val result = CompletableFuture<IRootProxy>()
        binding = result
        val args = Shizuku.UserServiceArgs(ComponentName(app, SuiRootService::class.java))
            .processNameSuffix("ebpf").tag("flclash-ebpf-${android.os.Process.myUid()}").version(1).daemon(false)
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, binder: IBinder) {
                result.complete(IRootProxy.Stub.asInterface(binder))
            }
            override fun onServiceDisconnected(name: ComponentName) {
                if (binding === result) binding = null
                result.completeExceptionally(IllegalStateException("Sui disconnected"))
            }
        }
        Shizuku.bindUserService(args, connection)
        return try {
            result.get(10, TimeUnit.SECONDS)
        } catch (error: Exception) {
            binding = null
            runCatching { Shizuku.unbindUserService(args, connection, false) }
            throw error
        }
    }

    private fun openSui(socket: String, options: VpnOptions?): RootJob {
        val remote = service()
        val (reader, writer) = ParcelFileDescriptor.createPipe()
        val (input, output) = ParcelFileDescriptor.createPipe()
        try {
            remote.start(socket, options?.let { Gson().toJson(it) }.orEmpty(), reader, output)
        } catch (error: Exception) {
            writer.close()
            input.close()
            throw error
        } finally {
            reader.close()
            output.close()
        }
        val events = ParcelFileDescriptor.AutoCloseInputStream(input)
        val commands = ParcelFileDescriptor.AutoCloseOutputStream(writer)
        return RootJob(
            events,
            commands,
            {
                commands.close()
                events.close()
            },
            backend = "sui",
        )
    }
}
