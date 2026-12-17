package com.follow.clash

import android.app.Application
import android.net.LocalServerSocket
import android.os.ParcelFileDescriptor
import com.follow.clash.common.GlobalState
import com.follow.clash.service.RootAccess
import java.io.DataOutputStream
import java.util.UUID
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** One engine for the Dart and JNI sessions. A cold start with Root selected
 * launches it separately so a suspended UI does not suspend flow processing. */
internal object RootWorker {
    fun launch(app: Application): Int? = runCatching {
        val name = UUID.randomUUID().toString()
        LocalServerSocket(name).use { server ->
            val process = RootAccess.worker(name)
            process.outputStream.close()
            try {
                val ready = FutureTask { process.inputStream.read() }
                thread(name = "worker-ready", isDaemon = true) { ready.run() }
                check(ready.get(6, TimeUnit.SECONDS) == 'W'.code) { "worker launch failed" }
                server.accept().use { socket ->
                    check(socket.peerCredentials.uid == 0)
                    socket.soTimeout = 4000
                    check(socket.inputStream.read() == 'R'.code)
                    val packages = app.packageManager.getInstalledApplications(0)
                        .distinctBy { it.uid }
                        .joinToString("\n") { "${it.uid} ${it.packageName}" }.toByteArray()
                    DataOutputStream(socket.outputStream).apply {
                        writeInt(packages.size)
                        write(packages)
                        flush()
                    }
                    val fd = ParcelFileDescriptor.dup(socket.fileDescriptor).detachFd()
                    thread(name = "worker-exit", isDaemon = true) {
                        process.inputStream.use { input ->
                            val buffer = ByteArray(4096)
                            while (input.read(buffer) >= 0) { /* Drain native diagnostics. */ }
                        }
                        GlobalState.log("Concord worker stopped")
                    }
                    RootAccess.record(process.backend, true)
                    GlobalState.log("Standalone Concord worker ready")
                    fd
                }
            } catch (e: Exception) {
                process.destroy()
                throw e
            }
        }
    }.onFailure { GlobalState.log("Standalone core unavailable: $it") }.getOrNull()
}
