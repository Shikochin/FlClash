package com.follow.clash

import android.app.Application
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.ParcelFileDescriptor
import com.follow.clash.common.GlobalState
import com.follow.clash.service.RootAccess
import java.io.DataInputStream
import java.io.DataOutputStream

/** Connects every app process to the root-owned Core daemon, starting it on first use. */
internal object RootWorker {
    @Synchronized
    fun launch(app: Application): Int? = runCatching {
        val name = RootAccess.daemonName()
        val packages = app.packageManager.getInstalledApplications(0)
            .distinctBy { it.uid }
            .joinToString("\n") { "${it.uid} ${it.packageName}" }.toByteArray()
        var fd = connect(name, packages)
        if (fd == null) {
            RootAccess.ensureDaemon()
            retireLegacy(app.applicationInfo.uid)
            repeat(50) {
                if (fd != null) return@repeat
                Thread.sleep(100)
                fd = connect(name, packages)
            }
        }
        RootAccess.daemonConnected = fd != null
        checkNotNull(fd) { "Root daemon unavailable" }
    }.onFailure { GlobalState.log("Root daemon unavailable: $it") }.getOrNull()

    private fun retireLegacy(uid: Int) {
        LocalSocket().use { socket ->
            val address = LocalSocketAddress("flclash-root-v2-$uid", LocalSocketAddress.Namespace.ABSTRACT)
            try {
                socket.connect(address)
            } catch (_: java.io.IOException) {
                return
            }
            check(socket.peerCredentials.uid == 0)
            socket.soTimeout = 2000
            val input = DataInputStream(socket.inputStream)
            when (input.read()) {
                'I'.code -> return
                'R'.code -> {
                    // The v2 daemon keeps its listeners across disconnects until CLEAR receives an fd.
                    DataOutputStream(socket.outputStream).writeInt(0)
                    val pipe = ParcelFileDescriptor.createPipe()
                    try {
                        socket.setFileDescriptorsForSend(arrayOf(pipe[0].fileDescriptor))
                        socket.outputStream.write(4)
                        check(input.readLong() == 1L)
                    } finally {
                        pipe.forEach { it.close() }
                    }
                }
                else -> error("Unknown legacy root daemon")
            }
        }
    }

    private fun connect(name: String, packages: ByteArray): Int? {
        val socket = LocalSocket()
        return try {
            socket.connect(LocalSocketAddress(name, LocalSocketAddress.Namespace.ABSTRACT))
            check(socket.peerCredentials.uid == 0) { "Root daemon has the wrong owner" }
            socket.soTimeout = 2000
            val status = socket.inputStream.read()
            check(status == 'R'.code || status == 'I'.code) { "Root daemon handshake failed" }
            if (status == 'I'.code && RootAccess.policyRunning()) {
                // A fresh core cannot serve routes left by a dead predecessor.
                RootAccess.stopPolicy()
            }
            DataOutputStream(socket.outputStream).apply {
                writeInt(packages.size)
                write(packages)
                flush()
            }
            socket.soTimeout = 0
            val duplicate = ParcelFileDescriptor.dup(socket.fileDescriptor)
            socket.close()
            duplicate.detachFd()
        } catch (_: Exception) {
            runCatching { socket.close() }
            null
        }
    }
}
