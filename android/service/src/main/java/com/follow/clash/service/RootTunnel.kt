package com.follow.clash.service

import android.net.LocalServerSocket
import android.net.LocalSocket
import android.os.FileObserver
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import com.follow.clash.common.GlobalState
import com.follow.clash.core.Core
import com.follow.clash.core.TunOptions
import com.follow.clash.service.models.VpnOptions
import com.follow.clash.service.models.tunMtu
import java.io.DataInputStream
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

internal class RootTunnel private constructor(
    private val service: ProxyService,
    private val options: VpnOptions,
    private val shell: RootJob?,
    private val reused: String? = null,
) : Tunnel {
    private val events = LinkedBlockingQueue<String>()
    private val exited = CountDownLatch(1)
    private val closing = AtomicBoolean()
    private var ownerSocket: LocalSocket? = null
    private lateinit var descriptor: ParcelFileDescriptor

    private fun receive(server: LocalServerSocket) {
        val shell = requireNotNull(shell)
        thread(name = "root-tproxy", isDaemon = true) {
            try {
                shell.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach { line ->
                        when {
                            line == "BROKER" || line.startsWith("READY ") -> events.offer(line)
                            else -> GlobalState.log("Root TProxy: ${line.take(200)}")
                        }
                    }
                }
            } finally {
                exited.countDown()
                events.offer("EXIT")
                if (!closing.get()) service.onTunnelLost(this)
            }
        }
        check(events.poll(45, TimeUnit.SECONDS) == "BROKER") { "Root access or socket broker startup failed" }
        val poll = StructPollfd().apply {
            fd = server.fileDescriptor
            events = OsConstants.POLLIN.toShort()
        }
        check(Os.poll(arrayOf(poll), 2000) > 0 && poll.revents.toInt() and OsConstants.POLLIN != 0) {
            "Root broker did not connect"
        }
        val socket = server.accept()
        ownerSocket = socket
        with(socket) {
            socket.soTimeout = 200
            check(socket.peerCredentials.uid == 0)
            RootAccess.record(shell.backend, true)
            check(socket.inputStream.read() == 'P'.code)
            val fd = requireNotNull(socket.ancillaryFileDescriptors).single()
            descriptor = try {
                ParcelFileDescriptor.dup(fd)
            } finally {
                Os.close(fd)
            }
        }
    }

    @Synchronized
    private fun resolveUid(protocol: Int, source: InetSocketAddress, target: InetSocketAddress): Int {
        val socket = ownerSocket ?: return -1
        val from = source.address?.address ?: return -1
        val to = target.address?.address ?: return -1
        if (from.size != to.size || closing.get()) return -1
        val query = ByteBuffer.allocate(38)
        query.put(if (from.size == 4) 4.toByte() else 6.toByte())
        query.put(protocol.toByte())
        query.putShort(source.port.toShort())
        query.putShort(target.port.toShort())
        query.put(from)
        query.position(22)
        query.put(to)
        return try {
            socket.outputStream.write(query.array())
            DataInputStream(socket.inputStream).readInt()
        } catch (_: java.io.IOException) {
            runCatching { socket.close() }
            ownerSocket = null
            -1
        }
    }

    @Suppress("DEPRECATION")
    private val dnsObserver = object : FileObserver(service.filesDir.path, FileObserver.MOVED_TO or FileObserver.CLOSE_WRITE or FileObserver.DELETE) {
        override fun onEvent(event: Int, path: String?) {
            if (path == "adblock.txt" && !closing.get()) RootAccess.refreshDns()
        }
    }

    private fun watchDns() {
        dnsObserver.startWatching()
        RootAccess.refreshDns()
    }

    override fun attach() {
        if (reused != null) {
            watchDns()
            thread(name = "root-policy-watch", isDaemon = true) {
                while (!closing.get() && RootAccess.activeSince() != null && RootAccess.marker() == reused) {
                    Thread.sleep(15000)
                }
                if (!closing.get()) service.onTunnelLost(this)
            }
            return
        }
        val shell = requireNotNull(shell)
        Core.startTun(
            fd = ParcelFileDescriptor.dup(descriptor.fileDescriptor).detachFd(),
            protect = { true },
            resolveUid = ::resolveUid,
            resolvePackage = { service.packageManager.getPackagesForUid(it)?.firstOrNull().orEmpty() },
            options = TunOptions(
                mtu = options.tunMtu,
                address = RootPolicy.listeners(options),
                dns = emptyList(),
                congestionController = options.congestionController,
            ),
        )
        shell.outputStream.apply {
            write("start\n".toByteArray())
            flush()
        }
        val marker = events.poll(15, TimeUnit.SECONDS)?.substringAfter("READY ", "")
        check(RootPolicy.matcher(marker) != null) { "Root routing failed" }
        // Write the marker as the app. The privileged shell never writes or
        // changes ownership of a path in the writable app data directory.
        RootAccess.policyPid.writeText(requireNotNull(marker))
        watchDns()
    }

    private fun closeShell() {
        closing.set(true)
        dnsObserver.stopWatching()
        if (reused != null) {
            if (RootAccess.marker() != reused) return
            RootAccess.stopPolicy()
            awaitPolicyStop()
            return
        }
        val shell = requireNotNull(shell)
        if (this::descriptor.isInitialized) {
            runCatching { Os.shutdown(descriptor.fileDescriptor, OsConstants.SHUT_RDWR) }
            descriptor.close()
        }
        runCatching { ownerSocket?.close() }
        RootAccess.stopPolicy()
        runCatching { shell.outputStream.close() }
        awaitPolicyStop()
        if (this::descriptor.isInitialized && !exited.await(2, TimeUnit.SECONDS)) {
            GlobalState.log("Root TProxy cleanup still pending")
        }
    }

    override fun discard() {
        closeShell()
    }

    override fun detach() {
        closeShell()
        Core.stopTun()
    }

    companion object {
        fun open(service: ProxyService, options: VpnOptions): RootTunnel {
            if (RootAccess.activeSince() != null) {
                val marker = RootAccess.marker()
                val matches = marker != null && runCatching {
                    RootAccess.policy(service, options).matches(marker)
                }.getOrDefault(false)
                if (matches) {
                    return RootTunnel(service, options, shell = null, reused = marker)
                }
                GlobalState.log("Root policy changed, rebuilding routing")
            }
            if (RootAccess.policyRunning()) {
                RootAccess.stopPolicy()
                awaitPolicyStop()
                check(!RootAccess.policyRunning()) { "Previous routing still active" }
                Core.stopTun()
            }
            RootAccess.preparePolicy()
            val socket = UUID.randomUUID().toString()
            LocalServerSocket(socket).use { server ->
                val shell = RootAccess.start(socket, options)
                val tunnel = RootTunnel(service, options, shell)
                try {
                    tunnel.receive(server)
                    return tunnel
                } catch (error: Exception) {
                    RootAccess.record(shell.backend, false)
                    tunnel.closeShell()
                    throw error
                }
            }
        }
    }
}

private fun awaitPolicyStop() {
    val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
    while (RootAccess.policyPid.exists() && System.nanoTime() < deadline) {
        Thread.sleep(20)
    }
    if (RootAccess.policyPid.exists()) {
        val state = if (RootAccess.policyRunning()) "still pending" else "failed, marker retained"
        GlobalState.log("Root TProxy policy cleanup $state")
    }
}
