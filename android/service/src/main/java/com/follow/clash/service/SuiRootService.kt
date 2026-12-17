package com.follow.clash.service

import android.content.Context
import android.os.Binder
import android.os.ParcelFileDescriptor
import android.os.Process
import com.follow.clash.service.models.VpnOptions
import com.google.gson.Gson
import java.io.InputStream
import java.io.OutputStream
import kotlin.concurrent.thread
import kotlin.system.exitProcess

/** Sui v13 supplies the app context. Only the packaged worker and the policy
 * built from typed settings are available to the app through this binder. */
class SuiRootService(private val context: Context) : IRootProxy.Stub() {
    override fun start(
        socketName: String,
        optionsJson: String,
        commands: ParcelFileDescriptor,
        events: ParcelFileDescriptor,
    ) {
        try {
            check(Process.myUid() == 0 && Binder.getCallingUid() == context.applicationInfo.uid)
            val options = if (optionsJson.isEmpty()) null else Gson().fromJson(optionsJson, VpnOptions::class.java)
            val command = RootAccess.command(context, socketName, options)
            val process = ProcessBuilder("/system/bin/sh", "-c", command).redirectErrorStream(true).start()
            pipe(ParcelFileDescriptor.AutoCloseInputStream(commands), process.outputStream)
            pipe(process.inputStream, ParcelFileDescriptor.AutoCloseOutputStream(events))
            thread(isDaemon = true) { process.waitFor() }
        } catch (error: Exception) {
            commands.close()
            events.close()
            throw error
        }
    }

    private fun pipe(input: InputStream, output: OutputStream) {
        thread(isDaemon = true) {
            runCatching {
                input.use { source ->
                    output.use { sink ->
                        val bytes = ByteArray(4096)
                        while (true) {
                            val count = source.read(bytes)
                            if (count < 0) break
                            sink.write(bytes, 0, count)
                            sink.flush()
                        }
                    }
                }
            }
        }
    }

    override fun destroy() = exitProcess(0)
}
