package com.follow.clash.core.mobile

import android.system.Os
import android.util.Log
import com.follow.clash.core.FrameReceiver
import com.follow.clash.core.PlatformHost

object WorkerLoader {
    @Volatile
    var launch: (() -> Int?)? = null
}

object Mobile {
    init {
        val fd = WorkerLoader.launch?.invoke()
        if (fd != null) Os.setenv("FLCLASH_CORE_FD", fd.toString(), true)
        val start = System.nanoTime()
        try {
            System.loadLibrary("core_jni")
        } finally {
            if (fd != null) Os.unsetenv("FLCLASH_CORE_FD")
            Log.d("FlClash", "Core startup Core.load ${(System.nanoTime() - start) / 1000} us")
        }
    }

    fun touch() {}

    @JvmStatic
    external fun openSession(receiver: FrameReceiver): Long

    @JvmStatic
    external fun sendFrame(
        session: Long,
        frame: ByteArray,
    ): Boolean

    @JvmStatic
    external fun closeSession(session: Long)

    @JvmStatic
    external fun setPlatformHost(host: PlatformHost?)

    @JvmStatic
    external fun adoptFd(fd: Int): Long
}
