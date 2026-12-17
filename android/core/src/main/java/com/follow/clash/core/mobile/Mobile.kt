package com.follow.clash.core.mobile

import android.system.Os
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
        try {
            System.loadLibrary("core_jni")
        } finally {
            if (fd != null) Os.unsetenv("FLCLASH_CORE_FD")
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
