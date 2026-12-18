package com.follow.clash.service

import java.io.OutputStream

internal object RootPolicyLauncher {
    private const val end = "__END_OF_POLICY__"

    val command = "s=''; while IFS= read -r l; do " +
        "[ \"\$l\" = '$end' ] && break; " +
        "s=\"\$s\$l\n\"; " +
        "done; eval \"\$s\""

    fun send(output: OutputStream, script: String) {
        output.write(script.toByteArray(Charsets.UTF_8))
        if (!script.endsWith('\n')) output.write('\n'.code)
        output.write("$end\n".toByteArray(Charsets.UTF_8))
        output.flush()
    }
}
