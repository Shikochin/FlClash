package com.follow.clash.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

class RootPolicyLauncherTest {
    @Test
    fun `launcher evaluates the fed policy and leaves startup input for the script`() {
        assumeTrue(java.io.File("/bin/sh").canExecute())
        val process = ProcessBuilder("/bin/sh", "-c", RootPolicyLauncher.command)
            .redirectErrorStream(true).start()
        val script = "echo 'policy loaded'\nread start\necho \"started:\$start\"\n"
        RootPolicyLauncher.send(process.outputStream, script)
        process.outputStream.write("start\n".toByteArray())
        process.outputStream.flush()
        val output = process.inputStream.bufferedReader().readText()
        assertEquals(output, 0, process.waitFor())
        assertTrue(output.contains("policy loaded"))
        assertTrue(output.contains("started:start"))
    }
}
