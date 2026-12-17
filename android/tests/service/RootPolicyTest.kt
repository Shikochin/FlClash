package com.follow.clash.service

import com.follow.clash.common.AccessControlMode
import com.follow.clash.service.models.AccessControlProps
import com.follow.clash.service.models.VpnOptions
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

class RootPolicyTest {
    private val options = VpnOptions(
        enable = true,
        rootTun = true,
        port = 7890,
        ipv6 = true,
        dnsHijacking = true,
        accessControlProps = AccessControlProps(false, AccessControlMode.ACCEPT_SELECTED, emptyList(), emptyList()),
        allowBypass = false,
        systemProxy = false,
        bypassDomain = emptyList(),
        routeAddress = listOf("100.64.0.0/10", "fd7a:115c:a1e0::/48"),
    )

    private fun policy(settings: VpnOptions = options) = RootPolicy(settings, 10215) {
        mapOf("core" to 10215, "browser" to 10042, "alias" to 10042)[it]
    }

    private fun script(settings: VpnOptions = options) =
        policy(settings).script("/data/app/test/lib/arm64/libflroot.so", "a".repeat(36))

    @Test
    fun `tailnet routes precede the external table but core transport never loops`() {
        val ranges = policy().ranges
        assertFalse(ranges.any { 10215 in it || 0 in it })
        assertTrue(ranges.any { 10042 in it })
        val commands = script()
        assertTrue(commands.contains("local 100.64.0.0/10 dev lo table 49821"))
        assertTrue(commands.contains("fd7a:115c:a1e0:0:0:0:0:0/48 dev lo"))
        assertTrue(commands.contains("rule add pref 11990 fwmark"))
        assertFalse(commands.contains("flroot0"))
        val clear = "OUTPUT -o lo -p tcp -m owner --uid-owner 10215 " +
            "-m mark --mark 0x40000000/0x40000000 -j MARK --set-xmark 0x0/0x40000000"
        for (tool in listOf("iptables", "ip6tables")) {
            assertTrue(commands.contains("$tool -w 2 -t mangle -I $clear"))
            assertTrue(commands.contains("$tool -w 2 -t mangle -D $clear"))
        }
        assertTrue(commands.contains("-m bpf --object-pinned"))
        assertTrue(commands.contains("TPROXY --on-ip ::1"))
        assertFalse(commands.contains("ip6tables -w 2 -t nat"))
        assertFalse(commands.contains("flush"))
        assertFalse(commands.contains("table 52"))
        assertTrue(commands.indexOf("read start") < commands.indexOf("rule add"))
        assertTrue(commands.indexOf("trap cleanup") < commands.indexOf("rule add"))
    }

    @Test
    fun `allow and deny lists resolve installed UIDs only`() {
        val apps = options.accessControlProps.copy(
            enable = true,
            acceptList = listOf("core", "missing", "alias", "browser"),
        )
        assertEquals(listOf(10042..10042), policy(options.copy(accessControlProps = apps)).ranges)
        val deny = apps.copy(mode = AccessControlMode.REJECT_SELECTED, rejectList = listOf("alias"))
        val ranges = policy(options.copy(accessControlProps = deny)).ranges
        assertFalse(ranges.any { 10042 in it || 10215 in it })
        assertTrue(ranges.any { 10043 in it })
    }

    @Test
    fun `no profile or package text reaches a privileged command`() {
        listOf("127.0.0.1/32;echo", "example.com/8", "0.0.0.0/33", "::/129").forEach {
            assertThrows(IllegalArgumentException::class.java) { script(options.copy(routeAddress = listOf(it))) }
        }
        assertThrows(IllegalArgumentException::class.java) { policy().script("bad", "a".repeat(36)) }
    }

    @Test
    fun `public IPv6 can stay off while the built-in tailnet keeps its IPv6 path`() {
        val commands = script(options.copy(ipv6 = false, routeAddress = options.routeAddress + "::/0"))
        assertTrue(commands.contains("TPROXY --on-ip ::1"))
        assertTrue(commands.contains("! -d fd7a:115c:a1e0::/48"))
        assertFalse(commands.contains("::/0 dev lo"))
        assertTrue(commands.contains("icmp6-port-unreachable"))
    }

    @Test
    fun `a partial install and a closed control pipe unwind only installed rules`() {
        assumeTrue(java.io.File("/bin/sh").canExecute())
        val mock = """
            export PATH=/usr/bin:/bin
            ip() { echo "ip ${'$'}*" >&2; }
            rm() { echo "unpin" >&2; }
            iptables() { echo "v4 ${'$'}*" >&2; }
            ip6tables() {
                echo "v6 ${'$'}*" >&2
                [ "${'$'}5" != "-I" ] || [ "${'$'}fail" != yes ]
            }
        """.trimIndent()
        val commands = script()
            .replace("export PATH=/system/bin:/system/xbin", mock)
            .replace("'/data/app/test/lib/arm64/libflroot.so'", ":")
        for (fail in listOf("yes", "no")) {
            val child = ProcessBuilder("/bin/sh", "-c", "fail=$fail\n$commands")
                .redirectErrorStream(true).start()
            child.outputStream.bufferedWriter().use { it.write("start\n") }
            val output = child.inputStream.bufferedReader().readText()
            assertEquals(output, fail == "no", child.waitFor() == 0)
            assertEquals(fail == "no", output.contains("READY"))
            assertTrue(output.contains("ip -6 rule del pref 11990"))
            assertTrue(output.contains("ip -4 rule del pref 11990"))
            assertTrue(output.contains("ip -4 route del local"))
            assertEquals(fail == "no", output.contains("v6 -w 2 -t mangle -D"))
            assertTrue(output.indexOf("-D OUTPUT") < output.indexOf("route del"))
            assertTrue(output.trim().endsWith("unpin"))
        }
    }

    @Test
    fun `persistent policy keeps its fifo control and removes its pid on cleanup`() {
        val commands = policy().script(
            "/data/app/test/lib/arm64/libflroot.so",
            "a".repeat(36),
            "/data/user/0/test/files/root-tproxy.fifo",
            "/data/user/0/test/files/root-tproxy.pid",
        )
        assertTrue(commands.contains("exec 3<> '/data/user/0/test/files/root-tproxy.fifo'"))
        assertTrue(commands.contains("exec >/dev/null 2>&1\nrm -f '/data/user/0/test/files/root-tproxy.pid'"))
        assertTrue(commands.contains("echo \$\$ > '/data/user/0/test/files/root-tproxy.pid'"))
        assertTrue(commands.contains("chown 10215 '/data/user/0/test/files/root-tproxy.pid'"))
        assertTrue(commands.contains("while IFS= read -r action <&3; do\n  [ \"\$action\" = stop ] && break\ndone"))
        assertFalse(commands.contains("read stop || :"))
    }
}
