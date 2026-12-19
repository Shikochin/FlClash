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
        policy(settings).script("/data/app/test/lib/arm64/libflroot.so", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")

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
        assertFalse(commands.contains("uid_rule ip6tables nat"))
        for (protocol in listOf("tcp", "udp")) {
            val redirect = "uid_rule iptables nat -I 'OUTPUT ! -o lo -p $protocol --dport 53"
            assertTrue(commands.lineSequence().any { it.startsWith(redirect) && it.endsWith("REDIRECT --to-ports 15771'") })
            assertTrue(commands.contains("uid_rule ip6tables mangle -I 'OUTPUT ! -o lo -p $protocol'"))
        }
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
    fun `only an equivalent installed policy can be reused`() {
        val apps = options.accessControlProps.copy(enable = true, acceptList = listOf("browser"))
        val selected = options.copy(accessControlProps = apps)
        val marker = "72 ${policy(selected).fingerprint} xt_owner"
        assertTrue(policy(selected).matches(marker.replace("xt_owner", "ebpf")))
        assertFalse(policy(selected).matches(marker.substringBeforeLast(' ')))
        assertFalse(policy(selected).matches(marker.replace("xt_owner", "unknown")))
        val disabled = selected.copy(ebpfAcceleration = false)
        assertFalse(policy(disabled).matches(marker))
        assertFalse(policy(disabled).matches("72 ${policy(disabled).fingerprint} ebpf"))
        assertTrue(policy(disabled).matches("72 ${policy(disabled).fingerprint} xt_owner"))
        assertFalse(script(disabled).contains("--netd-bpf"))
        assertFalse(script(disabled).contains("--pin"))
        assertFalse(script(disabled).contains("sepolicy_bin"))
        assertTrue(policy(selected).matches(marker))
        assertTrue(policy(selected.copy(routeAddress = selected.routeAddress.reversed())).matches(marker))
        assertFalse(policy(selected).matches("72"))
        assertFalse(policy(selected).matches("0 ${policy(selected).fingerprint}"))
        assertFalse(policy().matches(marker))
        assertFalse(policy(selected.copy(ipv6 = false)).matches(marker))
        assertFalse(policy(selected.copy(routeAddress = listOf("::/0"))).matches(marker))
        assertFalse(RootPolicy(selected, 10215) { 10043 }.matches(marker))
    }

    @Test
    fun `no profile or package text reaches a privileged command`() {
        listOf("127.0.0.1/32;echo", "example.com/8", "0.0.0.0/33", "::/129").forEach {
            assertThrows(IllegalArgumentException::class.java) { script(options.copy(routeAddress = listOf(it))) }
        }
        assertThrows(IllegalArgumentException::class.java) { policy().script("bad", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa") }
    }

    @Test
    fun `public IPv6 can stay off while the built-in tailnet keeps its IPv6 path`() {
        val commands = script(options.copy(ipv6 = false, routeAddress = options.routeAddress + "::/0"))
        assertTrue(commands.contains("TPROXY --on-ip ::1"))
        assertTrue(commands.contains("! -d fd7a:115c:a1e0::/48"))
        assertFalse(commands.contains("::/0 dev lo"))
        assertTrue(commands.contains("icmp6-port-unreachable"))
        assertFalse(commands.contains("uid_rule ip6tables nat"))
        assertTrue(commands.contains("uid_rule ip6tables mangle -I 'OUTPUT ! -o lo -p udp'"))
    }

    @Test
    fun `a partial install and a closed control pipe unwind only installed rules`() {
        assumeTrue(java.io.File("/bin/sh").canExecute())
        val mock = """
            export PATH=/usr/bin:/bin
            ip() { echo "ip ${'$'}*" >&2; }
            rm() { echo "unpin" >&2; }
            iptables() { echo --object-pinned; echo "v4 ${'$'}*" >&2; }
            ip6tables() {
                echo --object-pinned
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
            assertEquals(fail == "no", output.contains("READY ebpf"))
            assertTrue(output.contains("ip -6 rule del pref 11990"))
            assertTrue(output.contains("ip -4 rule del pref 11990"))
            assertTrue(output.contains("ip -4 route del local"))
            assertEquals(fail == "no", output.contains("v6 -w 2 -t mangle -D"))
            assertTrue(output.indexOf("-D OUTPUT") < output.indexOf("route del"))
            assertTrue(output.trim().endsWith("unpin"))
        }
    }

    @Test
    fun `disabled or unavailable eBPF uses the same UID ranges and rolls back in batches`() {
        assumeTrue(java.io.File("/bin/sh").canExecute())
        val mock = """
            export PATH=/usr/bin:/bin
            ip() { :; }
            iptables() { echo --object-pinned; }
            ip6tables() { [ "${'$'}reason" = extension ] || echo --object-pinned; }
            helper() {
                case "${'$'}1" in
                    --netd-bpf) [ "${'$'}reason" != netd ];;
                    --pin) echo "helper ${'$'}*"; return 1;;
                    *) :;;
                esac
            }
            restore() { cat; }
        """.trimIndent()
        for (reason in listOf("disabled", "netd", "extension", "pin")) {
            val commands = script(options.copy(ebpfAcceleration = reason != "disabled")).replace("export PATH=/system/bin:/system/xbin", mock)
                .replace("'/data/app/test/lib/arm64/libflroot.so'", "helper")
                .replace("\"\$1-restore\"", "restore")
            val child = ProcessBuilder("/bin/sh", "-c", "reason=$reason\n$commands").redirectErrorStream(true).start()
            child.outputStream.bufferedWriter().use { it.write("start\nstop\n") }
            val output = child.inputStream.bufferedReader().readText()
            assertEquals(output, 0, child.waitFor())
            assertTrue(output.contains("READY xt_owner"))
            assertEquals(reason == "pin", output.contains("--pin"))
            assertFalse(output.contains("-m bpf"))
            val lines = output.lines()
            for (range in listOf("10000-10214", "10216-99999", "1051-1051")) {
                val matched = lines.filter { it.contains("--uid-owner $range ") }
                assertEquals(6, matched.count { it.startsWith("-I ") })
                assertEquals(6, matched.count { it.startsWith("-D ") })
            }
            assertEquals(12, lines.count { it == "COMMIT" })
        }
    }

    @Test
    fun `eBPF grants netd prog_run through available root policy tools in order`() {
        assumeTrue(java.io.File("/bin/sh").canExecute())
        val mark = java.io.File.createTempFile("flclash-sepolicy-", ".flag")
        val mock = """
            export PATH=/usr/bin:/bin
            ip() { :; }
            rm() { :; }
            iptables() { echo --object-pinned; }
            ip6tables() { echo --object-pinned; }
            helper() {
                case "${'$'}1" in
                    --selinux-type) echo "${'$'}type";;
                    --netd-bpf) [ -f "${'$'}mark" ];;
                    --pin) echo "pin ${'$'}*";;
                    *) :;;
                esac
            }
            ksud() {
                echo "ksud ${'$'}*"
                if [ "${'$'}winner" = ksud ]; then : > "${'$'}mark"; return 0; fi
                return 1
            }
            magiskpolicy() {
                echo "magiskpolicy ${'$'}*"
                if [ "${'$'}winner" = magiskpolicy ]; then : > "${'$'}mark"; return 0; fi
                return 1
            }
            supolicy() {
                echo "supolicy ${'$'}*"
                if [ "${'$'}winner" = supolicy ]; then : > "${'$'}mark"; return 0; fi
                return 1
            }
            restore() { cat; }
        """.trimIndent()
        val commands = script().replace("export PATH=/system/bin:/system/xbin", mock)
            .replace("'/data/app/test/lib/arm64/libflroot.so'", "helper")
            .replace("\"\$1-restore\"", "restore")
        try {
            for ((winner, type) in listOf(
                "ksud" to "ksu",
                "magiskpolicy" to "magisk",
                "supolicy" to "su",
                "none" to "ksu",
            )) {
                mark.delete()
                val child = ProcessBuilder(
                    "/bin/sh", "-c", "winner=$winner\ntype=$type\nmark=${mark.path}\n$commands",
                ).redirectErrorStream(true).start()
                child.outputStream.bufferedWriter().use { it.write("start\nstop\n") }
                val output = child.inputStream.bufferedReader().readText()
                assertEquals(output, 0, child.waitFor())
                val rule = "allow netd $type bpf prog_run"
                val invoked = listOf("ksud", "magiskpolicy", "supolicy")
                    .filter { output.contains("eBPF sepolicy: $it ") }
                val expected = when (winner) {
                    "ksud" -> listOf("ksud")
                    "magiskpolicy" -> listOf("ksud", "magiskpolicy")
                    else -> listOf("ksud", "magiskpolicy", "supolicy")
                }
                assertEquals(output, expected, invoked)
                if (winner == "none") {
                    assertTrue(output.contains("READY xt_owner"))
                    assertTrue(output.contains("no available tool applied the rule"))
                    assertTrue(output.indexOf("eBPF sepolicy: ksud ") <
                        output.indexOf("eBPF sepolicy: magiskpolicy "))
                    assertTrue(output.indexOf("eBPF sepolicy: magiskpolicy ") <
                        output.indexOf("eBPF sepolicy: supolicy "))
                } else {
                    assertTrue(output.contains("eBPF sepolicy: $winner applied '$rule'"))
                    assertTrue(output.contains("READY ebpf"))
                    assertEquals(
                        expected.map { output.indexOf("eBPF sepolicy: $it ") }.sorted(),
                        expected.map { output.indexOf("eBPF sepolicy: $it ") },
                    )
                }
            }
        } finally {
            mark.delete()
        }
    }

    @Test
    fun `eBPF skips policy changes when already allowed or the root domain is unknown`() {
        assumeTrue(java.io.File("/bin/sh").canExecute())
        val mark = java.io.File.createTempFile("flclash-sepolicy-", ".flag")
        val mock = """
            export PATH=/usr/bin:/bin
            ip() { :; }
            rm() { :; }
            iptables() { echo --object-pinned; }
            ip6tables() { echo --object-pinned; }
            helper() {
                case "${'$'}1" in
                    --selinux-type) if [ "${'$'}type" = unknown ]; then return 1; else echo "${'$'}type"; fi;;
                    --netd-bpf) [ -f "${'$'}mark" ];;
                    --pin) echo "pin ${'$'}*";;
                    *) :;;
                esac
            }
            ksud() { echo "ksud ${'$'}*"; return 0; }
            magiskpolicy() { echo "magiskpolicy ${'$'}*"; return 0; }
            supolicy() { echo "supolicy ${'$'}*"; return 0; }
            restore() { cat; }
        """.trimIndent()
        val commands = script().replace("export PATH=/system/bin:/system/xbin", mock)
            .replace("'/data/app/test/lib/arm64/libflroot.so'", "helper")
            .replace("\"\$1-restore\"", "restore")
        try {
            mark.writeText("")
            var child = ProcessBuilder("/bin/sh", "-c", "type=ksu\nmark=${mark.path}\n$commands")
                .redirectErrorStream(true).start()
            child.outputStream.bufferedWriter().use { it.write("start\nstop\n") }
            var output = child.inputStream.bufferedReader().readText()
            assertEquals(output, 0, child.waitFor())
            assertTrue(output.contains("READY ebpf"))
            assertFalse(output.contains("ksud"))
            assertFalse(output.contains("magiskpolicy"))
            assertFalse(output.contains("supolicy"))

            mark.delete()
            child = ProcessBuilder("/bin/sh", "-c", "type=unknown\nmark=${mark.path}\n$commands")
                .redirectErrorStream(true).start()
            child.outputStream.bufferedWriter().use { it.write("start\nstop\n") }
            output = child.inputStream.bufferedReader().readText()
            assertEquals(output, 0, child.waitFor())
            assertTrue(output.contains("cannot determine root domain"))
            assertTrue(output.contains("READY xt_owner"))
            assertFalse(output.contains("eBPF sepolicy: ksud"))
            assertFalse(output.contains("eBPF sepolicy: magiskpolicy"))
            assertFalse(output.contains("eBPF sepolicy: supolicy"))
        } finally {
            mark.delete()
        }
    }

    @Test
    fun `cleanup retries transient errors and reports persistent ones after unwinding`() {
        assumeTrue(java.io.File("/bin/sh").canExecute())
        val mock = """
            export PATH=/usr/bin:/bin
            ip() {
                if [ "${'$'}1 ${'$'}2 ${'$'}3" = "-4 rule del" ]; then
                    echo attempt
                    n=${'$'}((n+1))
                    [ "${'$'}n" -gt "${'$'}failures" ]
                fi
            }
            rm() { echo unpin; }
            iptables() { echo --object-pinned; }
            ip6tables() { echo --object-pinned; }
        """.trimIndent()
        val commands = script().replace("export PATH=/system/bin:/system/xbin", mock)
            .replace("'/data/app/test/lib/arm64/libflroot.so'", ":")
        for (failures in 1..2) {
            val child = ProcessBuilder("/bin/sh", "-c", "failures=$failures\n$commands")
                .redirectErrorStream(true).start()
            child.outputStream.bufferedWriter().use { it.write("start\nstop\n") }
            val output = child.inputStream.bufferedReader().readLines()
            assertEquals(output.toString(), if (failures == 1) 0 else 3, child.waitFor())
            assertEquals(2, output.count { it == "attempt" })
            assertEquals("unpin", output.last())
        }
    }

    @Test
    fun `orphan cleanup selects only the previous tagged BPF rules in reverse order`() {
        assumeTrue(java.io.File("/bin/sh").canExecute())
        val recovery = RootRecovery.prepare(10215, "a".repeat(32), 123, 456)
        val function = recovery.substringAfter("remove_orphan_bpf()").substringBefore("selector()")
            .replace("/system/etc/xtables.lock", "/dev/null")
        val dir = kotlin.io.path.createTempDirectory().toFile()
        try {
            val script = """
                state='${dir.path}'
                previous=old
                flock() { return 0; }
                tool() { return 4; }
                remove_orphan_bpf() $function
                remove_orphan_bpf tool flclash_10215_old
            """.trimIndent()
            val rule = "-m bpf --object-pinned /sys/fs/bpf/flclash_old -m comment --comment flclash_10215_old -j MARK"
            dir.resolve("tool-save").apply {
                writeText(
                    """
                    #!/bin/sh
                    cat <<'END'
                    *mangle
                    -A OUTPUT -j ACCEPT
                    -A OUTPUT $rule
                    -A OUTPUT ${rule.replace("10215", "10216")}
                    -A OUTPUT ${rule.replace("flclash_old", "flclash_new")}
                    -A PREROUTING $rule
                    -A OUTPUT $rule
                    COMMIT
                    *nat
                    -A OUTPUT $rule
                    COMMIT
                    END
                    """.trimIndent(),
                )
                setExecutable(true)
            }
            dir.resolve("tool-restore").apply {
                writeText("#!/bin/sh\ncat\n")
                setExecutable(true)
            }
            val child = ProcessBuilder("/bin/sh", "-c", script).apply {
                environment()["PATH"] = "$dir:${environment()["PATH"]}"
            }.redirectErrorStream(true).start()
            val output = child.inputStream.bufferedReader().readText()
            assertEquals(output, 0, child.waitFor())
            assertEquals("*mangle\n-D OUTPUT 5\n-D OUTPUT 2\nCOMMIT\n*nat\n-D OUTPUT 1\nCOMMIT\n", output)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `persistent policy keeps its fifo control and removes its pid on cleanup`() {
        val commands = policy().script(
            "/data/app/test/lib/arm64/libflroot.so",
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "/data/user/0/test/files/root-tproxy.fifo",
            "/data/user/0/test/files/root-tproxy.pid",
        )
        assertTrue(commands.contains("exec 3<> '/data/user/0/test/files/root-tproxy.fifo'"))
        assertTrue(commands.indexOf("rm -f '/data/user/0/test/files/root-tproxy.pid'") > commands.indexOf("route del"))
        assertTrue(commands.contains("echo READY \$\$"))
        assertTrue(commands.contains("10215 <&3"))
        assertFalse(commands.contains("chown"))
        assertTrue(commands.contains("read -r -t 300 action <&3"))
        assertTrue(commands.contains("flock -n 0 <&9"))
        assertTrue(commands.indexOf("stale_cleanup || exit 2") < commands.indexOf("existing="))
        assertTrue(commands.contains("proto 242"))
        assertTrue(commands.contains("watch_policy"))
        assertTrue(commands.contains("dns-on|dns-off"))
        assertTrue(commands.contains("-m owner ! --uid-owner 10215"))
        assertTrue(commands.contains("--on-port 15772"))
        assertTrue(commands.contains("dns_routes_remove"))
        assertFalse(commands.contains("--dport 53 -m owner ! --uid-owner 10215 -m comment --comment \"\$tag\" -j REJECT"))
        assertFalse(commands.contains("route flush"))
        assertFalse(commands.contains("read stop || :"))
    }

    @Test
    fun `google firewall follows the root app selection and cleanup`() {
        val apps = options.accessControlProps.copy(enable = true, acceptList = listOf("com.android.vending"))
        val selected = RootPolicy(options.copy(accessControlProps = apps), 10215) {
            if (it == "com.android.vending") 10095 else 10116
        }
        val commands = selected.script("/data/app/test/lib/arm64/libflroot.so", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
        assertTrue(commands.contains("for uid in 10095; do"))
        assertFalse(commands.contains("10116"))
        assertTrue(commands.contains("google_firewall_stop\n"))
        assertTrue(commands.contains("google_firewall_start\necho READY"))
        assertFalse(script().contains("google_firewall_start"))
    }
}
