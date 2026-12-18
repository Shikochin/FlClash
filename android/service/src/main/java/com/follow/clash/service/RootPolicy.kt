package com.follow.clash.service

import com.follow.clash.common.AccessControlMode
import com.follow.clash.service.models.VpnOptions
import com.follow.clash.service.models.toCIDR
import com.follow.clash.service.models.tunMtu
import java.security.MessageDigest

internal class RootPolicy(
    private val options: VpnOptions,
    private val owner: Int,
    resolve: (String) -> Int?,
) {
    private val table = 49821
    private val priority = 11990
    companion object {
        fun matcher(marker: String?): String? {
            val fields = marker?.split(' ') ?: return null
            if (fields.size != 3 || (fields[0].toIntOrNull() ?: 0) <= 0) return null
            return fields[2].takeIf { it == "ebpf" || it == "xt_owner" }
        }

        private const val tailnet6 = "fd7a:115c:a1e0::/48"
        fun listeners(options: VpnOptions) = if (options.ipv6 || tailnet6 in options.routeAddress) {
            listOf("127.0.0.1", "::1")
        } else listOf("127.0.0.1")
    }
    private val listen6 = "::1" in listeners(options)

    val ranges: List<IntRange> = run {
        val apps = options.accessControlProps
        val allow = apps.enable && apps.mode == AccessControlMode.ACCEPT_SELECTED
        val names = when {
            !apps.enable -> emptyList()
            allow -> apps.acceptList
            else -> apps.rejectList
        }
        val base = owner / 100000 * 100000
        val users = (base + 10000)..(base + 99999)
        require(owner in users)
        val uids = names.mapNotNull(resolve).filter { it in users && it != owner }.toSortedSet()
        buildList {
            if (allow) {
                require(uids.isNotEmpty()) { "No installed applications selected for root proxy" }
                uids.forEach { add(it..it) }
            } else {
                var first = users.first
                for (skip in (uids + owner).sorted()) {
                    if (first < skip) add(first until skip)
                    first = skip + 1
                }
                if (first <= users.last) add(first..users.last)
                if (base == 0) add(1051..1051)
            }
        }
    }

    private val googleUids = GoogleFirewall.packages.mapNotNull(resolve)
        .filter { uid -> ranges.any { uid in it } }.distinct()

    private val accelerate = options.ebpfAcceleration != false

    val fingerprint: String by lazy {
        val effective = listOf(
            "v10", googleUids, accelerate, owner, ranges, options.ipv6, options.routeAddress.sorted(),
            options.tunMtu, options.congestionController,
        ).joinToString("|")
        MessageDigest.getInstance("SHA-256").digest(effective.toByteArray())
            .joinToString("") { "%02x".format(it) }
    }

    fun matches(marker: String): Boolean {
        val actual = matcher(marker) ?: return false
        return (accelerate || actual == "xt_owner") && marker.split(' ')[1] == fingerprint
    }

    fun script(
        helper: String,
        socket: String,
        controlPath: String? = null,
        pidPath: String? = null,
    ): String {
        require(helper.matches(Regex("/[A-Za-z0-9_./=+~-]+/libflroot[.]so")))
        require(socket.matches(Regex("[a-f0-9-]{36}")))
        if (controlPath != null) {
            require(pidPath != null && controlPath.matches(Regex("/[A-Za-z0-9_./-]+")))
            require(pidPath.matches(Regex("/[A-Za-z0-9_./-]+")))
        }
        val routes = options.routeAddress.filter { options.ipv6 || !it.contains(':') || it == tailnet6 }.map { value ->
            require(value.matches(Regex("[0-9a-fA-F:.]+/[0-9]{1,3}")))
            val cidr = value.toCIDR()
            val family = if (cidr.address.address.size == 4) 4 else 6
            family to "${cidr.address.hostAddress}/${cidr.prefixLength}"
        }.distinct()
        require(routes.isNotEmpty()) { "No root proxy routes" }
        val token = socket.replace("-", "")
        if (controlPath != null) require(token.matches(Regex("[0-9a-f]{32}")))
        val pin = "/sys/fs/bpf/flclash_$token"
        val comment = if (controlPath == null) "" else "-m comment --comment flclash_${owner}_$token "
        val protocolTag = if (controlPath == null) "" else " proto 242"
        val uids = ranges.joinToString(",") { "${it.first}-${it.last}" }
        val match = "-m bpf --object-pinned $pin"
        val mark = "0x40000000/0x40000000"
        val changes = mutableListOf<Pair<String, String>>()
        fun rule(tool: String, target: String) {
            val tagged = target.replace("-j ", "${comment}-j ")
            changes += "$tool -I $tagged" to "$tool -D $tagged"
        }
        fun uidRule(tool: String, table: String, before: String, after: String) {
            val args = "'$before' '$comment$after'"
            changes += "uid_rule $tool $table -I $args" to "uid_rule $tool $table -D $args"
        }
        changes += "pin_filter" to "unpin_filter"
        for ((family, route) in routes) {
            val entry = "local $route dev lo table $table$protocolTag"
            changes += "ip -$family route add $entry" to "ip -$family route del $entry"
        }
        val protocols = listOf("tcp", "udp")
        for (family in routes.map { it.first }.distinct()) {
            val selector = "pref $priority fwmark $mark lookup $table"
            changes += "ip -$family rule add $selector" to "ip -$family rule del $selector"
            val v4 = family == 4
            val tool = if (v4) "iptables" else "ip6tables"
            val host = if (v4) "127.0.0.1" else "::1"
            val mangle = "$tool -w 2 -t mangle"
            // With tcp_fwmark_accept=1 the accepted socket inherits the incoming
            // mark. A SYN-ACK must reach the app, not re-enter TPROXY on lo.
            rule(mangle, "OUTPUT -o lo -p tcp -m owner --uid-owner $owner " +
                "-m mark --mark $mark -j MARK --set-xmark 0x0/0x40000000")
            for (protocol in protocols) {
                rule(mangle, "PREROUTING -i lo -p $protocol -m mark --mark $mark " +
                    "-j TPROXY --on-ip $host --on-port 15770 --tproxy-mark $mark")
                if (v4) {
                    uidRule(tool, "nat", "OUTPUT ! -o lo -p $protocol --dport 53", "-j REDIRECT --to-ports 15771")
                }
            }
            for (protocol in protocols) {
                val dns = if (v4) " ! --dport 53" else ""
                uidRule(tool, "mangle", "OUTPUT ! -o lo -p $protocol$dns", "-j MARK --set-xmark $mark")
            }
        }
        if (!options.ipv6) {
            // Reject before Happy Eyeballs waits for a path that the user disabled.
            val except = if (listen6) "! -d $tailnet6 " else ""
            uidRule("ip6tables", "filter", "OUTPUT ! -o lo $except", "-j REJECT --reject-with icmp6-port-unreachable")
        }
        return buildString {
            appendLine("set -e")
            appendLine("export PATH=/system/bin:/system/xbin")
            if (controlPath != null) appendLine("exec 3<> '$controlPath'")
            if (controlPath != null) appendLine(RootRecovery.prepare(owner, token, table, priority))
            for (family in 4..6 step 2) {
                appendLine("existing=\$(ip -$family rule show)")
                appendLine("if echo \"\$existing\" | grep -Eq '^$priority:|lookup $table( |$)'; then exit 2; fi")
                appendLine("existing=\$(ip -$family route show table all)")
                appendLine("if echo \"\$existing\" | grep -Eq ' table $table( |$)'; then exit 2; fi")
            }
            // Android mksh closes extra descriptors on exec. Pass the control
            // FIFO as stdin to the broker, keeping the shell's own stdin for setup.
            val control = if (controlPath != null) " <&3" else ""
            appendLine("'$helper' $socket $owner$control")
            appendLine("echo BROKER")
            appendLine("read start || exit 1")
            appendLine("matcher=xt_owner")
            if (accelerate) {
                appendLine("sepolicy_bin() {")
                appendLine("  case \"\$1\" in")
                appendLine("    ksud)")
                appendLine("      for se_path in /data/adb/ksu/bin/ksud /data/adb/ksud /system/bin/ksud /system/xbin/ksud; do")
                appendLine("        if [ -x \"\$se_path\" ]; then echo \"\$se_path\"; return 0; fi")
                appendLine("      done")
                appendLine("      ;;")
                appendLine("    magiskpolicy)")
                appendLine("      for se_path in /data/adb/magisk/magiskpolicy /data/adb/magiskpolicy /sbin/magiskpolicy /system/bin/magiskpolicy /system/xbin/magiskpolicy; do")
                appendLine("        if [ -x \"\$se_path\" ]; then echo \"\$se_path\"; return 0; fi")
                appendLine("      done")
                appendLine("      ;;")
                appendLine("    supolicy)")
                appendLine("      for se_path in /system/bin/supolicy /system/xbin/supolicy /su/bin/supolicy /su/xbin/supolicy; do")
                appendLine("        if [ -x \"\$se_path\" ]; then echo \"\$se_path\"; return 0; fi")
                appendLine("      done")
                appendLine("      ;;")
                appendLine("  esac")
                appendLine("  command -v \"\$1\" 2>/dev/null")
                appendLine("}")
                appendLine("grant_netd_bpf() {")
                appendLine("  se_type=\$('$helper' --selinux-type 2>/dev/null) || se_type=")
                appendLine("  if [ -z \"\$se_type\" ]; then")
                appendLine("    echo 'eBPF sepolicy: cannot determine root domain; using xt_owner'")
                appendLine("    return 1")
                appendLine("  fi")
                appendLine("  se_rule=\"allow netd \$se_type bpf prog_run\"")
                appendLine("  for se_channel in ksud magiskpolicy supolicy; do")
                appendLine("    se_tool=\$(sepolicy_bin \"\$se_channel\") || continue")
                appendLine("    if [ -z \"\$se_tool\" ]; then continue; fi")
                appendLine("    if [ \"\$se_channel\" = ksud ]; then")
                appendLine("      if se_output=\$(\"\$se_tool\" sepolicy patch \"\$se_rule\" 2>&1); then se_code=0; else se_code=\$?; fi")
                appendLine("    else")
                appendLine("      if se_output=\$(\"\$se_tool\" --live \"\$se_rule\" 2>&1); then se_code=0; else se_code=\$?; fi")
                appendLine("    fi")
                appendLine("    if [ \"\$se_code\" -eq 0 ]; then")
                appendLine("      echo \"eBPF sepolicy: \$se_channel applied '\$se_rule'\"")
                appendLine("      return 0")
                appendLine("    fi")
                appendLine("    echo \"eBPF sepolicy: \$se_channel failed (\$se_code)\"")
                appendLine("    if [ -n \"\$se_output\" ]; then")
                appendLine("      echo \"\$se_output\" | while IFS= read -r se_line; do echo \"eBPF sepolicy: \$se_line\"; done")
                appendLine("    fi")
                appendLine("  done")
                appendLine("  echo 'eBPF sepolicy: no available tool applied the rule'")
                appendLine("  return 1")
                appendLine("}")
                appendLine("pin_filter() {")
                appendLine("  if ! '$helper' --netd-bpf >/dev/null 2>&1; then")
                appendLine("    grant_netd_bpf || :")
                appendLine("    if ! '$helper' --netd-bpf >/dev/null 2>&1; then")
                appendLine("      echo 'eBPF sepolicy: netd prog_run still denied; using xt_owner'")
                appendLine("    fi")
                appendLine("  fi")
                appendLine("  if '$helper' --netd-bpf >/dev/null 2>&1 &&")
                appendLine("     iptables -m bpf -h 2>/dev/null | grep -q -- --object-pinned &&")
                appendLine("     ip6tables -m bpf -h 2>/dev/null | grep -q -- --object-pinned &&")
                appendLine("     '$helper' --pin $pin $uids; then")
                appendLine("    matcher=ebpf")
                appendLine("  else")
                appendLine("    echo 'Using UID ranges because eBPF is unavailable'")
                appendLine("  fi")
                appendLine("}")
            } else {
                appendLine("pin_filter() { :; }")
            }
            appendLine("unpin_filter() { [ \$matcher = xt_owner ] || rm -f $pin; }")
            appendLine("uid_rule() {")
            appendLine("  if [ \$matcher = ebpf ]; then")
            appendLine("    \"\$1\" -w 2 -t \"\$2\" \"\$3\" \$4 $match \$5")
            appendLine("  else")
            appendLine("    {")
            appendLine("      echo \"*\$2\"")
            appendLine("      for range in ${uids.replace(',', ' ')}; do")
            appendLine("        echo \"\$3 \$4 -m owner --uid-owner \$range \$5\"")
            appendLine("      done")
            appendLine("      echo COMMIT")
            appendLine("    } | \"\$1-restore\" -w 2 -n")
            appendLine("  fi")
            appendLine("}")
            if (googleUids.isNotEmpty()) appendLine(GoogleFirewall.script(googleUids))
            if (controlPath != null) appendLine(RootRecovery.globalDns(owner))
            appendLine("count=0")
            appendLine("undo() { \"\$@\" || \"\$@\" || failed=1; }")
            appendLine("cleanup() {")
            appendLine("failed=0")
            if (pidPath != null) {
                appendLine("exec >/dev/null 2>&1")
            }
            if (controlPath != null) appendLine("dns_remove || failed=1")
            if (googleUids.isNotEmpty()) appendLine("google_firewall_stop")
            for (i in changes.indices.reversed()) {
                appendLine("if [ \"\$count\" -gt $i ]; then undo ${changes[i].second}; fi")
            }
            appendLine("if [ \$failed != 0 ]; then")
            if (pidPath != null) appendLine("log -p e -t FlClashRoot 'Routing cleanup failed after retry' || :")
            appendLine("exit 3")
            appendLine("fi")
            if (controlPath != null) appendLine("rm -f \"\$state/owner\"")
            if (pidPath != null) appendLine("rm -f '$pidPath'")
            appendLine("}")
            appendLine("trap cleanup EXIT")
            appendLine("trap 'exit 1' HUP INT TERM")
            if (controlPath != null) appendLine(RootRecovery.begin(routes, token))
            changes.forEachIndexed { i, (apply, _) ->
                appendLine(apply)
                appendLine("count=${i + 1}")
            }
            if (googleUids.isNotEmpty()) appendLine("google_firewall_start")
            if (controlPath != null) {
                appendLine(RootRecovery.monitor(owner, pin, routes.map { it.first }.distinct(), listen6))
                appendLine("echo READY \$\$ $fingerprint \$matcher")
                appendLine("watch_policy")
            } else {
                appendLine("echo READY \$matcher")
                appendLine("read stop || :")
            }
        }.also { require(it.length < 120000) { "Root proxy policy too large" } }
    }
}
