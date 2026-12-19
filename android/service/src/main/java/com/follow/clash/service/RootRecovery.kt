package com.follow.clash.service

internal object RootRecovery {
    fun prepare(owner: Int, token: String, table: Int, priority: Int) = $$"""
        umask 077
        state=/dev/flclash-tproxy-$$owner
        tag=flclash_$${owner}_$$token
        table=$$table
        pref=$$priority
        mkdir -m 700 "$state" 2>/dev/null || [ -d "$state" ] || exit 2
        [ ! -L "$state" ] && [ "$(stat -c %u:%a "$state")" = 0:700 ] || exit 2
        exec 9>"$state/lock"
        flock -n 0 <&9 || exit 2
        tagged() {
          "$1-save" >"$state/save" || return 1
          awk -v tag="$2" '
            /^\*/ {t=substr($1,2)}
            /^-A / && (index($0,"--comment \"" tag "\" ") || index($0,"--comment " tag " ")) {print t, $0}
          ' "$state/save"
        }
        sync_filter() {
          tool=$1
          mode=$2
          tagged "$tool" "$3" >"$state/current" || return 1
          if [ "$mode" = remove ]; then
            target="$state/current"
          else
            target="$state/$tool"
            cmp -s "$target" "$state/current" && return 0
          fi
          cp "$target" "$state/wanted" || return 1
          awk -v mode="$mode" '
            FILENAME == ARGV[1] {seen[$0]=1; next}
            mode=="remove" || !($0 in seen) {
              if (table!=$1) {if (table) print "COMMIT"; table=$1; print "*" table}
              sub(/^[^ ]+ -A /, mode=="remove" ? "-D " : "-I "); print
            }
            END {if (table) print "COMMIT"}
          ' "$state/current" "$state/wanted" >"$state/patch" || return 1
          if [ -s "$state/patch" ]; then
            "$tool-restore" -w 2 -n <"$state/patch" || return 1
            log -t FlClashRoot "$tool: $mode owned rules"
          fi
        }
        remove_orphan_bpf() (
          # Rule numbers are stable only while we hold the system xtables lock.
          exec 8</system/etc/xtables.lock || exit 1
          flock -n 0 <&8 || exit 1
          "$1" -t mangle -S OUTPUT >/dev/null 2>&1 && exit 1
          [ "$?" = 4 ] || exit 1
          export XTABLES_LOCKFILE="$state/xtables"
          "$1-save" >"$state/save" || exit 1
          awk -v tag="$2" -v pin="/sys/fs/bpf/flclash_$previous" '
            /^\*/ {table=substr($1,2); n=0}
            $1=="-A" && $2=="OUTPUT" {
              n++
              if (table!="mangle" && table!="nat" && table!="filter") next
              if (!index($0,"-m bpf --object-pinned " pin " ")) next
              if (index($0,"--comment " tag " ") || index($0,"--comment \"" tag "\" ")) rule[++count]=n
            }
            /^COMMIT/ && count {
              print "*" table
              while (count) print "-D OUTPUT " rule[count--]
              print "COMMIT"
            }
          ' "$state/save" >"$state/orphan" || exit 1
          [ -s "$state/orphan" ] || exit 1
          "$1-restore" -n <"$state/orphan"
        )
        selector() {
          ip "-$1" rule show pref "$pref" | awk -v p="$pref:" -v t="$table" '
            $1==p && $2=="from" && $3=="all" && $4=="fwmark" && $5=="0x40000000/0x40000000" && $6=="lookup" && $7==t && NF==7 {print "owned"; next}
            $1==p {print "conflict"}'
        }
        dns_routes_remove() {
          [ -e "$state/dns-owned" ] || return 0
          for f in 4 6; do
            if ip -$f rule show pref 10999 | grep -q 'fwmark 0x20000000/0x20000000 lookup 49822'; then
              ip -$f rule del pref 10999 fwmark 0x20000000/0x20000000 lookup 49822 || return 1
            fi
            if ip -$f route show table 49822 proto 242 | grep -q '^local default dev lo '; then
              ip -$f route del local default dev lo table 49822 proto 242 || return 1
            fi
          done
          ip -6 route show table 49822 proto 242 | awk '$1=="local" && $2=="fe80::/10" && $3=="dev" {for (i=5;i<NF;i++) if ($i=="metric") print $4,$(i+1)}' |
          while read -r dev metric; do
            ip -6 route del local fe80::/10 dev "$dev" metric "$metric" table 49822 proto 242 || exit 1
          done || return 1
          rm -f "$state/dns-owned"
        }
        stale_cleanup() {
          dns_routes_remove || return 1
          read -r previous <"$state/owner" || return 1
          echo "$previous" | grep -Eq '^[0-9a-f]{32}$' || return 1
          for t in iptables ip6tables; do
            old_tag="flclash_$${owner}_$previous"
            if ! sync_filter "$t" remove "$old_tag"; then
              remove_orphan_bpf "$t" "$old_tag" || return 1
              sync_filter "$t" remove "$old_tag" || return 1
            fi
          done
          for family in 4 6; do
            if grep -q "^$family " "$state/routes" && [ "$(selector "$family")" = owned ]; then
              ip "-$family" rule del pref "$pref" fwmark 0x40000000/0x40000000 lookup "$table" || return 1
            fi
          done
          while read -r family prefix; do
            case "$family" in 4|6) ;; *) return 1;; esac
            if ip "-$family" route show table "$table" proto 242 exact "$prefix" | grep -q '^local .* dev lo '; then
              ip "-$family" route del local "$prefix" dev lo table "$table" proto 242 || return 1
            fi
          done <"$state/routes"
          rm -f "/sys/fs/bpf/flclash_$previous" "$state/owner"
          log -t FlClashRoot 'Recovered previous routing'
        }
        if [ -s "$state/owner" ]; then stale_cleanup || exit 2; fi
    """.trimIndent()

    fun begin(routes: List<Pair<Int, String>>, token: String) = buildString {
        appendLine("cat >\"\$state/routes\" <<'FLCLASH_ROUTES'")
        routes.forEach { (family, route) -> appendLine("$family $route") }
        appendLine("FLCLASH_ROUTES")
        appendLine("echo '$token' >\"\$state/owner\"")
    }

    fun globalDns(owner: Int) = $$"""
        dns_state=off
        dns_rule() {
          if [ "$4" = out ]; then
            "$1" -w 2 -t mangle "$2" OUTPUT ! -o lo -p "$3" --dport 53 -m owner ! --uid-owner $$owner -m comment --comment "$tag" -j MARK --set-xmark 0x20000000/0x20000000
          elif [ "$4" = reply ]; then
            "$1" -w 2 -t mangle "$2" OUTPUT -o lo -p tcp --sport 53 -m owner --uid-owner $$owner -m mark --mark 0x20000000/0x20000000 -m comment --comment "$tag" -j MARK --set-xmark 0/0x20000000
          else
            host=127.0.0.1
            [ "$1" != ip6tables ] || host=::1
            "$1" -w 2 -t mangle "$2" PREROUTING -i lo -p "$3" --dport 53 -m mark --mark 0x20000000/0x60000000 -m comment --comment "$tag" -j TPROXY --on-ip "$host" --on-port 15772 --tproxy-mark 0x20000000/0x20000000
          fi
        }
        dns_links() {
          ip -6 -o addr show scope link | awk '$3=="inet6" && $2 !~ /^(dummy|ifb|lo$)/ {sub(/:$/,"",$1);sub(/@.*/,"",$2);print $1,$2}' |
          while read -r idx dev; do
            ip -6 route replace local fe80::/10 dev "$dev" metric "$((2000+idx))" table 49822 proto 242 2>/dev/null || :
          done
        }
        dns_rules() {
          for family in iptables ip6tables; do
            for pair in tcp:reply tcp:in udp:in tcp:out udp:out; do
              proto=${pair%:*}
              side=${pair#*:}
              if [ "$1" = on ]; then
                dns_rule "$family" -I "$proto" "$side" || return 1
              elif dns_rule "$family" -C "$proto" "$side" 2>/dev/null; then
                dns_rule "$family" -D "$proto" "$side" || return 1
              fi
            done
          done
        }
        dns_remove() {
          [ "$dns_state" = off ] && return 0
          dns_rules off || return 1
          dns_routes_remove || return 1
          dns_state=off
        }
        dns_change() {
          [ "$1" != "$dns_state" ] || return 0
          if [ "$1" = on ]; then
            for f in 4 6; do
              [ -z "$(ip -$f rule show pref 10999)" ] && [ -z "$(ip -$f route show table 49822 2>/dev/null)" ] || return 1
            done
            dns_state=on
            : > "$state/dns-owned"
            for f in 4 6; do
              ip -$f route add local default dev lo table 49822 proto 242 || return 1
              ip -$f rule add pref 10999 fwmark 0x20000000/0x20000000 lookup 49822 || return 1
            done
            dns_links
            dns_rules on || return 1
          else
            dns_remove || return 1
          fi
          for t in iptables ip6tables; do tagged "$t" "$tag" >"$state/$t" || return 1; done
        }
    """.trimIndent()

    fun monitor(owner: Int, pin: String, families: List<Int>, listen6: Boolean) = $$"""
        families='$${families.joinToString(" ")}'
        snapshot() {
          ip "-$1" route show table "$table" proto 242 | sort
        }
        for f in $families; do snapshot "$f" >"$state/v$f"; done
        for t in iptables ip6tables; do tagged "$t" "$tag" >"$state/$t"; done
        listening() {
          awk -v uid=$$owner -v six=$${if (listen6) 1 else 0} '
            $8==uid && ($4=="0A" || $4=="07") {
              if ($2=="0100007F:3D9A" || $2=="0100007F:3D9B" ||
                  (six && $2=="00000000000000000000000001000000:3D9A")) live[$2,$4]=1
            }
            END {for (i in live) n++; exit n!=(six?6:4)}
          ' /proc/net/tcp /proc/net/udp /proc/net/tcp6 /proc/net/udp6
        }
        check_policy() {
          if [ "$dns_state" = on ]; then dns_links; fi
          if ! listening; then
            sleep 1
            listening || { log -p e -t FlClashRoot 'Missing proxy listeners'; return 1; }
          fi
          if [ "$matcher" = ebpf ] && [ ! -e "$$pin" ]; then
            log -p e -t FlClashRoot 'Missing eBPF pin'
            return 1
          fi
          for f in $families; do
            snapshot "$f" >"$state/actual"
            if ! cmp -s "$state/v$f" "$state/actual"; then
              while read -r family prefix; do
                [ "$family" = "$f" ] || continue
                ip "-$f" route show table "$table" proto 242 exact "$prefix" | grep -q '^local .* dev lo ' && continue
                ip "-$f" route add local "$prefix" dev lo table "$table" proto 242 || return 1
              done <"$state/routes"
              log -t FlClashRoot "Repaired IPv$f routes"
            fi
            case "$(selector "$f")" in
              owned) ;;
              '') ip "-$f" rule add pref "$pref" fwmark 0x40000000/0x40000000 lookup "$table" || return 1
                  log -t FlClashRoot "Repaired IPv$f selector" ;;
              *) return 1 ;;
            esac
          done
          for t in iptables ip6tables; do sync_filter "$t" repair "$tag" || return 1; done
        }
        watch_policy() {
          last=-30
          while :; do
            action=check
            before=$SECONDS
            if ! IFS= read -r -t 300 action <&3; then
              [ $((SECONDS-before)) -ge 299 ] || return 1
              action=check
            fi
            [ "$action" = stop ] && return 0
            case "$action" in
              dns-on|dns-off) dns_change "${action#dns-}" || return 1; continue ;;
            esac
            [ "$action" = check ] || continue
            [ $((SECONDS-last)) -ge 15 ] || continue
            last=$SECONDS
            check_policy || { sleep 1; check_policy || return 1; }
          done
        }
    """.trimIndent()
}
