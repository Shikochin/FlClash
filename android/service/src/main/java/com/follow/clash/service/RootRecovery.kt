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
        selector() {
          ip "-$1" rule show pref "$pref" | awk -v p="$pref:" -v t="$table" '
            $1==p && $2=="from" && $3=="all" && $4=="fwmark" && $5=="0x40000000/0x40000000" && $6=="lookup" && $7==t && NF==7 {print "owned"; next}
            $1==p {print "conflict"}'
        }
        stale_cleanup() {
          read -r previous <"$state/owner" || return 1
          echo "$previous" | grep -Eq '^[0-9a-f]{32}$' || return 1
          for t in iptables ip6tables; do
            sync_filter "$t" remove "flclash_$${owner}_$previous" || return 1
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
            [ "$action" = check ] || continue
            [ $((SECONDS-last)) -ge 15 ] || continue
            last=$SECONDS
            check_policy || { sleep 1; check_policy || return 1; }
          done
        }
    """.trimIndent()
}
