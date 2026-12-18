package com.follow.clash.service

internal object GoogleFirewall {
    val packages = listOf("com.google.android.gms", "com.android.vending", "com.google.android.configupdater")

    fun script(uids: List<Int>): String = """
        restored_maps=''
        redmagic_rules=''
        google_firewall_start() {
          brand=§(getprop ro.product.brand)
          case "§brand:§(getprop ro.config.devicename):§(getprop ro.product.model)" in
            *REDMAGIC*|*RedMagic*|*"RED MAGIC"*|*红魔*)
              for tool in iptables ip6tables; do
                "§tool" -w 2 -t filter -S zte_fw_gms 2>/dev/null | grep -Eq ' -j (REJECT|DROP)' || continue
                for uid in ${uids.joinToString(" ")}; do
                  if "§tool" -w 2 -t filter -I zte_fw_gms 1 -m owner --uid-owner "§uid" -j RETURN; then
                    redmagic_rules="§redmagic_rules §tool:§uid"
                  fi
                done
              done
              return 0 ;;
          esac
          case "§brand" in
            OPPO|oppo) ;;
            OnePlus|oneplus) [ "§(getprop ro.vendor.oplus.regionmark)" = CN ] || return 0 ;;
            *) return 0 ;;
          esac
          [ -n "§(getprop ro.build.version.oplusrom)§(getprop ro.build.version.opporom)" ] || return 0
          command -v bpftool >/dev/null || return 0
          for net in wlan qcom mtk; do
            map=/sys/fs/bpf/map_oplus-netd_app_§{net}_socket_uid_limit_map
            [ -e "§map" ] || continue
            for uid in ${uids.joinToString(" ")}; do
              set -- §((uid & 255)) §((uid >> 8 & 255)) §((uid >> 16 & 255)) §((uid >> 24 & 255))
              bpftool map lookup pinned "§map" key "§@" 2>/dev/null | grep -q 'value: 01 00 00 00§' || continue
              if bpftool map delete pinned "§map" key "§@" >/dev/null; then
                restored_maps="§restored_maps §map:§uid"
              fi
            done
          done
          return 0
        }
        google_firewall_stop() {
          for entry in §restored_maps; do
            uid=§{entry#*:}
            map=§{entry%:*}
            set -- §((uid & 255)) §((uid >> 8 & 255)) §((uid >> 16 & 255)) §((uid >> 24 & 255))
            bpftool map update pinned "§map" key "§@" value 1 0 0 0 noexist >/dev/null 2>&1 ||
              bpftool map lookup pinned "§map" key "§@" >/dev/null 2>&1 || failed=1
          done
          for entry in §redmagic_rules; do
            undo "§{entry%:*}" -w 2 -t filter -D zte_fw_gms -m owner --uid-owner "§{entry#*:}" -j RETURN
          done
        }
    """.trimIndent().replace('§', '$')
}
