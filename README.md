# FlClash for Android

[简体中文](README_zh_CN.md) · [Download APK](https://github.com/Shikochin/FlClash/releases/latest)

Personal Android fork of [FlClash](https://github.com/concord-net/FlClash) adds transparent proxying for rooted devices and domain-based ad filtering.

## Transparent proxy (TProxy)

With root access, TProxy routes traffic without using Android’s VPN slot. Grant root access through Sui, KernelSU or Magisk.

For per-app routing, you can enable eBPF to speed up UID matching. If eBPF is unavailable, FlClash automatically falls back to `xt_owner`.

## Ad filtering

Open **Tools → Ad filtering** to add rule subscriptions or paste rules from the clipboard. Supported formats include AdGuard domain rules and exceptions, plain domain lists and Hosts files.

The same screen lets you toggle filtering and see valid rules, skipped entries and requests blocked during the current session.

[GPL-3.0](LICENSE)
