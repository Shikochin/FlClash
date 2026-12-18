# FlClash for Android

[English](README.md) · [下载 APK](https://github.com/Shikochin/FlClash/releases/latest)

个人 [FlClash](https://github.com/concord-net/FlClash) 的 Android 分支，新增了 Root 透明代理和基于域名的广告过滤。

## 透明代理（TProxy）

已 Root 的设备可以使用 TProxy 转发流量，不占用 Android 系统 VPN。可通过 Sui 申请 Root 权限，也可在 KernelSU 或 Magisk 中直接授权。

按应用分流时，可使用 eBPF 加速 UID 匹配。若 eBPF 不可用，会自动回退到 `xt_owner`。

## 广告过滤

在 **工具 → 广告过滤** 中添加规则订阅，或从剪贴板导入规则。支持 AdGuard 域名规则（如 `||example.org^`）、例外规则（如 `@@||example.org^`）、纯域名列表和 Hosts 文件。

在同一页面可以开关过滤，查看有效规则数、跳过的条目数和本次运行的拦截次数。

[GPL-3.0](LICENSE)
