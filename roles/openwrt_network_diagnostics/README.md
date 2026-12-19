# OpenWrt network diagnostics

`files/collect-openwrt-network-diagnostics` is a read-only collector for
WireGuard, policy routing, nftables, PBR, sing-box, Xray, and XP2P incidents.
It accepts an external endpoint IP, an optional tunnel address, and an optional
WireGuard interface name.

The collector does not dump proxy configuration files or process command
lines. Known secret-bearing UCI fields are redacted. Operators must still
review the resulting file before sharing it.
