package com.aiguard.core

/**
 * 决定哪些网卡要关 IPv6（sysctl disable_ipv6）。防火墙已经拒绝 IPv6 出站，但网卡上的公网 IPv6 地址
 * 不发包也会被 WebRTC 当作 host 候选地址交给网页，所以要把地址从网卡上拿掉。
 *
 * 蜂窝网卡要多一层判断：纯 IPv6 网络靠 464XLAT 上 IPv4，关掉会整机断网；IMS（VoLTE）是运营商专用网络，
 * 关掉会打不了电话。rmnet 网卡是开机时建好、在不同 PDN 之间复用的，所以每次都要重新判断，不合格的要恢复
 */
object Ipv6Targets {
    data class Iface(val name: String, val hasIPv4: Boolean)

    enum class Decision {
        DISABLE,

        /** 不是要管的网卡（回环、TUN、clat 等） */
        IGNORE,

        /** 蜂窝网络没有自己的 IPv4（纯 IPv6 + 464XLAT） */
        SKIP_IPV6_ONLY,

        /** 受限网络（IMS 等运营商专用网络，普通 App 用不了） */
        SKIP_RESTRICTED,

        /** 查不到它属于哪个网络，为保证通话不动 */
        SKIP_UNKNOWN,
    }

    // ap/swlan/softap 是部分 ROM 的热点网卡名：热点设备的 IPv6 可能走 BPF 转发卸载、绕过 iptables，只能在网卡上关掉
    private val lanPrefixes = listOf("wlan", "eth", "usb", "rndis", "ap", "swlan", "softap")

    // 高通 rmnet、联发科 ccmni、展锐 seth_lte；rmnet_ipa/rmnet_mhi 是承载底层，本身没有地址
    private val cellularPrefixes = listOf("rmnet", "r_rmnet", "ccmni", "seth_lte")
    private val cellularCarriers = listOf("rmnet_ipa", "rmnet_mhi")

    fun isCellular(name: String): Boolean =
        cellularPrefixes.any { name.startsWith(it) } && cellularCarriers.none { name.startsWith(it) }

    /** restricted：网卡名 → 是否只属于受限网络；查不到的网卡不在表里 */
    fun decide(iface: Iface, all: List<Iface>, restricted: Map<String, Boolean>): Decision {
        val name = iface.name
        if (lanPrefixes.any { name.startsWith(it) }) return Decision.DISABLE
        if (!isCellular(name)) return Decision.IGNORE
        if (!iface.hasIPv4 || all.any { it.name == "v4-$name" }) return Decision.SKIP_IPV6_ONLY
        return when (restricted[name]) {
            null -> Decision.SKIP_UNKNOWN
            true -> Decision.SKIP_RESTRICTED
            false -> Decision.DISABLE
        }
    }

    private val explicitRule = Regex("""fwmark 0x([0-9a-fA-F]+)/0x([0-9a-fA-F]+) iif lo (?:uidrange \S+ )?lookup (\S+)""")

    /** netd 的路由表号 = 网卡 ifindex + 1000 */
    private const val ROUTE_TABLE_OFFSET = 1000

    /** 路由表号 → 网卡名。读不到 rt_tables 时 `ip rule` 只显示表号（如 `lookup 1021`），要靠它换回网卡名 */
    fun routeTables(ifindex: Map<String, Int>): Map<String, String> =
        ifindex.entries.filter { it.value > 0 }.associate { (it.value + ROUTE_TABLE_OFFSET).toString() to it.key }

    /**
     * 解析 `ip rule show`。netd 给每个网络装一条「显式选择网络」规则：fwmark 低 16 位是 netId、第 16 位是显式选择位、
     * 第 18–19 位是网络权限（0 普通，1 后台网络，3 系统专用即受限网络）。
     * 一个网卡只要有一条非受限的规则，就算普通 App 能用的网络。tables 见 [routeTables]
     */
    fun parseRestricted(ipRule: String, tables: Map<String, String> = emptyMap()): Map<String, Boolean> {
        val out = HashMap<String, Boolean>()
        for (m in explicitRule.findAll(ipRule)) {
            val mark = m.groupValues[1].toLongOrNull(16) ?: continue
            val mask = m.groupValues[2].toLongOrNull(16) ?: continue
            if (mask and 0x1ffffL != 0x1ffffL || mark and 0x10000L == 0L) continue
            val permission = (mark and mask) shr 18 and 3L
            val target = m.groupValues[3]
            val iface = tables[target] ?: target
            out[iface] = (out[iface] ?: true) && permission == 3L
        }
        return out
    }
}
