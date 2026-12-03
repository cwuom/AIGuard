package com.aiguard.core

import com.aiguard.core.Ipv6Targets.Decision
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class Ipv6TargetsTest {
    // 真机 `ip -4 rule show` 的典型片段：wlan0 普通网络、rmnet_data2 后台蜂窝、rmnet_data1 IMS（受限）、tun0 VPN
    private val ipRule = """
        0:	from all lookup local
        10000:	from all fwmark 0xc0000/0xd0000 lookup legacy_system
        12000:	from all fwmark 0x0/0x20000 iif lo uidrange 0-99999 lookup tun0
        13000:	from all fwmark 0x10064/0x1ffff iif lo lookup wlan0
        13000:	from all fwmark 0x50066/0x5ffff iif lo lookup rmnet_data2
        13000:	from all fwmark 0xd0065/0xdffff iif lo lookup rmnet_data1
        16000:	from all fwmark 0x10064/0x1ffff iif lo lookup wlan0
        31000:	from all fwmark 0x0/0xffff iif lo lookup wlan0
    """.trimIndent()

    @Test
    fun parsesNetworkPermissionsFromIpRules() {
        val r = Ipv6Targets.parseRestricted(ipRule)
        assertEquals(false, r["wlan0"])
        assertEquals("后台蜂窝（权限 1）普通 App 也能用，要关", false, r["rmnet_data2"])
        assertEquals("IMS 是系统专用网络", true, r["rmnet_data1"])
        assertFalse("VPN 的 uid 规则不是显式选择规则", r.containsKey("tun0"))
        assertTrue(Ipv6Targets.parseRestricted("garbage\n").isEmpty())
    }

    @Test
    fun dualStackCellularIsDisabled() {
        // 回归：蜂窝网卡曾经整体跳过，公网 IPv6 地址留在 rmnet 上，网页经 WebRTC 能读到
        val all = listOf(Ipv6Targets.Iface("rmnet_data2", true), Ipv6Targets.Iface("wlan0", true))
        val restricted = Ipv6Targets.parseRestricted(ipRule)
        assertEquals(Decision.DISABLE, Ipv6Targets.decide(all[0], all, restricted))
        assertEquals(Decision.DISABLE, Ipv6Targets.decide(Ipv6Targets.Iface("ccmni1", true), all, mapOf("ccmni1" to false)))
    }

    @Test
    fun ipv6OnlyCellularKeepsIPv6For464Xlat() {
        val rmnet = Ipv6Targets.Iface("rmnet_data0", false)
        val all = listOf(rmnet, Ipv6Targets.Iface("v4-rmnet_data0", true))
        assertEquals(Decision.SKIP_IPV6_ONLY, Ipv6Targets.decide(rmnet, all, mapOf("rmnet_data0" to false)))
        // 有 clat 网卡时，即使 rmnet 自己有地址也按纯 IPv6 处理
        val withV4 = Ipv6Targets.Iface("rmnet_data0", true)
        assertEquals(Decision.SKIP_IPV6_ONLY, Ipv6Targets.decide(withV4, all + withV4, mapOf("rmnet_data0" to false)))
        assertEquals(Decision.IGNORE, Ipv6Targets.decide(all[1], all, emptyMap()))
    }

    @Test
    fun imsAndUnknownCellularAreLeftAlone() {
        val ims = Ipv6Targets.Iface("rmnet_data1", true)
        assertEquals(Decision.SKIP_RESTRICTED, Ipv6Targets.decide(ims, listOf(ims), Ipv6Targets.parseRestricted(ipRule)))
        assertEquals("查不到所属网络时不动，保住通话", Decision.SKIP_UNKNOWN, Ipv6Targets.decide(ims, listOf(ims), emptyMap()))
    }

    @Test
    fun lanAndVirtualInterfaces() {
        for (n in listOf("wlan0", "eth0", "swlan0", "ap0", "rndis0")) {
            assertEquals(n, Decision.DISABLE, Ipv6Targets.decide(Ipv6Targets.Iface(n, false), emptyList(), emptyMap()))
        }
        for (n in listOf("lo", "tun0", "aiguard", "dummy0", "rmnet_ipa0", "rmnet_mhi0")) {
            assertEquals(n, Decision.IGNORE, Ipv6Targets.decide(Ipv6Targets.Iface(n, true), emptyList(), mapOf(n to false)))
        }
    }
}
