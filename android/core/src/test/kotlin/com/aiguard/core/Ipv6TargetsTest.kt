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
    fun numericRouteTablesMapBackToInterfaces() {
        // 回归：Android 17（PLK110）上 `ip rule` 只显示表号，蜂窝上网网卡 rmnet_data1 被当成「查不到」跳过，公网 IPv6 经 WebRTC 泄漏
        val android17 = """
            0:	from all lookup local
            9000:	from all iif aiguard goto 9010
            9001:	not from all iif lo lookup 2022
            11000:	from all iif lo oif rmnet_data1 uidrange 0-0 lookup 1021
            15040:	from all fwmark 0x100ad/0x1ffff iif lo uidrange 10349-10349 lookup 1021
            16000:	from all fwmark 0x10063/0x1ffff iif lo lookup 97
            16000:	from all fwmark 0xd0001/0xdffff iif lo lookup 1023
            16000:	from all fwmark 0x1009e/0x1ffff iif lo lookup 1055
            16000:	from all fwmark 0x100ad/0x1ffff iif lo lookup 1021
            16000:	from all fwmark 0xd00b0/0xdffff iif lo lookup 1022
            16000:	from all fwmark 0xd00b1/0xdffff iif lo lookup 1050
            31000:	from all fwmark 0x0/0xffff iif lo lookup 1021
        """.trimIndent()
        val ifindex = mapOf("rmnet_data0" to 23, "rmnet_data1" to 21, "rmnet_data2" to 22, "rmnet_data5" to 50, "wlan2" to 55, "lo" to 1)
        val r = Ipv6Targets.parseRestricted(android17, Ipv6Targets.routeTables(ifindex))
        assertEquals(false, r["rmnet_data1"])
        assertEquals(true, r["rmnet_data0"])
        assertEquals(true, r["rmnet_data2"])
        assertEquals(true, r["rmnet_data5"])
        assertEquals(false, r["wlan2"])
        val all = listOf(Ipv6Targets.Iface("rmnet_data1", true), Ipv6Targets.Iface("rmnet_data2", false), Ipv6Targets.Iface("rmnet_data0", false))
        assertEquals(Decision.DISABLE, Ipv6Targets.decide(all[0], all, r))
        // 没有映射时仍是「查不到」，不会误关 IMS
        assertEquals(Decision.SKIP_UNKNOWN, Ipv6Targets.decide(all[0], all, Ipv6Targets.parseRestricted(android17)))
        assertTrue(Ipv6Targets.routeTables(mapOf("x" to 0)).isEmpty())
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
    fun downstreamRequiresForwardingToAnotherActivePhysicalInterface() {
        val tables = Ipv6Targets.routeTables(
            mapOf("wlan0" to 3, "wlan1" to 4, "usb0" to 5, "eth0" to 6, "rmnet_data0" to 7, "aiguard" to 8, "v4-rmnet_data0" to 9),
        )
        val rules = """
            9000: from all iif aiguard goto 9010
            9001: not from all iif lo lookup 2022
            17000: from all iif lo oif wlan0 lookup 1003
            21000: from all iif wlan1 lookup 1003
            21000: from all iif usb0 lookup v4-rmnet_data0
            21000: from all iif eth0 lookup wlan0
            21000: from all iif wlan0 lookup wlan0
            21000: from all iif wlan0 lookup 1008
            21000: from all iif wlan0 lookup 2022
            21000: from all iif rmnet_data0 lookup wlan0
            21000: from all iif wlan3 lookup 1003
        """.trimIndent()
        assertEquals(setOf("wlan1", "usb0", "eth0"), Ipv6Targets.tetherLinks(rules, tables).downstreams)
        assertEquals(setOf("wlan0", "rmnet_data0"), Ipv6Targets.tetherLinks(rules, tables).uplinks)
        assertTrue(Ipv6Targets.tetherLinks(ipRule, tables).downstreams.isEmpty())
    }

    @Test
    fun hotspotRulesPreserveTheActualDualStackUplinkForNativeTethering() {
        val mobile = "rmnet_data2"
        val restricted = mapOf(mobile to false)
        for (ap in listOf("ap0", "swlan0", "softap0", "br_softap0", "wlan_ap0", "wlan1")) {
            val tables = Ipv6Targets.routeTables(mapOf(ap to 4, mobile to 7, "wlan0" to 8))
            val links = Ipv6Targets.tetherLinks("21000: from all iif $ap lookup 1007", tables)
            assertEquals(ap, setOf(ap), links.downstreams)
            assertEquals(ap, setOf(mobile), links.uplinks)
            val upstream = Ipv6Targets.Iface(mobile, hasIPv4 = true, tetherUplink = mobile in links.uplinks)
            val all = listOf(upstream, Ipv6Targets.Iface(ap, hasIPv4 = true, isDownstream = true))
            assertEquals(ap, Decision.RESTORE, Ipv6Targets.decide(upstream, all, restricted))
            assertEquals(ap, Decision.DISABLE, Ipv6Targets.decide(upstream, all, restricted, protectHotspot = true))
            val wifi = Ipv6Targets.tetherLinks("21000: from all iif $ap lookup wlan0", tables)
            assertEquals(ap, setOf("wlan0"), wifi.uplinks)
        }
    }

    @Test
    fun dedicatedHotspotDoesNotImplyAnUplinkWithoutAValidForwardingRule() {
        val tables = Ipv6Targets.routeTables(mapOf("ap0" to 4, "wlan0" to 5, "unknown0" to 6, "aiguard" to 7))
        val rules = """
            21000: from all iif unknown0 lookup wlan0
            21000: from all iif swlan0 lookup wlan0
            21000: from all iif ap0 lookup unknown0
            21000: from all iif ap0 lookup 1007
            21000: from all iif ap0 lookup rmnet_data0
        """.trimIndent()
        val links = Ipv6Targets.tetherLinks(rules, tables)
        assertEquals(setOf("ap0"), links.downstreams)
        assertTrue(links.uplinks.isEmpty())
    }

    @Test
    fun downstreamAndHostIpv6ControlsAreIndependent() {
        val client = Ipv6Targets.Iface("wlan1", true, isDownstream = true)
        val upstream = Ipv6Targets.Iface("wlan0", true)
        val all = listOf(client, upstream, Ipv6Targets.Iface("ap0", true))
        for (protect in listOf(true, false)) {
            for (disable in listOf(true, false)) {
                for (iface in all) {
                    val decision = Ipv6Targets.decide(iface, all, emptyMap(), protectHotspot = protect, disableUpstream = disable)
                    assertEquals(iface.name, if (iface == upstream) disable else protect, decision == Decision.DISABLE)
                }
            }
        }
    }

    @Test
    fun nativeTetheringKeepsOnlyItsOwnUplinkWhileTheHostIsProtected() {
        val wifi = Ipv6Targets.Iface("wlan0", true, tetherUplink = true)
        val other = Ipv6Targets.Iface("eth0", true)
        val all = listOf(wifi, other)
        assertEquals(Decision.RESTORE, Ipv6Targets.decide(wifi, all, emptyMap()))
        assertEquals(Decision.DISABLE, Ipv6Targets.decide(other, all, emptyMap()))
        assertEquals(Decision.DISABLE, Ipv6Targets.decide(wifi, all, emptyMap(), protectHotspot = true))
    }

    @Test
    fun lanAndVirtualInterfaces() {
        for (n in listOf("wlan0", "eth0", "usb0", "rndis0")) {
            assertEquals(n, Decision.DISABLE, Ipv6Targets.decide(Ipv6Targets.Iface(n, false), emptyList(), emptyMap()))
        }
        for (n in listOf("swlan0", "ap0", "softap1", "br_softap0")) {
            assertEquals(n, Decision.RESTORE, Ipv6Targets.decide(Ipv6Targets.Iface(n, true), emptyList(), emptyMap()))
        }
        for (n in listOf("lo", "tun0", "aiguard", "dummy0", "rmnet_ipa0", "rmnet_mhi0")) {
            assertEquals(n, Decision.IGNORE, Ipv6Targets.decide(Ipv6Targets.Iface(n, true), emptyList(), mapOf(n to false)))
        }
    }
}
