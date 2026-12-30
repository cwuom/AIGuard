package com.aiguard.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HotspotTest {
    private val rt = CoreRuntime("control-secret", "probe-secret", true)
    private val policies = listOf(
        FirewallPolicy.LeakGuard("aiguard"), FirewallPolicy.Basic("aiguard"),
        FirewallPolicy.Lockdown, FirewallPolicy.Whitelist("aiguard", false, emptyList()),
    )

    @Test
    fun existingSettingsLeaveTetheringToAndroidEvenDuringLockdown() {
        val settings = AIGuardJson.decodeFromString(GuardSettings.serializer(), """{"schema":1}""")
        val yaml = MihomoConfigBuilder.build(settings, rt)
        assertTrue(yaml.contains("  include-interface: [\"lo\"]"))
        assertTrue(yaml.contains("  exclude-uid: [1052]"))
        assertFalse(yaml.contains("type: mixed"))
        for (policy in policies) {
            for (rules in listOf(FirewallBuilder.forward4(policy), FirewallBuilder.forward6(policy))) {
                val actions = requireNotNull(rules).lines().filter { it.startsWith("-A ") }
                assertEquals(listOf("RETURN"), actions.map { it.substringAfter("-j ") })
            }
        }
    }

    @Test
    fun onlyTetherDnsCanUseTheUpstreamInsteadOfFakeIpByDefault() {
        val ctx = FirewallContext(10234)
        val nat = requireNotNull(FirewallBuilder.nat4(FirewallPolicy.Lockdown, ctx))
        assertTrue(nat.indexOf("--uid-owner 1052 -j RETURN") in 0 until nat.indexOf("REDIRECT"))
        val out = requireNotNull(FirewallBuilder.filter4(FirewallPolicy.Lockdown, ctx))
        for (proto in listOf("tcp", "udp")) {
            assertTrue(out.indexOf("-p $proto --dport 53 -m owner --uid-owner 1052 -j RETURN") in 0 until out.indexOf("--dports 53,853"))
        }
    }

    @Test
    fun systemTetheringCanResolveOnAnIpv6Uplink() {
        val v6 = requireNotNull(FirewallBuilder.filter6(FirewallPolicy.Lockdown))
        assertTrue(v6.contains("--dport 53 -m owner --uid-owner 1052 -j RETURN"))
        assertFalse(v6.contains("-A AIGUARD_OUT6 -m owner --uid-owner 1052 -j RETURN"))
        for (policy in listOf(HotspotPolicy(proxy = true), HotspotPolicy(guard = true))) {
            assertFalse(requireNotNull(FirewallBuilder.filter6(FirewallPolicy.Lockdown, policy)).contains("1052"))
        }
    }

    @Test
    fun guardWorksWithoutProxyOrHostLeakGuard() {
        for (policy in policies) {
            val guard = HotspotPolicy(guard = true)
            val v4 = requireNotNull(FirewallBuilder.forward4(policy, guard))
            assertTrue(v4.contains("-d 192.168.0.0/16 -j RETURN"))
            assertFalse(v4.contains("ACCEPT"))
            assertTrue(v4.contains("-A AIGUARD_FWD -j REJECT"))
            val v6 = requireNotNull(FirewallBuilder.forward6(policy, guard))
            assertTrue(v6.contains("-d fe80::/10 -j RETURN"))
            assertTrue(v6.contains("-A AIGUARD_FWD6 -j REJECT"))
            val ctx = FirewallContext(10234, hotspot = guard)
            assertFalse(requireNotNull(FirewallBuilder.nat4(policy, ctx)).contains("--uid-owner 1052"))
        }
    }

    @Test
    fun unguardedProxySharesTunWithoutBlockingFallback() {
        val sharing = HotspotPolicy(proxy = true)
        val policy = FirewallPolicy.LeakGuard("aiguard")
        val v4 = requireNotNull(FirewallBuilder.forward4(policy, sharing))
        assertTrue(v4.contains("-o aiguard -j ACCEPT"))
        assertFalse(v4.contains("REJECT"))
        assertFalse(requireNotNull(FirewallBuilder.forward6(policy, sharing)).contains("REJECT"))
        val yaml = MihomoConfigBuilder.build(GuardSettings(hotspotProxy = true), rt)
        assertFalse(yaml.contains("include-interface"))
        assertFalse(yaml.contains("exclude-uid"))
        assertFalse(yaml.contains("type: mixed"))
    }

    @Test
    fun guardedClientsCannotReachDirectRulesEvenInCaptiveOrDirectMode() {
        val s = GuardSettings(hotspotProxy = true, hotspotGuard = true, customDirectDomains = listOf("example.org"))
        for (mode in ProxyMode.entries) {
            val rules = MihomoConfigBuilder.rules(s, mode)
            val client = rules.first { "IN-TYPE,TUN" in it }
            assertTrue(client.contains("NOT,((SRC-IP-CIDR,172.19.0.1/32))"))
            assertTrue(client.endsWith(if (mode == ProxyMode.DIRECT) ",REJECT" else ",AIGUARD-GATE-MAIN"))
            assertTrue(rules.indexOf(client) < rules.indexOfFirst { "example.org" in it })
            assertTrue(rules.indexOf(client) < rules.indexOf("DOMAIN-SUFFIX,lan,DIRECT"))
            assertTrue(rules.indexOf(client) < rules.indexOf("DOMAIN-SUFFIX,local,DIRECT"))
        }
        val captive = MihomoConfigBuilder.build(s, rt, captive = true)
        assertTrue(captive.lines().single { "IN-TYPE,TUN" in it }.contains(",REJECT"))
    }

    @Test
    fun sharingHasSeparateCredentialsNoUdpAndNoDirectTarget() {
        val s = GuardSettings(shareLanProxy = true, lanProxyPassword = "0123456789abcdef01234567")
        assertFalse(MihomoConfigBuilder.build(s.copy(lanProxyPassword = ""), rt).contains("type: mixed"))
        for (sub in listOf(true, false)) {
            val yaml = MihomoConfigBuilder.build(s, rt.copy(hasSubscription = sub))
            assertTrue(yaml.contains("include-interface"))
            val listener = yaml.substringAfter("name: \"aiguard-lan\"").substringBefore("rules:")
            assertTrue(listener.contains("type: mixed") && listener.contains("udp: false"))
            assertTrue(listener.contains("port: 7890") && listener.contains("username: \"lan\""))
            assertTrue(listener.contains("password: \"0123456789abcdef01234567\""))
            assertFalse(listener.contains("probe-secret"))
            assertTrue(listener.contains(if (sub) "proxy: \"AIGUARD-GATE-MAIN\"" else "proxy: \"REJECT\""))
            assertTrue(yaml.contains("external-controller: \"127.0.0.1:19097\""))
        }
    }

    @Test
    fun lanIngressRequiresAPrivateAddressOnAnAllowedInterface() {
        val input = FirewallBuilder.lanInput(true, listOf("wlan0", "ap0", "rmnet_data0", "bad -j ACCEPT"))
        assertTrue(input.contains("-i wlan0 -s 192.168.0.0/16 -j RETURN"))
        assertTrue(input.contains("-i ap0 -s 10.0.0.0/8 -j RETURN"))
        assertFalse(input.contains("rmnet") || input.contains("bad"))
        assertTrue(input.contains("-p tcp --dport 7890 -j REJECT"))
        assertFalse(FirewallBuilder.lanInput(false, emptyList()).contains("REJECT"))
    }
}
