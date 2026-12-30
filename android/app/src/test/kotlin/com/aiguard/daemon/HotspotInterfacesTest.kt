package com.aiguard.daemon

import com.aiguard.core.Ipv6Targets
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class HotspotInterfacesTest {
    @get:Rule
    val temporaryFolder = TemporaryFolder()

    @Test
    fun hotspotDoesNotReplaceThePrimaryOrTriggerANetworkChange() {
        val uplink = NetInspector.Iface("rmnet_data0", listOf("10.28.1.5"), 5)
        val ap = NetInspector.Iface("wlan0", listOf("192.168.168.1"), 7)
        val usb = NetInspector.Iface("usb0", listOf("192.168.42.1"), 9)
        val rules = """
            16000: from all fwmark 0x100ad/0x1ffff iif lo lookup 1005
            21000: from all iif wlan0 lookup 1005
            21000: from all iif usb0 lookup rmnet_data0
        """.trimIndent()
        val active = NetInspector.classify(listOf(ap, usb, uplink), rules)
        assertEquals("rmnet_data0", NetInspector.primary(active))
        assertEquals(NetInspector.fingerprint(listOf(uplink)), NetInspector.fingerprint(active))
        assertEquals(mapOf("rmnet_data0" to false), NetInspector.networkRestrictions(active))
        assertNotEquals(NetInspector.fingerprint(active), NetInspector.fingerprint(NetInspector.classify(listOf(ap, uplink), "")))
        val knownAP = NetInspector.Iface("ap0", listOf("192.168.43.1"), 10)
        assertTrue(NetInspector.fingerprint(NetInspector.classify(listOf(knownAP), "")).isEmpty())
    }

    @Test
    fun backupAndRestoreFailuresCanBeRetriedWithoutLosingTheOriginalSetting() {
        val config = temporaryFolder.newFile("setting").apply { writeText("0") }
        val backup = File(temporaryFolder.root, "backup.json")
        var writable = false
        val controller = Ipv6Switch(backup, { config }) { file, value ->
            check(writable)
            file.writeText(value)
        }
        val ap = listOf(Ipv6Targets.Iface("ap0", true))
        assertEquals(listOf("ap0"), controller.enforce(ap, emptyMap(), protectHotspot = true).failed)
        assertEquals("0", config.readText())
        writable = true
        assertTrue(controller.enforce(ap, emptyMap(), protectHotspot = true).failed.isEmpty())
        assertEquals("1", config.readText())
        writable = false
        assertEquals(listOf("ap0"), controller.enforce(ap, emptyMap()).failed)
        assertEquals(1, controller.disabledCount)
        writable = true
        assertTrue(controller.enforce(ap, emptyMap()).failed.isEmpty())
        assertEquals(0, controller.disabledCount)
        assertEquals("0", config.readText())
    }

    @Test
    fun togglingProtectionRestoresThePreviousInterfaceRole() {
        val root = temporaryFolder.root
        val backup = File(root, "backup.json")
        val files = listOf("wlan0", "wlan1").map { name ->
            File(root, name).apply { writeText("0") }
        }
        fun controller() = Ipv6Switch(backup, { File(root, it) }) { path, contents -> path.writeText(contents) }
        val ifaces = listOf(Ipv6Targets.Iface("wlan0", true), Ipv6Targets.Iface("wlan1", true, isDownstream = true))
        val initial = controller()
        initial.enforce(ifaces.map { it.copy(isDownstream = false) }, emptyMap())
        assertEquals(listOf("1", "1"), files.map { it.readText() })
        val restarted = controller()
        restarted.enforce(ifaces, emptyMap())
        assertEquals(listOf("1", "0"), files.map { it.readText() })
        restarted.enforce(ifaces, emptyMap(), protectHotspot = true, disableUpstream = false)
        assertEquals(listOf("0", "1"), files.map { it.readText() })
        restarted.enforce(ifaces, emptyMap(), protectHotspot = false, disableUpstream = false)
        assertEquals(listOf("0", "0"), files.map { it.readText() })
        assertEquals(0, restarted.disabledCount)
    }
}
