package com.aiguard.daemon

import com.aiguard.core.GuardSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class SharingTest {
    @get:Rule val temp = TemporaryFolder()

    private val protected = GuardSettings(hotspotGuard = true, hotspotProxy = true, shareLanProxy = true)
    private val interfaces = listOf(
        NetInspector.Iface("wlan0", listOf("192.168.1.10")),
        NetInspector.Iface("ap0", listOf("192.168.43.1"), isDownstream = true),
        NetInspector.Iface("rmnet_data1", listOf("10.8.1.2")),
        NetInspector.Iface("aiguard", listOf("172.19.0.1")),
        NetInspector.Iface("eth0", listOf("203.0.113.3")),
    )

    @Test
    fun aTransitionCannotExposeTheOldListenerOrPassTrafficToOldTunRules() {
        val sharing = NetworkSharing()
        sharing.observe(interfaces)
        val pending = sharing.context(10001, protected, ready = false)
        assertTrue(pending.hotspot.guard)
        assertFalse(pending.hotspot.proxy)
        assertTrue(pending.lanInterfaces.isEmpty())
        sharing.checkListener(enabled = true, owned = true)
        val active = sharing.context(10001, protected, ready = true)
        assertTrue(active.hotspot.proxy)
        assertEquals(listOf("ap0", "wlan0"), active.lanInterfaces)
        assertEquals(listOf("192.168.43.1", "192.168.1.10"), sharing.verifiedAddresses)
        val closing = sharing.context(10001, GuardSettings(), ready = false)
        assertTrue(closing.shareLanProxy)
        assertTrue(closing.lanInterfaces.isEmpty())
        assertFalse(sharing.context(10001, GuardSettings(), ready = true).shareLanProxy)
    }

    @Test
    fun addingOnlyALanListenerLeavesTheExistingHotspotRunning() {
        val sharing = NetworkSharing()
        val original = protected.copy(shareLanProxy = false)
        val new = NetworkSharing.withPassword(protected, original)
        assertTrue(NetworkSharing.onlyAddingListener(original, new))
        assertFalse(NetworkSharing.onlyAddingListener(new, original))
        assertFalse(NetworkSharing.onlyAddingListener(original, new.copy(hotspotGuard = false)))
        assertFalse(NetworkSharing.onlyAddingListener(original, new.copy(customAIDomains = listOf("test.example"))))
        sharing.observe(interfaces)
        val pending = sharing.context(10001, new, ready = false, preserveTun = true)
        assertTrue(pending.hotspot.proxy)
        assertTrue(pending.hotspot.guard)
        assertTrue(pending.lanInterfaces.isEmpty())
    }

    @Test
    fun onlyCurrentCoreSocketsCanOpenLanIngress() {
        val table = temp.newFile()
        val fds = temp.newFolder()
        val root = "  0: 00000000:1ED2 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 124 1"
        val listener = LanListener(listOf(table)) { it.readText() }
        table.writeText(root)
        assertFalse(listener.ownedBy(fds))
        val socket = File(fds, "42")
        socket.writeText("socket:[123]")
        assertFalse(listener.ownedBy(fds))
        socket.writeText("socket:[124]")
        assertTrue(listener.ownedBy(fds))
        table.writeText(root.replaceFirst("00000000:", "0".repeat(32) + ":"))
        assertTrue(listener.ownedBy(fds))
        for (invalid in listOf(
            root.replace(" 0 0 124", " 10001 0 124"), root.replace("00000000:", "0100007F:"),
            root.replace("1ED2", "1ED3"), root.replace("0A", "01"), root.replace("124", "0"),
            root + "\n" + root.replace("124", "321"),
        )) {
            table.writeText(invalid)
            assertFalse(listener.ownedBy(fds))
        }
        assertFalse(LanListener(listOf(File(temp.root, "missing"))).ownedBy(fds))
    }

    @Test
    fun lateBindingOpensTheFirewallAndLosingOwnershipClosesItAgain() {
        val sharing = NetworkSharing()
        sharing.observe(interfaces)
        fun allowed() = sharing.context(10001, protected, ready = true).lanInterfaces.isNotEmpty()
        assertFalse(allowed())
        sharing.checkListener(enabled = true, owned = false)
        assertTrue(sharing.listenerMissing)
        assertFalse(allowed())
        assertTrue(sharing.verifiedAddresses.isEmpty())
        sharing.checkListener(enabled = true, owned = true)
        assertFalse(sharing.listenerMissing)
        assertTrue(allowed())
        assertEquals(2, sharing.verifiedAddresses.size)
        sharing.checkListener(enabled = true, owned = false)
        assertFalse(allowed())
        sharing.checkListener(enabled = false, owned = false)
        assertFalse(sharing.listenerMissing)
        assertFalse(allowed())
    }

    @Test
    fun newSharingPasswordIsNeverSuppliedByTheClientAndSurvivesOtherChanges() {
        val first = NetworkSharing.withPassword(protected.copy(lanProxyPassword = "untrusted"), GuardSettings())
        assertTrue(first.lanProxyPassword.length >= 24)
        val next = NetworkSharing.withPassword(protected.copy(routing = first.routing), first)
        assertEquals(first.lanProxyPassword, next.lanProxyPassword)
        assertEquals("", NetworkSharing.withPassword(GuardSettings(), first).lanProxyPassword)
    }
}
