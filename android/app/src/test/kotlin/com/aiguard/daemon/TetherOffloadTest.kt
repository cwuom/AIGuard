package com.aiguard.daemon

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class TetherOffloadTest {
    @get:Rule val temp = TemporaryFolder()
    private val backup get() = File(temp.root, "tether_offload")
    private var setting = "null"
    private var idle = true
    private var ignoreWrites = false
    private var writes = 0
    private fun controller() = TetherOffload(backup, { file, value -> file.writeText(value) }) { command ->
        if (command == listOf("dumpsys", "tethering")) {
            return@TetherOffload Shell.Result(0, "  Upstream wanted: ${!idle}")
        }
        assertEquals("settings", command.first())
        assertEquals(listOf("global", "tether_offload_disabled"), command.slice(2..3))
        if (command[1] == "get") return@TetherOffload Shell.Result(0, setting)
        assertTrue(backup.isFile)
        writes++
        if (!ignoreWrites) setting = when (command[1]) {
            "delete" -> "null"
            "put" -> command[4]
            else -> error("未知操作")
        }
        Shell.Result(0, "")
    }

    @Test
    fun restoresExactOriginalAfterRestartAndRepairsDrift() {
        for (original in listOf("null", "0", "1", "-2")) {
            setting = original
            writes = 0
            assertNull(controller().sync(true).error)
            assertEquals("1", setting)
            assertEquals(original, backup.readText())
            assertNull(controller().sync(true).error)
            assertEquals(if (original == "1") 0 else 1, writes)
            setting = "0"
            assertNull(controller().sync(true).error)
            assertEquals("1", setting)
            assertNull(controller().sync(false).error)
            assertEquals(original, setting)
            assertFalse(backup.exists())
        }
    }

    @Test
    fun unsuccessfulWritesAndRestoresKeepBackupAndRetry() {
        ignoreWrites = true
        assertNotNull(controller().sync(true).error)
        assertEquals("null", backup.readText())
        ignoreWrites = false
        assertNull(controller().sync(true).error)
        ignoreWrites = true
        assertNotNull(controller().sync(false).error)
        assertTrue(backup.exists())
        ignoreWrites = false
        assertNull(controller().sync(false).error)
        assertFalse(backup.exists())
        assertEquals("null", setting)
    }

    @Test
    fun missingOrCorruptStateNeverTriggersAnUnrecoverableWrite() {
        val unavailable = TetherOffload(backup, { _, _ -> error("只读") }) { Shell.Result(0, "0") }
        assertNull(unavailable.sync(false).error)
        assertNotNull(unavailable.sync(true).error)
        setting = "Permission denied"
        assertNotNull(controller().sync(true).error)
        assertFalse(backup.exists())
        setting = "0"
        backup.writeText("broken")
        assertNotNull(controller().sync(false).error)
        assertNotNull(controller().sync(true).error)
        assertEquals(0, writes)
    }

    @Test
    fun retriesFailedRestorationEvenAfterTheGuardIsDisabled() = runBlocking {
        var enabled = true
        val monitor = OffloadMonitor({ enabled }, controller())
        monitor.sync(0)
        assertNull(monitor.issue)
        enabled = false
        ignoreWrites = true
        monitor.sync(1)
        assertNotNull(monitor.issue)
        ignoreWrites = false
        monitor.sync(5001)
        assertNull(monitor.issue)
        assertEquals("null", setting)
    }

    @Test
    fun existingSessionsNeedRestartUntilAllTetheringStops() {
        idle = false
        assertTrue(controller().sync(true).restartRequired)
        assertTrue(controller().sync(true).restartRequired)
        idle = true
        assertFalse(controller().sync(true).restartRequired)
        idle = false
        assertFalse(controller().sync(true).restartRequired)
        assertNull(controller().sync(false).error)
        assertTrue(controller().sync(true).restartRequired)
    }
}
