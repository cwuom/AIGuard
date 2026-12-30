package com.aiguard.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.concurrent.TimeUnit

class OffloadUninstallTest {
    @get:Rule val folder = TemporaryFolder()

    private data class Outcome(val ok: Boolean, val backup: File, val pending: File, val value: File, val output: String)

    private fun simulate(original: String?, purge: Boolean, failure: String = "", apk: Boolean = false): Outcome {
        assumeTrue(File("/bin/sh").canExecute())
        val root = folder.newFolder()
        val state = File(root, "data/adb/aiguard/state").apply { mkdirs() }
        val backup = File(state, "tether_offload")
        val pending = File(state, "tether_restart")
        if (original != null) {
            backup.writeText(original)
            pending.writeText("1")
        }
        if (apk) File(root, "data/adb/aiguard/aiguard.apk").createNewFile()
        val value = File(root, "value").apply { writeText("1") }
        // 只在临时目录里运行脚本副本，隔离系统路径和进程列表
        val script = File("src/main/assets/scripts/uninstall.sh").readText()
            .replace("/data/adb/", "./data/adb/")
            .replace("/proc/", "./proc/")
            .replace("/system/bin/settings", "test_settings")
            .replace("/system/bin/", "./system/bin/")
        val mock = """
            test_settings() {
              [ "$2" = global ] && [ "$3" = tether_offload_disabled ] || return 2
              [ "$failure" != "$1" ] || return 3
              case "$1" in
                get) cat value ;;
                put) [ "$failure" = stale ] || printf '%s' "$4" > value ;;
                delete) printf null > value ;;
                *) return 4 ;;
              esac
            }
        """.trimIndent()
        File(root, "test.sh").writeText(mock + "\n" + script)
        val output = File(root, "output")
        val process = ProcessBuilder("/bin/sh", "test.sh", if (purge) "--purge" else "")
            .directory(root).redirectErrorStream(true).redirectOutput(output).start()
        try {
            assertTrue(process.waitFor(5, TimeUnit.SECONDS))
            return Outcome(process.exitValue() == 0, backup, pending, value, output.readText())
        } finally {
            if (process.isAlive) process.destroyForcibly()
        }
    }

    @Test
    fun missingApkRestoresAbsentAndNumericValuesBeforeCleanup() {
        val originals = listOf(
            "null", "0", "1", "-7", "-2147483648", "2147483647",
            "000000000000", "-000000000000", "000000000089", "-000000000089",
            "0002147483647", "-0002147483648", "0".repeat(512) + "9",
        )
        for (original in originals) {
            val result = simulate(original, purge = original == "null")
            assertTrue("original=$original\n${result.output}", result.ok)
            assertEquals(original, result.value.readText())
            assertFalse(result.backup.exists())
            assertFalse(result.pending.exists())
            assertTrue(result.output.contains("AIGUARD_UNINSTALL_OK"))
        }
    }

    @Test
    fun noBackupLeavesTheCurrentSettingAlone() {
        val result = simulate(null, purge = true, failure = "get")
        assertTrue(result.output, result.ok)
        assertEquals("1", result.value.readText())
    }

    @Test
    fun invalidBackupsCannotChangeSettingsOrBePurged() {
        val invalid = listOf(
            "", "-", "null\n", "0\n1", "0\u0000", "0x10", "1;true", "2147483648", "-2147483649",
            "0002147483648", "-0002147483649", "00010000000000", "0000000000001;true",
            "-0000000000009\n", "000000000000-1", "+000000000001", "000000000000\$(true)",
            "0".repeat(524_288),
        )
        for (original in invalid) {
            val result = simulate(original, purge = true)
            assertFalse(result.output, result.ok)
            assertEquals("1", result.value.readText())
            assertEquals(original, result.backup.readText())
        }
    }

    @Test
    fun numericallyEqualReadbackMustMatchTheOriginalText() {
        val original = "000000000001"
        val result = simulate(original, purge = true, failure = "stale")
        assertFalse(result.output, result.ok)
        assertEquals(original, result.backup.readText())
        assertTrue(result.pending.exists())
    }

    @Test
    fun failedRestoreOrReadbackKeepsBackupEvenWhenPurgeWasRequested() {
        for (failure in listOf("delete", "put", "get", "stale")) {
            val original = if (failure == "delete") "null" else "0"
            val result = simulate(original, purge = true, failure = failure, apk = true)
            assertFalse(result.output, result.ok)
            assertFalse(result.output.contains("AIGUARD_UNINSTALL_OK"))
            assertEquals(original, result.backup.readText())
            assertTrue(result.pending.exists())
        }
    }
}
