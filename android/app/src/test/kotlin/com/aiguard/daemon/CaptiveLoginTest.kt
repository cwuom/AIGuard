package com.aiguard.daemon

import com.aiguard.core.GuardStatus
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class CaptiveLoginTest {
    private var now = 1000L
    private val status = GuardStatus()
    private val transitions = mutableListOf<Boolean>()
    private var reloadOk = false
    private val login = CaptiveLogin({ now }, { status }) { active ->
        transitions.add(active)
        reloadOk
    }

    @Test
    fun failedReloadPreservesTheDeadlineButDoesNotReportSuccess() = runBlocking {
        val response = login.start(1)
        assertFalse(response.ok)
        assertTrue(response.error.orEmpty().contains("等待重新应用"))
        assertSame(status, response.status)
        assertEquals(61_000L, login.until)
        val end = login.end()
        assertFalse(end.ok)
        assertSame(status, end.status)
        assertNull(login.until)
        assertEquals(listOf(true, false), transitions)
    }

    @Test
    fun slowReloadRestoresNormalModeAtTheDeadline() = runBlocking {
        val delayed = CaptiveLogin({ now }, { status }) { active ->
            transitions.add(active)
            now += 60_000
            true
        }
        val response = delayed.start(1)
        assertFalse(response.ok)
        assertTrue(response.error.orEmpty().contains("过期"))
        assertNull(delayed.until)
        assertEquals(listOf(true, false), transitions)
    }

    @Test
    fun successAndCancellationUseTheCurrentWindow() = runBlocking {
        reloadOk = true
        assertTrue(login.start(2).ok)
        assertEquals(121_000L, login.until)
        assertTrue(login.end().ok)
        assertTrue(login.end().ok)
        assertEquals(listOf(true, false), transitions)
        lateinit var overlap: CaptiveLogin
        overlap = CaptiveLogin({ now }, { status }) {
            if (overlap.until == 61_000L) overlap.start(2)
            true
        }
        assertFalse(overlap.start(1).ok)
        assertEquals(121_000L, overlap.until)
    }

    @Test
    fun pendingRemovalNeverReportsSuccess() {
        val response = status.afterReload(false, "订阅已移除，但新配置")
        assertFalse(response.ok)
        assertTrue(response.error.orEmpty().contains("等待重新应用"))
        assertSame(status, response.status)
        assertTrue(status.afterReload(true, "订阅已移除，但新配置").ok)
    }
}
