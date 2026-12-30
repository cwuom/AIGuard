package com.aiguard.app

import com.aiguard.core.GuardPhase
import com.aiguard.core.GuardSettings
import com.aiguard.core.GuardStatus
import com.aiguard.core.IpcResponse
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SettingsRecoveryTest {
    private val settings = GuardSettings(enabled = true, shareLanProxy = true)
    private val healthy = GuardStatus(phase = GuardPhase.PROTECTED, coreRunning = true)
    private val response = IpcResponse(settings = settings, status = healthy)

    @Test
    fun clearsOnlyAfterConfirmedRecoveryOfTheSavedSettings() {
        assertTrue(response.confirmsSettings(settings))
        assertFalse(response.copy(ok = false).confirmsSettings(settings))
        assertFalse(response.copy(status = null).confirmsSettings(settings))
        assertFalse(response.copy(settings = null).confirmsSettings(settings))
        assertFalse(response.confirmsSettings(settings.copy(shareLanProxy = false)))
        for (phase in listOf(GuardPhase.STARTING, GuardPhase.ERROR, GuardPhase.DISABLED)) {
            assertFalse(response.copy(status = healthy.copy(phase = phase)).confirmsSettings(settings))
        }
        assertFalse(response.copy(status = healthy.copy(coreRunning = false)).confirmsSettings(settings))
        assertFalse(response.copy(status = healthy.copy(tetherIssue = "待重试")).confirmsSettings(settings))
    }

    @Test
    fun disabledDaemonAndTrippedFuseRequireMatchingState() {
        val disabled = settings.copy(enabled = false)
        val stopped = GuardStatus(phase = GuardPhase.DISABLED)
        assertTrue(IpcResponse(settings = disabled, status = stopped).confirmsSettings(disabled))
        assertFalse(IpcResponse(settings = disabled, status = healthy).confirmsSettings(disabled))
        val tripped = healthy.copy(phase = GuardPhase.TRIPPED)
        assertTrue(response.copy(status = tripped).confirmsSettings(settings))
        assertFalse(response.copy(status = tripped.copy(coreRunning = false)).confirmsSettings(settings))
    }
}
