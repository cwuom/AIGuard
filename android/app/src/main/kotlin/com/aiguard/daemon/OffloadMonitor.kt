package com.aiguard.daemon

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** 串行化开关与巡检，避免上一次恢复覆盖刚启用的保护 */
internal class OffloadMonitor(
    private val desired: () -> Boolean,
    private val controller: TetherOffload = TetherOffload(),
) {
    private val lock = Mutex()
    private var applied: Boolean? = null
    private var nextCheck = 0L
    private var status = TetherOffload.Status()

    val issue: String?
        get() = when {
            status.error != null -> status.error
            applied != desired() -> "正在核对热点硬件加速设置"
            status.restartRequired -> "未确认旧的硬件转发已停止。请关闭所有热点和 USB 等共享，等这条提示消失后再重开。若提示持续，请重启手机并检查设备兼容性。"
            else -> null
        }

    suspend fun sync(now: Long): TetherOffload.Status? = lock.withLock {
        val protect = desired()
        if (applied == protect && now < nextCheck) return@withLock null
        val previous = status
        val changed = applied != protect
        status = withContext(Dispatchers.IO) { controller.sync(protect) }
        applied = protect
        nextCheck = when {
            status.error != null -> now + 5_000
            status.restartRequired -> now + 3_000
            protect -> now + 15_000
            else -> Long.MAX_VALUE
        }
        status.takeIf { previous != it || changed }
    }
}
