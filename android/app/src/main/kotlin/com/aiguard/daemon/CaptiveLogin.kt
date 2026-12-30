package com.aiguard.daemon

import com.aiguard.core.GuardStatus
import com.aiguard.core.IpcResponse

/** 配置已保存和内核已切换是两件事，失败时返回实际状态供界面显示 */
internal fun GuardStatus.afterReload(applied: Boolean, subject: String): IpcResponse =
    if (applied) IpcResponse(status = this)
    else IpcResponse(ok = false, error = "${subject}尚未生效，正在等待重新应用", status = this)

internal class CaptiveLogin(
    private val now: () -> Long,
    private val status: () -> GuardStatus,
    private val reload: suspend (Boolean) -> Boolean,
) {
    private var revision = 0L
    var until: Long? = null
        private set

    suspend fun start(minutes: Int): IpcResponse {
        val request = ++revision
        val deadline = now() + minutes.coerceIn(1, 10) * 60_000L
        until = deadline
        val applied = reload(true)
        if (request != revision) return changed()
        if (now() >= deadline) {
            // 即使登录配置刚刚加载成功，过期后也必须立即恢复正常规则
            val restored = end()
            return restored.copy(ok = false, error = "Wi-Fi 登录已过期" + (restored.error?.let { "，$it" } ?: ""))
        }
        return status().afterReload(applied, "Wi-Fi 登录模式")
    }

    suspend fun end(): IpcResponse {
        if (until == null) return IpcResponse(status = status())
        cancel()
        val request = revision
        val applied = reload(false)
        if (request != revision) return changed()
        return status().afterReload(applied, "正常出站规则")
    }

    fun cancel() {
        revision++
        until = null
    }

    private fun changed() = IpcResponse(ok = false, error = "Wi-Fi 登录状态已变更", status = status())
}
