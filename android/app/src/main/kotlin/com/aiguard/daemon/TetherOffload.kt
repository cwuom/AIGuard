package com.aiguard.daemon

import java.io.File

/** 硬件转发可能绕过 FORWARD，原值缺失和显式开启需要分别恢复 */
internal class TetherOffload(
    private val backup: File = File(Paths.state, "tether_offload"),
    private val persist: (File, String) -> Unit = ::writeAtomic,
    private val run: (List<String>) -> Shell.Result = { Shell.run(it, timeoutMs = 4_000) },
) {
    data class Status(val error: String? = null, val restartRequired: Boolean = false)

    private val pending = File(backup.parentFile, "tether_restart")

    fun sync(protect: Boolean): Status = try {
        reconcile(protect)
    } catch (e: Exception) {
        val action = if (protect) "关闭" else "恢复"
        Status(error = "热点硬件加速${action}失败，稍后重试（${e.message ?: "读写异常"}）")
    }

    private fun reconcile(protect: Boolean): Status {
        if (!protect && !backup.exists()) return Status()
        val current = readSetting()
        val original = if (backup.exists()) {
            backup.readText().also { check(valid(it)) { "原值备份损坏" } }
        } else {
            persist(backup, current)
            current
        }
        val target = if (protect) "1" else original
        if (current != target) {
            // 已启动的 HAL 不一定重新读取设置，进程重启后仍需跟踪这次切换
            if (protect) persist(pending, "1")
            val command = if (target == "null") listOf("settings", "delete", "global", KEY)
            else listOf("settings", "put", "global", KEY, target)
            check(run(command).ok && readSetting() == target) { "系统设置写入或回读失败" }
        }
        if (pending.exists() && (!protect || tetheringStopped())) {
            check(pending.delete()) { "无法清理重启标记" }
        }
        if (!protect) check(backup.delete()) { "无法清理原值备份" }
        return Status(restartRequired = pending.exists())
    }

    private fun readSetting(): String {
        val result = run(listOf("settings", "get", "global", KEY))
        check(result.ok && valid(result.out)) { "无法读取系统设置" }
        return result.out
    }

    private fun valid(value: String) = value == "null" || (integer.matches(value) && value.toIntOrNull() != null)

    private fun tetheringStopped(): Boolean {
        val dump = run(listOf("dumpsys", "tethering"))
        return dump.ok && dump.out.lineSequence().any { it.trim() == "Upstream wanted: false" }
    }

    companion object {
        private const val KEY = "tether_offload_disabled"
        private val integer = Regex("-?[0-9]+")
    }
}
