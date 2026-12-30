package com.aiguard.daemon

import com.aiguard.core.FirewallBuilder
import com.aiguard.core.FirewallContext
import com.aiguard.core.GuardSettings
import com.aiguard.core.HotspotPolicy
import com.aiguard.core.Ports
import java.io.File

/** 热点增减只更新入口白名单，避免为了换一个监听地址重载整份配置 */
internal class NetworkSharing {
    private var interfaces = emptyList<String>()
    private var listenerMayExist = false
    var listenerMissing = false
        private set
    var addresses = emptyList<String>()
        private set

    fun observe(active: List<NetInspector.Iface>) {
        val lan = active.filter { FirewallBuilder.isLanInterface(it.name) }
            .sortedBy { it.name }
            .associate { iface -> iface.name to iface.ipv4.filter(FirewallBuilder::isPrivateAddress) }
            .filterValues { it.isNotEmpty() }
        interfaces = lan.keys.toList()
        addresses = lan.values.flatten().distinct()
    }

    /** mihomo 可能在端口占用时仍返回重载成功，只核对本机监听表，不向未知服务发密码 */
    fun checkListener(enabled: Boolean, tables: List<File> = socketTables) {
        listenerMissing = enabled && tables.none { file ->
            runCatching { file.useLines { lines -> lines.any(::isListener) } }.getOrDefault(false)
        }
    }

    fun context(appUid: Int?, settings: GuardSettings, ready: Boolean, preserveTun: Boolean = false): FirewallContext {
        // 旧监听确认关闭前仍需拒绝访问，尤其是写入配置失败或热重载尚未结束时
        listenerMayExist = settings.shareLanProxy || (!ready && listenerMayExist)
        return FirewallContext(
            appUid = appUid,
            hotspot = HotspotPolicy(settings.hotspotProxy && (ready || preserveTun), settings.hotspotGuard),
            shareLanProxy = listenerMayExist,
            lanInterfaces = if (settings.shareLanProxy && ready && !listenerMissing) interfaces else emptyList(),
        )
    }

    companion object {
        private val socketTables = listOf(File("/proc/net/tcp"), File("/proc/net/tcp6"))
        private val whitespace = Regex("""\s+""")

        internal fun isListener(row: String): Boolean {
            val fields = row.trim().split(whitespace, limit = 9)
            if (fields.size < 8 || fields[3] != "0A" || fields[7] != "0") return false
            val address = fields[1].substringBefore(':')
            return (address.length == 8 || address.length == 32) && address.all { it == '0' } &&
                fields[1].substringAfter(':').toIntOrNull(16) == Ports.LAN_PROXY
        }

        fun withPassword(request: GuardSettings, previous: GuardSettings): GuardSettings {
            val password = when {
                !request.shareLanProxy -> ""
                previous.shareLanProxy && previous.lanProxyPassword.isNotBlank() -> previous.lanProxyPassword
                else -> Secrets.random(12)
            }
            return request.copy(lanProxyPassword = password)
        }

        fun onlyAddingListener(old: GuardSettings, new: GuardSettings): Boolean =
            !old.shareLanProxy && new.shareLanProxy && new.copy(shareLanProxy = false, lanProxyPassword = "") == old

        fun changed(old: GuardSettings, new: GuardSettings): Boolean =
            old.hotspotProxy != new.hotspotProxy || old.hotspotGuard != new.hotspotGuard || old.shareLanProxy != new.shareLanProxy
    }
}
