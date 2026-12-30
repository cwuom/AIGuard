package com.aiguard.daemon

import com.aiguard.core.FirewallBuilder
import com.aiguard.core.FirewallContext
import com.aiguard.core.GuardSettings
import com.aiguard.core.HotspotPolicy

/** 热点增减只更新入口白名单，避免为了换一个监听地址重载整份配置 */
internal class NetworkSharing {
    private var interfaces = emptyList<String>()
    private var listenerMayExist = false
    private var listenerOwned = false
    var listenerMissing = false
        private set
    private var addresses = emptyList<String>()
    val verifiedAddresses: List<String>
        get() = if (listenerOwned) addresses else emptyList()

    fun observe(active: List<NetInspector.Iface>) {
        val lan = active.filter { FirewallBuilder.isLanInterface(it.name) }
            .sortedBy { it.name }
            .associate { iface -> iface.name to iface.ipv4.filter(FirewallBuilder::isPrivateAddress) }
            .filterValues { it.isNotEmpty() }
        interfaces = lan.keys.toList()
        addresses = lan.values.flatten().distinct()
    }

    fun checkListener(enabled: Boolean, owned: Boolean) {
        listenerOwned = enabled && owned
        listenerMissing = enabled && !owned
    }

    fun context(appUid: Int?, settings: GuardSettings, ready: Boolean, preserveTun: Boolean = false): FirewallContext {
        // 旧监听确认关闭前仍需拒绝访问，尤其是写入配置失败或热重载尚未结束时
        listenerMayExist = settings.shareLanProxy || (!ready && listenerMayExist)
        return FirewallContext(
            appUid = appUid,
            hotspot = HotspotPolicy(settings.hotspotProxy && (ready || preserveTun), settings.hotspotGuard),
            shareLanProxy = listenerMayExist,
            lanInterfaces = if (settings.shareLanProxy && ready && listenerOwned) interfaces else emptyList(),
        )
    }

    companion object {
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
