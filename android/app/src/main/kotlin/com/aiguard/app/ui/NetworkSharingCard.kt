package com.aiguard.app.ui

import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.aiguard.core.GuardPhase
import com.aiguard.core.GuardSettings
import com.aiguard.core.GuardStatus
import com.aiguard.core.Ports
import com.aiguard.core.ProxyMode
import kotlinx.coroutines.delay

@Composable
internal fun NetworkSharingCard(
    settings: GuardSettings,
    state: GuardStatus?,
    outdated: Boolean,
    busy: Boolean,
    unconfirmed: Boolean,
    update: ((GuardSettings) -> GuardSettings) -> Unit,
) {
    val editable = state != null && !outdated && !busy
    SectionCard(title = "热点与局域网") {
        if (outdated) {
            SharingHint("请先在本页底部升级守护进程，旧版本不支持这些开关。", warning = true)
        } else if (unconfirmed) {
            SharingHint("上次设置未确认生效，请查看事件记录。暂时不要依赖掉线保护。", warning = true)
        } else if (!settings.enabled) {
            SharingHint("守护已关闭。以下设置将在重新启用守护后生效。", warning = true)
        }
        SwitchRow(
            "热点与 USB 自动代理", settings.hotspotProxy,
            onChange = { on -> update { it.copy(hotspotProxy = on, hotspotGuard = on || it.hotspotGuard) } },
            subtitle = "开启时同时打开掉线保护，关闭时保留保护。单独关闭保护后，热点流量跟随本机分流。",
            enabled = editable,
        )
        SwitchRow(
            "热点掉线保护", settings.hotspotGuard,
            onChange = { on -> update { it.copy(hotspotGuard = on) } },
            subtitle = "拒绝转发的公网直连，保留局域网。自动关闭热点硬件加速，关闭保护或总守护时恢复原设置。",
            enabled = editable,
        )
        val issue = state?.tetherIssue
        if (issue != null) {
            SharingHint(issue, warning = true)
        } else if (!outdated && !unconfirmed && settings.enabled && state != null) {
            HotspotHint(settings)
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        SwitchRow(
            "共享代理给局域网", settings.shareLanProxy,
            onChange = { on -> update { it.copy(shareLanProxy = on) } },
            subtitle = "仅在可信网络开启。其他设备手动设置 HTTP 或 SOCKS5 代理，仅支持 TCP，公网请求只走节点。",
            enabled = editable,
        )
        if (!outdated && !unconfirmed && settings.enabled && state != null) {
            ProxyAvailability(settings, state)
            if (settings.shareLanProxy) LanProxyDetails(state.lanAddresses, settings.lanProxyPassword)
        }
        SharingHint("无法控制其他网关。硬件设置回读成功仍无法排除厂商或 eBPF 转发绕过保护。")
    }
}

@Composable
private fun HotspotHint(settings: GuardSettings) {
    when {
        settings.hotspotGuard && !settings.hotspotProxy -> SharingHint(
            if (settings.shareLanProxy) "自动代理已关，保护仍开启。热点设备需手动配置下方代理才能访问公网。"
            else "保护仍开启，热点设备无法直连公网。可开启自动代理，或开启局域网共享并手动配置代理。",
            warning = true,
        )
        settings.hotspotGuard -> SharingHint("热点设备的公网流量只走节点。代理不可用时，非 AI 网站也会受影响。")
        settings.hotspotProxy -> SharingHint("保护已关。代理掉线后，热点设备可能直连 AI 服务。", warning = true)
        else -> SharingHint("热点由系统转发，设备可直接上网。共享上游保留 IPv6，网页可能通过 WebRTC 读到本机地址。")
    }
}

@Composable
private fun ProxyAvailability(settings: GuardSettings, state: GuardStatus) {
    if (state.phase == GuardPhase.ERROR && (settings.hotspotProxy || settings.hotspotGuard || settings.shareLanProxy)) {
        SharingHint("守护异常，请先检查事件记录，暂时不要依赖掉线保护。", warning = true)
        return
    }
    if (!settings.shareLanProxy && !(settings.hotspotProxy && settings.hotspotGuard)) return
    when {
        state.effectiveMode == ProxyMode.DIRECT -> SharingHint("当前为直连模式。请配置节点并切换到代理模式，才能使用只走节点的代理。", warning = true)
        state.fuse.tripped || !state.coreRunning -> SharingHint("线路尚未就绪，只走节点的代理暂不可用。", warning = true)
    }
}

@Composable
private fun LanProxyDetails(addresses: List<String>, password: String) {
    InfoRow("本机地址", addresses.joinToString("\n").ifEmpty { "等待接入局域网或开启热点" }, mono = true)
    InfoRow("端口", Ports.LAN_PROXY.toString(), mono = true)
    InfoRow("用户名", "lan", mono = true)
    SharingHint("关闭共享后再开启会更换密码。")
    if (password.isBlank()) {
        SharingHint("尚未收到共享密码，请检查守护进程。", warning = true)
        return
    }
    var visible by remember(password) { mutableStateOf(false) }
    LifecycleEventEffect(Lifecycle.Event.ON_PAUSE) { visible = false }
    if (visible) {
        LaunchedEffect(password) {
            delay(30_000)
            visible = false
        }
    }
    InfoRow("密码", if (visible) password else "••••••••", mono = true)
    TextButton(onClick = { visible = !visible }) { Text(if (visible) "隐藏密码" else "显示密码 30 秒") }
}

@Composable
private fun SharingHint(text: String, warning: Boolean = false) {
    Text(
        text,
        style = MaterialTheme.typography.bodySmall,
        color = if (warning) status.warn else MaterialTheme.colorScheme.onSurfaceVariant,
    )
}
