package com.aiguard.daemon

import android.system.OsConstants
import com.aiguard.core.AIGuardJson
import com.aiguard.core.CoreRuntime
import com.aiguard.core.Ipv6Targets
import com.aiguard.core.ProcessMatch
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import java.io.File
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket

/** 网卡和路由状态共用一次 netd 策略路由快照，避免同一轮检测使用不同的网络角色 */
object NetInspector {
    data class Iface(
        val name: String,
        val ipv4: List<String>,
        val index: Int = 0,
        val isDownstream: Boolean = false,
        val restricted: Boolean? = null,
        val tetherUplink: Boolean = false,
    )

    /** 不算物理网络的接口：回环、TUN（含本软件和其他 VPN）、虚拟网卡 */
    private val virtualPrefixes = listOf("lo", "tun", "dummy", "ifb", "p2p", "sit", "ip6tnl", "ip_vti", "ip6_vti", "gre", "erspan", "bond", "veth")

    fun interfaces(): List<Iface> {
        val active = runCatching {
            NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
                .filter { runCatching { it.isUp }.getOrDefault(false) }
                .map { ni -> Iface(ni.name, ni.inetAddresses.toList().filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress }, ni.index) }
        }.getOrDefault(emptyList())
        if (active.none { isPhysical(it.name) }) return active
        val rules = Shell.run("/system/bin/ip", "-4", "rule", "show", timeoutMs = 3000)
        return classify(active, if (rules.ok) rules.out else "")
    }

    internal fun classify(active: List<Iface>, rules: String): List<Iface> {
        val tables = Ipv6Targets.routeTables(active.associate { it.name to it.index })
        val links = Ipv6Targets.tetherLinks(rules, tables)
        val restricted = Ipv6Targets.parseRestricted(rules, tables)
        return active.map {
            it.copy(isDownstream = it.name in links.downstreams, tetherUplink = it.name in links.uplinks, restricted = restricted[it.name])
        }
    }

    fun isPhysical(name: String): Boolean = name != CoreRuntime.TUN_DEVICE && virtualPrefixes.none { name.startsWith(it) }

    private fun Iface.isUplink(): Boolean = !isDownstream && isPhysical(name) && ipv4.isNotEmpty()

    /** 热点启停不代表上行换网，不能因此熔断并断开现有代理连接 */
    fun fingerprint(list: List<Iface>): String =
        list.filter { it.isUplink() }
            .sortedBy { it.name }.joinToString(";") { "${it.name}=${it.ipv4.sorted().joinToString(",")}" }

    /** 主网卡：Wi-Fi/有线优先，其次蜂窝 */
    fun primary(list: List<Iface>): String? {
        val phys = list.filter { it.isUplink() }
        return phys.firstOrNull { it.name.startsWith("wlan") || it.name.startsWith("eth") }?.name ?: phys.firstOrNull()?.name
    }

    fun tunInterface(list: List<Iface>): String? =
        list.firstOrNull { it.name == CoreRuntime.TUN_DEVICE && CoreRuntime.TUN_ADDRESS in it.ipv4 }?.name

    /** 普通 App 访问外网实际走的网卡（按 uid 查策略路由） */
    fun routeInterface(uid: Int): String? {
        val r = Shell.run("/system/bin/ip", "-4", "route", "get", "1.1.1.1", "uid", "$uid", timeoutMs = 3000)
        if (!r.ok) return null
        return Regex("""\bdev (\S+)""").find(r.out)?.groupValues?.get(1)
    }

    fun networkRestrictions(list: List<Iface>): Map<String, Boolean> =
        list.mapNotNull { iface -> iface.restricted?.let { iface.name to it } }.toMap()

    /** 其他 TUN（VPN App、别的代理模块）会抢路由 */
    fun foreignTuns(list: List<Iface>): List<String> =
        list.map { it.name }.filter { it != CoreRuntime.TUN_DEVICE && (it.startsWith("tun") || File("/sys/class/net/$it/tun_flags").exists()) }
}

/** 主动尝试直连公网 IPv6：连得上说明 IPv6 封锁失效 */
object Ipv6Probe {
    fun canReachInternet(timeoutMs: Int = 2000): Boolean =
        listOf("2606:4700:4700::1111", "2001:4860:4860::8888").any { addr ->
            runCatching { Socket().use { it.connect(InetSocketAddress(addr, 443), timeoutMs); true } }.getOrDefault(false)
        }
}

/**
 * 关闭真实网卡的 IPv6（sysctl disable_ipv6），关闭守护时按备份恢复。哪些网卡能关由 [Ipv6Targets] 判断；
 * 系统重连 Wi-Fi 时会把 IPv6 重新打开，所以由健康检查每秒调用 [enforce]（只读几个 /proc 文件）
 */
class Ipv6Switch(
    private val backupFile: File,
    private val conf: (String) -> File = { File("/proc/sys/net/ipv6/conf/$it/disable_ipv6") },
    private val persist: (File, String) -> Unit = ::writeAtomic,
) {
    data class Result(val failed: List<String>, val skipped: Map<String, Ipv6Targets.Decision>)

    private val serializer = MapSerializer(String.serializer(), String.serializer())
    private var backup: MutableMap<String, String> = runCatching {
        AIGuardJson.decodeFromString(serializer, backupFile.readText()).toMutableMap()
    }.getOrDefault(mutableMapOf())

    val disabledCount: Int @Synchronized get() = backup.size

    /** restricted 见 [Ipv6Targets.parseRestricted] */
    @Synchronized
    fun enforce(
        ifaces: List<Ipv6Targets.Iface>,
        restricted: Map<String, Boolean>,
        protectHotspot: Boolean = false,
        disableUpstream: Boolean = true,
    ): Result {
        val failed = mutableSetOf<String>()
        val skipped = linkedMapOf<String, Ipv6Targets.Decision>()
        for (iface in ifaces) {
            val decision = Ipv6Targets.decide(iface, ifaces, restricted, protectHotspot, disableUpstream)
            when (decision) {
                Ipv6Targets.Decision.IGNORE -> {}
                Ipv6Targets.Decision.DISABLE -> if (!disable(iface.name)) failed.add(iface.name)
                else -> {
                    if (decision != Ipv6Targets.Decision.RESTORE) skipped[iface.name] = decision
                    if (!restore(iface.name)) failed.add(iface.name)
                }
            }
        }
        if (!disableUpstream) {
            val active = ifaces.mapTo(mutableSetOf()) { it.name }
            for (name in backup.keys - active) if (!restore(name)) failed.add(name)
        }
        return Result(failed.toList(), skipped)
    }

    private fun disable(name: String): Boolean {
        val f = conf(name)
        val cur = runCatching { f.readText().trim() }.getOrNull() ?: return !f.exists()
        if (cur == "1") return true
        if (cur != "0") return false
        if (name !in backup) {
            backup[name] = cur
            if (!save()) {
                backup.remove(name)
                return false
            }
        }
        return runCatching { f.writeText("1") }.isSuccess
    }

    private fun restore(name: String): Boolean {
        val value = backup[name] ?: return true
        val f = conf(name)
        if (f.exists() && runCatching { f.writeText(value) }.isFailure) return false
        backup.remove(name)
        if (save()) return true
        backup[name] = value
        return false
    }

    @Synchronized
    fun restoreAll() {
        for (name in backup.keys.toList()) restore(name)
    }

    private fun save(): Boolean = runCatching { persist(backupFile, AIGuardJson.encodeToString(serializer, backup)) }.isSuccess
}

/** 系统「私人 DNS」（DoT）会绕开 TUN 的 DNS 劫持：守护开启时关掉，关闭守护时恢复原设置 */
class PrivateDnsLock(private val backupFile: File) {
    private val serializer = MapSerializer(String.serializer(), String.serializer())

    val locked: Boolean get() = backupFile.isFile

    private fun get(key: String): String? {
        val r = Shell.run("/system/bin/settings", "get", "global", key, timeoutMs = 8000)
        return if (r.ok) r.out.lines().lastOrNull()?.trim() else null
    }

    private fun put(key: String, value: String?): Boolean {
        val cmd = if (value == null || value == "null") listOf("/system/bin/settings", "delete", "global", key)
        else listOf("/system/bin/settings", "put", "global", key, value)
        return Shell.run(cmd, timeoutMs = 8000).ok
    }

    /** 返回 true 表示这次真的改动了设置（用户手动改回来过） */
    fun lock(): Boolean {
        val mode = get("private_dns_mode") ?: return false
        if (mode == "off") {
            if (!locked) writeBackup(mapOf("mode" to "off"))
            return false
        }
        if (!locked) writeBackup(mapOf("mode" to mode, "specifier" to (get("private_dns_specifier") ?: "null")))
        return put("private_dns_mode", "off")
    }

    fun restore() {
        if (!locked) return
        val b = runCatching { AIGuardJson.decodeFromString(serializer, backupFile.readText()) }.getOrNull()
        if (b != null) {
            b["specifier"]?.let { put("private_dns_specifier", it) }
            put("private_dns_mode", b["mode"])
        }
        backupFile.delete()
    }

    private fun writeBackup(map: Map<String, String>) {
        runCatching { writeAtomic(backupFile, AIGuardJson.encodeToString(serializer, map)) }
    }
}

/**
 * 熔断时关闭 AI App、浏览器与 AI 命令行进程。
 * 先 SIGKILL 让它们立刻断开，再 am force-stop 取消闹钟和任务，防止被系统马上拉起
 */
class AppCloser(private val selfPackage: String) {
    enum class Kind { AI, BROWSER }

    private var packagesCache: Map<String, Int> = emptyMap()
    private var packagesAt = 0L

    /** /data/system/packages.list：包名 → appId */
    private fun installed(): Map<String, Int> {
        val now = System.currentTimeMillis()
        if (now - packagesAt < 5 * 60_000 && packagesCache.isNotEmpty()) return packagesCache
        packagesCache = runCatching {
            File("/data/system/packages.list").readLines().mapNotNull { line ->
                val parts = line.split(' ')
                val uid = parts.getOrNull(1)?.toIntOrNull() ?: return@mapNotNull null
                parts[0] to uid
            }.toMap()
        }.getOrDefault(emptyMap())
        packagesAt = now
        return packagesCache
    }

    /** stillWanted 在动手前再确认一次（例如熔断已经解除就不关了）。返回被关闭的名字 */
    fun close(kinds: Set<Kind>, extraPackages: List<String>, appUid: Int?, stillWanted: () -> Boolean): List<String> {
        val pkgs = installed()
        val targets = ProcessMatch.targetPackages(pkgs.keys, extraPackages, Kind.BROWSER in kinds, selfPackage)
        val byAppId = pkgs.entries.groupBy({ it.value }, { it.key })
        // 共享 uid 的包里只要有一个不在目标里，就不按 uid 杀进程（交给 force-stop 按包名处理）
        val killableIds = targets.mapNotNull { pkgs[it] }.filter { id -> id >= 10000 && byAppId[id].orEmpty().all { it in targets } }.toSet()
        val running = linkedSetOf<String>()
        val victims = mutableListOf<Int>()
        val cliNames = linkedSetOf<String>()
        for (p in Procs.list()) {
            val appId = p.uid % 100_000
            if (appId < 10000 || p.uid == appUid) continue
            val argv0 = p.argv.firstOrNull() ?: continue
            val pkg = argv0.substringBefore(':')
            if (pkg in targets) {
                running.add(pkg)
                if (appId in killableIds) victims.add(p.pid)
            } else if (ProcessMatch.isAICommandLine(p.argv)) {
                victims.add(p.pid)
                cliNames.add(argv0.substringAfterLast('/') + (ProcessMatch.entryPoint(p.argv)?.let { " ${it.substringAfterLast('/')}" } ?: ""))
            }
        }
        if (victims.isEmpty() && running.isEmpty()) return emptyList()
        if (!stillWanted()) return emptyList()
        victims.forEach { Procs.kill(it, OsConstants.SIGKILL) }
        for (pkg in running) Shell.run("/system/bin/am", "force-stop", "--user", "all", pkg, timeoutMs = 8000)
        return (running + cliNames).toList()
    }
}

/** 其他代理软件：别的 TUN 网卡或常见代理内核进程 */
object ConflictScanner {
    private val names = mapOf(
        "sing-box" to "sing-box", "xray" to "Xray", "v2ray" to "V2Ray", "clash" to "Clash", "mihomo" to "mihomo（其他实例）",
        "hysteria" to "Hysteria", "tuic-client" to "TUIC", "naive" to "NaiveProxy", "tun2socks" to "tun2socks",
    )

    fun scan(excludePids: Set<Int>, ownBinary: String): List<String> {
        val found = linkedSetOf<String>()
        NetInspector.foreignTuns(NetInspector.interfaces()).forEach { found.add("其他 VPN/TUN：$it") }
        for (p in Procs.list()) {
            if (p.pid in excludePids) continue
            val exe = p.argv.firstOrNull() ?: continue
            if (exe == ownBinary) continue
            val base = exe.substringAfterLast('/').lowercase()
            names[base]?.let { found.add(it) }
        }
        return found.toList()
    }
}
