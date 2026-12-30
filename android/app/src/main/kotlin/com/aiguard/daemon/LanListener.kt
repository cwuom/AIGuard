package com.aiguard.daemon

import android.system.Os
import com.aiguard.core.Ports
import java.io.File

/** 端口冲突时控制接口仍可返回成功，只有内核实际持有的监听套接字才能开放给局域网 */
internal class LanListener(
    private val tables: List<File> = listOf(File("/proc/net/tcp"), File("/proc/net/tcp6")),
    private val readLink: (File) -> String = { Os.readlink(it.path) },
) {
    fun ownedBy(descriptors: File): Boolean {
        val sockets = mutableSetOf<String>()
        for (table in tables) {
            if (!table.exists()) continue
            try {
                table.forEachLine { row -> listenerInode(row)?.let { sockets.add("socket:[$it]") } }
            } catch (_: java.io.IOException) {
                return false
            }
        }
        if (sockets.isEmpty()) return false
        for (descriptor in descriptors.listFiles() ?: return false) {
            // 核对期间普通连接可能恰好关闭，继续检查其余描述符
            val target = runCatching { readLink(descriptor) }.getOrNull() ?: continue
            if (sockets.remove(target) && sockets.isEmpty()) return true
        }
        return false
    }

    private fun listenerInode(row: String): Long? {
        if (!row.contains(port, ignoreCase = true)) return null
        val fields = row.trim().split(whitespace, limit = 11)
        if (fields.size < 10 || fields[3] != "0A" || fields[7] != "0") return null
        val address = fields[1].substringBefore(':')
        if (address.length != 8 && address.length != 32) return null
        if (!address.all { it == '0' } || !fields[1].endsWith(port, ignoreCase = true)) return null
        return fields[9].toLongOrNull()?.takeIf { it > 0 }
    }

    companion object {
        private val port = ":" + Ports.LAN_PROXY.toString(16).padStart(4, '0')
        private val whitespace = Regex("""\s+""")
    }
}
