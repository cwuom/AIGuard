package com.aiguard.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.Base64
import java.util.concurrent.TimeUnit

/** 仅在回环内跑真实入站，避免对外开放端口或触发订阅探测 */
class LanListenerTest {
    @get:Rule
    val folder = TemporaryFolder()
    private val loopback = InetAddress.getByName("127.0.0.1")
    private val password = "test-local-password-only"

    @Test
    fun mixedListenerRequiresAuthAndNeverFallsThroughToDirect() {
        val core = File(System.getProperty("aiguard.vendor") ?: "../../Vendor", "mihomo")
        assumeTrue(core.canExecute() && System.getProperty("os.name").startsWith("Mac"))
        val yaml = MihomoConfigBuilder.build(
            GuardSettings(shareLanProxy = true, lanProxyPassword = password),
            CoreRuntime("unused", "probe-only", true),
        )
        val listener = yaml.substringAfter("  - name: \"aiguard-lan\"").substringBefore("rules:")
        ServerSocket(0, 5, loopback).use { destination ->
            destination.soTimeout = 500
            for (target in listOf("DIRECT", "REJECT")) {
                val port = ServerSocket(0, 1, loopback).use { it.localPort }
                val config = """
                    allow-lan: false
                    skip-auth-prefixes: []
                    proxy-groups:
                      - {name: AIGUARD-GATE-MAIN, type: select, proxies: [$target]}
                    rules: ["MATCH,DIRECT"]
                    listeners:
                      - name: "aiguard-lan"
                """.trimIndent() + listener.replace("0.0.0.0", "127.0.0.1").replace("port: 7890", "port: $port")
                File(folder.root, "config.yaml").writeText(config)
                val log = File(folder.root, "log")
                val process = ProcessBuilder(core.path, "-d", folder.root.path)
                    .redirectErrorStream(true).redirectOutput(log).start()
                try {
                    awaitReady(port, process, log)
                    assertTrue(connect(port, destination.localPort, null).contains("407"))
                    assertTrue(connect(port, destination.localPort, "incorrect").contains("403"))
                    socksAuth(port)
                    connect(port, destination.localPort, password)
                    val reached = try {
                        destination.accept().use { true }
                    } catch (_: SocketTimeoutException) {
                        false
                    }
                    assertEquals(log.readText(), target == "DIRECT", reached)
                } finally {
                    process.destroy()
                    if (!process.waitFor(3, TimeUnit.SECONDS)) process.destroyForcibly()
                }
            }
        }
    }

    private fun awaitReady(port: Int, process: Process, log: File) {
        repeat(60) {
            if (!process.isAlive) error(log.readText())
            if (runCatching { Socket(loopback, port).close() }.isSuccess) return
            Thread.sleep(50)
        }
        error(log.readText())
    }

    private fun socksAuth(port: Int) {
        Socket(loopback, port).use { socket ->
            socket.soTimeout = 2000
            val stream = socket.getInputStream()
            val out = socket.getOutputStream()
            out.write(byteArrayOf(5, 2, 0, 2))
            assertEquals(5, stream.read())
            assertEquals(2, stream.read())
            out.write(byteArrayOf(1, 3) + "lan".toByteArray() + password.length.toByte() + password.toByteArray())
            assertEquals(1, stream.read())
            assertEquals(0, stream.read())
        }
    }

    private fun connect(port: Int, dst: Int, pass: String?): String = Socket(loopback, port).use { socket ->
        socket.soTimeout = 2000
        val auth = pass?.let {
            val user = Base64.getEncoder().encodeToString("lan:$it".toByteArray())
            "Proxy-Authorization: Basic $user\r\n"
        }.orEmpty()
        val host = "127.0.0.1:$dst"
        val request = "CONNECT $host HTTP/1.1\r\nHost: $host\r\n$auth\r\n"
        socket.getOutputStream().write(request.toByteArray())
        val response = socket.getInputStream().bufferedReader().readLine().orEmpty()
        if (pass == password) socket.getOutputStream().write(byteArrayOf(1))
        response
    }
}
