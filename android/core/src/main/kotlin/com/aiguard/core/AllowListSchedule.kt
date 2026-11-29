package com.aiguard.core

/**
 * 白名单熔断窄例外（节点/订阅服务器 IP）的刷新节奏。
 * 白名单熔断期间内核只能连这张表里的境外 IP：表是空的或过期，心跳永远失败、熔断永远解不开。
 * 所以解析失败要很快重试，换网后（开机时守护进程早于网络就绪）必须重新解析
 */
class AllowListSchedule(
    private val normalMs: Long = 600_000,
    private val trippedMs: Long = 120_000,
    private val retryMs: Long = 15_000,
) {
    private var lastSuccess: Long? = null
    private var lastAttempt: Long? = null

    /** 换网或刷新中途换网时加一，进行中的结果属于旧网络，不能算成功 */
    private var generation = 0
    private var running = false

    fun due(now: Long, tripped: Boolean): Boolean {
        if (running) return false
        val attempt = lastAttempt ?: return true
        val success = lastSuccess
        // 还没成功过（含换网后作废），或最近一次失败了：按短间隔重试
        if (success == null || attempt > success) return now - attempt >= retryMs
        return now - success >= if (tripped) trippedMs else normalMs
    }

    /** 开始一次刷新，返回本次的代次 */
    fun begin(now: Long): Int {
        running = true
        lastAttempt = now
        return generation
    }

    /** 解析出至少一个 IP 才算成功；期间换过网则作废，下一轮立刻按短间隔重试 */
    fun finish(gen: Int, now: Long, resolvedAny: Boolean) {
        running = false
        if (gen != generation) return
        if (resolvedAny) lastSuccess = now
    }

    /** 网络切换：旧网络解析的结果不可信（也可能是开机时在断网状态下解析的），尽快重新解析 */
    fun invalidate() {
        generation++
        lastSuccess = null
        lastAttempt = null
    }
}
