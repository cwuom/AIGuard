package com.aiguard.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AllowListScheduleTest {
    private val t0 = 1_000_000L

    /** 回归：开机时网络还没就绪，第一次解析全部失败，旧逻辑要等 10 分钟才重试，白名单熔断期间节点一直连不上 */
    @Test
    fun failedFirstRefreshRetriesQuickly() {
        val s = AllowListSchedule()
        assertTrue(s.due(t0, tripped = true))
        s.finish(s.begin(t0), t0 + 100, resolvedAny = false)
        assertFalse(s.due(t0 + 5_000, tripped = true))
        assertTrue(s.due(t0 + 15_000, tripped = true))
    }

    /** 回归：开机后网络才连上，换网必须让例外表立即重新解析 */
    @Test
    fun networkChangeForcesImmediateRefresh() {
        val s = AllowListSchedule()
        s.finish(s.begin(t0), t0, resolvedAny = true)
        assertFalse(s.due(t0 + 1_000, tripped = true))
        s.invalidate()
        assertTrue(s.due(t0 + 1_000, tripped = true))
    }

    @Test
    fun resultFromBeforeNetworkChangeIsNotTrusted() {
        val s = AllowListSchedule()
        val gen = s.begin(t0)
        assertFalse("刷新进行中不重复发起", s.due(t0 + 20_000, tripped = true))
        s.invalidate()
        s.finish(gen, t0 + 1_000, resolvedAny = true)
        assertTrue(s.due(t0 + 1_000, tripped = true))
    }

    @Test
    fun trippedRefreshesMoreOftenThanNormal() {
        val s = AllowListSchedule()
        s.finish(s.begin(t0), t0, resolvedAny = true)
        assertFalse(s.due(t0 + 119_000, tripped = true))
        assertTrue(s.due(t0 + 120_000, tripped = true))
        assertFalse(s.due(t0 + 120_000, tripped = false))
        assertTrue(s.due(t0 + 600_000, tripped = false))
    }

    @Test
    fun failureAfterSuccessRetriesQuickly() {
        val s = AllowListSchedule()
        s.finish(s.begin(t0), t0, resolvedAny = true)
        val t1 = t0 + 120_000
        s.finish(s.begin(t1), t1, resolvedAny = false)
        assertFalse(s.due(t1 + 10_000, tripped = true))
        assertTrue(s.due(t1 + 15_000, tripped = true))
    }
}
