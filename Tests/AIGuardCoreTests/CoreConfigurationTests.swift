import Foundation
import Testing
@testable import AIGuardCore

struct CoreConfigurationTests {
    @Test func loginExpiresAtTheDeadlineEvenWhenGateConfirmationIsLate() {
        var state = CoreConfigurationState()
        let until = Date(timeIntervalSince1970: 300)
        let attempt = state.begin(loginUntil: until)
        state.confirm(attempt)
        #expect(!state.loginExpired(attempt, now: until.addingTimeInterval(-0.001)))
        #expect(state.loginExpired(attempt, now: until))
        #expect(state.loginExpired(attempt, now: until.addingTimeInterval(1)))
        let restore = state.begin()
        #expect(state.pendingLoginUntil == nil)
        state.fail(restore, message: "恢复失败")
        #expect(state.policyOverride == .lockdown)
        #expect(state.failure == "恢复失败")
    }

    @Test func expiredRequestCannotRestoreOverNewerLogin() {
        var state = CoreConfigurationState()
        let until = Date(timeIntervalSince1970: 300)
        let old = state.begin(loginUntil: until)
        state.confirm(old)
        let newer = state.begin(loginUntil: until)
        state.confirm(newer)
        #expect(!state.loginExpired(old, now: until))
        #expect(state.pendingLoginUntil == until)
        #expect(state.loginExpired(newer, now: until))
    }

    @Test func onlyCurrentLoginMayCommitItsDeadline() {
        var state = CoreConfigurationState()
        let until = Date(timeIntervalSince1970: 300)
        let first = state.begin(loginUntil: until)
        state.confirm(first)
        let newer = state.begin(loginUntil: until.addingTimeInterval(60))
        state.confirm(newer)
        #expect(state.takeLoginDeadline(first) == nil)
        #expect(state.takeLoginDeadline(newer) == until.addingTimeInterval(60))
        #expect(state.pendingLoginUntil == nil)
    }

    @Test func failedCancelledAndSupersededLoginDoNotSurviveRetry() {
        var state = CoreConfigurationState()
        let until = Date(timeIntervalSince1970: 300)
        let first = state.begin(loginUntil: until)
        state.fail(first, message: "写入失败")
        #expect(state.pendingLoginUntil == nil)
        _ = state.begin(loginUntil: until)
        state.cancel()
        #expect(state.pendingLoginUntil == nil)
        _ = state.begin(loginUntil: until)
        let retry = state.begin()
        state.confirm(retry)
        #expect(state.takeLoginDeadline(retry) == nil)
    }

    @Test func gateCompletionRequiresLiveConfirmedCore() {
        var state = CoreConfigurationState()
        let attempt = state.begin()
        #expect(!state.isConfirmed(attempt, coreRunning: true, apiUp: true))
        state.confirm(attempt)
        #expect(state.isConfirmed(attempt, coreRunning: true, apiUp: true))
        #expect(!state.isConfirmed(attempt, coreRunning: false, apiUp: true))
        #expect(!state.isConfirmed(attempt, coreRunning: true, apiUp: false))
        state.fail(attempt, message: "内核已退出")
        #expect(state.policyOverride == .lockdown)
        #expect(!state.isConfirmed(attempt, coreRunning: true, apiUp: true))
    }

    @Test func staleGateCompletionCannotConfirmNewerFailureOrSuccess() {
        var state = CoreConfigurationState()
        let old = state.begin()
        state.confirm(old)
        let replacement = state.begin()
        #expect(!state.isConfirmed(old, coreRunning: true, apiUp: true))
        state.fail(replacement, message: "配置写入失败")
        #expect(!state.isConfirmed(old, coreRunning: true, apiUp: true))
        let retry = state.begin()
        state.confirm(retry)
        state.fail(old, message: "旧请求超时")
        #expect(!state.isConfirmed(old, coreRunning: true, apiUp: true))
        #expect(state.isConfirmed(retry, coreRunning: true, apiUp: true))
    }

    @Test func cancellingDuringGateApplicationInvalidatesConfirmation() {
        var state = CoreConfigurationState()
        let attempt = state.begin()
        state.confirm(attempt)
        state.cancel()
        #expect(!state.isConfirmed(attempt, coreRunning: true, apiUp: true))
        #expect(state.confirmedRevision == nil)
    }

    @Test func failureOverridesHealthyStatusAndPermissiveFirewallUntilRecovery() {
        var state = CoreConfigurationState()
        let initial = state.begin()
        state.confirm(initial)
        #expect(state.phaseOverride == nil)
        #expect(state.policyOverride == nil)

        let reload = state.begin(hotReload: true)
        #expect(state.policyOverride == nil)
        state.fail(reload, message: "配置校验失败")
        #expect(state.phaseOverride == .error)
        #expect(state.policyOverride == .lockdown)
        #expect(state.failure == "配置校验失败")

        let retry = state.begin(hotReload: true)
        #expect(state.policyOverride == .lockdown)
        #expect(state.phaseOverride != .protected)
        state.confirm(retry)
        #expect(state.failure == nil)
        #expect(state.policyOverride == nil)
        #expect(state.phaseOverride == nil)
    }

    @Test func coldStartAndFallbackHoldUntilNewCoreConfirms() {
        var state = CoreConfigurationState()
        let launch = state.begin()
        #expect(state.policyOverride == .lockdown)
        state.confirm(launch)
        let reload = state.begin(hotReload: true)
        #expect(state.policyOverride == nil)
        let replacement = state.begin()
        state.confirm(reload)
        #expect(state.policyOverride == .lockdown)
        state.confirm(replacement)
        #expect(state.policyOverride == nil)
    }

    @Test func emergencyPolicyIsSelfContainedAndFitsInAnEmptyPipe() {
        let rules = PFRulesBuilder.rules(for: .lockdown)
        #expect(!rules.contains(" file "))
        #expect(rules.utf8.count <= 4096)
    }

    @Test func olderResultsCannotReopenAfterNewerFailureOrUndoRecovery() {
        var state = CoreConfigurationState()
        let old = state.begin()
        let latest = state.begin()
        state.fail(latest, message: "写入失败")
        state.confirm(old)
        state.confirm(latest)
        #expect(state.policyOverride == .lockdown)
        #expect(state.phaseOverride == .error)

        let retry = state.begin()
        state.confirm(retry)
        state.fail(old, message: "过期错误")
        #expect(state.failure == nil)
        #expect(state.phaseOverride == nil)
    }

    @Test func disablingProtectionInvalidatesOutstandingRequests() {
        var state = CoreConfigurationState()
        let pending = state.begin()
        #expect(state.phaseOverride == .starting)
        state.cancel()
        state.fail(pending, message: "过期错误")
        #expect(!state.isCurrent(pending))
        #expect(state.policyOverride == nil)
        #expect(state.phaseOverride == nil)
    }
}
