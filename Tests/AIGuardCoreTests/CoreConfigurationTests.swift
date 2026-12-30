import Testing
@testable import AIGuardCore

struct CoreConfigurationTests {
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
