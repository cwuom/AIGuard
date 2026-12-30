import Foundation

/// 配置写入、内核确认都完成后才允许解除保护，过期的异步结果不能替新规则确认
package struct CoreConfigurationState: Sendable {
    private var revision = 0
    private var hotReload = false
    package private(set) var confirmedRevision: Int?
    package private(set) var pendingLoginUntil: Date?
    package private(set) var applying = false
    package private(set) var failure: String?

    package init() {}

    package var phaseOverride: GuardPhase? {
        if failure != nil { return .error }
        return applying ? .starting : nil
    }

    package var policyOverride: PFPolicy? {
        // 正常热更新沿用现有保护，避免不必要地清空整台机器的 PF 连接状态
        (applying && !hotReload) || failure != nil ? .lockdown : nil
    }

    package mutating func begin(hotReload: Bool = false, loginUntil: Date? = nil) -> Int {
        revision += 1
        confirmedRevision = nil
        // 重试和新请求不能继承尚未确认的临时直连
        pendingLoginUntil = loginUntil
        self.hotReload = hotReload
        applying = true
        return revision
    }

    package func isCurrent(_ attempt: Int) -> Bool {
        applying && revision == attempt
    }

    package func isConfirmed(_ attempt: Int, coreRunning: Bool, apiUp: Bool) -> Bool {
        confirmedRevision == attempt && coreRunning && apiUp
    }

    package func loginExpired(_ attempt: Int, now: Date) -> Bool {
        guard confirmedRevision == attempt, let until = pendingLoginUntil else { return false }
        return now >= until
    }

    package mutating func takeLoginDeadline(_ attempt: Int) -> Date? {
        guard confirmedRevision == attempt else { return nil }
        defer { pendingLoginUntil = nil }
        return pendingLoginUntil
    }

    package mutating func fail(_ attempt: Int, message: String) {
        guard isCurrent(attempt) || confirmedRevision == attempt else { return }
        confirmedRevision = nil
        pendingLoginUntil = nil
        failure = message
        applying = false
    }

    package mutating func confirm(_ attempt: Int) {
        guard isCurrent(attempt) else { return }
        applying = false
        failure = nil
        confirmedRevision = attempt
    }

    package mutating func cancel() {
        confirmedRevision = nil
        pendingLoginUntil = nil
        applying = false
        failure = nil
    }
}
