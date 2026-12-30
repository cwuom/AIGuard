/// 配置写入、内核确认都完成后才允许解除保护，过期的异步结果不能替新规则确认
package struct CoreConfigurationState: Sendable {
    private var revision = 0
    private var hotReload = false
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

    package mutating func begin(hotReload: Bool = false) -> Int {
        revision += 1
        self.hotReload = hotReload
        applying = true
        return revision
    }

    package func isCurrent(_ attempt: Int) -> Bool {
        applying && revision == attempt
    }

    package mutating func fail(_ attempt: Int, message: String) {
        guard isCurrent(attempt) else { return }
        failure = message
        applying = false
    }

    package mutating func confirm(_ attempt: Int) {
        guard isCurrent(attempt) else { return }
        cancel()
    }

    package mutating func cancel() {
        applying = false
        failure = nil
    }
}
