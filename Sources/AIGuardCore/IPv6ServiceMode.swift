import Foundation

package enum IPv6ServiceMode: String {
    case automatic = "Automatic"
    case linkLocal = "LinkLocal"
    case off = "Off"
    case manual = "Manual"
    case unknown = "Unknown"

    package init(info: String) {
        guard let line = info.split(separator: "\n").first(where: { $0.hasPrefix("IPv6:") }) else {
            self = .unknown
            return
        }
        let v = line.dropFirst(5).trimmingCharacters(in: .whitespaces).lowercased()
        if v.hasPrefix("automatic") { self = .automatic }
        else if v.hasPrefix("off") { self = .off }
        else if v.hasPrefix("link") { self = .linkLocal }
        else if v.hasPrefix("manual") { self = .manual }
        else { self = .unknown }
    }

    package func protection(saved: String?) -> (argument: String?, backup: String?) {
        let validBackup = saved == Self.automatic.rawValue || saved == Self.linkLocal.rawValue
        switch self {
        case .automatic:
            return ("-setv6LinkLocal", validBackup ? saved : rawValue)
        case .off where validBackup:
            // 旧版会关闭链路本地 IPv6，只有备份能证明这个服务原本启用了 IPv6
            return ("-setv6LinkLocal", saved)
        case .manual:
            return (nil, nil)
        default:
            return (nil, saved)
        }
    }

    package func restoreArgument(saved: String) -> String? {
        guard self != .manual, self != .unknown, saved != rawValue else { return nil }
        switch Self(rawValue: saved) {
        case .automatic: return "-setv6automatic"
        case .linkLocal: return "-setv6LinkLocal"
        default: return nil
        }
    }
}
