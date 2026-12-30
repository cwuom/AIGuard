import Foundation

/// mihomo 里的策略组名称。闸门组只给守护进程用，界面不展示
public enum GroupName {
    public static let proxy = "节点选择"
    public static let auto = "自动选择"
    public static let gateAI = "AIGUARD-GATE-AI"
    public static let gateMain = "AIGUARD-GATE-MAIN"
    public static let gateDirect = "AIGUARD-GATE-DIRECT"
    /// 大陆流量闸门：智能分流=DIRECT，全局=节点选择，软熔断=DIRECT，硬熔断=REJECT
    public static let gateCN = "AIGUARD-GATE-CN"
    public static let internalPrefix = "AIGUARD-"
    public static let providerName = "sub"
}

/// TUN 与 fake-ip 网段。mihomo 固定拿 fake-ip-range 的第一个地址当 TUN 地址（不能单独设置），所以整段放进 RFC 1918 私网：
/// 浏览器的 WebRTC 会把 TUN 地址当本机候选地址交给网页，私网地址会被换成 mDNS 名字、检测站也不算泄漏；
/// 以前的 198.18.0.1 是 Clash 系代理的特征地址，网页一看就知道在用代理
public enum TunNetwork {
    public static let fakeIPRange = "172.19.0.1/16"
    public static let cidr = "172.19.0.0/16"
    public static let address = "172.19.0.1"
    /// 系统 DNS 锁定的地址，在 TUN 的 /30 里，由 dns-hijack 接管
    public static let dns = "172.19.0.2"
    /// 1.2.3 之前的 TUN DNS，升级时也要认作自己设的
    public static let legacyDNS = "198.18.0.2"

    /// 内核解析出的 fake-ip（含旧网段）不是真实服务器地址
    public static func isFakeIP(_ ip: String) -> Bool {
        ip.hasPrefix("172.19.") || ip.hasPrefix("198.18.") || ip.hasPrefix("198.19.")
    }
}

/// 守护进程运行期参数（端口、密钥等），与用户设置分开
public struct CoreRuntime: Sendable, Equatable {
    public var controllerPort: Int
    public var secret: String
    public var listenerUser: String
    public var listenerPassword: String
    /// 带认证的探测入站，直通「节点选择」，不经过规则和闸门（心跳长连接、出口检测、订阅下载用）
    public var probePort: Int
    public var directProbePort: Int
    public var tunDevice: String
    public var tunEnabled: Bool
    public var hasSubscription: Bool

    public init(controllerPort: Int = 19097, secret: String, listenerUser: String = "aiguard", listenerPassword: String,
                probePort: Int = 17892, directProbePort: Int = 17893,
                tunDevice: String = "utun199", tunEnabled: Bool = true, hasSubscription: Bool) {
        self.controllerPort = controllerPort
        self.secret = secret
        self.listenerUser = listenerUser
        self.listenerPassword = listenerPassword
        self.probePort = probePort
        self.directProbePort = directProbePort
        self.tunDevice = tunDevice
        self.tunEnabled = tunEnabled
        self.hasSubscription = hasSubscription
    }
}

public enum MihomoConfigBuilder {
    /// 订阅里的流量/到期提示「节点」
    static let infoNodeWords = "剩余|流量|到期|过期|有效期|expire|官网|网址|重置|套餐|订阅|traffic|频道|群组|telegram|客服|公告"

    /// 按出口禁区生成节点排除正则：禁区里的地区不会被自动选中，避免反复熔断
    public static func excludeFilter(regions: [String], extra: [String] = []) -> String {
        var parts = regions.map { RegionNames.nodePattern($0) }
        parts += extra
        parts.append(infoNodeWords)
        return "(?i)(" + parts.joined(separator: "|") + ")"
    }

    /// 单线路的节点排除：出口禁区 + 回国/直连 + AI 服务不支持的俄罗斯
    public static func nodeExcludeFilter(_ s: GuardSettings) -> String {
        excludeFilter(regions: s.sanitized().forbiddenRegions, extra: ["回国|直连|俄罗斯|russia"])
    }

    static let privateCIDRs = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
                               "100.64.0.0/10", "127.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32"]
    static let quicReject = "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"
    /// STUN/TURN 标准端口（含 TLS）与 Google STUN 端口：TCP 的 TURN 也能拿到本机出口 IP
    static let webRTCPorts = "3478/3479/5349/5350/19302-19309"
    static let testURL = "http://cp.cloudflare.com/generate_204"
    public static let autoCheckIntervalSeconds = 600
    // DNS 服务器全部用 IP，不依赖系统解析；连接方式写死在 # 后缀里，不经过分流规则和闸门，
    // 熔断时（闸门 REJECT）内核自己的解析仍然可用，订阅下载和节点探测不会被卡住
    static let domesticDoH = ["https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"]
    static let foreignDoH = ["https://1.1.1.1/dns-query#\(GroupName.proxy)", "https://8.8.8.8/dns-query#\(GroupName.proxy)"]

    /// 智能分流下强制走代理的域名：内置检测站 + 用户名单。
    /// 用户直连名单的规则排在前面，被它（本身或父域）覆盖的域名路由上本来就直连，DNS 也不能再给它走代理
    public static func forceProxyDomains(_ s: GuardSettings) -> [String] {
        let direct = DomainSanitizer.clean(s.customDirectDomains)
        return DomainSanitizer.clean(ForceProxyCatalog.suffixes + s.customProxyDomains).filter { d in
            !direct.contains { d == $0 || d.hasSuffix("." + $0) }
        }
    }

    public static func effectiveMode(_ settings: GuardSettings, _ rt: CoreRuntime) -> ProxyMode {
        rt.hasSubscription ? settings.mode : .direct
    }

    /// captive=true 表示 Wi-Fi 登录模式：直连且不限大陆，方便打开认证页（AI 仍拒绝）。
    /// captiveInterface 是当前物理网卡，登录模式下用它的 DHCP DNS 解析认证页
    public static func build(settings raw: GuardSettings, runtime rt: CoreRuntime, captive: Bool = false,
                             captiveInterface: String? = nil) -> String {
        let s = raw.sanitized()
        let mode = captive ? .direct : effectiveMode(s, rt)
        var y = YAMLWriter()

        y.line("mixed-port: \(s.mixedPort)")
        y.line("allow-lan: false")
        y.line("mode: rule")
        y.line("log-level: warning")
        y.line("ipv6: false")
        y.line("unified-delay: true")
        y.line("tcp-concurrent: true")
        y.line("find-process-mode: off")
        y.line("geo-auto-update: false")
        y.line("external-controller: \(q("127.0.0.1:\(rt.controllerPort)"))")
        y.line("secret: \(q(rt.secret))")
        y.line("skip-auth-prefixes: []")
        y.line("profile:")
        y.line("  store-selected: true")
        y.line("  store-fake-ip: true")

        // TUN：接管全部流量，并由内核把系统 DNS 指向 TUN（macOS 无法劫持发往局域网的 DNS）
        y.line("tun:")
        y.line("  enable: \(rt.tunEnabled)")
        y.line("  stack: mixed")
        y.line("  device: \(q(rt.tunDevice))")
        y.line("  auto-route: true")
        y.line("  auto-detect-interface: true")
        y.line("  dns-mode: hijack")
        y.line("  dns-hijack: [\(q("any:53")), \(q("tcp://any:53"))]")

        y.line("sniffer:")
        y.line("  enable: true")
        y.line("  force-dns-mapping: true")
        y.line("  parse-pure-ip: true")
        y.line("  override-destination: true")
        y.line("  sniff:")
        y.line("    HTTP: {ports: [80, 8080-8880]}")
        y.line("    TLS: {ports: [443, 8443]}")
        y.line("    QUIC: {ports: [443, 8443]}")
        y.line("  skip-domain: [\(q("+.push.apple.com")), \(q("Mijia Cloud"))]")

        y.line("dns:")
        y.line("  enable: true")
        y.line("  listen: \(q("127.0.0.1:1053"))")
        y.line("  ipv6: false")
        y.line("  cache-algorithm: arc")
        y.line("  enhanced-mode: fake-ip")
        y.line("  fake-ip-range: \(TunNetwork.fakeIPRange)")
        y.line("  fake-ip-filter-mode: blacklist")
        // NTP 域名不能放进过滤表：拿到真实 IP 后域名规则就匹配不到了
        let fakeIPFilter = ["rule-set:cn-site", "*.lan", "*.local", "*.localdomain", "*.home.arpa", "+.msftconnecttest.com",
                            "+.msftncsi.com", "localhost.ptlogin2.qq.com", "+.stun.*.*", "+.stun.*.*.*"]
        y.list("  fake-ip-filter", fakeIPFilter)
        y.list("  default-nameserver", ["223.5.5.5", "119.29.29.29"])
        y.list("  proxy-server-nameserver", domesticDoH)
        y.list("  direct-nameserver", domesticDoH)
        if mode == .proxy && rt.hasSubscription {
            // 境外域名经代理走 DoH，ISP 看不到查询；大陆域名用国内 DoH
            y.list("  nameserver", foreignDoH)
            y.line("  nameserver-policy:")
            // 按书写顺序取第一个匹配，顺序与分流规则一致：用户直连 > 强制代理 > 大陆名单。
            // 直连的域名用国内 DoH，不依赖代理，也不会被父域的强制代理策略带走
            for d in s.customDirectDomains {
                y.line("    \(q("+." + d)): [\(domesticDoH.map(q).joined(separator: ", "))]")
            }
            // 强制代理的域名必须排在大陆名单前面，否则会被国内 DoH 解析
            for d in forceProxyDomains(s) {
                y.line("    \(q("+." + d)): [\(foreignDoH.map(q).joined(separator: ", "))]")
            }
            y.line("    \(q("rule-set:cn-site")): [\(domesticDoH.map(q).joined(separator: ", "))]")
        } else if captive, let iface = captiveInterface, iface.range(of: "^en[0-9]{1,3}$", options: .regularExpression) != nil {
            // 酒店认证页通常只能用 DHCP 下发的 DNS 解析
            y.list("  nameserver", ["dhcp://\(iface)"] + domesticDoH)
        } else {
            y.list("  nameserver", domesticDoH)
        }

        if rt.hasSubscription {
            y.line("proxy-providers:")
            y.line("  \(GroupName.providerName):")
            y.line("    type: file")
            y.line("    path: \(q("./providers/sub.yaml"))")
            y.line("    health-check: {enable: false}")
        }

        y.line("rule-providers:")
        for r in BundledRuleSets.all {
            y.line("  \(r.provider): {type: file, behavior: \(r.behavior), format: mrs, path: \(q("./rules/\(r.file)"))}")
        }

        y.line("proxy-groups:")
        if rt.hasSubscription {
            let exclude = nodeExcludeFilter(s)
            group(&y, name: GroupName.proxy, type: "select", proxies: [GroupName.auto], use: true, exclude: exclude)
            // fallback 只在当前节点失效时才换线，出口 IP 最稳定，AI 账号不容易触发风控。
            // 体检要经每个节点握手一次，是最大的额外流量：平时 10 分钟一次，
            // 当前节点连续失败由内核（max-failed-times）和守护进程（心跳失败）立即触发体检，换线速度不受影响
            group(&y, name: GroupName.auto, type: "fallback", proxies: [], use: true, exclude: exclude,
                  extra: ["url: \(q(testURL))", "interval: \(autoCheckIntervalSeconds)", "timeout: 3000",
                          "max-failed-times: 2", "lazy: false", "expected-status: 204"])
            group(&y, name: GroupName.gateAI, type: "select", proxies: [GroupName.proxy, "REJECT"])
            // 主闸门不含 DIRECT：任何熔断都不会让境外流量（包括名单外的 AI）直连
            group(&y, name: GroupName.gateMain, type: "select", proxies: [GroupName.proxy, "REJECT"])
            group(&y, name: GroupName.gateCN, type: "select", proxies: ["DIRECT", GroupName.proxy, "REJECT"])
        } else {
            group(&y, name: GroupName.gateAI, type: "select", proxies: ["REJECT"])
            group(&y, name: GroupName.gateMain, type: "select", proxies: ["REJECT"])
            group(&y, name: GroupName.gateCN, type: "select", proxies: ["DIRECT", "REJECT"])
        }
        group(&y, name: GroupName.gateDirect, type: "select", proxies: ["DIRECT", "REJECT"])

        // 探测/订阅专用入站：绕过闸门直连指定策略组，带认证防止其他程序借道
        y.line("listeners:")
        func listener(_ name: String, _ port: Int, _ proxy: String) {
            y.line("  - name: \(q(name))")
            y.line("    type: http")
            y.line("    listen: \(q("127.0.0.1"))")
            y.line("    port: \(port)")
            y.line("    proxy: \(q(proxy))")
            y.line("    users: [{username: \(q(rt.listenerUser)), password: \(q(rt.listenerPassword))}]")
        }
        if rt.hasSubscription {
            listener("aiguard-probe", rt.probePort, GroupName.proxy)
        }
        listener("aiguard-direct", rt.directProbePort, "DIRECT")

        y.list("rules", rules(settings: s, mode: mode, captive: captive))
        return y.text
    }

    public static func rules(settings s: GuardSettings, mode: ProxyMode, captive: Bool = false) -> [String] {
        var r: [String] = []
        for cidr in privateCIDRs { r.append("IP-CIDR,\(cidr),DIRECT,no-resolve") }

        let aiTarget = mode == .proxy ? GroupName.gateAI : "REJECT"
        if mode == .proxy {
            // QUIC 一律拒绝：境外 QUIC 经代理不稳定，大陆 QUIC 也可能是 WebRTC 的 TURN；浏览器会立即回落 TCP
            r.append(quicReject)
        }
        for line in AIRuleCatalog.ruleLines(disabled: s.disabledAICategories, custom: s.customAIDomains) {
            r.append(line.hasPrefix("IP-CIDR") ? "\(line),\(aiTarget),no-resolve" : "\(line),\(aiTarget)")
        }
        r.append("DOMAIN-SUFFIX,local,DIRECT")
        r.append("DOMAIN-SUFFIX,lan,DIRECT")
        for d in s.customDirectDomains { r.append("DOMAIN-SUFFIX,\(d),\(GroupName.gateDirect)") }
        if mode == .proxy {
            // WebRTC 防泄漏：网页可以让浏览器向大陆的 STUN/TURN 服务器发 UDP，直连就会把本机真实 IP 回报给网页。
            // 所以大陆名单之前，剩下的 UDP 和 STUN/TURN 端口全部走主闸门（代理；熔断时拒绝），绝不直连
            r.append("NETWORK,UDP,\(GroupName.gateMain)")
            r.append("DST-PORT,\(webRTCPorts),\(GroupName.gateMain)")
        }

        switch mode {
        case .direct where s.directOnlyMainland && !captive:
            // 只放行大陆：名单之外的 AI 服务也到不了。大陆名单误收的境外站点在它之前拒绝
            for d in forceProxyDomains(s) { r.append("DOMAIN-SUFFIX,\(d),REJECT") }
            r.append("RULE-SET,cn-site,\(GroupName.gateDirect)")
            r.append("RULE-SET,cn-ip,\(GroupName.gateDirect)")
            r.append("MATCH,REJECT")
        case .direct:
            r.append("MATCH,\(GroupName.gateDirect)")
        case .proxy:
            // 大陆名单会误收境外站点，强制代理的域名必须排在它前面；走主闸门，熔断时一并拒绝
            for d in forceProxyDomains(s) { r.append("DOMAIN-SUFFIX,\(d),\(GroupName.gateMain)") }
            // 智能/全局的区别由大陆闸门决定，切换分流方式不需要重载配置
            r.append("RULE-SET,cn-site,\(GroupName.gateCN)")
            r.append("RULE-SET,cn-ip,\(GroupName.gateCN)")
            r.append("MATCH,\(GroupName.gateMain)")
        }
        return r
    }

    private static func group(_ y: inout YAMLWriter, name: String, type: String, proxies: [String], use: Bool = false,
                              exclude: String? = nil, extra: [String] = []) {
        y.line("  - name: \(q(name))")
        y.line("    type: \(type)")
        if !proxies.isEmpty { y.line("    proxies: [\(proxies.map(q).joined(separator: ", "))]") }
        if use {
            y.line("    use: [\(q(GroupName.providerName))]")
            // 节点名无法判断是否直连，过滤后为空时也不能回退到内核默认的 COMPATIBLE
            y.line("    exclude-type: direct")
            y.line("    empty-fallback: REJECT")
        }
        if let exclude { y.line("    exclude-filter: \(q(exclude))") }
        for e in extra { y.line("    \(e)") }
    }
}

/// YAML 双引号标量与 JSON 字符串兼容，统一用它转义，避免节点名/正则破坏结构
public func q(_ s: String) -> String {
    var out = "\""
    for u in s.unicodeScalars {
        switch u {
        case "\"": out += "\\\""
        case "\\": out += "\\\\"
        case "\n": out += "\\n"
        case "\r": out += "\\r"
        case "\t": out += "\\t"
        default:
            if u.value < 0x20 { out += String(format: "\\u%04X", u.value) } else { out.unicodeScalars.append(u) }
        }
    }
    return out + "\""
}

struct YAMLWriter {
    private(set) var text = ""
    mutating func line(_ s: String) { text += s + "\n" }
    mutating func list(_ key: String, _ items: [String]) {
        let indent = String(key.prefix { $0 == " " })
        if items.isEmpty { line("\(key): []"); return }
        line("\(key):")
        for i in items { line("\(indent)  - \(q(i))") }
    }
}
