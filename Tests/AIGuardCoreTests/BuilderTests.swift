import Foundation
import Testing
@testable import AIGuardCore

private let runtime = CoreRuntime(secret: "s3cret", listenerPassword: "pw\"x", hasSubscription: true)

private func repoRoot() -> URL {
    URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
}

private func run(_ path: String, _ args: [String]) throws -> (Int32, String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = args
    let pipe = Pipe()
    p.standardOutput = pipe
    p.standardError = pipe
    try p.run()
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return (p.terminationStatus, String(decoding: data, as: UTF8.self))
}

struct ConfigBuilderTests {
    @Test func subscriptionGroupsExcludeDirectAndRejectEmptyResults() throws {
        let yaml = MihomoConfigBuilder.build(settings: GuardSettings(), runtime: runtime)
        for name in [GroupName.proxy, GroupName.auto] {
            let start = try #require(yaml.range(of: "  - name: \"\(name)\"")?.upperBound)
            let group = yaml[start...].components(separatedBy: "  - name:")[0]
            #expect(group.contains("    use: [\"sub\"]\n"))
            #expect(group.contains("    exclude-type: direct\n"))
            #expect(group.contains("    empty-fallback: REJECT\n"))
        }
    }

    /// 省流量：节点体检要经每个节点握手，必须是稀疏的，靠失败次数触发即时体检保证换线速度
    @Test func autoGroupHealthCheckIsSparseButReactive() {
        let yaml = MihomoConfigBuilder.build(settings: GuardSettings(), runtime: runtime)
        let auto = yaml.components(separatedBy: "  - name: \"\(GroupName.auto)\"")[1].components(separatedBy: "  - name:")[0]
        #expect(auto.contains("interval: \(MihomoConfigBuilder.autoCheckIntervalSeconds)"))
        #expect(MihomoConfigBuilder.autoCheckIntervalSeconds >= 300)
        #expect(auto.contains("max-failed-times: 2"))
        #expect(!yaml.contains("health-check: {enable: true"), "订阅节点不能再单独体检一遍")
        #expect(GuardSettings().routing == .smart)
    }

    @Test func aiRulesComeBeforeMainlandDirectRules() {
        let rules = MihomoConfigBuilder.rules(settings: GuardSettings(), mode: .proxy)
        let firstAI = rules.firstIndex { $0 == "DOMAIN-SUFFIX,claude.ai,\(GroupName.gateAI)" }
        let cn = rules.firstIndex { $0.hasPrefix("RULE-SET,cn-site") }
        #expect(firstAI != nil && cn != nil && firstAI! < cn!)
        #expect((firstAI ?? rules.count) < (rules.firstIndex(of: "DOMAIN-SUFFIX,lan,DIRECT") ?? 0))
        #expect(rules.last == "MATCH,\(GroupName.gateMain)")
        #expect(rules.contains("IP-CIDR,160.79.104.0/21,\(GroupName.gateAI),no-resolve"))
        #expect(rules.contains("IP-CIDR6,2607:6bc0::/32,\(GroupName.gateAI),no-resolve"))
        // AI 规则绝不能指向 DIRECT
        #expect(!rules.contains { $0.contains("anthropic") && $0.hasSuffix(",DIRECT") })
    }

    @Test func directModeRejectsAIAndNeverProxies() {
        let rules = MihomoConfigBuilder.rules(settings: GuardSettings(), mode: .direct)
        #expect(rules.contains("DOMAIN-SUFFIX,openai.com,REJECT"))
        #expect(rules.contains("DOMAIN-KEYWORD,claude,REJECT"))
        #expect(rules.last == "MATCH,REJECT")
        #expect(!rules.contains { $0.contains(GroupName.gateMain) || $0.contains(GroupName.gateAI) })
    }

    @Test func mainlandRulesGoThroughCNGateInBothRoutings() {
        for routing in RoutingMode.allCases {
            var s = GuardSettings()
            s.routing = routing
            let rules = MihomoConfigBuilder.rules(settings: s, mode: .proxy)
            #expect(rules.contains("RULE-SET,cn-site,\(GroupName.gateCN)"))
            #expect(rules.contains("RULE-SET,cn-ip,\(GroupName.gateCN)"))
            #expect(!rules.contains { $0.hasSuffix(",DIRECT") && !$0.hasPrefix("IP-CIDR") && !$0.hasPrefix("DOMAIN-SUFFIX,l") })
        }
        // 主闸门永远不含 DIRECT
        let yaml = MihomoConfigBuilder.build(settings: GuardSettings(), runtime: runtime)
        #expect(yaml.contains("name: \"\(GroupName.gateMain)\"\n    type: select\n    proxies: [\"\(GroupName.proxy)\", \"REJECT\"]"))
    }

    @Test func strictDirectOnlyAllowsMainland() {
        let strict = MihomoConfigBuilder.rules(settings: GuardSettings(), mode: .direct)
        #expect(strict.suffix(3) == ["RULE-SET,cn-site,\(GroupName.gateDirect)", "RULE-SET,cn-ip,\(GroupName.gateDirect)", "MATCH,REJECT"])
        // Wi-Fi 登录模式不限大陆，但 AI 仍然拒绝
        let captive = MihomoConfigBuilder.rules(settings: GuardSettings(), mode: .direct, captive: true)
        #expect(captive.last == "MATCH,\(GroupName.gateDirect)")
        #expect(captive.contains("DOMAIN-SUFFIX,claude.ai,REJECT"))
        var loose = GuardSettings()
        loose.directOnlyMainland = false
        #expect(MihomoConfigBuilder.rules(settings: loose, mode: .direct).last == "MATCH,\(GroupName.gateDirect)")
    }

    @Test func disabledCategoryAndCustomDomains() {
        var s = GuardSettings()
        s.disabledAICategories = ["google-strict"]
        s.customAIDomains = ["https://Example-AI.dev/path", "bad domain", "*.foo.ai"]
        s.customDirectDomains = ["corp.internal.cn"]
        let rules = MihomoConfigBuilder.rules(settings: s.sanitized(), mode: .proxy)
        #expect(!rules.contains("DOMAIN-SUFFIX,google.com,\(GroupName.gateAI)"))
        #expect(rules.contains("DOMAIN-SUFFIX,gemini.google.com,\(GroupName.gateAI)"))
        #expect(rules.contains("DOMAIN-SUFFIX,example-ai.dev,\(GroupName.gateAI)"))
        #expect(rules.contains("DOMAIN-SUFFIX,foo.ai,\(GroupName.gateAI)"))
        #expect(!rules.contains { $0.contains("bad domain") })
        #expect(rules.contains("DOMAIN-SUFFIX,corp.internal.cn,\(GroupName.gateDirect)"))
    }

    /// 回归：geosite:cn 误收了 browserleaks.com，智能分流下检测站直连、暴露了大陆 IP
    @Test func forceProxySitesBeatMainlandList() {
        var s = GuardSettings()
        s.customProxyDomains = ["HTTPS://Leak.Example.org/x", "both.example.com"]
        s.customDirectDomains = ["both.example.com"]
        let rules = MihomoConfigBuilder.rules(settings: s.sanitized(), mode: .proxy)
        let cn = rules.firstIndex(of: "RULE-SET,cn-site,\(GroupName.gateCN)")!
        for d in ["browserleaks.com", "whatismyip.com", "leak.example.org"] {
            let i = rules.firstIndex(of: "DOMAIN-SUFFIX,\(d),\(GroupName.gateMain)")
            #expect(i != nil && i! < cn, "\(d) 必须在大陆名单之前强制走代理")
        }
        // 用户明确要求直连的以直连为准
        #expect(rules.contains("DOMAIN-SUFFIX,both.example.com,\(GroupName.gateDirect)"))
        #expect(!rules.contains("DOMAIN-SUFFIX,both.example.com,\(GroupName.gateMain)"))
        // AI 规则仍然最先
        let ai = rules.firstIndex(of: "DOMAIN-SUFFIX,claude.ai,\(GroupName.gateAI)")!
        #expect(ai < rules.firstIndex(of: "DOMAIN-SUFFIX,browserleaks.com,\(GroupName.gateMain)")!)
        // 直连「只放行大陆」时这些境外站点必须在大陆名单之前拒绝；不限大陆或 Wi-Fi 登录时不生成
        let strict = MihomoConfigBuilder.rules(settings: s.sanitized(), mode: .direct)
        let strictCN = strict.firstIndex(of: "RULE-SET,cn-site,\(GroupName.gateDirect)")!
        let reject = strict.firstIndex(of: "DOMAIN-SUFFIX,browserleaks.com,REJECT")
        #expect(reject != nil && reject! < strictCN)
        #expect(!MihomoConfigBuilder.rules(settings: s.sanitized(), mode: .direct, captive: true).contains { $0.contains("browserleaks") })
        var loose = s
        loose.directOnlyMainland = false
        #expect(!MihomoConfigBuilder.rules(settings: loose.sanitized(), mode: .direct).contains { $0.contains("browserleaks") })

        // DNS 同理：nameserver-policy 按书写顺序取第一个匹配，检测站必须先于大陆名单、走境外 DoH
        let yaml = MihomoConfigBuilder.build(settings: s, runtime: runtime)
        let leak = yaml.range(of: "\"+.browserleaks.com\": [\"https://1.1.1.1/dns-query#\(GroupName.proxy)\"")
        let cnPolicy = yaml.range(of: "\"rule-set:cn-site\": [\"https://223.5.5.5")
        #expect(leak != nil && cnPolicy != nil && leak!.lowerBound < cnPolicy!.lowerBound)
        // 直连优先：既在直连又在强制代理里的域名，DNS 只走国内 DoH
        #expect(!yaml.contains("\"+.both.example.com\": [\"https://1.1.1.1"))
        #expect(yaml.contains("\"+.both.example.com\": [\"https://223.5.5.5"))

        // 父域在直连名单里：子域的强制代理在路由上被直连规则先命中，DNS 也必须一致地不走代理
        var parent = GuardSettings()
        parent.customDirectDomains = ["example.net"]
        parent.customProxyDomains = ["a.example.net", "example.network"]
        let forced = MihomoConfigBuilder.forceProxyDomains(parent.sanitized())
        #expect(!forced.contains("a.example.net"))
        #expect(forced.contains("example.network"), "只是后缀字符相同、不是子域的不能被误伤")

        // 反方向：父域强制代理、子域直连。路由上直连规则在前，DNS 也要让子域先命中国内 DoH
        var child = GuardSettings()
        child.customProxyDomains = ["example.org"]
        child.customDirectDomains = ["cdn.example.org"]
        let cy = MihomoConfigBuilder.build(settings: child, runtime: runtime)
        let directDNS = cy.range(of: "\"+.cdn.example.org\": [\"https://223.5.5.5")
        let parentDNS = cy.range(of: "\"+.example.org\": [\"https://1.1.1.1")
        #expect(directDNS != nil && parentDNS != nil && directDNS!.lowerBound < parentDNS!.lowerBound)
        let cr = MihomoConfigBuilder.rules(settings: child.sanitized(), mode: .proxy)
        #expect(cr.firstIndex(of: "DOMAIN-SUFFIX,cdn.example.org,\(GroupName.gateDirect)")!
                < cr.firstIndex(of: "DOMAIN-SUFFIX,example.org,\(GroupName.gateMain)")!)
    }

    @Test func forceProxyCatalogIsClean() {
        let list = ForceProxyCatalog.suffixes
        #expect(DomainSanitizer.clean(list) == list, "内置强制代理名单含非法或重复域名")
        #expect(list.contains("browserleaks.com") && list.contains("whatismyip.com"))
    }

    @Test func noSubscriptionFallsBackToDirect() {
        let rt = CoreRuntime(secret: "s", listenerPassword: "p", hasSubscription: false)
        let yaml = MihomoConfigBuilder.build(settings: GuardSettings(), runtime: rt)
        #expect(!yaml.contains(GroupName.proxy))
        #expect(!yaml.contains("proxy-providers"))
        #expect(yaml.contains("MATCH,REJECT"))
    }

    @Test func quotingEscapesSpecialCharacters() {
        #expect(q("a\"b\\c\nd") == #""a\"b\\c\nd""#)
        let yaml = MihomoConfigBuilder.build(settings: GuardSettings(), runtime: runtime)
        #expect(yaml.contains(#"password: "pw\"x""#))
    }

    @Test func catalogHasNoDuplicateOrMalformedEntries() {
        for c in AIRuleCatalog.all {
            // .google 是 Google 自有顶级域，作为后缀是有意为之
            for d in c.suffixes + c.domains where d != "google" {
                #expect(DomainSanitizer.clean([d]) == [d.lowercased()], "非法域名: \(d) in \(c.id)")
            }
        }
        let lines = AIRuleCatalog.ruleLines(disabled: [], custom: [])
        #expect(Set(lines).count == lines.count)
        #expect(lines.count > 300)
        // 用户提供的清单必须全部覆盖
        for d in ["anthropic.com", "claude.ai", "claude.com", "clau.de", "claudemcpclient.com", "claudemcpcontent.com",
                  "claudeusercontent.com", "sentry.io", "statsigapi.net", "intercom.io", "intercomcdn.com"] {
            #expect(lines.contains("DOMAIN-SUFFIX,\(d)"), "缺少 \(d)")
        }
        for d in ["servd-anthropic-website.b-cdn.net", "anthropic.com.cdn.cloudflare.net", "anthropic.auth0.com",
                  "anthropic-com.ghost.io", "browser-intake-us5-datadoghq.com", "cdn.usefathom.com"] {
            #expect(lines.contains("DOMAIN,\(d)"), "缺少 \(d)")
        }
        #expect(lines.contains("DOMAIN-KEYWORD,datadog") && lines.contains("DOMAIN-KEYWORD,sift"))
        #expect(lines.contains("RULE-SET,ai-anthropic") && lines.contains("RULE-SET,ai-ntp"))
        #expect(lines.contains("AND,((NETWORK,UDP),(DST-PORT,123))"))
    }

    /// 关掉第三方类后，Claude 类里的遥测关键字和官方规则集仍然生效
    @Test func claudeStrictSurvivesThirdPartyToggle() {
        let lines = AIRuleCatalog.ruleLines(disabled: ["third-party"], custom: [])
        for k in ["sentry", "datadog", "sift"] { #expect(lines.contains("DOMAIN-KEYWORD,\(k)")) }
        #expect(lines.contains("RULE-SET,ai-anthropic"))
        let rules = MihomoConfigBuilder.rules(settings: GuardSettings(), mode: .proxy)
        #expect(rules.contains("AND,((NETWORK,UDP),(DST-PORT,123)),\(GroupName.gateAI)"))
        #expect(rules.contains("RULE-SET,ai-ntp,\(GroupName.gateAI)"))
        let yaml = MihomoConfigBuilder.build(settings: GuardSettings(), runtime: runtime)
        #expect(!yaml.contains("ntp.org\""), "NTP 不能出现在 fake-ip 过滤表里")
    }

    private func matcher(_ pattern: String) throws -> (String) -> Bool {
        let re = try NSRegularExpression(pattern: pattern.replacingOccurrences(of: "(?i)", with: ""), options: [.caseInsensitive])
        return { s in re.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) != nil }
    }

    /// 用 ICU 正则近似验证（mihomo 用 regexp2，语法兼容这里用到的环视）
    @Test func nodeFilterFollowsForbiddenRegions() throws {
        let excluded = try matcher(MihomoConfigBuilder.nodeExcludeFilter(GuardSettings()))
        for name in ["🇭🇰 香港 01", "HK01 IEPL", "Hong Kong 02", "广港专线", "澳门 01", "MO-01", "中国 回国",
                     "CN 直连", "剩余流量：100G", "套餐到期：2027-01-01", "HKG-BGP", "俄罗斯 01"] {
            #expect(excluded(name), "应排除: \(name)")
        }
        // 美国不在默认禁区
        for name in ["日本 东京 01", "🇸🇬 Singapore", "Mongolia", "台湾 01", "韩国 首尔", "Germany Frankfurt",
                     "Australia Sydney", "Cyprus 01", "🇺🇸 美国 CN2 GIA", "US-LAX-Hysteria", "USA 02"] {
            #expect(!excluded(name), "不应排除: \(name)")
        }
        // 用户把美国加入禁区后，美国节点按名字排除
        var s = GuardSettings()
        s.forbiddenRegions = ["CN", "HK", "MO", "US"]
        let strict = try matcher(MihomoConfigBuilder.nodeExcludeFilter(s))
        #expect(strict("🇺🇸 美国 CN2 GIA") && strict("US-LAX-Hysteria") && strict("洛杉矶 01"))
    }

    @Test func defaultForbiddenRegionsExcludeUS() {
        let s = GuardSettings().sanitized()
        #expect(s.forbiddenRegions == ["CN", "HK", "MO"])
    }

    /// 回归：熔断（闸门 REJECT）时内核自己的 DNS 不能经过规则，否则订阅下载和节点解析全部失败
    @Test func dnsNeverDependsOnGates() {
        let yaml = MihomoConfigBuilder.build(settings: GuardSettings(), runtime: runtime)
        #expect(!yaml.contains("respect-rules"))
        #expect(yaml.contains("https://1.1.1.1/dns-query#\(GroupName.proxy)"))
        #expect(yaml.contains("https://223.5.5.5/dns-query"))
        #expect(!yaml.contains("dns.alidns.com"), "DNS 服务器必须是 IP，不依赖系统解析")
        // 单线路：只有一个探测入站，没有 AI 线路
        #expect(!yaml.contains("AI 线路"))
        #expect(yaml.contains("name: \"aiguard-probe\""))
    }

    @Test func captiveUsesDHCPDNSOnlyForPhysicalInterface() {
        let ok = MihomoConfigBuilder.build(settings: GuardSettings(), runtime: runtime, captive: true, captiveInterface: "en0")
        #expect(ok.contains("dhcp://en0"))
        let bad = MihomoConfigBuilder.build(settings: GuardSettings(), runtime: runtime, captive: true, captiveInterface: "en0\"; x")
        #expect(!bad.contains("dhcp://"))
    }

    /// 回归：智能分流下发往大陆 STUN 服务器（如 stun.miwifi.com）的 UDP 曾经直连，WebRTC 测试能看到本机真实 IP
    @Test func udpAndWebRTCNeverGoDirectInProxyMode() {
        var s = GuardSettings()
        s.customDirectDomains = ["corp.example.com"]
        let rules = MihomoConfigBuilder.rules(settings: s.sanitized(), mode: .proxy)
        let firstAI = rules.firstIndex { $0 == "DOMAIN-SUFFIX,claude.ai,\(GroupName.gateAI)" }!
        let userDirect = rules.firstIndex(of: "DOMAIN-SUFFIX,corp.example.com,\(GroupName.gateDirect)")!
        let udp = rules.firstIndex(of: "NETWORK,UDP,\(GroupName.gateMain)")!
        let stun = rules.firstIndex(of: "DST-PORT,3478/3479/5349/5350/19302-19309,\(GroupName.gateMain)")!
        let firstDirect = rules.firstIndex { $0.contains(GroupName.gateCN) || $0.hasPrefix("MATCH") }!
        #expect(firstAI < udp && userDirect < udp && udp < firstDirect && stun < firstDirect)
        // QUIC 不分大陆与境外一律拒绝，回落 TCP
        #expect(rules.contains("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"))
        #expect(!rules.contains { $0.contains("NOT,((RULE-SET,cn-site))") })
        // 私有地址的 UDP（局域网投屏、mDNS）仍然直连，且排在 UDP 规则前面
        #expect(rules.firstIndex(of: "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve")! < udp)
        // 直连模式本来就不经代理，不加这两条
        #expect(!MihomoConfigBuilder.rules(settings: s, mode: .direct).contains { $0.hasPrefix("NETWORK,UDP") })
    }

    /// 回归：TUN 地址 198.18.0.1 被 WebRTC 当作本机地址交给网页，检测站判为泄漏，也暴露了在用 Clash 系代理。
    /// mihomo 拿 fake-ip-range 的第一个地址当 TUN 地址，所以整个网段必须在 RFC 1918 私网里
    @Test func tunAddressIsPrivate() {
        let yaml = MihomoConfigBuilder.build(settings: GuardSettings(), runtime: runtime)
        #expect(yaml.contains("  fake-ip-range: 172.19.0.1/16\n"))
        #expect(!yaml.contains("198.18."))
        #expect(TunNetwork.fakeIPRange.hasPrefix(TunNetwork.address + "/"))
        for ip in [TunNetwork.address, TunNetwork.dns] {
            let p = ip.split(separator: ".").compactMap { Int($0) }
            #expect(p[0] == 172 && (16...31).contains(p[1]), "\(ip) 必须在 172.16.0.0/12")
            #expect(ip.hasPrefix("172.19.0."), "TUN 与 DNS 都在 TUN 的 /30 里")
        }
        #expect(TunNetwork.isFakeIP("172.19.3.4") && TunNetwork.isFakeIP("198.18.0.9") && !TunNetwork.isFakeIP("172.20.0.1"))
    }

    /// 生成的配置交给真实内核校验（需要先运行 scripts/fetch-core.sh）
    @Test func generatedConfigsPassMihomoValidation() throws {
        let root = repoRoot()
        let mihomo = root.appendingPathComponent("Vendor/mihomo").path
        guard FileManager.default.isExecutableFile(atPath: mihomo) else { return }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("aiguard-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("providers"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("rules"), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        for f in BundledRuleSets.files {
            try FileManager.default.copyItem(at: root.appendingPathComponent("Vendor/rules/\(f)"),
                                             to: dir.appendingPathComponent("rules/\(f)"))
        }
        let subscription = """
        proxies:
          - {name: "US 00", type: direct}
          - {name: "US 01", type: ss, server: 127.0.0.1, port: 1, cipher: aes-128-gcm, password: x}
        """
        try subscription.write(to: dir.appendingPathComponent("providers/sub.yaml"), atomically: true, encoding: .utf8)

        for (mode, routing, sub) in [(ProxyMode.proxy, RoutingMode.smart, true), (.proxy, .global, true),
                                     (.direct, .smart, true), (.direct, .smart, false)] {
            var s = GuardSettings()
            s.mode = mode
            s.routing = routing
            s.customProxyDomains = ["leak.example.org"]
            var rt = runtime
            rt.hasSubscription = sub
            rt.tunEnabled = false
            let file = dir.appendingPathComponent("config-\(mode)-\(routing)-\(sub).yaml")
            try MihomoConfigBuilder.build(settings: s, runtime: rt).write(to: file, atomically: true, encoding: .utf8)
            let (code, out) = try run(mihomo, ["-t", "-d", dir.path, "-f", file.path])
            #expect(code == 0, "mihomo 拒绝了配置 \(mode)/\(routing)/\(sub): \(out.suffix(600))")
        }
    }
}

struct PFRulesTests {
    @Test func deviceIPv6StaysLocalAcrossFuses() throws {
        let policies: [PFPolicy] = [.leakGuard(tun: "utun199"), .basic(tun: "utun199"), .lockdown,
            .whitelist(tun: "utun199", allowTUN: false, cnTable: "/dev/null", allow: []),
            .whitelist(tun: "utun199", allowTUN: true, cnTable: "/dev/null", allow: [])]
        for policy in policies {
            let rules = PFRulesBuilder.rules(for: policy).split(separator: "\n")
            let dns = try #require(rules.firstIndex(of: "block return out quick proto { tcp udp } from any to any port { 53 853 }"))
            let block = try #require(rules.firstIndex(of: "block return out quick inet6 all"))
            let local = rules.filter { $0.hasPrefix("pass out quick inet6 ") }
            #expect(local == [
                "pass out quick inet6 from any to { fe80::/10 ff01::/16 ff02::/16 } no state",
                "pass out quick inet6 from fc00::/7 to fc00::/7 no state",
            ], "\(policy.name)")
            for line in local {
                let index = try #require(rules.firstIndex(of: line))
                #expect(dns < index && index < block)
            }
            #expect(!rules.contains("pass out quick on utun199 all no state"))
        }
    }

    @Test func invalidTunNameFallsBackToLockdown() {
        #expect(PFRulesBuilder.rules(for: .leakGuard(tun: "en0; pass all")) == PFRulesBuilder.rules(for: .lockdown))
        #expect(PFRulesBuilder.isValidInterface("utun199"))
        #expect(!PFRulesBuilder.isValidInterface("utun"))
    }

    @Test func everyPolicyBlocksIPv6() {
        for policy in [PFPolicy.leakGuard(tun: "utun199"), .lockdown, .basic(tun: "utun199")] {
            let r = PFRulesBuilder.rules(for: policy)
            // DNS 防泄漏：非 root 的 53/853 只能经 TUN
            let dnsBlock = r.range(of: "block return out quick proto { tcp udp } from any to any port { 53 853 }")
            #expect(dnsBlock != nil)
            if let tunPass = r.range(of: "pass out quick on utun199"), let dnsBlock {
                #expect(tunPass.lowerBound < dnsBlock.lowerBound, "TUN 放行必须在 DNS 封锁之前")
            }
            if let lanPass = r.range(of: "pass out quick inet from any to"), let dnsBlock {
                #expect(dnsBlock.lowerBound < lanPass.lowerBound, "DNS 封锁必须在局域网放行之前，否则路由器 DNS 会泄漏")
            }
            #expect(r.contains("block drop out quick inet6 all") || r.contains("block return out quick inet6 all"))
        }
        // root 的 DNS 例外只放 IPv4，不能让 IPv6 DNS 抢在 IPv6 封锁之前漏出
        for policy in [PFPolicy.leakGuard(tun: "utun199"), .lockdown, .basic(tun: "utun199")] {
            let r = PFRulesBuilder.rules(for: policy)
            #expect(r.contains("pass out quick inet proto { tcp udp } from any to any port { 53 853 } user 0 no state"))
            #expect(!r.contains("pass out quick proto { tcp udp } from any to any port { 53 853 } user 0"))
        }
    }

    /// 大陆白名单熔断规则：用真实的大陆 IP 表让 pfctl 解析（不需要 root）
    @Test func whitelistRulesParseAndOrder() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let table = root.appendingPathComponent("Vendor/rules/cn4.txt").path
        guard FileManager.default.fileExists(atPath: table) else { return }
        for allowTUN in [false, true] {
            let rules = PFRulesBuilder.rules(for: .whitelist(tun: "utun199", allowTUN: allowTUN, cnTable: table,
                                                             allow: ["104.21.1.1", "bad; pass all", "300.1.1.1"]))
            #expect(rules.contains("pass out quick on utun199") == allowTUN, "闸门确认前不能放行 TUN")
            #expect(!rules.contains("pass out quick on utun199 all"), "白名单的 TUN 放行排在 IPv6 封锁前，只能放 IPv4")
            // 回归：系统 DNS 锁在 TUN 里，TUN 放行必须排在 53/853 封锁之前，否则白名单熔断时应用连大陆域名都解析不了
            if allowTUN, let tunPass = rules.range(of: "pass out quick on utun199"),
               let dnsBlock = rules.range(of: "block return out quick proto { tcp udp } from any to any port { 53 853 }") {
                #expect(tunPass.lowerBound < dnsBlock.lowerBound)
            }
            #expect(rules.contains("{ 104.21.1.1 }") && !rules.contains("bad") && !rules.contains("300.1.1.1"))
            #expect(rules.contains("to <aiguard_allow> user 0"), "节点例外只给 root 内核")
            #expect(rules.contains("to <aiguard_cn> port { 53 853 } user 0"), "白名单下内核 DNS 只能发往大陆 DNS")
            #expect(!rules.contains("from any to any port { 53 853 } user 0"), "白名单下不能放行内核发往任意地址的 DNS")
            #expect(rules.trimmingCharacters(in: .whitespacesAndNewlines).hasSuffix("block return out quick all"))
            let dns = try #require(rules.range(of: "port { 53 853 }\nblock") ?? rules.range(of: "block return out quick proto { tcp udp } from any to any port { 53 853 }"))
            let cn = try #require(rules.range(of: "pass out quick inet from any to <aiguard_cn> no state"))
            #expect(dns.lowerBound < cn.lowerBound, "DNS 防泄漏必须在大陆放行之前，否则 114/223 这类国内明文 DNS 会漏")
            let file = FileManager.default.temporaryDirectory.appendingPathComponent("aiguard-wl-\(UUID().uuidString)")
            try rules.write(to: file, atomically: true, encoding: .utf8)
            defer { try? FileManager.default.removeItem(at: file) }
            let (code, out) = try run("/sbin/pfctl", ["-nf", file.path])
            #expect(code == 0, "pfctl 解析失败: \(out)")
        }
        // 路径或网卡名非法时退回全部断网
        let bad = PFRulesBuilder.rules(for: .whitelist(tun: "utun199", allowTUN: true, cnTable: "/tmp/x\" pass all", allow: []))
        #expect(bad == PFRulesBuilder.rules(for: .lockdown))
    }

    /// fake-ip 网段在 172.16/12 里：熔断时进 TUN 的 fake-ip 连接不能被局域网放行规则带出去
    @Test func fakeIPRangeIsBlockedBeforeLANPass() throws {
        for policy in [PFPolicy.leakGuard(tun: "utun199"), .lockdown,
                       .whitelist(tun: "utun199", allowTUN: false, cnTable: "/dev/null", allow: [])] {
            let lines = PFRulesBuilder.rules(for: policy).split(separator: "\n").map(String.init)
            let block = lines.firstIndex(of: "block return out quick inet from any to 172.19.0.0/16")
            let lan = lines.firstIndex { $0.hasPrefix("pass out quick inet from any to { 10.0.0.0/8") }
            #expect(block != nil && lan != nil && block! < lan!, "\(policy.name)")
        }
        // 放行 TUN 时，TUN 规则在最前面，DNS（锁在 TUN 网段里）照常可用
        let leak = PFRulesBuilder.rules(for: .leakGuard(tun: "utun199")).split(separator: "\n").map(String.init)
        let tunPass = try #require(leak.firstIndex(of: "pass out quick on utun199 inet all no state"))
        let fakeBlock = try #require(leak.firstIndex(of: PFRulesBuilder.fakeIPBlock))
        #expect(tunPass < fakeBlock)
    }

    @Test func lockdownEndsWithBlockAll() {
        let r = PFRulesBuilder.rules(for: .lockdown)
        #expect(r.trimmingCharacters(in: .whitespacesAndNewlines).hasSuffix("block drop out quick all"))
        #expect(!r.contains("keep state"))
    }

    /// pfctl -n 只做语法解析，不需要 root
    @Test func rulesParseWithPfctl() throws {
        for policy in [PFPolicy.leakGuard(tun: "utun199"), .lockdown, .basic(tun: "utun199"),
                       .whitelist(tun: "utun199", allowTUN: true, cnTable: "/dev/null", allow: ["1.2.3.4"])] {
            let file = FileManager.default.temporaryDirectory.appendingPathComponent("aiguard-pf-\(UUID().uuidString)")
            try PFRulesBuilder.rules(for: policy).write(to: file, atomically: true, encoding: .utf8)
            defer { try? FileManager.default.removeItem(at: file) }
            let (code, out) = try run("/sbin/pfctl", ["-nf", file.path])
            #expect(code == 0, "pfctl 解析失败: \(out)")
        }
    }
}
