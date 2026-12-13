package guard

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"

	"aiguard/internal/core"
)

// 机场面板按 UA 选订阅模板：带 clash.meta 的 UA 会被一些机场当成旧客户端，下发已下线的旧线路（域名 NXDOMAIN，
// 全部节点测速秒失败）。clash-verge 是 mihomo 客户端的通用标识（FlClash 也带它），能拿到当前在用的节点
const subscriptionUA = "clash-verge mihomo/1.19 AIGuard-Windows"

// 内核解析出的 fake-ip 不是真实服务器地址；198.18/15 是 1.1.3 之前的旧网段
var fakeIPRanges = []netip.Prefix{netip.MustParsePrefix(core.FakeIPCIDR), netip.MustParsePrefix("198.18.0.0/15")}

func isFakeIP(ip netip.Addr) bool {
	return slices.ContainsFunc(fakeIPRanges, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func (g *Guardian) refreshAllowList(ctx context.Context) {
	data, err := os.ReadFile(g.options.Paths.ProviderFile)
	if err != nil {
		return
	}
	hosts := core.ServerHosts(string(data))
	if sub := g.settings.Subscription; sub != nil && sub.Host() != "" {
		hosts = append(hosts, sub.Host())
	}
	slices.Sort(hosts)
	hosts = slices.Compact(hosts)
	port, epoch := g.runtime.DirectProbePort, g.epoch
	ips := outside(g, func() []netip.Addr {
		seen := make(map[netip.Addr]bool)
		for batch := range slices.Chunk(hosts[:min(2000, len(hosts))], 16) {
			if ctx.Err() != nil {
				break
			}
			lists := parallel(batch, func(host string) []string {
				if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
					return []string{host}
				}
				list, _ := g.fetcher.ResolveDirect(ctx, host, port)
				return list
			})
			for _, list := range lists {
				for _, raw := range list {
					if ip, err := netip.ParseAddr(raw); err == nil && ip.Is4() && !isFakeIP(ip) {
						seen[ip] = true
					}
				}
			}
		}
		out := make([]netip.Addr, 0, len(seen))
		for ip := range seen {
			out = append(out, ip)
		}
		slices.SortFunc(out, func(a, b netip.Addr) int { return strings.Compare(a.String(), b.String()) })
		return out
	})
	if !g.current(ctx, epoch) {
		return
	}
	g.lastAllowRefresh = new(g.mono())
	if len(ips) > 0 {
		g.allowIPs = ips
		g.applyProtection()
	}
}

func (g *Guardian) downloadSubscription(ctx context.Context, url string) (core.ParsedSubscription, core.SubscriptionInfo, error) {
	var ports []*int
	if g.apiUp {
		ports = append(ports, new(g.runtime.DirectProbePort))
		if g.runtime.HasSubscription {
			ports = append(ports, new(g.runtime.ProbePort))
		}
	}
	ports = append(ports, nil)
	var lastErr error
	for _, port := range ports {
		result, ok := outside2(g, func() (*core.FetchResult, bool) {
			return g.fetcher.Fetch(ctx, url, port, 20000, 16<<20, map[string]string{"User-Agent": subscriptionUA})
		})
		if ctx.Err() != nil {
			return core.ParsedSubscription{}, core.SubscriptionInfo{}, ctx.Err()
		}
		switch {
		case !ok:
			lastErr = core.ErrEmptySubscription
		case result.Code != http.StatusOK:
			lastErr = core.SubscriptionHTTPError(result.Code)
		default:
			parsed, err := core.ParseSubscription(result.Body)
			if err == nil {
				return parsed, core.SubscriptionInfo{
					URL: url, Name: core.ProfileName(result.Headers), LastUpdated: new(g.wall()), NodeCount: parsed.NodeCount,
					Usage:     core.ParseSubscriptionUsage(result.Headers["subscription-userinfo"]),
					UserAgent: new(subscriptionUA),
				}, nil
			}
			lastErr = err
		}
		source := "系统网络"
		if port != nil {
			source = fmt.Sprintf("入站 %d", *port)
		}
		g.writeLog("订阅下载失败（" + source + "）：" + lastErr.Error())
	}
	return core.ParsedSubscription{}, core.SubscriptionInfo{}, lastErr
}

func (g *Guardian) installSubscription(ctx context.Context, parsed core.ParsedSubscription, info core.SubscriptionInfo) error {
	provider := g.options.Paths.ProviderFile
	backup := provider + ".bak"
	if old, err := os.ReadFile(provider); err == nil {
		if err := writeAtomic(backup, old); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := writeAtomic(provider, []byte(parsed.ProviderContent)); err != nil {
		return err
	}
	previous := g.settings.Subscription
	g.settings.Subscription = &info
	g.saveSettings()
	g.epoch++
	if !g.runtime.HasSubscription {
		g.runtime.HasSubscription = true
		g.engine.Update(g.fuseConfig(), g.mono())
		g.applyProtection()
		g.reloadCore(ctx, "导入订阅")
	} else if g.apiUp && g.active(ctx) {
		outside(g, func() bool { return g.api.ReloadProvider(ctx, core.GroupProvider) })
	}
	if !g.active(ctx) {
		return ctx.Err()
	}
	if g.apiUp {
		run := g.coreRun
		count, ok := outside2(g, func() (int, bool) { return g.api.ProviderCount(ctx, core.GroupProvider) })
		if ok && g.active(ctx) && run == g.coreRun {
			if count == 0 {
				if old, err := os.ReadFile(backup); err == nil {
					if err := writeAtomic(provider, old); err != nil {
						return err
					}
					outside(g, func() bool { return g.api.ReloadProvider(ctx, core.GroupProvider) })
					// 文件回滚了，订阅信息也要跟着回去，否则旧节点会被当成新链接的内容去刷新
					g.settings.Subscription = previous
					g.saveSettings()
				}
				return core.ErrNoSubscriptionNodes
			}
			actual := *g.settings.Subscription
			actual.NodeCount = count
			g.settings.Subscription = &actual
			g.saveSettings()
		}
	}
	if !g.active(ctx) {
		return ctx.Err()
	}
	g.refreshAllowList(ctx)
	return nil
}

func (g *Guardian) importSubscription(ctx context.Context, raw string) core.IpcResponse {
	url := core.ValidateSubscriptionURL(raw)
	if url == nil {
		return g.importNodeLinks(ctx, raw)
	}
	parsed, info, err := g.downloadSubscription(ctx, url.String())
	if err == nil && g.active(ctx) {
		err = g.installSubscription(ctx, parsed, info)
	}
	if !g.active(ctx) {
		return core.FailureResponse("请求已取消")
	}
	if err != nil {
		g.log(core.EventWarning, "订阅导入失败："+err.Error())
		return core.FailureResponse(err.Error())
	}
	name := info.MaskedURL()
	if info.Name != nil {
		name = *info.Name
	}
	g.log(core.EventInfo, fmt.Sprintf("订阅已导入：%s，%d 个节点", name, g.settings.Subscription.NodeCount))
	return g.statusResponse()
}

// importNodeLinks 粘贴的节点链接不用下载：已经是手动节点就追加，否则替换掉原来的订阅
func (g *Guardian) importNodeLinks(ctx context.Context, raw string) core.IpcResponse {
	parsed, ok := core.ParseNodeLinks(raw)
	if !ok {
		return core.FailureResponse(core.ErrInvalidSubscriptionURL.Error())
	}
	if sub := g.settings.Subscription; sub != nil && sub.IsManualNodes() {
		if existing, err := os.ReadFile(g.options.Paths.ProviderFile); err == nil {
			parsed = core.AppendNodeLinks(parsed, string(existing))
		}
	}
	err := g.installSubscription(ctx, parsed, core.SubscriptionInfo{
		URL: core.ManualNodesURL, Name: new("手动节点"), LastUpdated: new(g.wall()), NodeCount: parsed.NodeCount,
		UserAgent: new(subscriptionUA),
	})
	if !g.active(ctx) {
		return core.FailureResponse("请求已取消")
	}
	if err != nil {
		g.log(core.EventWarning, "节点链接导入失败："+err.Error())
		return core.FailureResponse(err.Error())
	}
	g.log(core.EventInfo, fmt.Sprintf("已添加节点链接，共 %d 个节点", g.settings.Subscription.NodeCount))
	return g.statusResponse()
}

func (g *Guardian) refreshSubscription(ctx context.Context, manual bool) core.IpcResponse {
	sub := g.settings.Subscription
	if sub == nil {
		return core.FailureResponse("还没有导入订阅")
	}
	if sub.IsManualNodes() {
		return core.FailureResponse("手动添加的节点没有订阅地址，不需要更新")
	}
	parsed, info, err := g.downloadSubscription(ctx, sub.URL)
	if err == nil && g.active(ctx) {
		if info.Name == nil {
			info.Name = sub.Name
		}
		err = g.installSubscription(ctx, parsed, info)
	}
	if !g.active(ctx) {
		return core.FailureResponse("请求已取消")
	}
	if err != nil {
		failed := *sub
		failed.LastError = new(err.Error())
		g.settings.Subscription = &failed
		g.saveSettings()
		level := core.EventInfo
		if manual {
			level = core.EventWarning
		}
		g.log(level, "订阅更新失败（继续使用旧节点）："+err.Error())
		return core.FailureResponse(err.Error())
	}
	g.log(core.EventInfo, fmt.Sprintf("订阅已更新，%d 个节点", g.settings.Subscription.NodeCount))
	return g.statusResponse()
}

func (g *Guardian) autoRefreshSubscription(ctx context.Context) {
	g.mu.Unlock()
	g.subscriptionIO.Lock()
	g.mu.Lock()
	defer g.subscriptionIO.Unlock()
	sub := g.settings.Subscription
	if sub != nil && g.settings.Enabled && g.active(ctx) &&
		sub.NeedsRefresh(g.wall(), g.settings.SubscriptionUpdateHours, subscriptionUA) {
		g.refreshSubscription(ctx, false)
	}
}
