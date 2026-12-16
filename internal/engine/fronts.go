package engine

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"homelink/internal/kernel"
	"homelink/internal/platform"
)

// commonLocalPorts 常见本地代理端口：Clash/mihomo 系 7890/7897/7891/7892/7893/7899、
// v2rayN 系 10808/10809/10800/10801、sing-box/nekoray 2080/2081、
// Hiddify 12334、v2rayA 20170/20171、通用 socks/http 1080/1086/8080/8888/8118/18080。
// 只是候选清单，是否真代理、什么协议由 probeLocalProxy 实测判定；
// 系统代理设置里读到的真实端口排在这些前面。
var commonLocalPorts = []int{7890, 7897, 10808, 10809, 2080, 2081, 12334, 20171, 20170, 33210, 10800, 10801, 7891, 7892, 7893, 7899, 1080, 1086, 8080, 8888, 8118, 18080}

// altFronts 返回本地代理 + 机场订阅两类 alt 前置（结果缓存防轮询卡顿）。
func (a *App) altFronts(ctx context.Context) []kernel.AltEntry {
	a.mu.Lock()
	if time.Since(a.altCacheAt) < 10*time.Second && a.altCache != nil {
		out := a.altCache
		a.mu.Unlock()
		return out
	}
	a.mu.Unlock()
	local := a.localFronts()
	sub := a.subscriptionFronts(ctx)
	out := append(append([]kernel.AltEntry{}, local...), sub...)
	a.mu.Lock()
	a.altCache, a.altCacheAt = out, time.Now()
	a.mu.Unlock()
	return out
}

// invalidateAltCache 清掉 alt/本地代理探测缓存，强制重新探测
// （用户刚打开本地代理软件时，10 秒缓存会让回退误判没检测到）。
func (a *App) invalidateAltCache() {
	a.mu.Lock()
	a.altCache, a.localCache = nil, nil
	a.mu.Unlock()
}

// probeLocalProxy 实测本机端口的代理协议：先试 socks5 握手，
// 不行再试 HTTP 代理请求。返回 "socks5"/"http"/""（不是代理）。
// 只看 TCP 能连通就一律当 socks5 是错的：HTTP-only 端口按 socks5
// 拨必然失败，普通服务端口也会被误报成代理。
func probeLocalProxy(port int) string {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if conn, err := net.DialTimeout("tcp", addr, 400*time.Millisecond); err == nil {
		_ = conn.SetDeadline(time.Now().Add(600 * time.Millisecond))
		_, werr := conn.Write([]byte{0x05, 0x01, 0x00}) // VER, NMETHODS, NO-AUTH
		buf := make([]byte, 2)
		_, rerr := io.ReadFull(conn, buf)
		conn.Close()
		if werr == nil && rerr == nil && buf[0] == 0x05 && buf[1] == 0x00 {
			return "socks5"
		}
	}
	if conn, err := net.DialTimeout("tcp", addr, 400*time.Millisecond); err == nil {
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		_, werr := fmt.Fprintf(conn, "GET http://cp.cloudflare.com/generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n")
		if werr != nil {
			return ""
		}
		line, rerr := bufio.NewReader(conn).ReadString('\n')
		if rerr != nil {
			return ""
		}
		// HTTP 代理会回 204/200（通）或 407/403/502（是代理但没通/要认证）；
		// 普通 Web 服务对绝对 URI 多半回 400/404，不认。
		for _, code := range []string{" 204", " 200", " 407", " 403", " 502"} {
			if strings.HasPrefix(line, "HTTP/") && strings.Contains(line, code) {
				return "http"
			}
		}
	}
	return ""
}

// localFronts 并行探测本机代理端口：用户指定与系统代理设置里的
// 真实端口排最前，其后常见端口；排除自家端口。协议实测判定，
// 不是代理的端口不生成条目（用户指定端口除外，探不出协议也按
// socks5+http 两条生成，交给 delay/真拨筛选）。
func (a *App) localFronts() []kernel.AltEntry {
	a.mu.Lock()
	if time.Since(a.localCacheAt) < 10*time.Second && a.localCache != nil {
		out := a.localCache
		a.mu.Unlock()
		return out
	}
	userPort, mixed := a.localPort, a.mixedPort
	a.mu.Unlock()

	ports := []int{}
	seen := map[int]bool{}
	addPort := func(p int) {
		if p > 0 && p != mixed && !seen[p] {
			ports = append(ports, p)
			seen[p] = true
		}
	}
	addPort(userPort)
	for _, p := range platform.SystemProxyLoopbackPorts(fmt.Sprintf("127.0.0.1:%d", mixed)) {
		addPort(p)
	}
	for _, p := range commonLocalPorts {
		addPort(p)
	}
	type hit struct {
		idx   int
		port  int
		proto string
	}
	hits := make(chan hit, len(ports))
	var wg sync.WaitGroup
	for i, p := range ports {
		wg.Add(1)
		go func(i, p int) {
			defer wg.Done()
			if proto := probeLocalProxy(p); proto != "" {
				hits <- hit{i, p, proto}
			}
		}(i, p)
	}
	wg.Wait()
	close(hits)
	var found []hit
	for h := range hits {
		found = append(found, h)
	}
	sort.Slice(found, func(i, j int) bool { return found[i].idx < found[j].idx })
	out := make([]kernel.AltEntry, 0, len(found))
	foundUser := false
	for _, h := range found {
		if h.port == userPort {
			foundUser = true
		}
		name := fmt.Sprintf("本地代理-%d", h.port)
		udp := "true"
		if h.proto == "http" {
			udp = "false" // HTTP 代理没有 UDP，H3 变体拨不通、H2 可以
		}
		out = append(out, kernel.AltEntry{Name: name, YAML: fmt.Sprintf(
			"name: %s\ntype: %s\nserver: 127.0.0.1\nport: %d\nudp: %s\n", name, h.proto, h.port, udp)})
	}
	if userPort > 0 && !foundUser {
		// 用户明确填的端口探不出协议（可能要认证/暂时没开）：两条都生成。
		for _, proto := range []string{"socks5", "http"} {
			name := fmt.Sprintf("本地代理-%d-%s", userPort, proto)
			udp := "true"
			if proto == "http" {
				udp = "false"
			}
			out = append([]kernel.AltEntry{{Name: name, YAML: fmt.Sprintf(
				"name: %s\ntype: %s\nserver: 127.0.0.1\nport: %d\nudp: %s\n", name, proto, userPort, udp)}}, out...)
		}
	}
	a.mu.Lock()
	a.localCache, a.localCacheAt = out, time.Now()
	a.mu.Unlock()
	return out
}

// subscriptionFronts 拉取机场订阅并解析 Clash YAML proxies 段。
func (a *App) subscriptionFronts(ctx context.Context) []kernel.AltEntry {
	a.mu.Lock()
	subURL := a.subscription
	if subURL == "" {
		a.mu.Unlock()
		return nil
	}
	if a.subCacheURL == subURL && time.Since(a.subCacheAt) < 60*time.Second {
		out := a.subCache
		a.mu.Unlock()
		return out
	}
	a.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, subURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "clash.meta")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.log.Logf("机场订阅拉取失败：%v", err)
		return nil
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil
	}
	out := parseClashProxies(string(body))
	a.mu.Lock()
	a.subCache, a.subCacheURL, a.subCacheAt = out, subURL, time.Now()
	a.mu.Unlock()
	return out
}

// parseClashProxies 只保留 ss/vmess/vless/trojan，跳过占位节点，上限 20 条，
// 统一改名「前置-NN」并归一化缩进，其余字段原样透传。
func parseClashProxies(text string) []kernel.AltEntry {
	lines := strings.Split(text, "\n")
	start := -1
	for i, line := range lines {
		if strings.TrimSpace(line) == "proxies:" {
			start = i + 1
			break
		}
	}
	if start < 0 {
		return nil
	}
	var entries [][]string
	var cur []string
	for _, line := range lines[start:] {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent == 0 && !strings.HasPrefix(trimmed, "-") {
			break // 下一个顶层段
		}
		if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
			if cur != nil {
				entries = append(entries, cur)
			}
			cur = []string{strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))}
		} else if cur != nil {
			cur = append(cur, trimmed)
		}
	}
	if cur != nil {
		entries = append(entries, cur)
	}
	allowed := map[string]bool{"ss": true, "vmess": true, "vless": true, "trojan": true}
	var out []kernel.AltEntry
	for _, entry := range entries {
		if len(out) >= 20 {
			break
		}
		fields := map[string]string{}
		for _, f := range entry {
			if i := strings.Index(f, ":"); i > 0 {
				fields[strings.TrimSpace(f[:i])] = strings.TrimSpace(f[i+1:])
			}
		}
		if !allowed[strings.Trim(fields["type"], `"'`)] {
			continue
		}
		server := strings.Trim(fields["server"], `"'`)
		if server == "0.0.0.0" || strings.Contains(server, "microsoft.com") {
			continue
		}
		name := fmt.Sprintf("前置-%02d", len(out)+1)
		var b strings.Builder
		b.WriteString("name: " + name + "\n")
		for _, f := range entry {
			if f == "" || strings.HasPrefix(f, "name:") {
				continue
			}
			b.WriteString(f + "\n")
		}
		out = append(out, kernel.AltEntry{Name: name, YAML: b.String()})
	}
	return out
}

// hasAltConfig 是否存在本地/机场前置配置（②在①未开时能否开）。
func (a *App) hasAltConfig() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.subscription != "" || a.localPort > 0 || len(a.altCache) > 0
}

var _ = strconv.Itoa
