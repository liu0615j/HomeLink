package engine

import (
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
)

var commonLocalPorts = []int{7890, 7897, 10808, 10809, 20171, 33210, 1080, 8080, 8888, 1086, 8118, 7891, 7892}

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

// localFronts 并行探测本机常见代理端口（用户指定排最前，300ms，排除自家端口）。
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
	if userPort > 0 {
		ports = append(ports, userPort)
		seen[userPort] = true
	}
	for _, p := range commonLocalPorts {
		if !seen[p] && p != mixed {
			ports = append(ports, p)
			seen[p] = true
		}
	}
	type hit struct {
		idx  int
		port int
	}
	hits := make(chan hit, len(ports))
	var wg sync.WaitGroup
	for i, p := range ports {
		wg.Add(1)
		go func(i, p int) {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), 300*time.Millisecond)
			if err == nil {
				conn.Close()
				hits <- hit{i, p}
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
	for _, h := range found {
		name := fmt.Sprintf("本地代理-%d", h.port)
		out = append(out, kernel.AltEntry{Name: name, YAML: fmt.Sprintf(
			"  - name: %s\n    type: socks5\n    server: 127.0.0.1\n    port: %d\n    udp: true\n", name, h.port)})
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
		b.WriteString("  - name: " + name + "\n")
		for _, f := range entry {
			if f == "" || strings.HasPrefix(f, "name:") {
				continue
			}
			b.WriteString("    " + f + "\n")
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
