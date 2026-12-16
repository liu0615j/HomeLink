package engine

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"homelink/internal/kernel"
	"homelink/internal/model"
)

// proxyClient 返回经本地混合端口的 HTTP 客户端。
func (a *App) proxyClient(timeout time.Duration) *http.Client {
	a.mu.Lock()
	port := a.mixedPort
	a.mu.Unlock()
	proxyURL := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", port)}
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
	}
}

var traceTargets = []string{
	"https://1.1.1.1/cdn-cgi/trace",
	"https://1.0.0.1/cdn-cgi/trace",
	"https://[2606:4700:4700::1001]/cdn-cgi/trace",
}

// probeTraffic 真流量探活：并行请求三个 IP 字面量 trace 目标，不查 DNS，
// 任一返回含 ip= 即通；整体硬超时 4 秒。
func (a *App) probeTraffic(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	type res struct {
		target string
		ip     string
		err    error
		took   time.Duration
	}
	results := make(chan res, len(traceTargets))
	client := a.proxyClient(4 * time.Second)
	for _, target := range traceTargets {
		go func(target string) {
			start := time.Now()
			ip, err := fetchTrace(ctx, client, target)
			results <- res{target, ip, err, time.Since(start)}
		}(target)
	}
	var lastErr error
	for range traceTargets {
		select {
		case r := <-results:
			if r.err == nil && r.ip != "" {
				a.mu.Lock()
				a.lastProbeOK, a.lastProbeErr, a.lastProbeTgt = true, "", r.target
				a.mu.Unlock()
				a.addProbeDiag(fmt.Sprintf("探活成功 %s 耗时 %dms", r.target, r.took.Milliseconds()))
				return true
			}
			lastErr = r.err
			a.addProbeDiag(fmt.Sprintf("探活失败 %s：%s", r.target, classifyProbeError(r.err)))
		case <-ctx.Done():
			a.mu.Lock()
			a.lastProbeOK = false
			a.lastProbeErr = classifyProbeError(ctx.Err())
			a.mu.Unlock()
			return false
		}
	}
	a.mu.Lock()
	a.lastProbeOK = false
	a.lastProbeErr = classifyProbeError(lastErr)
	a.mu.Unlock()
	return false
}

var browseTargets = []string{
	"https://cp.cloudflare.com/generate_204",
	"https://www.google.com/generate_204",
}

// browseProbe 真测浏览路径：经本地混合代理端口发带域名的 HTTPS 请求，
// DNS 解析、TLS、HTTP 全走一遍。trace（IP 字面量）通不代表能浏览——
// DNS 坏、家宽数据面只通小包时 trace 照样通、网站照样打不开。
func (a *App) browseProbe(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	type res struct{ ok bool }
	results := make(chan res, len(browseTargets))
	client := a.proxyClient(5 * time.Second)
	for _, target := range browseTargets {
		go func(target string) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
			if err != nil {
				results <- res{false}
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				a.addProbeDiag("浏览验证失败 " + target + "：" + classifyProbeError(err))
				results <- res{false}
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
			resp.Body.Close()
			ok := resp.StatusCode == 204 || resp.StatusCode == 200
			if !ok {
				a.addProbeDiag(fmt.Sprintf("浏览验证失败 %s：HTTP %d", target, resp.StatusCode))
			}
			results <- res{ok}
		}(target)
	}
	for range browseTargets {
		select {
		case r := <-results:
			if r.ok {
				return true
			}
		case <-ctx.Done():
			return false
		}
	}
	return false
}

func fetchTrace(ctx context.Context, client *http.Client, target string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != 200 && resp.StatusCode != 204 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "ip=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "ip=")), nil
		}
	}
	return "", fmt.Errorf("trace 无 ip 字段（可能被劫持）")
}

// classifyProbeError 把探活错误翻译成人话。
func classifyProbeError(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "context canceled"):
		return "已取消"
	case strings.Contains(s, "deadline") || strings.Contains(s, "Timeout") || strings.Contains(s, "timeout"):
		return "超时无响应（隧道数据面不通或端点被墙）"
	case strings.Contains(s, "no such host") || strings.Contains(s, "DNS"):
		return "DNS 解析失败"
	case strings.Contains(s, "connection refused"):
		return "连接被拒绝（内核或隧道没接上）"
	case strings.Contains(s, "connection reset") || strings.Contains(s, "EOF"):
		return "连接被重置（隧道数据面不通）"
	default:
		return s
	}
}

// measureExitIP 经混合端口测出口 IP（两目标各 4 秒）。
func (a *App) measureExitIP() string {
	client := a.proxyClient(4 * time.Second)
	for _, target := range traceTargets[:2] {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		ip, err := fetchTrace(ctx, client, target)
		cancel()
		if err == nil && ip != "" {
			return ip
		}
	}
	return ""
}

// measureWarpExit 后台测①出口，失败隔 3 秒重试一次；写回前校验端点未变。
func (a *App) measureWarpExit() {
	a.mu.Lock()
	ep := a.warpEndpoint
	a.mu.Unlock()
	for i := 0; i < 2; i++ {
		if ip := a.measureExitIP(); ip != "" {
			a.mu.Lock()
			if a.warpOn && a.warpEndpoint == ep {
				a.warpExitIP = ip
			}
			a.mu.Unlock()
			return
		}
		time.Sleep(3 * time.Second)
	}
}

func (a *App) measureHomeExit() {
	a.mu.Lock()
	name := a.homeName
	a.mu.Unlock()
	for i := 0; i < 2; i++ {
		if ip := a.measureExitIP(); ip != "" {
			a.mu.Lock()
			if a.homeOn && a.homeName == name {
				a.homeExitIP = ip
			}
			a.mu.Unlock()
			return
		}
		time.Sleep(3 * time.Second)
	}
}

// delayResult 是一条 delay 测速结果。
type delayResult struct {
	Name    string
	Delay   int
	OK      bool
	Elapsed time.Duration
}

// raceDelay 并发 delay 测速：首个成功后只再等 grace 窗口收集更快者
// （首个延迟<=300ms 时窗口缩为三分之一）；无一成功等全部结束。
// onDone 每完成一条回调（done,total,目前最快延迟）。
func (a *App) raceDelay(ctx context.Context, names []string, timeout, grace time.Duration, concurrency int, onDone func(done, total, best int)) []delayResult {
	if len(names) == 0 {
		return nil
	}
	if concurrency <= 0 {
		concurrency = 16
	}
	ctrl := a.kernel.Control()
	sem := make(chan struct{}, concurrency)
	results := make(chan delayResult, len(names))
	for _, name := range names {
		go func(name string) {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results <- delayResult{Name: name}
				return
			}
			defer func() { <-sem }()
			start := time.Now()
			d, err := ctrl.Delay(ctx, name, timeout)
			results <- delayResult{Name: name, Delay: d, OK: err == nil && d > 0, Elapsed: time.Since(start)}
		}(name)
	}
	var out []delayResult
	var graceTimer <-chan time.Time
	deadline := time.NewTimer(timeout + 1500*time.Millisecond)
	defer deadline.Stop()
	best := 0
	for len(out) < len(names) {
		select {
		case r := <-results:
			out = append(out, r)
			if r.OK && (best == 0 || r.Delay < best) {
				best = r.Delay
			}
			if onDone != nil {
				onDone(len(out), len(names), best)
			}
			if r.OK && graceTimer == nil {
				g := grace
				if r.Delay <= 300 {
					g = grace / 3
				}
				t := time.NewTimer(g)
				defer t.Stop()
				graceTimer = t.C
			}
		case <-graceTimer:
			return out
		case <-deadline.C:
			return out
		case <-ctx.Done():
			return out
		}
	}
	return out
}

// rankRows 把测速结果整理成排名行：活着按延迟升序在前（最快标推荐），
// 失败在后按名字序并分类原因。current 标当前，allNames 补齐未测行。
func rankRows(results []delayResult, current string, timeout time.Duration, allNames []string) []model.EndpointResult {
	seen := map[string]bool{}
	var alive, dead []delayResult
	for _, r := range results {
		seen[r.Name] = true
		if r.OK {
			alive = append(alive, r)
		} else {
			dead = append(dead, r)
		}
	}
	sort.Slice(alive, func(i, j int) bool { return alive[i].Delay < alive[j].Delay })
	sort.Slice(dead, func(i, j int) bool { return dead[i].Name < dead[j].Name })
	rows := make([]model.EndpointResult, 0, len(results)+len(allNames))
	for i, r := range alive {
		rows = append(rows, model.EndpointResult{
			Name: r.Name, DelayMs: r.Delay, OK: true,
			Note: fmt.Sprintf("延迟 %dms", r.Delay), Recommended: i == 0, Current: r.Name == current,
		})
	}
	for _, name := range allNames {
		if !seen[name] {
			rows = append(rows, model.EndpointResult{Name: name, Note: "未测", Current: name == current})
		}
	}
	for _, r := range dead {
		note := "拨号失败（被重置或握手错误）"
		if timeout > 0 && r.Elapsed >= timeout*85/100 {
			note = "超时（端点被墙或 UDP/TCP 被丢弃）"
		}
		rows = append(rows, model.EndpointResult{Name: r.Name, Note: note, Current: r.Name == current})
	}
	return rows
}

// downloadMbps 真下载吞吐：切前置测速组到目标端点，下载最多 4 秒算 Mbps。
func (a *App) downloadMbps(ctx context.Context, name string) float64 {
	ctrl := a.kernel.Control()
	if err := ctrl.Select(ctx, kernel.GroupFrontTest, name); err != nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://speed.cloudflare.com/__down?bytes=25000000", nil)
	if err != nil {
		return 0
	}
	start := time.Now()
	resp, err := a.proxyClient(5 * time.Second).Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 25_000_000))
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 || n == 0 {
		return 0
	}
	return float64(n) * 8 / elapsed / 1e6
}

// connectAccepted 连接阶段的连通判定：trace（IP 字面量 HTTPS）、
// 浏览（域名 DNS+TLS+HTTPS）、真拨 HTTP 204 三者任一通，都已证明
// 隧道能出网。delay 只是测速排序手段，失败不许否决真拨成功；
// 浏览路径若仍不通，接管后由自检修复/切出口处理，不在连接阶段全灭。
func connectAccepted(traceOK, browseOK, trueDialOK bool) bool {
	return traceOK || browseOK || trueDialOK
}

// trueDialProbe 真拨号验证一条端点：切前置测速组（cp.cloudflare.com
// 规则固定走该组），经本地混合端口请求 HTTP generate_204。
// 返回 HTTP 状态码；200/204 才算通（其他状态可能是劫持/拦截页）。
func (a *App) trueDialProbe(ctx context.Context, name string) (int, error) {
	ctrl := a.kernel.Control()
	sctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	err := ctrl.Select(sctx, kernel.GroupFrontTest, name)
	cancel()
	if err != nil {
		return 0, err
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(cctx, http.MethodGet, "http://cp.cloudflare.com/generate_204", nil)
	resp, err := a.proxyClient(5 * time.Second).Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	resp.Body.Close()
	return resp.StatusCode, nil
}

func trueDialOK(code int, err error) bool {
	return err == nil && (code == 200 || code == 204)
}

// diagnoseFronts 逐条真拨号诊断。真拨通（HTTP 200/204）的端点直接
// 作为可用端点返回（okName），调用方应据此连通，而不是只写进报错。
func (a *App) diagnoseFronts(ctx context.Context, names []string) (lines []string, okName string) {
	if len(names) > 6 {
		names = names[:6]
	}
	for _, name := range names {
		if ctx.Err() != nil {
			break
		}
		code, err := a.trueDialProbe(ctx, name)
		if trueDialOK(code, err) {
			lines = append(lines, fmt.Sprintf("%s：真拨号通（HTTP %d），delay 测速未通过不影响连通", name, code))
			if okName == "" {
				okName = name
			}
			continue
		}
		if err == nil {
			lines = append(lines, fmt.Sprintf("%s：真拨号返回 HTTP %d（非 204，可能被拦截）", name, code))
			continue
		}
		lines = append(lines, name+"："+translateDialError(err.Error())+"（原文："+truncate(err.Error(), 160)+"）")
	}
	for _, l := range lines {
		a.addProbeDiag(l)
	}
	return lines, okName
}

func translateDialError(s string) string {
	switch {
	case strings.Contains(s, "first record does not look like a TLS"):
		return "对端不是 TLS 服务（端点可能被劫持或端口不对）"
	case strings.Contains(s, "malformed") || strings.Contains(s, "HTTP"):
		return "对端返回畸形 HTTP（可能被中间设备拦截）"
	case strings.Contains(s, "deadline") || strings.Contains(s, "timeout"):
		return "超时无响应"
	case strings.Contains(s, "connection refused"):
		return "连接被拒绝"
	case strings.Contains(s, "EOF") || strings.Contains(s, "reset"):
		return "连接被重置或对端直接断开"
	case strings.Contains(s, "certificate") || strings.Contains(s, "tls"):
		return "TLS 握手/证书错误"
	case strings.TrimSpace(s) == "":
		return "无错误信息"
	default:
		return "拨号失败"
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

var _ = sync.Once{}
