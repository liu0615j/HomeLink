package platform

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// proxyEntries 解析 Windows ProxyServer 的两种写法：
// 单个 "host:port"，或按协议分开的 "http=host:port;https=host:port"。
func proxyEntries(server string) []string {
	var out []string
	for _, part := range strings.Split(server, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i := strings.Index(part, "="); i >= 0 {
			part = strings.TrimSpace(part[i+1:])
		}
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// proxyAllLoopbackDead 判断代理是否全部指向本机、且没有一个端口在监听。
// 这种代理只会让所有网站打不开（旧代理软件已退出/残留），恢复时应关掉而不是原样恢复。
// 只要有一个条目不是本机地址、或有端口在监听，就返回 false，不去动它。
func proxyAllLoopbackDead(server string) bool {
	entries := proxyEntries(server)
	if len(entries) == 0 {
		return false
	}
	for _, e := range entries {
		if !isLoopbackAddr(e) {
			return false
		}
	}
	for _, e := range entries {
		conn, err := net.DialTimeout("tcp", e, 350*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return false
		}
	}
	return true
}

// proxyPointsAt 判断 ProxyServer 是否指向 addr（任一条目命中）。
func proxyPointsAt(server, addr string) bool {
	for _, e := range proxyEntries(server) {
		if strings.EqualFold(e, addr) {
			return true
		}
	}
	return false
}

// shouldClearStaleOwnProxy 判断启动清残留是否可清：系统代理的每个条目
// 都指向 HomeLink 自己端口，且该端口上没有活着的监听者。
// 端口上还有监听（活着的自家内核，或别的软件占了同端口）时不清，
// 免得把正在用的接管关掉；混有其他代理条目时也不整段关掉。
func shouldClearStaleOwnProxy(server, ownAddr string, listening func(addr string) bool) bool {
	if ownAddr == "" {
		return false
	}
	entries := proxyEntries(server)
	if len(entries) == 0 {
		return false
	}
	for _, e := range entries {
		if !strings.EqualFold(e, ownAddr) {
			return false
		}
	}
	return !listening(ownAddr)
}

// systemProxyEffective 判断注册表里的系统代理是否真的指向 ownAddr：
// 开关开着、条目命中、且没有 PAC（AutoConfigURL）抢优先级。
// 别的代理软件常留 PAC，只写 ProxyServer 浏览器根本不走 HomeLink。
func systemProxyEffective(enable bool, server, autoConfigURL, ownAddr string) bool {
	return enable && strings.TrimSpace(autoConfigURL) == "" && proxyPointsAt(server, ownAddr)
}

// pacLoopbackDead 判断 PAC 地址是否指向本机已失效端口（旧代理软件残留）。
func pacLoopbackDead(autoConfigURL string) bool {
	u, err := url.Parse(strings.TrimSpace(autoConfigURL))
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "80")
	}
	return isLoopbackAddr(host) && !addrListening(host)
}

// addrListening 探测本机地址是否有 TCP 监听者在应答。
func addrListening(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 350*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// loopbackProxyPorts 从 ProxyServer 字符串里提取本机代理端口（去重、
// 排除 ownAddr 指向的自家端口）。别的代理软件若开了系统代理，
// 它的真实端口就在这里，比猜常见端口可靠。
func loopbackProxyPorts(server, ownAddr string) []int {
	var out []int
	seen := map[int]bool{}
	for _, e := range proxyEntries(server) {
		if ownAddr != "" && strings.EqualFold(e, ownAddr) {
			continue
		}
		if !isLoopbackAddr(e) {
			continue
		}
		_, portStr, err := net.SplitHostPort(e)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 || seen[port] {
			continue
		}
		seen[port] = true
		out = append(out, port)
	}
	return out
}
