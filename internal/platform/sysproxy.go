package platform

import (
	"net"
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
