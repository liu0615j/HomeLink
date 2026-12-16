package nodes

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// 安卓/iOS 纯 Go 解析器读不到系统 DNS 配置，会退回回环 53 端口导致
// 解析全灭；这里在移动模式下注入自定义解析器，桌面零变化。

var dnsPort = 53 // 生产恒 53，测试可注入

var (
	dnsMu       sync.Mutex
	dnsServers  []string
	dnsOrigin   string
	dnsCounter  atomic.Uint64
	installOnce sync.Once
)

// AndroidMode 判断是否安卓模式：编译目标为安卓，或 HL_DATA_DIR 非空
// （便于桌面冒烟走安卓路径）。
func AndroidMode() bool {
	return runtime.GOOS == "android" || strings.TrimSpace(os.Getenv("HL_DATA_DIR")) != ""
}

// MobileMode 判断是否移动模式（安卓或 iOS，或 HL_DATA_DIR 非空）。
// iOS 扩展进程同样读不到系统 DNS 配置，需要自定义解析器。
func MobileMode() bool {
	return runtime.GOOS == "ios" || AndroidMode()
}

// InstallAndroidDNS 在服务模式最早期调用；非移动模式直接跳过。
// 函数名是历史原因，iOS 同样适用。
// 服务器优先取 HL_DNS（逗号分隔，非法丢弃，%zone 后缀先剥），
// 为空则用公共兜底三台。
func InstallAndroidDNS() {
	if !MobileMode() {
		return
	}
	// 只装一次：重复调用（如 iOS 主 App/扩展多次 Configure）不换解析器，
	// 避免与正在进行的请求竞态。
	installOnce.Do(installMobileDNS)
}

func installMobileDNS() {
	servers := parseDNSServers(os.Getenv("HL_DNS"))
	origin := "壳传入"
	if len(servers) == 0 {
		servers = []string{"223.5.5.5", "119.29.29.29", "8.8.8.8"}
		origin = "兜底"
	}
	dnsMu.Lock()
	dnsServers = servers
	dnsOrigin = origin
	dnsMu.Unlock()

	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialDNS(ctx, network, servers)
		},
	}
	fmt.Fprintf(os.Stderr, "HomeLink: 移动 DNS 解析器已启用（%s：%s）\n", origin, strings.Join(servers, ", "))
}

func parseDNSServers(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if i := strings.Index(part, "%"); i >= 0 {
			part = part[:i]
		}
		if part == "" || net.ParseIP(part) == nil {
			continue
		}
		out = append(out, part)
	}
	return out
}

// dialDNS 忽略系统递入的坏地址，按轮换顺序逐台拨 DNS 服务器，
// 单台超时 3 秒，协议随请求在 UDP/TCP 间选择。
func dialDNS(ctx context.Context, network string, servers []string) (net.Conn, error) {
	if network == "" {
		network = "udp"
	}
	start := int(dnsCounter.Add(1)-1) % len(servers)
	var lastErr error
	for i := 0; i < len(servers); i++ {
		server := servers[(start+i)%len(servers)]
		addr := net.JoinHostPort(server, strconv.Itoa(dnsPort))
		d := net.Dialer{Timeout: 3 * time.Second}
		conn, err := d.DialContext(ctx, network, addr)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("全部 DNS 服务器拨号失败: %w", lastErr)
}

// DNSStatusLine 返回移动 DNS 诊断行；非移动模式或未安装返回空串。
func DNSStatusLine() string {
	if !MobileMode() {
		return ""
	}
	dnsMu.Lock()
	defer dnsMu.Unlock()
	if len(dnsServers) == 0 {
		return ""
	}
	return fmt.Sprintf("DNS（%s）：%s", dnsOrigin, strings.Join(dnsServers, ", "))
}
