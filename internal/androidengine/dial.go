package androidengine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
)

// 本文件是局域网代理共享拨号的纯逻辑部分（桌面可测）：
// 目标解析、路由选择、入站分流判定、共享栈本地端口池。
// 真正的共享 netstack 与 Backend.DialContext 在 sharedstack_mobile.go /
// dial_mobile.go（仅 Android/iOS），桌面桩在 backend_stub.go。

// ErrNotConnected 是未开启连接①时 DialContext 的明确报错，
// 调用方（局域网代理层）可用 errors.Is 区分并回绝客户端。
var ErrNotConnected = errors.New("未连接：请先开启连接①（WARP）")

// errStackClosed 表示共享栈已被拆除（StopWarp/StopHome/隧道中断），
// 拨号竞态时用它区分“链刚断”与“目标不可达”。
var errStackClosed = errors.New("连接已断开")

// 共享栈本地端口池：与既有固定/探活端口完全不重叠。
// 既有占用：trace 53111、住宅拨号旧范围 53112+seq%2000、
// DNS 预取旧范围 53200+seq%500、家宽 53197/53198/53199、端点测速 53250
// （后两者在独立隧道/家宽回包路径）。共享池取 40000–49999。
const (
	sharedPortMin uint16 = 40000
	sharedPortMax uint16 = 49999
)

// portPool 是共享栈的本地端口分配器：顺序分配（尽量晚复用，
// 避开 TCP TIME_WAIT 撞端口）、同一时刻不重复、耗尽明确报错。
type portPool struct {
	mu   sync.Mutex
	min  uint16
	max  uint16
	next uint32 // 下一个候选的偏移（相对 min）
	used map[uint16]struct{}
}

func newPortPool(min, max uint16) *portPool {
	return &portPool{min: min, max: max, used: make(map[uint16]struct{})}
}

func (p *portPool) alloc() (uint16, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	span := uint32(p.max) - uint32(p.min) + 1
	for i := uint32(0); i < span; i++ {
		port := uint16(uint32(p.min) + (p.next+i)%span)
		if _, taken := p.used[port]; taken {
			continue
		}
		p.used[port] = struct{}{}
		p.next = (p.next + i + 1) % span
		return port, nil
	}
	return 0, fmt.Errorf("共享栈本地端口已耗尽（%d–%d 共 %d 个连接）", p.min, p.max, span)
}

func (p *portPool) release(port uint16) {
	p.mu.Lock()
	delete(p.used, port)
	p.mu.Unlock()
}

// owns 判定入站包目的端口是否属于本池当前已分配的连接。
// 只认“已分配”而不认整个范围：TUN 应用的临时端口常落在
// 40000–49999，认范围会把正常 TUN 回包偷进共享栈。
func (p *portPool) owns(port uint16) bool {
	if port < p.min || port > p.max {
		return false
	}
	p.mu.Lock()
	_, ok := p.used[port]
	p.mu.Unlock()
	return ok
}

func (p *portPool) clear() {
	p.mu.Lock()
	clear(p.used)
	p.mu.Unlock()
}

func (p *portPool) inUse() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.used)
}

// dialTarget 是解析后的拨号目标：域名或 IPv4 字面量 + 端口。
type dialTarget struct {
	host string     // 域名（已去尾点）或 IPv4 字面量原文
	ip   netip.Addr // isIP 时有效
	isIP bool
	port uint16
}

// parseDialTarget 解析 domain:port / IPv4:port。仅 IPv4：
// IPv6 字面量、服务名端口、0 端口、0.0.0.0 明确报错。
func parseDialTarget(addr string) (dialTarget, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return dialTarget{}, fmt.Errorf("拨号地址无效 %q: %w", addr, err)
	}
	if host == "" {
		return dialTarget{}, fmt.Errorf("拨号地址缺主机: %q", addr)
	}
	for _, c := range portStr {
		if c < '0' || c > '9' {
			return dialTarget{}, fmt.Errorf("拨号端口必须是数字: %q", addr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return dialTarget{}, fmt.Errorf("拨号端口超出范围: %q", addr)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !ip.Is4() {
			return dialTarget{}, fmt.Errorf("仅支持 IPv4 目标: %q", addr)
		}
		if ip.IsUnspecified() {
			return dialTarget{}, fmt.Errorf("拨号目标不能是 0.0.0.0: %q", addr)
		}
		return dialTarget{host: host, ip: ip, isIP: true, port: uint16(port)}, nil
	}
	// 形如 999.1.1.1 的伪 IPv4 直接报错，不当域名去查 DNS。
	if isNumericDotted(host) {
		return dialTarget{}, fmt.Errorf("IPv4 地址无效: %q", addr)
	}
	name := strings.TrimSuffix(host, ".")
	if err := validateDomainName(name); err != nil {
		return dialTarget{}, fmt.Errorf("域名无效 %q: %w", addr, err)
	}
	return dialTarget{host: name, port: uint16(port)}, nil
}

func isNumericDotted(s string) bool {
	if !strings.Contains(s, ".") {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

func validateDomainName(name string) error {
	if name == "" || len(name) > 253 {
		return errors.New("长度不合法")
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return errors.New("标签不合法")
		}
		for _, c := range label {
			ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' || c == '-' || c == '_'
			if !ok {
				return fmt.Errorf("含非法字符 %q", c)
			}
		}
	}
	return nil
}

// validateDialNetwork 局域网共享仅 TCP。
func validateDialNetwork(network string) error {
	switch network {
	case "tcp", "tcp4":
		return nil
	default:
		return fmt.Errorf("局域网共享仅支持 TCP，不支持 %q", network)
	}
}

// dialRoute 是 DialContext 的出口选择：有家宽走家宽，否则 WARP。
type dialRoute int

const (
	routeNone dialRoute = iota
	routeWarp
	routeHome
)

func chooseDialRoute(hasWarp, hasHome bool) dialRoute {
	switch {
	case !hasWarp:
		return routeNone
	case hasHome:
		return routeHome
	default:
		return routeWarp
	}
}

// inboundRoute 是入站包分流判定：精确注册（trace 等固定端口）优先，
// 其次共享池已分配端口，其余放行（写 TUN / NAT 改写）。
type inboundRoute int

const (
	inboundPass inboundRoute = iota
	inboundExact
	inboundShared
)

func classifyInbound(exactHit, sharedHit bool) inboundRoute {
	switch {
	case exactHit:
		return inboundExact
	case sharedHit:
		return inboundShared
	default:
		return inboundPass
	}
}

// hostResolver 是域名解析 seam：移动端注入经家宽/WARP 的隧道 DNS，
// 绝不走本地 DNS（目标域名不明文发给本地网络）。
type hostResolver func(ctx context.Context, host string) (netip.Addr, error)

// resolveDialTarget 解析目标 IP：字面量直用；域名先 primary
// （家宽时为家宽 DNS），失败再 fallback（WARP DNS），都失败合并报错。
func resolveDialTarget(ctx context.Context, t dialTarget, primary, fallback hostResolver) (netip.Addr, error) {
	if t.isIP {
		return t.ip, nil
	}
	if primary != nil {
		ip, err := primary(ctx, t.host)
		if err == nil {
			return ip, nil
		}
		if ctx.Err() != nil {
			return netip.Addr{}, ctx.Err()
		}
		if fallback == nil {
			return netip.Addr{}, err
		}
		ip, ferr := fallback(ctx, t.host)
		if ferr != nil {
			return netip.Addr{}, fmt.Errorf("域名 %s 解析失败（首选: %v；回退: %v）", t.host, err, ferr)
		}
		return ip, nil
	}
	if fallback != nil {
		return fallback(ctx, t.host)
	}
	return netip.Addr{}, fmt.Errorf("域名 %s 无可用解析路径", t.host)
}

// countingConn 给 DialContext 的连接计流量（代理共享流量计入
// Traffic()；栈内内部流量如 OpenVPN 传输/trace 不经此包装、不重复计）。
type countingConn struct {
	net.Conn
	onRead  func(n int64)
	onWrite func(n int64)
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.onRead != nil {
		c.onRead(int64(n))
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.onWrite != nil {
		c.onWrite(int64(n))
	}
	return n, err
}

// CloseWrite/CloseRead 转发半关闭（代理层常用），底层不支持时明确报错。
func (c *countingConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("连接不支持半关闭")
}

func (c *countingConn) CloseRead() error {
	if cr, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return errors.New("连接不支持半关闭")
}
