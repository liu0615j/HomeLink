package androidengine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
)

func TestPortPoolAllocUniqueAndExhaust(t *testing.T) {
	p := newPortPool(40000, 40002)
	seen := map[uint16]bool{}
	for i := 0; i < 3; i++ {
		port, err := p.alloc()
		if err != nil {
			t.Fatalf("alloc %d: %v", i, err)
		}
		if seen[port] {
			t.Fatalf("重复分配端口 %d", port)
		}
		seen[port] = true
		if !p.owns(port) {
			t.Fatalf("owns(%d) 应为 true", port)
		}
	}
	if _, err := p.alloc(); err == nil {
		t.Fatal("池耗尽应报错")
	}
	// 归还后可再分配，且只归还的那一个。
	var freed uint16
	for port := range seen {
		freed = port
		break
	}
	p.release(freed)
	if p.owns(freed) {
		t.Fatalf("release 后 owns(%d) 应为 false", freed)
	}
	port, err := p.alloc()
	if err != nil || port != freed {
		t.Fatalf("归还后分配 = %d, %v；期望 %d", port, err, freed)
	}
	p.clear()
	if p.inUse() != 0 || p.owns(port) {
		t.Fatal("clear 后应无占用")
	}
}

func TestPortPoolOwnsOnlyAllocatedInRange(t *testing.T) {
	p := newPortPool(sharedPortMin, sharedPortMax)
	// 范围内未分配不认（防偷 TUN 临时端口回包），范围外不认。
	if p.owns(sharedPortMin) || p.owns(45000) {
		t.Fatal("未分配池端口不应 owns")
	}
	if p.owns(53111) || p.owns(80) {
		t.Fatal("池外端口不应 owns")
	}
	port, err := p.alloc()
	if err != nil {
		t.Fatal(err)
	}
	if port < sharedPortMin || port > sharedPortMax {
		t.Fatalf("分配端口 %d 超出池范围", port)
	}
	if !p.owns(port) {
		t.Fatalf("owns(%d) 应为 true", port)
	}
}

// 共享池必须与既有固定/探活端口不重叠：
// trace 53111、旧住宅拨号 53112–55111、旧 DNS 53200–53699、
// 家宽 53197/53198/53199、端点测速 53250。
func TestSharedPoolDisjointFromFixedPorts(t *testing.T) {
	if sharedPortMax >= 53111 {
		t.Fatalf("共享池上限 %d 与既有端口重叠", sharedPortMax)
	}
	if sharedPortMin == 0 {
		t.Fatal("共享池下限不能为 0")
	}
}

func TestPortPoolConcurrentAlloc(t *testing.T) {
	p := newPortPool(sharedPortMin, sharedPortMax)
	const n = 200
	ports := make([]uint16, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			port, err := p.alloc()
			if err != nil {
				t.Errorf("alloc: %v", err)
				return
			}
			ports[i] = port
		}(i)
	}
	wg.Wait()
	seen := map[uint16]bool{}
	for _, port := range ports {
		if seen[port] {
			t.Fatalf("并发重复分配 %d", port)
		}
		seen[port] = true
	}
	if p.inUse() != n {
		t.Fatalf("inUse = %d，期望 %d", p.inUse(), n)
	}
}

func TestParseDialTarget(t *testing.T) {
	ok := []struct {
		addr string
		host string
		isIP bool
		port uint16
	}{
		{"example.com:443", "example.com", false, 443},
		{"example.com.:443", "example.com", false, 443},
		{"sub_domain.example-1.com:8080", "sub_domain.example-1.com", false, 8080},
		{"1.2.3.4:80", "1.2.3.4", true, 80},
		{"192.168.1.1:65535", "192.168.1.1", true, 65535},
	}
	for _, c := range ok {
		got, err := parseDialTarget(c.addr)
		if err != nil {
			t.Errorf("parseDialTarget(%q): %v", c.addr, err)
			continue
		}
		if got.host != c.host || got.isIP != c.isIP || got.port != c.port {
			t.Errorf("parseDialTarget(%q) = %+v，期望 host=%s isIP=%v port=%d",
				c.addr, got, c.host, c.isIP, c.port)
		}
		if c.isIP && got.ip.String() != c.host {
			t.Errorf("parseDialTarget(%q) ip = %v", c.addr, got.ip)
		}
	}
	bad := []string{
		"", "example.com", "example.com:", ":443", "example.com:0",
		"example.com:65536", "example.com:https", "example.com:-1",
		"[::1]:443", "[2001:db8::1]:443", "0.0.0.0:80",
		"999.1.1.1:80", "exa mple.com:80", "example..com:80",
		"example.com:80:90",
	}
	for _, addr := range bad {
		if _, err := parseDialTarget(addr); err == nil {
			t.Errorf("parseDialTarget(%q) 应报错", addr)
		}
	}
}

func TestValidateDialNetwork(t *testing.T) {
	for _, n := range []string{"tcp", "tcp4"} {
		if err := validateDialNetwork(n); err != nil {
			t.Errorf("validateDialNetwork(%q): %v", n, err)
		}
	}
	for _, n := range []string{"udp", "udp4", "tcp6", "", "ip"} {
		if err := validateDialNetwork(n); err == nil {
			t.Errorf("validateDialNetwork(%q) 应报错", n)
		}
	}
}

func TestChooseDialRoute(t *testing.T) {
	cases := []struct {
		warp, home bool
		want       dialRoute
	}{
		{false, false, routeNone},
		{false, true, routeNone}, // 家宽不可能脱离 WARP 存在
		{true, false, routeWarp},
		{true, true, routeHome},
	}
	for _, c := range cases {
		if got := chooseDialRoute(c.warp, c.home); got != c.want {
			t.Errorf("chooseDialRoute(%v,%v) = %v，期望 %v", c.warp, c.home, got, c.want)
		}
	}
}

func TestClassifyInboundExactFirst(t *testing.T) {
	cases := []struct {
		exact, shared bool
		want          inboundRoute
	}{
		{true, true, inboundExact}, // 精确注册优先于共享池
		{true, false, inboundExact},
		{false, true, inboundShared},
		{false, false, inboundPass},
	}
	for _, c := range cases {
		if got := classifyInbound(c.exact, c.shared); got != c.want {
			t.Errorf("classifyInbound(%v,%v) = %v，期望 %v", c.exact, c.shared, got, c.want)
		}
	}
}

func TestResolveDialTargetSeam(t *testing.T) {
	ctx := context.Background()
	primaryIP := netip.MustParseAddr("203.0.113.1")
	fallbackIP := netip.MustParseAddr("203.0.113.2")
	errBoom := errors.New("boom")

	// IP 字面量不查 DNS。
	called := false
	resolver := func(context.Context, string) (netip.Addr, error) {
		called = true
		return primaryIP, nil
	}
	ip, err := resolveDialTarget(ctx, dialTarget{host: "1.2.3.4", ip: netip.MustParseAddr("1.2.3.4"), isIP: true, port: 80}, resolver, resolver)
	if err != nil || ip.String() != "1.2.3.4" || called {
		t.Fatalf("IP 直用 = %v, %v, called=%v", ip, err, called)
	}

	// 域名走 primary。
	dom := dialTarget{host: "example.com", port: 443}
	ip, err = resolveDialTarget(ctx, dom,
		func(_ context.Context, host string) (netip.Addr, error) {
			if host != "example.com" {
				t.Errorf("primary host = %q", host)
			}
			return primaryIP, nil
		},
		func(context.Context, string) (netip.Addr, error) { return fallbackIP, nil })
	if err != nil || ip != primaryIP {
		t.Fatalf("primary = %v, %v", ip, err)
	}

	// primary 失败回退 fallback。
	ip, err = resolveDialTarget(ctx, dom,
		func(context.Context, string) (netip.Addr, error) { return netip.Addr{}, errBoom },
		func(context.Context, string) (netip.Addr, error) { return fallbackIP, nil })
	if err != nil || ip != fallbackIP {
		t.Fatalf("fallback = %v, %v", ip, err)
	}

	// 都失败合并报错；无 fallback 直接报 primary 错误。
	if _, err := resolveDialTarget(ctx, dom,
		func(context.Context, string) (netip.Addr, error) { return netip.Addr{}, errBoom },
		func(context.Context, string) (netip.Addr, error) { return netip.Addr{}, errBoom }); err == nil {
		t.Fatal("双失败应报错")
	}
	if _, err := resolveDialTarget(ctx, dom,
		func(context.Context, string) (netip.Addr, error) { return netip.Addr{}, errBoom },
		nil); !errors.Is(err, errBoom) {
		t.Fatalf("无 fallback 错误 = %v", err)
	}

	// primary 为 nil 走 fallback（纯 WARP 路径）。
	ip, err = resolveDialTarget(ctx, dom, nil,
		func(context.Context, string) (netip.Addr, error) { return fallbackIP, nil })
	if err != nil || ip != fallbackIP {
		t.Fatalf("nil primary = %v, %v", ip, err)
	}

	// ctx 已取消时不回退、直接报 ctx 错误。
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	_, err = resolveDialTarget(cctx, dom,
		func(context.Context, string) (netip.Addr, error) { return netip.Addr{}, errBoom },
		func(context.Context, string) (netip.Addr, error) { return fallbackIP, nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx 取消错误 = %v", err)
	}
}

// 未连接（桌面桩 / 移动端未开连接①）DialContext 必须明确报错、不返回连接。
func TestDialContextNotConnected(t *testing.T) {
	b := New("", nil)
	for _, addr := range []string{"example.com:443", "1.2.3.4:80"} {
		conn, err := b.DialContext(context.Background(), "tcp", addr)
		if err == nil {
			t.Fatalf("DialContext(%q) 未连接应报错", addr)
		}
		if conn != nil {
			conn.Close()
			t.Fatalf("DialContext(%q) 未连接不应返回连接", addr)
		}
	}
	if conn, err := b.DialContext(context.Background(), "udp", "example.com:53"); err == nil || conn != nil {
		t.Fatalf("DialContext udp 应报错，conn=%v err=%v", conn, err)
	}
}

func TestCountingConn(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var read, written int64
	c := &countingConn{Conn: a,
		onRead:  func(n int64) { read += n },
		onWrite: func(n int64) { written += n },
	}
	go func() {
		buf := make([]byte, 5)
		_, _ = b.Read(buf)
		_, _ = b.Write([]byte("pong!"))
	}()
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := c.Read(buf); err != nil {
		t.Fatal(err)
	}
	if written != 5 || read != 5 {
		t.Fatalf("written=%d read=%d，期望各 5", written, read)
	}
	if string(buf) != "pong!" {
		t.Fatalf("读到 %q", buf)
	}
}
