package lanshare

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// echoServer 起一个回声 TCP 服务，返回地址。
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// dialRecorder 记录目标地址，并把连接转到 echo 服务。
type dialRecorder struct {
	mu     sync.Mutex
	target string // echo 地址
	addrs  []string
}

func (d *dialRecorder) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, addr)
	d.mu.Unlock()
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", d.target)
}

func (d *dialRecorder) got() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string{}, d.addrs...)
}

func startServer(t *testing.T, opts Options) *Server {
	t.Helper()
	if opts.Addr == "" {
		opts.Addr = "127.0.0.1:0"
	}
	srv, err := NewServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func dialClient(t *testing.T, srv *Server) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", srv.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// httpConnect 做一次 CONNECT 并校验 200，返回带缓冲的 reader
// （响应之后的数据都从它读，避免吞字节）。
func httpConnect(t *testing.T, c net.Conn, authority string) *bufio.Reader {
	t.Helper()
	_, err := io.WriteString(c, "CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("读 CONNECT 响应失败: %v", err)
	}
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT 应回 200，得到 %q", status)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	return br
}

func TestHTTPConnect(t *testing.T) {
	rec := &dialRecorder{target: echoServer(t)}
	srv := startServer(t, Options{Dial: rec.dial})
	c := dialClient(t, srv)
	br := httpConnect(t, c, "example.test:443")

	if _, err := io.WriteString(c, "hello"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hello" {
		t.Errorf("回声不对: %q", buf)
	}
	// 域名保留给 dialer 解析，不在本机解析。
	if got := rec.got(); len(got) != 1 || got[0] != "example.test:443" {
		t.Errorf("dial 目标不对: %v", got)
	}
}

// CONNECT 头与首包字节在同一次写入里到达时，缓冲字节不能丢。
func TestHTTPConnectPipelined(t *testing.T) {
	rec := &dialRecorder{target: echoServer(t)}
	srv := startServer(t, Options{Dial: rec.dial})
	c := dialClient(t, srv)

	_, err := io.WriteString(c, "CONNECT example.test:80 HTTP/1.1\r\nHost: example.test:80\r\n\r\nPIPELINED")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	buf := make([]byte, len("PIPELINED"))
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("pipelined 字节丢失: %v", err)
	}
	if string(buf) != "PIPELINED" {
		t.Errorf("回声不对: %q", buf)
	}
}

func TestHTTPNonConnectRejected(t *testing.T) {
	rec := &dialRecorder{target: echoServer(t)}
	srv := startServer(t, Options{Dial: rec.dial})
	c := dialClient(t, srv)
	_, _ = io.WriteString(c, "GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n")
	status, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "405") {
		t.Errorf("非 CONNECT 应回 405，得到 %q", status)
	}
	if len(rec.got()) != 0 {
		t.Errorf("非 CONNECT 不应拨号: %v", rec.got())
	}
}

// socks5Connect 做无认证握手并发出 CONNECT 请求，校验成功响应。
func socks5Connect(t *testing.T, c net.Conn, req []byte) {
	t.Helper()
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatal(err)
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		t.Fatalf("SOCKS5 认证响应不对: %v", resp)
	}
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatal(err)
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		t.Fatalf("SOCKS5 CONNECT 应成功，响应头 %v", head)
	}
	// 跳过 BND.ADDR + BND.PORT
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			t.Fatal(err)
		}
		skip = int(lb[0]) + 2
	default:
		t.Fatalf("SOCKS5 响应地址类型不对: %d", head[3])
	}
	if _, err := io.ReadFull(c, make([]byte, skip)); err != nil {
		t.Fatal(err)
	}
}

func echoRoundTrip(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != msg {
		t.Errorf("回声不对: %q", buf)
	}
}

func TestSOCKS5Domain(t *testing.T) {
	rec := &dialRecorder{target: echoServer(t)}
	srv := startServer(t, Options{Dial: rec.dial})
	c := dialClient(t, srv)

	host := "example.test"
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	req = append(req, 0x01, 0xBB) // 443
	socks5Connect(t, c, req)
	echoRoundTrip(t, c, "socks-domain")

	if got := rec.got(); len(got) != 1 || got[0] != "example.test:443" {
		t.Errorf("域名应原样交给 dialer，得到 %v", got)
	}
}

func TestSOCKS5IPv4(t *testing.T) {
	rec := &dialRecorder{target: echoServer(t)}
	srv := startServer(t, Options{Dial: rec.dial})
	c := dialClient(t, srv)

	req := []byte{0x05, 0x01, 0x00, 0x01, 203, 0, 113, 9, 0x20, 0xFB} // 203.0.113.9:8443
	socks5Connect(t, c, req)
	echoRoundTrip(t, c, "socks-ipv4")

	if got := rec.got(); len(got) != 1 || got[0] != "203.0.113.9:8443" {
		t.Errorf("dial 目标不对: %v", got)
	}
}

func TestSOCKS5IPv6AndUnsupportedCmd(t *testing.T) {
	rec := &dialRecorder{target: echoServer(t)}
	srv := startServer(t, Options{Dial: rec.dial})

	c := dialClient(t, srv)
	ip := netip.MustParseAddr("2001:db8::1").As16()
	req := []byte{0x05, 0x01, 0x00, 0x04}
	req = append(req, ip[:]...)
	req = append(req, 0x00, 0x50) // 80
	socks5Connect(t, c, req)
	echoRoundTrip(t, c, "socks-ipv6")
	if got := rec.got(); len(got) != 1 || got[0] != "[2001:db8::1]:80" {
		t.Errorf("dial 目标不对: %v", got)
	}

	// UDP ASSOCIATE（cmd=3）应回 0x07 命令不支持。
	c2 := dialClient(t, srv)
	_, _ = c2.Write([]byte{0x05, 0x01, 0x00})
	if _, err := io.ReadFull(c2, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	_, _ = c2.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	head := make([]byte, 4)
	if _, err := io.ReadFull(c2, head); err != nil {
		t.Fatal(err)
	}
	if head[1] != 0x07 {
		t.Errorf("UDP ASSOCIATE 应回 REP=0x07，得到 %v", head)
	}
}

// 公网源 IP 直接断开、不回响应、不拨号。
// 真实连接走 loopback，用包内 seam 把源 IP 伪造成公网地址。
func TestPublicSourceRejected(t *testing.T) {
	rec := &dialRecorder{target: echoServer(t)}
	srv := startServer(t, Options{
		Dial: rec.dial,
		sourceIP: func(net.Addr) (netip.Addr, bool) {
			return netip.MustParseAddr("8.8.8.8"), true
		},
	})
	c := dialClient(t, srv)
	_, _ = io.WriteString(c, "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")
	buf := make([]byte, 1)
	_, err := c.Read(buf)
	if err == nil {
		t.Fatal("公网源应被直接断开，却读到了数据")
	}
	if len(rec.got()) != 0 {
		t.Errorf("公网源不应拨号: %v", rec.got())
	}
}

func TestMaxConns(t *testing.T) {
	rec := &dialRecorder{target: echoServer(t)}
	srv := startServer(t, Options{Dial: rec.dial, MaxConns: 1})

	c1 := dialClient(t, srv)
	httpConnect(t, c1, "example.test:443")
	if srv.Active() != 1 {
		t.Fatalf("Active 应为 1，得到 %d", srv.Active())
	}

	// 第二条连接超出上限：立即被断开。
	c2 := dialClient(t, srv)
	_, _ = io.WriteString(c2, "CONNECT example.test:443 HTTP/1.1\r\n\r\n")
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		t.Fatal("超并发连接应被断开")
	}

	// 第一条断开后名额释放，新连接可用。
	_ = c1.Close()
	deadline := time.Now().Add(5 * time.Second)
	for srv.Active() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.Active() != 0 {
		t.Fatalf("连接关闭后 Active 应回 0，得到 %d", srv.Active())
	}
	c3 := dialClient(t, srv)
	br := httpConnect(t, c3, "example.test:443")
	_ = br
	if srv.Connections() < 3 {
		t.Errorf("Connections 应累计全部接受的连接，得到 %d", srv.Connections())
	}
}

// Close 断开现有隧道连接，且可重复调用。
func TestCloseDisconnects(t *testing.T) {
	rec := &dialRecorder{target: echoServer(t)}
	srv := startServer(t, Options{Dial: rec.dial})
	c := dialClient(t, srv)
	br := httpConnect(t, c, "example.test:443")
	if _, err := io.WriteString(c, "ping"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(br, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("Close 失败: %v", err)
	}
	if _, err := br.Read(make([]byte, 1)); err == nil {
		t.Fatal("Close 后现有连接应被断开")
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("重复 Close 应无错: %v", err)
	}
	// 监听已关，新连接连不上。
	if conn, err := net.DialTimeout("tcp", srv.Addr().String(), time.Second); err == nil {
		_ = conn.Close()
		t.Fatal("Close 后不应再接受新连接")
	}
}

func TestHandshakeTimeout(t *testing.T) {
	rec := &dialRecorder{target: echoServer(t)}
	srv := startServer(t, Options{Dial: rec.dial, HandshakeTimeout: 150 * time.Millisecond})
	c := dialClient(t, srv)
	// 连上不发任何字节，应在握手超时后被断开。
	start := time.Now()
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("握手超时应断开")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("握手超时断开太慢: %v", elapsed)
	}
}

func TestIdleTimeout(t *testing.T) {
	rec := &dialRecorder{target: echoServer(t)}
	srv := startServer(t, Options{Dial: rec.dial, IdleTimeout: 200 * time.Millisecond})
	c := dialClient(t, srv)
	br := httpConnect(t, c, "example.test:443")
	// 隧道建好后双向无数据，应在空闲超时后被断开。
	start := time.Now()
	if _, err := br.Read(make([]byte, 1)); err == nil {
		t.Fatal("空闲超时应断开")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("空闲超时断开太慢: %v", elapsed)
	}
}

// 客户端半关闭写端后，上游回完数据前连接不应被掐断。
func TestHalfClose(t *testing.T) {
	rec := &dialRecorder{target: echoServer(t)}
	srv := startServer(t, Options{Dial: rec.dial})
	c := dialClient(t, srv)
	br := httpConnect(t, c, "example.test:443")
	if _, err := io.WriteString(c, "half"); err != nil {
		t.Fatal(err)
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "half" {
		t.Errorf("半关闭后应收到完整回声，得到 %q", got)
	}
}

func TestIsPrivateIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"127.53.0.9", true},
		{"10.0.0.1", true},
		{"10.255.255.254", true},
		{"172.16.0.1", true},
		{"172.31.255.254", true},
		{"192.168.1.5", true},
		{"::1", true},
		{"fd00::1", true},
		{"fc12:3456::1", true},
		{"::ffff:192.168.1.5", true}, // 4-in-6 映射
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"172.15.0.1", false},
		{"172.32.0.1", false},
		{"192.167.1.1", false},
		{"100.64.0.1", false},  // CGNAT 不放行
		{"169.254.1.1", false}, // 链路本地不放行
		{"0.0.0.0", false},
		{"fe80::1", false},
		{"2001:db8::1", false},
		{"::", false},
	}
	for _, tc := range cases {
		if got := IsPrivateIP(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("IsPrivateIP(%s) = %v，应为 %v", tc.ip, got, tc.want)
		}
	}
	if IsPrivateIP(netip.Addr{}) {
		t.Error("无效地址应返回 false")
	}
}

func TestNewServerValidation(t *testing.T) {
	if _, err := NewServer(Options{}); err == nil {
		t.Error("Dial 为空应报错")
	}
	dial := func(context.Context, string, string) (net.Conn, error) { return nil, io.EOF }
	if _, err := NewServer(Options{Dial: dial, MaxConns: -1}); err == nil {
		t.Error("MaxConns 为负应报错")
	}
	srv, err := NewServer(Options{Dial: dial})
	if err != nil {
		t.Fatal(err)
	}
	if srv.Addr() != nil {
		t.Error("未 Start 时 Addr 应为 nil")
	}
	if err := srv.Close(); err != nil {
		t.Errorf("未 Start 就 Close 应无错: %v", err)
	}
	if err := srv.Start(); err == nil {
		t.Error("Close 后 Start 应报错")
	}
}

func TestPickLocalIPv4(t *testing.T) {
	mk := func(name string, index int, running bool, ip string) localCandidate {
		return localCandidate{name: name, index: index, running: running, ip: netip.MustParseAddr(ip)}
	}
	// 物理 Wi-Fi 优先于虚拟网卡，哪怕虚拟的也是 192.168。
	got := pickLocalIPv4([]localCandidate{
		mk("VMware Network Adapter VMnet8", 3, true, "192.168.56.1"),
		mk("Wi-Fi", 12, true, "192.168.1.5"),
		mk("vEthernet (WSL)", 20, true, "172.20.0.1"),
	})
	if got != "192.168.1.5" {
		t.Errorf("应选 Wi-Fi 地址，得到 %q", got)
	}
	// 只有虚拟网卡时仍返回它的地址（有胜于无）。
	got = pickLocalIPv4([]localCandidate{mk("docker0", 5, true, "172.17.0.1")})
	if got != "172.17.0.1" {
		t.Errorf("只有虚拟网卡时应返回其地址，得到 %q", got)
	}
	// 未 running 的网卡降权。
	got = pickLocalIPv4([]localCandidate{
		mk("以太网", 4, false, "192.168.1.9"),
		mk("WLAN", 9, true, "10.0.0.8"),
	})
	if got != "10.0.0.8" {
		t.Errorf("应选 running 的网卡，得到 %q", got)
	}
	if got := pickLocalIPv4(nil); got != "" {
		t.Errorf("无候选应返回空，得到 %q", got)
	}
}

func TestLocalIPv4Smoke(t *testing.T) {
	got := LocalIPv4()
	if got == "" {
		return // 无局域网的 CI 环境允许为空
	}
	ip, err := netip.ParseAddr(got)
	if err != nil || !ip.Is4() || !IsPrivateIP(ip) || ip.IsLoopback() {
		t.Errorf("LocalIPv4 返回了不合法地址 %q", got)
	}
}
