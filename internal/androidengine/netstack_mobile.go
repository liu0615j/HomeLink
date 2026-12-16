//go:build android || ios

package androidengine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"homelink/internal/model"
)

// 本地端口约定：出口探活 53111；住宅拨号 53112+序号%2000；
// DNS 预取 53200+序号%500；家宽内 DNS/测速/trace 53197/53198/53199；
// 端点吞吐 53250（独立隧道不注册）。
const (
	portTraceWarp  = 53111
	portHomeDNS    = 53197
	portHomeSpeed  = 53198
	portTraceHome  = 53199
	portSpeedProbe = 53250
)

// registerProbe 注册入站分流：目的端口命中的包注入该 netstack endpoint。
func (b *Backend) registerProbe(port uint16, ep *channel.Endpoint) func() {
	b.probeMu.Lock()
	b.probes[port] = ep
	b.probeMu.Unlock()
	return func() {
		b.probeMu.Lock()
		if b.probes[port] == ep {
			delete(b.probes, port)
		}
		b.probeMu.Unlock()
	}
}

// probeInject 泵的隧道→TUN 方向先调用：命中注册端口则注入 netstack。
func (b *Backend) probeInject(pkt []byte) bool {
	info, ok := parsePkt(pkt)
	if !ok || !info.hasPorts {
		return false
	}
	b.probeMu.Lock()
	ep := b.probes[info.dstPort]
	b.probeMu.Unlock()
	if ep == nil {
		return false
	}
	injectPacket(ep, pkt)
	return true
}

func injectPacket(ep *channel.Endpoint, pkt []byte) {
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(append([]byte(nil), pkt...)),
	})
	ep.InjectInbound(ipv4.ProtocolNumber, pb)
}

// stackSession 是一个隧道内虚拟主机：gVisor netstack + 出站泵。
type stackSession struct {
	st     *stack.Stack
	ep     *channel.Endpoint
	local  netip.Addr
	cancel context.CancelFunc
	once   sync.Once
}

// newStackSession 建栈（仅 IPv4 + TCP/UDP，队列 2048，MTU 1280），
// 出站包经 writeOut 发出（写 WARP 隧道或注入家宽会话）。
func newStackSession(localIP netip.Addr, writeOut func(pkt []byte)) (*stackSession, error) {
	ep := channel.New(2048, model.TunnelMTU, "")
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := st.CreateNIC(1, ep); err != nil {
		return nil, fmt.Errorf("netstack 建 NIC 失败: %v", err)
	}
	addr := tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFromSlice(localIP.AsSlice()),
			PrefixLen: 32,
		},
	}
	if err := st.AddProtocolAddress(1, addr, stack.AddressProperties{}); err != nil {
		return nil, fmt.Errorf("netstack 加地址失败: %v", err)
	}
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	ctx, cancel := context.WithCancel(context.Background())
	s := &stackSession{st: st, ep: ep, local: localIP, cancel: cancel}
	go func() {
		for {
			pb := ep.ReadContext(ctx)
			if pb == nil {
				return
			}
			pkt := pb.ToView().AsSlice()
			if len(pkt) > 0 {
				writeOut(pkt)
			}
			pb.DecRef()
		}
	}()
	return s, nil
}

func (s *stackSession) close() {
	s.once.Do(func() {
		s.cancel()
		s.ep.Close()
		s.st.Close()
	})
}

func (s *stackSession) dialTCP(ctx context.Context, localPort uint16, remote netip.AddrPort) (net.Conn, error) {
	local := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(s.local.AsSlice()), Port: localPort}
	rem := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(remote.Addr().AsSlice()), Port: remote.Port()}
	return gonet.DialTCPWithBind(ctx, s.st, local, rem, ipv4.ProtocolNumber)
}

func (s *stackSession) dialUDP(localPort uint16, remote netip.AddrPort) (net.Conn, error) {
	local := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(s.local.AsSlice()), Port: localPort}
	rem := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(remote.Addr().AsSlice()), Port: remote.Port()}
	return gonet.DialUDP(s.st, &local, &rem, ipv4.ProtocolNumber)
}

// dialConn 包装 netstack 连接，Close 时注销分流并拆栈（只拆一次）。
type dialConn struct {
	net.Conn
	cleanup func()
	once    sync.Once
}

func (c *dialConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.cleanup)
	return err
}

// warpDial 经 WARP 隧道拨号（TCP/UDP），供 OpenVPN 传输层注入。
// 目标必须是 IPv4 字面量。
func (b *Backend) warpDial(ctx context.Context, eng *warpEngine, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Is4() {
		return nil, fmt.Errorf("经隧道拨号目标必须是 IPv4 字面量: %s", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	localPort := uint16(53112 + b.seq.Add(1)%2000)
	sess, err := newStackSession(eng.acctV4, eng.writeTunnel)
	if err != nil {
		return nil, err
	}
	unregister := b.registerProbe(localPort, sess.ep)
	cleanup := func() {
		unregister()
		sess.close()
	}
	remote := netip.AddrPortFrom(ip, uint16(port))
	var conn net.Conn
	if strings.HasPrefix(network, "udp") {
		conn, err = sess.dialUDP(localPort, remote)
	} else {
		conn, err = sess.dialTCP(ctx, localPort, remote)
	}
	if err != nil {
		cleanup()
		return nil, err
	}
	return &dialConn{Conn: conn, cleanup: cleanup}, nil
}

// traceViaWarp 经 WARP 隧道实测出口 IP（本地端口 53111）。
func (b *Backend) traceViaWarp(eng *warpEngine) (string, error) {
	sess, err := newStackSession(eng.acctV4, eng.writeTunnel)
	if err != nil {
		return "", err
	}
	defer sess.close()
	unregister := b.registerProbe(portTraceWarp, sess.ep)
	defer unregister()
	return traceOverStack(sess, portTraceWarp, 8*time.Second)
}

// traceOverStack 在已建 netstack 上 TLS 连 1.1.1.1 读 /cdn-cgi/trace。
func traceOverStack(sess *stackSession, localPort uint16, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	remote := netip.AddrPortFrom(netip.MustParseAddr("1.1.1.1"), 443)
	raw, err := sess.dialTCP(ctx, localPort, remote)
	if err != nil {
		return "", fmt.Errorf("trace 拨号失败: %w", err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(timeout))
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName:         "1.1.1.1",
		InsecureSkipVerify: true, // 仅测出口 IP，避免安卓根证书库差异
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return "", fmt.Errorf("trace TLS 失败: %w", err)
	}
	if _, err := io.WriteString(tlsConn,
		"GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n"); err != nil {
		return "", err
	}
	body, err := io.ReadAll(io.LimitReader(tlsConn, 8192))
	if err != nil && len(body) == 0 {
		return "", err
	}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ip=") {
			ip := strings.TrimSpace(strings.TrimPrefix(line, "ip="))
			if _, err := netip.ParseAddr(ip); err == nil {
				return ip, nil
			}
		}
	}
	return "", errors.New("trace 响应里没有 ip 字段")
}

// dnsQueryOverStack 在 netstack 上向 1.1.1.1 发 DNS A 查询并等应答。
func dnsQueryOverStack(sess *stackSession, localPort uint16, qname string, id uint16, timeout time.Duration) ([]byte, error) {
	remote := netip.AddrPortFrom(netip.MustParseAddr("1.1.1.1"), 53)
	conn, err := sess.dialUDP(localPort, remote)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(buildDNSQuery(id, qname)); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// dnsQueryViaWarp 经 WARP 隧道查 DNS（预取/解析共用）。
func (b *Backend) dnsQueryViaWarp(eng *warpEngine, qname string, localPort, id uint16, timeout time.Duration) ([]byte, error) {
	sess, err := newStackSession(eng.acctV4, eng.writeTunnel)
	if err != nil {
		return nil, err
	}
	defer sess.close()
	unregister := b.registerProbe(localPort, sess.ep)
	defer unregister()
	return dnsQueryOverStack(sess, localPort, qname, id, timeout)
}

// resolveViaWarp 经隧道 DNS 解析域名 A 记录并缓存。
func (b *Backend) resolveViaWarp(eng *warpEngine, qname string) (netip.Addr, error) {
	b.resolveMu.Lock()
	if ip, ok := b.resolveMap[qname]; ok {
		b.resolveMu.Unlock()
		return ip, nil
	}
	b.resolveMu.Unlock()
	port := uint16(53200 + b.seq.Add(1)%500)
	resp, err := b.dnsQueryViaWarp(eng, qname, port, 0x4902, 5*time.Second)
	if err != nil {
		return netip.Addr{}, err
	}
	addrs := parseDNSAnswersA(resp)
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("DNS 解析 %s 无 A 记录", qname)
	}
	b.resolveMu.Lock()
	b.resolveMap[qname] = addrs[0]
	b.resolveMu.Unlock()
	return addrs[0], nil
}

// downloadMbps 在已建 netstack 上真下载测吞吐：TLS 连 speed.cloudflare.com
// 拉大文件，时限内计字节；不足 64KB 视为失败。
func downloadMbps(sess *stackSession, localPort uint16, serverIP netip.Addr, limit time.Duration) (float64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit+5*time.Second)
	defer cancel()
	remote := netip.AddrPortFrom(serverIP, 443)
	raw, err := sess.dialTCP(ctx, localPort, remote)
	if err != nil {
		return 0, fmt.Errorf("测速拨号失败: %w", err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(limit + 5*time.Second))
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName:         "speed.cloudflare.com",
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return 0, fmt.Errorf("测速 TLS 失败: %w", err)
	}
	if _, err := io.WriteString(tlsConn,
		"GET /__down?bytes=25000000 HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\n\r\n"); err != nil {
		return 0, err
	}
	start := time.Now()
	deadline := start.Add(limit)
	_ = tlsConn.SetReadDeadline(deadline)
	buf := make([]byte, 64*1024)
	var total int64
	for time.Now().Before(deadline) {
		n, err := tlsConn.Read(buf)
		total += int64(n)
		if err != nil {
			break
		}
	}
	elapsed := time.Since(start).Seconds()
	if total < 64*1024 {
		return 0, fmt.Errorf("测速下载量不足（%d 字节）", total)
	}
	if elapsed <= 0 {
		elapsed = limit.Seconds()
	}
	return float64(total) * 8 / elapsed / 1e6, nil
}
