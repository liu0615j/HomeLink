// Package lanshare 实现局域网代理共享：单端口混合 HTTP CONNECT 与
// SOCKS5（仅 TCP CONNECT、无密码），供同一局域网内的其他设备经本机
// 出口上网。
//
// 安全边界（不可由调用方放宽）：
//   - 只接受私有网段源 IP（回环、RFC1918、IPv6 ULA/::1），公网源
//     直接断开、不回任何响应；
//   - 不做密码认证，因此调用方应默认关闭共享、只在可信 Wi-Fi 打开；
//   - 并发连接数、握手时长、空闲时长都有上限，Close 会断开全部
//     现有连接。
//
// 目标地址以 host:port 原样交给 DialFunc，域名不在本机解析，
// 由拨号方（隧道出口）解析，避免 DNS 泄漏与污染。
package lanshare

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DialFunc 拨号到目标 host:port（域名保留，由拨号方解析）。
// network 恒为 "tcp"。
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// 默认值：Options 对应字段为 0 时使用。
const (
	DefaultMaxConns         = 128
	DefaultHandshakeTimeout = 10 * time.Second
	DefaultIdleTimeout      = 10 * time.Minute
)

// Options 是 Server 的配置。
type Options struct {
	// Addr 是监听地址，如 "0.0.0.0:17891"；空表示 ":0"（随机端口）。
	Addr string
	// Dial 必填：把目标连接拨到出口。
	Dial DialFunc
	// MaxConns 是并发连接上限，0 用 DefaultMaxConns；超出直接断开。
	MaxConns int
	// HandshakeTimeout 是从接受连接到隧道建立（含拨号）的上限，
	// 0 用 DefaultHandshakeTimeout。
	HandshakeTimeout time.Duration
	// IdleTimeout 是隧道双向都无数据时的空闲上限，
	// 0 用 DefaultIdleTimeout。
	IdleTimeout time.Duration
	// Logf 可选：接收一行日志文本（不含换行）。
	Logf func(string)

	// sourceIP 仅供本包测试注入伪造源 IP（例如模拟公网源），
	// 生产代码在包外无法设置，默认取连接的真实远端地址。
	sourceIP func(net.Addr) (netip.Addr, bool)
}

// Server 是局域网共享代理服务器。零值不可用，用 NewServer 创建。
// 一个 Server 只能 Start 一次；Close 后不可重启。
type Server struct {
	opts Options

	mu       sync.Mutex
	ln       net.Listener
	started  bool
	closed   bool
	conns    map[net.Conn]struct{} // 客户端与上游连接都登记，Close 一并断开
	closeErr error

	ctx    context.Context
	cancel context.CancelFunc

	sem        chan struct{}
	wg         sync.WaitGroup // 连接处理 goroutine
	acceptDone chan struct{}
	closeOnce  sync.Once

	active atomic.Int64 // 当前处理中的连接数
	total  atomic.Int64 // 累计接受的连接数（含被拒绝的）
}

// NewServer 校验并补齐默认值，返回未监听的 Server。
func NewServer(opts Options) (*Server, error) {
	if opts.Dial == nil {
		return nil, errors.New("lanshare: Options.Dial 不能为空")
	}
	if opts.MaxConns < 0 {
		return nil, errors.New("lanshare: Options.MaxConns 不能为负")
	}
	if opts.HandshakeTimeout < 0 || opts.IdleTimeout < 0 {
		return nil, errors.New("lanshare: 超时不能为负")
	}
	if opts.Addr == "" {
		opts.Addr = ":0"
	}
	if opts.MaxConns == 0 {
		opts.MaxConns = DefaultMaxConns
	}
	if opts.HandshakeTimeout == 0 {
		opts.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if opts.IdleTimeout == 0 {
		opts.IdleTimeout = DefaultIdleTimeout
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		opts:       opts,
		conns:      make(map[net.Conn]struct{}),
		ctx:        ctx,
		cancel:     cancel,
		sem:        make(chan struct{}, opts.MaxConns),
		acceptDone: make(chan struct{}),
	}, nil
}

// Start 开始监听并接受连接。重复 Start 或 Close 后 Start 返回错误。
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("lanshare: 服务器已关闭")
	}
	if s.started {
		return errors.New("lanshare: 服务器已启动")
	}
	ln, err := net.Listen("tcp", s.opts.Addr)
	if err != nil {
		return fmt.Errorf("lanshare: 监听 %s 失败: %w", s.opts.Addr, err)
	}
	s.ln = ln
	s.started = true
	go s.acceptLoop()
	s.logf("局域网共享已监听 %s", ln.Addr())
	return nil
}

// Close 停止监听并断开全部现有连接，等待处理 goroutine 退出。
// 可重复调用，后续调用返回首次的结果。未 Start 时也可 Close。
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		ln := s.ln
		started := s.started
		conns := make([]net.Conn, 0, len(s.conns))
		for c := range s.conns {
			conns = append(conns, c)
		}
		s.mu.Unlock()

		s.cancel() // 让进行中的 Dial 立即放弃
		if ln != nil {
			s.closeErr = ln.Close()
		}
		for _, c := range conns {
			_ = c.Close()
		}
		if started {
			<-s.acceptDone // 此后不会再有新的 wg.Add
		}
		s.wg.Wait()
		s.logf("局域网共享已关闭")
	})
	return s.closeErr
}

// Addr 返回实际监听地址，未 Start 时为 nil。
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

// Active 返回当前处理中的连接数。
func (s *Server) Active() int { return int(s.active.Load()) }

// Connections 返回累计接受的连接数（含因公网源/超并发被拒绝的）。
func (s *Server) Connections() int64 { return s.total.Load() }

func (s *Server) logf(format string, args ...any) {
	if s.opts.Logf == nil {
		return
	}
	// 日志回调出问题不能拖垮代理本身。
	defer func() { _ = recover() }()
	s.opts.Logf(fmt.Sprintf(format, args...))
}

// track 登记一条连接供 Close 断开；服务器已关闭时返回 false，
// 调用方应立即关闭该连接。
func (s *Server) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *Server) acceptLoop() {
	defer close(s.acceptDone)
	for {
		c, err := s.ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			// 临时错误（如 fd 耗尽）稍等再试，避免忙循环。
			s.logf("局域网共享接受连接失败: %v", err)
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		s.total.Add(1)
		select {
		case s.sem <- struct{}{}:
		default:
			s.logf("局域网共享连接数已达上限 %d，拒绝 %s", s.opts.MaxConns, c.RemoteAddr())
			_ = c.Close()
			continue
		}
		if !s.track(c) {
			<-s.sem
			_ = c.Close()
			return
		}
		s.active.Add(1)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			defer s.active.Add(-1)
			defer s.untrack(c)
			defer c.Close()
			s.handle(c)
		}()
	}
}

// sourceAddr 取连接源 IP；测试注入优先，生产取真实远端地址。
func (s *Server) sourceAddr(remote net.Addr) (netip.Addr, bool) {
	if s.opts.sourceIP != nil {
		return s.opts.sourceIP(remote)
	}
	if ta, ok := remote.(*net.TCPAddr); ok && ta.IP != nil {
		if ip, ok := netip.AddrFromSlice(ta.IP); ok {
			return ip.Unmap().WithZone(""), true
		}
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap().WithZone(""), true
}

func (s *Server) handle(c net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			s.logf("局域网共享处理 %s 时异常: %v", c.RemoteAddr(), r)
		}
	}()

	// 只允许私有网段源；公网源不回任何响应直接断开。
	src, ok := s.sourceAddr(c.RemoteAddr())
	if !ok || !IsPrivateIP(src) {
		s.logf("局域网共享拒绝非局域网来源 %s", c.RemoteAddr())
		return
	}

	deadline := time.Now().Add(s.opts.HandshakeTimeout)
	_ = c.SetDeadline(deadline)

	br := bufio.NewReaderSize(c, 4096)
	first, err := br.Peek(1)
	if err != nil {
		return // 超时或对端断开
	}

	var target string
	if first[0] == 0x05 {
		target, err = s.handshakeSOCKS5(c, br)
	} else {
		target, err = s.handshakeHTTP(c, br)
	}
	if err != nil {
		// 握手函数已按协议回过错误响应（或对端已断开）。
		s.logf("局域网共享握手失败（%s）: %v", c.RemoteAddr(), err)
		return
	}

	dialCtx, cancel := context.WithDeadline(s.ctx, deadline)
	upstream, err := s.opts.Dial(dialCtx, "tcp", target)
	cancel()
	if err != nil {
		s.logf("局域网共享拨号 %s 失败: %v", target, err)
		if first[0] == 0x05 {
			_ = writeSOCKS5Reply(c, 0x01, nil) // 通用失败
		} else {
			_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		}
		return
	}
	if !s.track(upstream) {
		_ = upstream.Close()
		return
	}
	defer s.untrack(upstream)
	defer upstream.Close()

	// 隧道建立成功，回协议成功响应。
	if first[0] == 0x05 {
		err = writeSOCKS5Reply(c, 0x00, upstream.LocalAddr())
	} else {
		_, err = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	}
	if err != nil {
		return
	}

	_ = c.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})
	// br 里可能已缓冲了客户端 pipelined 的首包字节，必须经 br 转发。
	s.relay(c, br, upstream)
}

// relay 双向转发。任一方向正常 EOF 时对另一端半关闭（CloseWrite），
// 让对向数据还能回完；任一方向出错则两端全关，解除另一方向的阻塞。
// 空闲超时按双向共享的最近活动时间算：单向持续下载不会被
// 另一方向的读空闲误杀。
func (s *Server) relay(client net.Conn, clientR io.Reader, upstream net.Conn) {
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	done := make(chan error, 2)
	go func() { done <- s.copyDir(upstream, clientR, client, &lastActivity) }()
	go func() { done <- s.copyDir(client, upstream, upstream, &lastActivity) }()

	err := <-done
	if err != nil {
		_ = client.Close()
		_ = upstream.Close()
	}
	<-done
	_ = client.Close()
	_ = upstream.Close()
}

// copyDir 把 srcR 的数据写到 dst；srcConn 是 srcR 背后的连接，
// 用于设置读截止时间。EOF 返回 nil 并对 dst 半关闭写端。
func (s *Server) copyDir(dst net.Conn, srcR io.Reader, srcConn net.Conn, lastActivity *atomic.Int64) error {
	buf := make([]byte, 32*1024)
	for {
		deadline := time.Unix(0, lastActivity.Load()).Add(s.opts.IdleTimeout)
		_ = srcConn.SetReadDeadline(deadline)
		n, rerr := srcR.Read(buf)
		if n > 0 {
			lastActivity.Store(time.Now().UnixNano())
			if werr := s.writeAllIdle(dst, buf[:n], lastActivity); werr != nil {
				return werr
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				if cw, ok := dst.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				return nil
			}
			var ne net.Error
			if errors.As(rerr, &ne) && ne.Timeout() &&
				time.Since(time.Unix(0, lastActivity.Load())) < s.opts.IdleTimeout {
				continue // 另一方向刚有活动，还没真空闲
			}
			return rerr
		}
	}
}

// writeAllIdle 写完 b，每次部分写都刷新写截止时间与活动时间。
func (s *Server) writeAllIdle(dst net.Conn, b []byte, lastActivity *atomic.Int64) error {
	for len(b) > 0 {
		_ = dst.SetWriteDeadline(time.Now().Add(s.opts.IdleTimeout))
		n, err := dst.Write(b)
		if n > 0 {
			lastActivity.Store(time.Now().UnixNano())
			b = b[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func writeAll(w io.Writer, b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		n, err := w.Write(b)
		total += n
		b = b[n:]
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

// validateTarget 校验 host:port 并返回规范化形式（IPv6 带括号）。
// 域名原样保留，不解析。
func validateTarget(host, portStr string) (string, error) {
	if host == "" {
		return "", errors.New("目标主机为空")
	}
	if strings.ContainsAny(host, " \t\r\n/@\x00") {
		return "", fmt.Errorf("目标主机不合法: %q", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("目标端口不合法: %q", portStr)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// handshakeHTTP 解析 HTTP CONNECT 请求，返回目标 host:port。
// 只接受 CONNECT，其余方法回 405。请求头只做长度限制、不解释
// （无密码，Proxy-Authorization 一律忽略）。
func (s *Server) handshakeHTTP(c net.Conn, br *bufio.Reader) (string, error) {
	const maxHeaderBytes = 64 * 1024
	const maxHeaders = 100

	line, err := readLine(br, maxHeaderBytes)
	if err != nil {
		return "", err
	}
	parts := strings.Split(line, " ")
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/") {
		_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return "", fmt.Errorf("请求行不合法: %q", line)
	}
	method, authority := parts[0], parts[1]

	total := len(line)
	for i := 0; ; i++ {
		h, err := readLine(br, maxHeaderBytes)
		if err != nil {
			return "", err
		}
		if h == "" {
			break
		}
		total += len(h)
		if total > maxHeaderBytes || i >= maxHeaders {
			_, _ = io.WriteString(c, "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n")
			return "", errors.New("请求头过大")
		}
		if !strings.Contains(h, ":") {
			_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			return "", fmt.Errorf("请求头不合法: %q", h)
		}
	}

	if !strings.EqualFold(method, "CONNECT") {
		_, _ = io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nConnection: close\r\n\r\n")
		return "", fmt.Errorf("不支持的方法 %s", method)
	}
	host, portStr, err := net.SplitHostPort(authority)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return "", fmt.Errorf("CONNECT 目标不合法: %q", authority)
	}
	target, err := validateTarget(host, portStr)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return "", err
	}
	return target, nil
}

// readLine 读一行并去掉行尾 \r\n，单行超过 limit 返回错误。
func readLine(br *bufio.Reader, limit int) (string, error) {
	var sb strings.Builder
	for {
		frag, err := br.ReadSlice('\n')
		sb.Write(frag)
		if sb.Len() > limit {
			return "", errors.New("行过长")
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return "", err
		}
		return strings.TrimRight(sb.String(), "\r\n"), nil
	}
}

// handshakeSOCKS5 做 SOCKS5 无认证握手，只接受 CONNECT，
// 支持 IPv4 / IPv6 / 域名目标，返回 host:port（域名不解析）。
// 成功响应在拨号成功后由 handle 统一回。
func (s *Server) handshakeSOCKS5(c net.Conn, br *bufio.Reader) (string, error) {
	//  greeting: VER NMETHODS METHODS...
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil {
		return "", err
	}
	if head[0] != 0x05 {
		return "", fmt.Errorf("SOCKS 版本不合法: %d", head[0])
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return "", err
	}
	noAuth := false
	for _, m := range methods {
		if m == 0x00 {
			noAuth = true
			break
		}
	}
	if !noAuth {
		_, _ = c.Write([]byte{0x05, 0xFF})
		return "", errors.New("客户端不支持无认证")
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return "", err
	}

	// request: VER CMD RSV ATYP DST.ADDR DST.PORT
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return "", err
	}
	if req[0] != 0x05 {
		return "", fmt.Errorf("SOCKS 请求版本不合法: %d", req[0])
	}
	if req[1] != 0x01 { // 只支持 CONNECT，不支持 BIND / UDP ASSOCIATE
		_ = writeSOCKS5Reply(c, 0x07, nil)
		return "", fmt.Errorf("不支持的 SOCKS 命令 %d", req[1])
	}

	var host string
	switch req[3] {
	case 0x01: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		host = netip.AddrFrom4([4]byte(b)).String()
	case 0x04: // IPv6
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		host = netip.AddrFrom16([16]byte(b)).String()
	case 0x03: // 域名：原样交给拨号方解析
		var lb [1]byte
		if _, err := io.ReadFull(br, lb[:]); err != nil {
			return "", err
		}
		if lb[0] == 0 {
			_ = writeSOCKS5Reply(c, 0x01, nil)
			return "", errors.New("SOCKS 域名为空")
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		host = string(b)
	default:
		_ = writeSOCKS5Reply(c, 0x08, nil)
		return "", fmt.Errorf("不支持的 SOCKS 地址类型 %d", req[3])
	}

	var pb [2]byte
	if _, err := io.ReadFull(br, pb[:]); err != nil {
		return "", err
	}
	port := int(pb[0])<<8 | int(pb[1])
	target, err := validateTarget(host, strconv.Itoa(port))
	if err != nil {
		_ = writeSOCKS5Reply(c, 0x01, nil)
		return "", err
	}
	return target, nil
}

// writeSOCKS5Reply 回 SOCKS5 响应；bind 为上游本地地址，
// 拿不到时回 0.0.0.0:0。
func writeSOCKS5Reply(c net.Conn, rep byte, bind net.Addr) error {
	addr := netip.IPv4Unspecified()
	port := 0
	if ta, ok := bind.(*net.TCPAddr); ok && ta.IP != nil {
		if ip, ok := netip.AddrFromSlice(ta.IP); ok {
			addr = ip.Unmap()
			port = ta.Port
		}
	}
	var b []byte
	if addr.Is4() {
		a4 := addr.As4()
		b = []byte{0x05, rep, 0x00, 0x01, a4[0], a4[1], a4[2], a4[3]}
	} else {
		a16 := addr.As16()
		b = append([]byte{0x05, rep, 0x00, 0x04}, a16[:]...)
	}
	b = append(b, byte(port>>8), byte(port))
	_, err := writeAll(c, b)
	return err
}

// privatePrefixes 是允许的源网段：回环 + RFC1918 + IPv6 ::1/ULA。
// 不含 CGNAT 100.64.0.0/10 与链路本地，与内核 lan-allowed-ips 一致。
var privatePrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
}

// IsPrivateIP 判断 ip 是否属于允许的局域网源网段
// （回环、RFC1918 私有、IPv6 ULA/::1）。无效地址返回 false。
func IsPrivateIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap().WithZone("")
	for _, p := range privatePrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
