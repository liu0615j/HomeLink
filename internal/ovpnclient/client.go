package ovpnclient

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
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

// Session 是一个已建立的 OpenVPN 会话，收发原始 IP 包。
type Session struct {
	cfg  *Config
	conn net.Conn // 传输层（TCP 带长度帧 / UDP 数据报）
	udp  bool

	clientSID [8]byte
	serverSID [8]byte
	hasServer atomic.Bool

	// 控制通道可靠层
	mu        sync.Mutex
	nextOutID uint32
	unacked   map[uint32]*outCtrl
	nextInID  uint32
	pendingIn map[uint32][]byte
	hardReset chan struct{}
	hardOnce  sync.Once

	ctrl *ctrlConn // TLS 承载的字节流适配

	keysMu sync.RWMutex
	keys   *dataKeys
	peerID int32 // -1 表示用 P_DATA_V1

	assigned  netip.Addr
	pingEvery time.Duration
	restartIn time.Duration

	dataSeq   atomic.Uint32
	replay    replayWindow
	lastRecv  atomic.Int64 // unix nano
	writeMu   sync.Mutex
	recvCh    chan []byte
	doneCh    chan error
	closedCh  chan struct{}
	closeOnce sync.Once
	termErr   atomic.Value // error
}

type outCtrl struct {
	wire     []byte
	lastSent time.Time
}

// AssignedIPv4 返回服务端 PUSH 下发的本地 IPv4 地址。
func (s *Session) AssignedIPv4() netip.Addr { return s.assigned }

// Done 在会话终止时收到终止原因（主动 Close 为 nil）。
func (s *Session) Done() <-chan error { return s.doneCh }

// Close 主动关闭会话，幂等。
func (s *Session) Close() error {
	s.terminate(nil)
	return nil
}

func (s *Session) terminate(err error) {
	s.closeOnce.Do(func() {
		if err != nil {
			s.termErr.Store(err)
		}
		close(s.closedCh)
		if s.ctrl != nil {
			s.ctrl.close()
		}
		if s.conn != nil {
			s.conn.Close()
		}
		s.doneCh <- err
	})
}

func (s *Session) isClosed() bool {
	select {
	case <-s.closedCh:
		return true
	default:
		return false
	}
}

// Start 建立会话：传输拨号 → hard reset → TLS → key-method 2 密钥交换
// → PUSH_REQUEST 解析分配地址。ctx 只约束建立阶段，成功后会话独立存活。
func (c *Config) Start(ctx context.Context) (*Session, error) {
	if c.RemoteHost == "" || c.RemotePort <= 0 {
		return nil, errors.New("OpenVPN 配置缺少 remote 地址/端口")
	}
	if c.hasTLSAuth {
		return nil, errors.New("不支持 tls-auth/tls-crypt 的 OpenVPN 配置")
	}
	if _, err := cipherKeyLen(c.cipherName()); err != nil {
		return nil, err
	}
	if _, _, err := authHash(c.authName()); err != nil {
		return nil, err
	}
	setupCtx := ctx
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		setupCtx, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
	}

	proto := c.proto()
	addr := net.JoinHostPort(c.RemoteHost, strconv.Itoa(c.RemotePort))
	dial := c.DialContext
	if dial == nil {
		d := &net.Dialer{}
		dial = d.DialContext
	}
	conn, err := dial(setupCtx, proto, addr)
	if err != nil {
		return nil, fmt.Errorf("拨号 OpenVPN 服务器 %s/%s 失败: %w", addr, proto, err)
	}

	s := &Session{
		cfg:       c,
		conn:      conn,
		udp:       proto == "udp",
		unacked:   make(map[uint32]*outCtrl),
		pendingIn: make(map[uint32][]byte),
		hardReset: make(chan struct{}),
		peerID:    -1,
		pingEvery: 10 * time.Second,
		recvCh:    make(chan []byte, 256),
		doneCh:    make(chan error, 1),
		closedCh:  make(chan struct{}),
	}
	if _, err := rand.Read(s.clientSID[:]); err != nil {
		conn.Close()
		return nil, err
	}
	s.ctrl = newCtrlConn(s)
	s.lastRecv.Store(time.Now().UnixNano())

	// 建立阶段 ctx 取消时打断阻塞读写；建立成功后 watcher 退出，
	// 会话不再受 ctx 约束。
	established := make(chan struct{})
	go func() {
		select {
		case <-setupCtx.Done():
			if !s.isClosed() {
				select {
				case <-established:
				default:
					s.terminate(setupCtx.Err())
				}
			}
		case <-established:
		case <-s.closedCh:
		}
	}()

	go s.readLoop()
	go s.retransmitLoop()

	if err := s.handshake(setupCtx); err != nil {
		s.terminate(err)
		return nil, err
	}
	close(established)
	go s.pingLoop()
	c.logf("OpenVPN 已连通 %s/%s，分配地址 %s cipher=%s auth=%s comp-lzo=%v",
		addr, proto, s.assigned, s.keys.cipherName, s.keys.authName, s.keys.compLZO)
	return s, nil
}

// handshake 完成 hard reset、TLS、密钥交换与 PUSH。
func (s *Session) handshake(ctx context.Context) error {
	c := s.cfg
	// 1. hard reset（packet-id 0，可靠层重传直到服务端回应）。
	s.sendControl(opHardResetClientV2, nil)
	select {
	case <-s.hardReset:
	case <-s.closedCh:
		if err, ok := s.termErr.Load().(error); ok && err != nil {
			return fmt.Errorf("等待 OpenVPN hard reset 回应失败: %w", err)
		}
		return errors.New("等待 OpenVPN hard reset 回应时会话关闭")
	case <-ctx.Done():
		return fmt.Errorf("等待 OpenVPN hard reset 回应超时: %w", ctx.Err())
	}

	// 2. TLS 握手（控制通道字节流之上）。
	tlsCfg, err := c.tlsConfig()
	if err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok {
		s.ctrl.SetDeadline(dl)
		defer s.ctrl.SetDeadline(time.Time{})
	}
	tlsConn := tls.Client(s.ctrl, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("OpenVPN TLS 握手失败: %w", err)
	}
	br := bufio.NewReader(tlsConn)

	// 3. key-method 2 密钥交换。
	preMaster := make([]byte, 48)
	clientR1 := make([]byte, 32)
	clientR2 := make([]byte, 32)
	for _, b := range [][]byte{preMaster, clientR1, clientR2} {
		if _, err := rand.Read(b); err != nil {
			return err
		}
	}
	var km strings.Builder
	km.Write([]byte{0, 0, 0, 0, 2})
	km.Write(preMaster)
	km.Write(clientR1)
	km.Write(clientR2)
	km.WriteString(c.optionsString())
	km.WriteByte(0)
	km.WriteString(c.Username)
	km.WriteByte(0)
	km.WriteString(c.Password)
	km.WriteByte(0)
	if _, err := tlsConn.Write([]byte(km.String())); err != nil {
		return fmt.Errorf("发送 OpenVPN 密钥交换失败: %w", err)
	}

	head := make([]byte, 4+1+64)
	if _, err := io.ReadFull(br, head); err != nil {
		return fmt.Errorf("读取 OpenVPN 服务端密钥交换失败: %w", err)
	}
	if head[4] != 2 {
		return fmt.Errorf("服务端 key-method %d 不支持（仅 2）", head[4])
	}
	serverR1, serverR2 := head[5:37], head[37:69]
	if _, err := br.ReadBytes(0); err != nil { // 服务端 options 字符串
		return fmt.Errorf("读取 OpenVPN 服务端 options 失败: %w", err)
	}
	block := deriveKeyBlock(preMaster, clientR1, serverR1, clientR2, serverR2,
		s.clientSID[:], s.serverSID[:])
	keys, err := keysFromBlock(block, c.cipherName(), c.authName(), c.CompLZO)
	if err != nil {
		return err
	}
	s.keysMu.Lock()
	s.keys = keys
	s.keysMu.Unlock()

	// 4. PUSH_REQUEST → PUSH_REPLY。
	if _, err := tlsConn.Write([]byte("PUSH_REQUEST\x00")); err != nil {
		return fmt.Errorf("发送 PUSH_REQUEST 失败: %w", err)
	}
	for {
		msg, err := readControlMessage(br)
		if err != nil {
			return fmt.Errorf("等待 PUSH_REPLY 失败: %w", err)
		}
		switch {
		case strings.HasPrefix(msg, "PUSH_REPLY"):
			if err := s.applyPush(msg, block); err != nil {
				return err
			}
			if !s.assigned.IsValid() {
				return errors.New("PUSH_REPLY 未下发 ifconfig 地址")
			}
			// 后续控制消息（RESTART/AUTH_FAILED 等）后台处理。
			go s.controlMsgLoop(br)
			return nil
		case strings.HasPrefix(msg, "AUTH_FAILED"):
			return fmt.Errorf("OpenVPN 认证失败: %s", msg)
		case strings.HasPrefix(msg, "RESTART"):
			return fmt.Errorf("OpenVPN 服务端要求重启: %s", msg)
		default:
			c.logf("OpenVPN 控制消息: %s", msg)
		}
	}
}

// optionsString 是 key-method 2 里上报的 OCC options。
func (c *Config) optionsString() string {
	proto := "UDPv4"
	if c.proto() == "tcp" {
		proto = "TCPv4_CLIENT"
	}
	ckLen, _ := cipherKeyLen(c.cipherName())
	opts := fmt.Sprintf("V4,dev-type tun,link-mtu %d,tun-mtu %d,proto %s,auth %s,cipher %s,keysize %d,key-method 2,tls-client",
		c.mtu()+100, c.mtu(), proto, c.authName(), c.cipherName(), ckLen*8)
	if c.CompLZO {
		opts += ",comp-lzo"
	}
	return opts
}

// tlsConfig 构造控制通道 TLS 配置：有 CA 时校验服务端证书链
// （不校验主机名，VPN Gate 证书 CN 与 remote 不一致）；有 cert/key 时带客户端证书。
func (c *Config) tlsConfig() (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS10}
	if len(c.Cert) > 0 && len(c.Key) > 0 {
		cert, err := tls.X509KeyPair(c.Cert, c.Key)
		if err != nil {
			return nil, fmt.Errorf("OpenVPN 客户端证书/私钥损坏: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	if len(c.CA) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(c.CA) {
			return nil, errors.New("OpenVPN CA 证书损坏")
		}
		cfg.InsecureSkipVerify = true // 主机名不校验，链校验在下面手动做
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("服务端未提供证书")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			inter := x509.NewCertPool()
			for _, raw := range rawCerts[1:] {
				if cert, err := x509.ParseCertificate(raw); err == nil {
					inter.AddCert(cert)
				}
			}
			_, err = leaf.Verify(x509.VerifyOptions{
				Roots:         pool,
				Intermediates: inter,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
			})
			return err
		}
	} else {
		cfg.InsecureSkipVerify = true
	}
	return cfg, nil
}

// applyPush 解析 PUSH_REPLY：ifconfig/peer-id/ping/cipher/auth/comp-lzo。
func (s *Session) applyPush(msg string, keyBlock []byte) error {
	push := parsePushReply(msg)
	if push.ifconfig.IsValid() {
		s.assigned = push.ifconfig
	}
	if push.peerID >= 0 {
		s.peerID = push.peerID
	}
	if push.ping > 0 {
		s.pingEvery = push.ping
	}
	if push.pingRestart > 0 {
		s.restartIn = push.pingRestart
	}
	cipherName, authName, comp := s.cfg.cipherName(), s.cfg.authName(), s.cfg.CompLZO
	if push.cipher != "" {
		cipherName = push.cipher
	}
	if push.auth != "" {
		authName = push.auth
	}
	if push.compLZO {
		comp = true
	}
	keys, err := keysFromBlock(keyBlock, cipherName, authName, comp)
	if err != nil {
		return fmt.Errorf("PUSH 下发参数不支持: %w", err)
	}
	s.keysMu.Lock()
	s.keys = keys
	s.keysMu.Unlock()
	return nil
}

type pushParams struct {
	ifconfig    netip.Addr
	peerID      int32
	ping        time.Duration
	pingRestart time.Duration
	cipher      string
	auth        string
	compLZO     bool
}

func parsePushReply(msg string) pushParams {
	p := pushParams{peerID: -1}
	for _, part := range strings.Split(msg, ",") {
		f := strings.Fields(strings.TrimSpace(part))
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "ifconfig":
			if len(f) >= 2 {
				if ip, err := netip.ParseAddr(f[1]); err == nil && ip.Is4() {
					p.ifconfig = ip
				}
			}
		case "peer-id":
			if len(f) >= 2 {
				if n, err := strconv.ParseInt(f[1], 10, 32); err == nil {
					p.peerID = int32(n)
				}
			}
		case "ping":
			if len(f) >= 2 {
				if n, err := strconv.Atoi(f[1]); err == nil {
					p.ping = time.Duration(n) * time.Second
				}
			}
		case "ping-restart":
			if len(f) >= 2 {
				if n, err := strconv.Atoi(f[1]); err == nil {
					p.pingRestart = time.Duration(n) * time.Second
				}
			}
		case "cipher":
			if len(f) >= 2 {
				p.cipher = strings.ToUpper(f[1])
			}
		case "auth":
			if len(f) >= 2 {
				p.auth = strings.ToUpper(f[1])
			}
		case "comp-lzo", "compress":
			p.compLZO = true
		}
	}
	return p
}

// readControlMessage 读一条 NUL 结尾的控制通道明文消息。
func readControlMessage(br *bufio.Reader) (string, error) {
	b, err := br.ReadBytes(0)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\x00"), nil
}

// controlMsgLoop 处理建立后的控制消息：RESTART/AUTH_FAILED 终止会话，其余记录。
func (s *Session) controlMsgLoop(br *bufio.Reader) {
	for {
		msg, err := readControlMessage(br)
		if err != nil {
			if !s.isClosed() {
				s.terminate(fmt.Errorf("OpenVPN 控制通道中断: %w", err))
			}
			return
		}
		switch {
		case strings.HasPrefix(msg, "RESTART"), strings.HasPrefix(msg, "AUTH_FAILED"),
			strings.HasPrefix(msg, "EXIT"), strings.HasPrefix(msg, "HALT"):
			s.terminate(fmt.Errorf("OpenVPN 服务端终止会话: %s", msg))
			return
		default:
			s.cfg.logf("OpenVPN 控制消息: %s", msg)
		}
	}
}

// Inject 把一个原始 IP 包加密后发往服务端。
func (s *Session) Inject(pkt []byte) error {
	if s.isClosed() {
		return errSessionClosed
	}
	return s.sendData(pkt)
}

func (s *Session) sendData(payload []byte) error {
	s.keysMu.RLock()
	keys := s.keys
	s.keysMu.RUnlock()
	if keys == nil {
		return errors.New("OpenVPN 数据通道密钥未就绪")
	}
	id := s.dataSeq.Add(1)
	wire, err := keys.encryptData(id, s.peerID, payload)
	if err != nil {
		return err
	}
	return s.writeTransport(wire)
}

// Receive 收一个服务端发来的原始 IP 包；ctx 取消或会话终止时返回错误。
func (s *Session) Receive(ctx context.Context) ([]byte, error) {
	select {
	case pkt := <-s.recvCh:
		return pkt, nil
	case <-s.closedCh:
		// 尽量先排空已缓冲的包。
		select {
		case pkt := <-s.recvCh:
			return pkt, nil
		default:
		}
		if err, ok := s.termErr.Load().(error); ok && err != nil {
			return nil, err
		}
		return nil, errSessionClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// writeTransport 写一个 OpenVPN 包到传输层（TCP 带 2 字节长度帧）。
func (s *Session) writeTransport(pkt []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.udp {
		_, err := s.conn.Write(pkt)
		return err
	}
	if len(pkt) > 0xFFFF {
		return errors.New("OpenVPN 包超过 TCP 帧长上限")
	}
	frame := make([]byte, 2+len(pkt))
	frame[0], frame[1] = byte(len(pkt)>>8), byte(len(pkt))
	copy(frame[2:], pkt)
	_, err := s.conn.Write(frame)
	return err
}

// readLoop 是传输层读循环：分发控制包与数据包。
func (s *Session) readLoop() {
	buf := make([]byte, 65536)
	for {
		var pkt []byte
		if s.udp {
			n, err := s.conn.Read(buf)
			if err != nil {
				if !s.isClosed() {
					s.terminate(fmt.Errorf("OpenVPN 传输中断: %w", err))
				}
				return
			}
			pkt = append([]byte(nil), buf[:n]...)
		} else {
			var hdr [2]byte
			if _, err := io.ReadFull(s.conn, hdr[:]); err != nil {
				if !s.isClosed() {
					s.terminate(fmt.Errorf("OpenVPN 传输中断: %w", err))
				}
				return
			}
			n := int(hdr[0])<<8 | int(hdr[1])
			if n == 0 {
				continue
			}
			pkt = make([]byte, n)
			if _, err := io.ReadFull(s.conn, pkt); err != nil {
				if !s.isClosed() {
					s.terminate(fmt.Errorf("OpenVPN 传输中断: %w", err))
				}
				return
			}
		}
		if len(pkt) == 0 {
			continue
		}
		s.lastRecv.Store(time.Now().UnixNano())
		op := pkt[0] >> 3
		switch {
		case op == opDataV1 || op == opDataV2:
			s.handleData(pkt)
		case isControlOpcode(op):
			s.handleControl(pkt)
		default:
			s.cfg.logf("OpenVPN 忽略未知 opcode %d 的包", op)
		}
	}
}

func (s *Session) handleData(pkt []byte) {
	s.keysMu.RLock()
	keys := s.keys
	s.keysMu.RUnlock()
	if keys == nil {
		return // 密钥就绪前的数据包丢弃
	}
	id, payload, err := keys.decryptData(pkt)
	if err != nil {
		s.cfg.logf("OpenVPN 数据包解密失败，丢弃: %v", err)
		return
	}
	if !s.replay.check(id) {
		s.cfg.logf("OpenVPN 数据包重放/过旧（id=%d），丢弃", id)
		return
	}
	if isPing(payload) {
		return
	}
	select {
	case s.recvCh <- payload:
	case <-s.closedCh:
	default:
		s.cfg.logf("OpenVPN 接收队列满，丢弃一个 IP 包")
	}
}

// handleControl 处理入站控制包：ack 记账、按序交付 TLS 字节流、回 ack。
func (s *Session) handleControl(pkt []byte) {
	p, err := decodeCtrlPacket(pkt)
	if err != nil {
		s.cfg.logf("OpenVPN 控制包解码失败: %v", err)
		return
	}
	s.mu.Lock()
	for _, id := range p.acks {
		delete(s.unacked, id)
	}
	isHardReset := p.opcode == opHardResetServerV1 || p.opcode == opHardResetServerV2
	if isHardReset && !s.hasServer.Load() {
		s.serverSID = p.sessionID
		s.hasServer.Store(true)
		s.nextInID = p.packetID + 1
	}
	var deliver [][]byte
	if p.hasPacketID && !isHardReset {
		switch {
		case p.packetID == s.nextInID:
			deliver = append(deliver, p.payload)
			s.nextInID++
			for {
				next, ok := s.pendingIn[s.nextInID]
				if !ok {
					break
				}
				delete(s.pendingIn, s.nextInID)
				deliver = append(deliver, next)
				s.nextInID++
			}
		case p.packetID > s.nextInID:
			if len(s.pendingIn) < 128 {
				s.pendingIn[p.packetID] = p.payload
			}
		default:
			// 重复包，只回 ack。
		}
	}
	s.mu.Unlock()

	if isHardReset {
		s.hardOnce.Do(func() { close(s.hardReset) })
	}
	if p.hasPacketID {
		s.sendAck(p.packetID)
	}
	for _, chunk := range deliver {
		if len(chunk) > 0 {
			s.ctrl.deliver(chunk)
		}
	}
}

// sendControl 发一个可靠控制包并登记待 ack（重传循环负责补发）。
func (s *Session) sendControl(opcode byte, payload []byte) {
	s.mu.Lock()
	id := s.nextOutID
	s.nextOutID++
	p := &ctrlPacket{
		opcode: opcode, sessionID: s.clientSID,
		packetID: id, hasPacketID: true, payload: payload,
	}
	wire := p.encode()
	s.unacked[id] = &outCtrl{wire: wire, lastSent: time.Now()}
	s.mu.Unlock()
	if err := s.writeTransport(wire); err != nil && !s.isClosed() {
		s.cfg.logf("OpenVPN 控制包发送失败: %v", err)
	}
}

func (s *Session) sendAck(id uint32) {
	p := &ctrlPacket{
		opcode: opAckV1, sessionID: s.clientSID,
		acks: []uint32{id}, remoteSessionID: s.serverSID, hasRemoteSID: true,
	}
	_ = s.writeTransport(p.encode())
}

// retransmitLoop 每 400ms 检查未 ack 的控制包，超过 1s 未 ack 则重发。
func (s *Session) retransmitLoop() {
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.closedCh:
			return
		case now := <-ticker.C:
			var resend [][]byte
			s.mu.Lock()
			for _, oc := range s.unacked {
				if now.Sub(oc.lastSent) >= time.Second {
					oc.lastSent = now
					resend = append(resend, oc.wire)
				}
			}
			s.mu.Unlock()
			for _, wire := range resend {
				_ = s.writeTransport(wire)
			}
		}
	}
}

// pingLoop 周期发数据通道 ping，并按 ping-restart 检测对端失联。
func (s *Session) pingLoop() {
	every := s.pingEvery
	if every <= 0 {
		every = 10 * time.Second
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-s.closedCh:
			return
		case now := <-ticker.C:
			if s.restartIn > 0 {
				last := time.Unix(0, s.lastRecv.Load())
				if now.Sub(last) > s.restartIn {
					s.terminate(fmt.Errorf("OpenVPN 对端 %s 无响应（ping-restart）", s.restartIn))
					return
				}
			}
			if err := s.sendData(pingMagic); err != nil && !s.isClosed() {
				s.cfg.logf("OpenVPN ping 发送失败: %v", err)
			}
		}
	}
}

// ctrlConn 把可靠控制通道适配为 TLS 用的字节流 net.Conn。
type ctrlConn struct {
	sess *Session

	mu       sync.Mutex
	cond     *sync.Cond
	buf      []byte
	closed   bool
	readDL   time.Time
	writeDL  time.Time
	deadline time.Time
}

func newCtrlConn(s *Session) *ctrlConn {
	c := &ctrlConn{sess: s}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *ctrlConn) deliver(chunk []byte) {
	c.mu.Lock()
	c.buf = append(c.buf, chunk...)
	c.cond.Broadcast()
	c.mu.Unlock()
}

func (c *ctrlConn) close() {
	c.mu.Lock()
	c.closed = true
	c.cond.Broadcast()
	c.mu.Unlock()
}

func (c *ctrlConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.buf) == 0 {
		if c.closed {
			return 0, io.EOF
		}
		dl := c.readDL
		if dl.IsZero() {
			dl = c.deadline
		}
		if !dl.IsZero() {
			remain := time.Until(dl)
			if remain <= 0 {
				return 0, osTimeoutError{}
			}
			timer := time.AfterFunc(remain, func() {
				c.mu.Lock()
				c.cond.Broadcast()
				c.mu.Unlock()
			})
			c.cond.Wait()
			timer.Stop()
		} else {
			c.cond.Wait()
		}
	}
	n := copy(b, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *ctrlConn) Write(b []byte) (int, error) {
	if c.sess.isClosed() {
		return 0, errSessionClosed
	}
	// 控制包载荷切小块，兼顾 UDP MTU 与对端可靠层窗口。
	const chunk = 1000
	for off := 0; off < len(b); off += chunk {
		end := off + chunk
		if end > len(b) {
			end = len(b)
		}
		c.sess.sendControl(opControlV1, append([]byte(nil), b[off:end]...))
	}
	return len(b), nil
}

func (c *ctrlConn) Close() error {
	c.close()
	return nil
}

type ctrlAddr string

func (a ctrlAddr) Network() string { return "openvpn-control" }
func (a ctrlAddr) String() string  { return string(a) }

func (c *ctrlConn) LocalAddr() net.Addr  { return ctrlAddr("local") }
func (c *ctrlConn) RemoteAddr() net.Addr { return ctrlAddr("remote") }

func (c *ctrlConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.cond.Broadcast()
	c.mu.Unlock()
	return nil
}

func (c *ctrlConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDL = t
	c.cond.Broadcast()
	c.mu.Unlock()
	return nil
}

func (c *ctrlConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDL = t
	c.mu.Unlock()
	return nil
}

type osTimeoutError struct{}

func (osTimeoutError) Error() string   { return "i/o timeout" }
func (osTimeoutError) Timeout() bool   { return true }
func (osTimeoutError) Temporary() bool { return true }
