//go:build android || ios

package androidengine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"

	"homelink/internal/model"
)

// Backend 是移动连接引擎（安卓/iOS 共用）：连接① WARP MASQUE + 连接②家宽住宅链。
// 包名保留 androidengine 是历史原因，iOS 侧同样用它（包设备不同，见 packetdev.go）。
type Backend struct {
	dataDir string
	logf    func(string)

	// packetDev 非空时 StartWarp 用它当 TUN（iOS 内存包设备）；
	// 为空时走安卓路径：连通隧道后经 Unix socket 向 Java 壳请求 TUN fd。
	packetDev PacketDevice

	mu       sync.Mutex
	warp     *warpEngine
	vpnWant  atomic.Bool
	warpExit atomic.Value // string
	homeExit atomic.Value // string
	upBytes  atomic.Int64
	downByte atomic.Int64

	probeMu sync.Mutex
	probes  map[uint16]*channel.Endpoint
	seq     atomic.Uint32

	dnsCache   *dnsCache
	resolveMu  sync.Mutex
	resolveMap map[string]netip.Addr
}

// New 建安卓模式后端：TUN fd 在 StartWarp 时向 Java 壳请求。
func New(dataDir string, logf func(string)) *Backend {
	b := &Backend{
		dataDir:    dataDir,
		logf:       logf,
		probes:     make(map[uint16]*channel.Endpoint),
		dnsCache:   newDNSCache(),
		resolveMap: make(map[string]netip.Addr),
	}
	b.warpExit.Store("")
	b.homeExit.Store("")
	return b
}

// NewWithPacketDevice 建带现成包设备的后端（iOS：Swift 侧先建好
// NEPacketTunnelFlow 通道，再把内存包设备传进来）。
func NewWithPacketDevice(dataDir string, logf func(string), dev PacketDevice) *Backend {
	b := New(dataDir, logf)
	b.packetDev = dev
	return b
}

func (b *Backend) log(format string, args ...any) {
	if b.logf != nil {
		b.logf(fmt.Sprintf(format, args...))
	}
}

// warpEngine 是一条已建立的 CONNECT-IP 隧道 + TUN 泵。
type warpEngine struct {
	backend  *Backend
	cancel   context.CancelFunc
	ctx      context.Context
	cleanup  func()
	ipConn   *connectip.Conn
	tun      PacketDevice
	tunMu    sync.Mutex // TUN 写互斥（泵/家宽回包/DNS 缓存共用）
	acct     model.WarpAccount
	acctV4   netip.Addr
	endpoint string // 端点名（标签·H3/H2 addr）
	proto    string // H3 / H2
	delayMs  int

	home atomic.Pointer[homeChain]

	// shared 是本引擎唯一的共享 WARP netstack（懒创建，见 sharedstack_mobile.go）；
	// traceMu 串行化固定端口 53111 的出口探活，防并发串扰。
	shared  *sharedStack
	traceMu sync.Mutex

	tcpPkts  atomic.Int64
	udpPkts  atomic.Int64
	dnsPkts  atomic.Int64
	dropped  atomic.Int64
	stopOnce sync.Once
}

func (e *warpEngine) writeTun(pkt []byte) error {
	e.tunMu.Lock()
	defer e.tunMu.Unlock()
	return e.tun.WritePacket(pkt)
}

// writeTunnel 把一个 IP 包写进 CONNECT-IP 隧道（预留 1 字节头空间零拷贝）。
func (e *warpEngine) writeTunnel(pkt []byte) {
	buf := make([]byte, len(pkt)+1)
	copy(buf[1:], pkt)
	icmp, err := e.ipConn.WritePacketBuffer(buf, 1, len(pkt))
	if err != nil {
		e.backend.log("WARP 隧道写包失败: %v", err)
		return
	}
	if len(icmp) > 0 {
		_ = e.writeTun(icmp)
	}
}

func (b *Backend) Active() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.warp != nil
}

func (b *Backend) VpnWant() bool { return b.vpnWant.Load() }

func (b *Backend) WarpExitIP() string {
	s, _ := b.warpExit.Load().(string)
	return s
}

func (b *Backend) HomeExitIP() string {
	s, _ := b.homeExit.Load().(string)
	return s
}

func (b *Backend) Traffic() (up, down int64) {
	return b.upBytes.Load(), b.downByte.Load()
}

func (b *Backend) currentWarp() *warpEngine {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.warp
}

// StartWarp 建立连接①：候选端点先 H3 后 H2、共 8 次×8s 尝试，
// 隧道通后再请求 TUN fd（避免流量黑洞窗口），随后启动双向泵。
func (b *Backend) StartWarp(ctx context.Context, acct model.WarpAccount, eps []model.Endpoint, manualName string, progress func(pct int, phase string)) (string, int, string, error) {
	report := func(pct int, phase string) {
		if progress != nil {
			progress(pct, phase)
		}
	}
	b.StopWarp() // 已有连接先拆，保证任意状态可重连

	tlsCfg, err := warpTLSConfig(acct)
	if err != nil {
		return "", 0, "", err
	}
	acctV4, err := netip.ParseAddr(stripPrefix(acct.V4))
	if err != nil || !acctV4.Is4() {
		return "", 0, "", fmt.Errorf("WARP 账户 IPv4 地址无效: %q", acct.V4)
	}
	candidates := sortEndpoints(eps, manualName)
	if len(candidates) == 0 {
		return "", 0, "", errors.New("没有可用的 WARP 端点")
	}
	type attempt struct {
		ep    model.Endpoint
		proto string
	}
	var attempts []attempt
	// H3/H2 交错尝试：UDP 被封时也能很快轮到 TCP 的 H2，
	// 不能先把全部 H3 排完再截断（那样 H2 永远轮不到）。
	for _, e := range candidates {
		attempts = append(attempts, attempt{e, "H3"}, attempt{e, "H2"})
	}
	if len(attempts) > 8 {
		attempts = attempts[:8]
	}

	report(10, "连接 WARP 端点…")
	var lastErr error
	for i, at := range attempts {
		if err := ctx.Err(); err != nil {
			return "", 0, "", err
		}
		report(10+60*i/len(attempts), fmt.Sprintf("尝试端点 %s（%s）…", at.ep.Addr(), at.proto))
		endpoint, err := endpointAddr(at.ep, at.proto == "H2")
		if err != nil {
			b.log("跳过端点 %s: %v", at.ep.Addr(), err)
			lastErr = err
			continue
		}
		attemptCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		start := time.Now()
		cleanup, ipConn, resp, err := connectTunnel(attemptCtx, tlsCfg, endpoint, at.proto == "H2")
		cancel()
		if err != nil {
			b.log("端点 %s %s 连接失败: %v", at.ep.Addr(), at.proto, err)
			lastErr = err
			continue
		}
		if resp == nil || resp.StatusCode != 200 {
			if ipConn != nil {
				ipConn.Close()
			}
			if cleanup != nil {
				cleanup()
			}
			lastErr = fmt.Errorf("隧道握手被拒（%s %s）", at.ep.Addr(), at.proto)
			b.log("%v", lastErr)
			continue
		}
		delay := int(time.Since(start).Milliseconds())
		name := model.EndpointName(at.ep, at.proto)
		b.log("WARP 隧道已连通 %s，延迟 %dms，等待 VPN 权限…", name, delay)
		report(75, "隧道已通，等待 VPN 授权…")

		// 包设备：iOS 侧已备好内存包设备直接用；安卓先连通再请求
		// TUN fd（60s 超时、可被 ctx 取消，避免流量黑洞窗口）。
		tun, err := b.acquirePacketDevice(ctx)
		if err != nil {
			ipConn.Close()
			cleanup()
			return "", 0, "", err
		}

		engCtx, engCancel := context.WithCancel(context.Background())
		eng := &warpEngine{
			backend: b, cancel: engCancel, ctx: engCtx,
			cleanup: cleanup, ipConn: ipConn, tun: tun,
			acct: acct, acctV4: acctV4,
			endpoint: name, proto: at.proto, delayMs: delay,
		}
		eng.shared = newSharedStack(acctV4, eng.writeTunnel)
		b.mu.Lock()
		b.warp = eng
		b.mu.Unlock()
		b.upBytes.Store(0)
		b.downByte.Store(0)
		b.warpExit.Store("")
		b.homeExit.Store("")

		go b.pumpTunToTunnel(eng)
		go b.pumpTunnelToTun(eng)
		go b.trafficLogLoop(eng)
		go b.measureWarpExit(eng)
		go b.dnsPrefetchLoop(eng)
		report(100, "WARP 已连接")
		b.log("连接①已接管流量（%s，%dms）", name, delay)
		return name, delay, at.proto, nil
	}
	return "", 0, "", fmt.Errorf("WARP 端点全部连不上，网络不受影响（最后错误: %v）", lastErr)
}

// StopWarp 拆连接①（连带住宅链），任意状态可调、幂等。
func (b *Backend) StopWarp() {
	b.StopHome()
	b.mu.Lock()
	eng := b.warp
	b.warp = nil
	b.mu.Unlock()
	b.vpnWant.Store(false)
	b.warpExit.Store("")
	b.homeExit.Store("")
	if eng != nil {
		eng.teardown()
	}
}

func (e *warpEngine) teardown() {
	e.stopOnce.Do(func() {
		e.backend.log("WARP 引擎停止，累计上行 %d 字节下行 %d 字节",
			e.backend.upBytes.Load(), e.backend.downByte.Load())
		// 先关共享栈断开全部共享连接（局域网共享/OpenVPN 传输/DNS），
		// 家宽共享栈兜底同关（正常已由 StopHome/onPumpError 关过，幂等）。
		if home := e.home.Load(); home != nil {
			home.shared.close()
		}
		if e.shared != nil {
			e.shared.close()
		}
		e.cancel()
		if e.ipConn != nil {
			e.ipConn.Close()
		}
		if e.cleanup != nil {
			e.cleanup()
		}
		if e.tun != nil {
			e.tun.Close()
		}
	})
}

// onPumpError 泵出错且非主动取消时全拆并提示重连。
func (b *Backend) onPumpError(eng *warpEngine, err error) {
	if eng.ctx.Err() != nil {
		return
	}
	b.log("隧道中断: %v，已回未连接状态，可重新连接", err)
	b.mu.Lock()
	if b.warp == eng {
		b.warp = nil
	}
	b.mu.Unlock()
	b.vpnWant.Store(false)
	b.warpExit.Store("")
	b.homeExit.Store("")
	if home := eng.home.Swap(nil); home != nil {
		home.shared.close()
		home.cancel()
		home.sess.Close()
	}
	eng.teardown()
}

// pumpTunToTunnel TUN → 隧道（或住宅链）方向。
func (b *Backend) pumpTunToTunnel(eng *warpEngine) {
	buf := make([]byte, model.TunnelMTU+1)
	for {
		n, err := eng.tun.ReadPacket(buf[1:])
		if err != nil {
			b.onPumpError(eng, fmt.Errorf("TUN 读取失败: %w", err))
			return
		}
		if n == 0 {
			continue
		}
		pkt := buf[1 : 1+n]
		info, ok := parsePkt(pkt)
		if ok {
			switch {
			case info.proto == 6:
				eng.tcpPkts.Add(1)
			case info.proto == 17 && info.dstPort == 443:
				// QUIC 套隧道大包黑洞：丢弃逼浏览器回退 TCP/TLS。
				eng.dropped.Add(1)
				continue
			case info.proto == 17 && info.dstPort == 53:
				eng.dnsPkts.Add(1)
			case info.proto == 17:
				eng.udpPkts.Add(1)
			}
		}
		b.upBytes.Add(int64(n))
		// DNS 缓存命中本地回包，不进隧道（住宅模式下同样如此）。
		if reply, hit := b.dnsCache.lookupReply(pkt); hit {
			_ = eng.writeTun(reply)
			continue
		}
		if home := eng.home.Load(); home != nil {
			// 住宅链：复制、钳 MSS、源地址改写为家宽分配地址后注入。
			out := rewriteIPv4Addr(pkt, &home.homeIP, nil)
			clampMSS(out, model.MSSClamp)
			home.upPkts.Add(1)
			home.upBytes.Add(int64(len(out)))
			if err := home.sess.Inject(out); err != nil {
				b.log("住宅链注入失败: %v", err)
			}
			continue
		}
		clampMSS(pkt, model.MSSClamp)
		icmp, err := eng.ipConn.WritePacketBuffer(buf, 1, n)
		if err != nil {
			b.onPumpError(eng, fmt.Errorf("隧道写包失败: %w", err))
			return
		}
		if len(icmp) > 0 {
			_ = eng.writeTun(icmp)
		}
	}
}

// pumpTunnelToTun 隧道 → TUN 方向（先过分流注册表）。
func (b *Backend) pumpTunnelToTun(eng *warpEngine) {
	for {
		pkt, err := eng.ipConn.ReadPacketZeroCopy()
		if err != nil {
			b.onPumpError(eng, fmt.Errorf("隧道读取失败: %w", err))
			return
		}
		if len(pkt) == 0 {
			continue
		}
		if b.probeInject(eng, pkt) {
			continue
		}
		b.dnsCache.storeFromPacket(pkt)
		clampMSS(pkt, model.MSSClamp)
		b.downByte.Add(int64(len(pkt)))
		if err := eng.writeTun(pkt); err != nil {
			b.onPumpError(eng, fmt.Errorf("TUN 写入失败: %w", err))
			return
		}
	}
}

// trafficLogLoop 每 30s 一行流量日志。
func (b *Backend) trafficLogLoop(eng *warpEngine) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-eng.ctx.Done():
			return
		case <-ticker.C:
			msg := fmt.Sprintf("流量 上行 %d 下行 %d 字节（TCP %d UDP %d DNS %d 丢弃QUIC %d 包）",
				b.upBytes.Load(), b.downByte.Load(),
				eng.tcpPkts.Load(), eng.udpPkts.Load(), eng.dnsPkts.Load(), eng.dropped.Load())
			if home := eng.home.Load(); home != nil {
				msg += fmt.Sprintf("；住宅 上行 %d 包/%d 字节 下行 %d 包/%d 字节",
					home.upPkts.Load(), home.upBytes.Load(),
					home.downPkts.Load(), home.downBytes.Load())
			}
			b.log("%s", msg)
		}
	}
}

// measureWarpExit 异步经隧道实测出口 IP（最多 2 次，间隔 3s）。
func (b *Backend) measureWarpExit(eng *warpEngine) {
	for i := 0; i < 2; i++ {
		if i > 0 {
			select {
			case <-eng.ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
		}
		ip, err := b.traceViaWarp(eng)
		if err == nil && ip != "" {
			if b.currentWarp() == eng {
				b.warpExit.Store(ip)
				b.log("WARP 出口 IP 实测: %s", ip)
			}
			return
		}
		b.log("WARP 出口实测失败（第 %d 次）: %v", i+1, err)
	}
}

// dnsPrefetchLoop 每 30s 预取刷新即将过期的 DNS 缓存（始终走 WARP）。
func (b *Backend) dnsPrefetchLoop(eng *warpEngine) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-eng.ctx.Done():
			return
		case <-ticker.C:
			for _, qname := range b.dnsCache.expiringSoon() {
				if eng.ctx.Err() != nil {
					return
				}
				resp, err := b.dnsQueryViaWarp(context.Background(), eng, qname, 0x4901, 5*time.Second)
				if err == nil {
					b.dnsCache.storeDNS(resp)
				}
			}
			if hits, misses, size := b.dnsCache.stats(); size > 0 {
				b.log("DNS 缓存 命中 %d 未命中 %d 条目 %d", hits, misses, size)
			}
		}
	}
}

func stripPrefix(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			return s[:i]
		}
	}
	return s
}
