//go:build android || ios

package androidengine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/link/channel"

	"homelink/internal/model"
	"homelink/internal/ovpnclient"
)

// homeChain 是一条已接通的住宅链：OpenVPN 会话 + NAT 转发状态。
type homeChain struct {
	sess   *ovpnclient.Session
	homeIP netip.Addr // 家宽分配地址（NAT 源地址）
	acctV4 netip.Addr // 账户地址（回包目的改写目标）
	node   model.Node
	cancel context.CancelFunc

	upPkts    atomic.Int64
	downPkts  atomic.Int64
	upBytes   atomic.Int64
	downBytes atomic.Int64

	// trace/DNS/测速共用的单槽分流（调用方串行使用）。
	traceMu   sync.Mutex
	traceEP   *channel.Endpoint
	tracePort uint16
}

func (h *homeChain) setTraceSlot(port uint16, ep *channel.Endpoint) func() {
	h.traceMu.Lock()
	h.tracePort, h.traceEP = port, ep
	h.traceMu.Unlock()
	return func() {
		h.traceMu.Lock()
		if h.traceEP == ep {
			h.traceEP, h.tracePort = nil, 0
		}
		h.traceMu.Unlock()
	}
}

// StartHome 建立连接②：TCP 优先最多 8 条候选，经 WARP 隧道链式拨
// 家宽 OpenVPN，出口 trace 门禁（3 测）通过才算连通；DNS 只记录；
// 测速过慢且有更多候选时换条。失败回纯 WARP，不断连接①。
func (b *Backend) StartHome(ctx context.Context, cc string, candidates []model.Node, pinned bool, progress func(pct int, phase string)) (model.Node, string, error) {
	report := func(pct int, phase string) {
		if progress != nil {
			progress(pct, phase)
		}
	}
	eng := b.currentWarp()
	if eng == nil {
		return model.Node{}, "", errors.New("先开启连接①（WARP），再开启家宽住宅链")
	}
	if home := eng.home.Load(); home != nil {
		if home.node.CountryCC == cc {
			return home.node, b.HomeExitIP(), nil
		}
		return model.Node{}, "", errors.New("家宽已连接其他国家，请先断开再切换")
	}
	nodes := sortHomeCandidates(candidates, pinned)
	if len(nodes) == 0 {
		return model.Node{}, "", fmt.Errorf("%s 没有带完整配置的家宽节点，请刷新节点后重试", cc)
	}
	report(15, fmt.Sprintf("拨家宽节点（共 %d 条候选）…", len(nodes)))
	var lastReason string
	for i, node := range nodes {
		if err := ctx.Err(); err != nil {
			return model.Node{}, "", err
		}
		pct := 15 + 70*i/len(nodes)
		report(pct, fmt.Sprintf("尝试家宽 %s（%s/%d，第 %d/%d 条）…",
			node.IP, node.Proto, node.Port, i+1, len(nodes)))
		b.log("家宽候选 %d/%d：%s %s %s:%d", i+1, len(nodes), cc, node.IP, node.Proto, node.Port)

		chain, exitIP, err := b.tryHomeNode(ctx, eng, node, i < len(nodes)-1)
		if err != nil {
			lastReason = classifyHomeError(err)
			b.log("家宽 %s 失败：%s", node.IP, lastReason)
			continue
		}
		_ = chain
		report(100, "家宽已连接")
		b.log("连接②已连通 %s 家宽 %s，出口 %s", cc, node.IP, exitIP)
		return node, exitIP, nil
	}
	return model.Node{}, "", fmt.Errorf("%s家宽 %d 条节点全拨不通（%s），点刷新节点换一批或换国家重试",
		cc, len(nodes), lastReason)
}

// tryHomeNode 拨一条节点并过门禁；成功时链已装入引擎并在转发。
func (b *Backend) tryHomeNode(ctx context.Context, eng *warpEngine, node model.Node, hasMore bool) (*homeChain, string, error) {
	cfg, err := ovpnclient.ParseConfig(node.Config)
	if err != nil {
		return nil, "", err
	}
	cfg.Username, cfg.Password = "vpn", "vpn" // VPN Gate 通用账号
	cfg.MTU = model.TunnelMTU
	cfg.RemoteHost = node.IP // 隧道内拨号必须是 IP 字面量
	if node.Port > 0 {
		cfg.RemotePort = node.Port
	}
	if node.Proto != "" {
		cfg.Proto = node.Proto
	}
	cfg.Logger = func(s string) { b.log("openvpn %s", s) }
	cfg.DialContext = func(dctx context.Context, network, addr string) (net.Conn, error) {
		return b.warpDial(dctx, eng, network, addr)
	}

	attemptCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	sess, err := cfg.Start(attemptCtx)
	cancel()
	if err != nil {
		return nil, "", err
	}
	homeIP := sess.AssignedIPv4()
	if !homeIP.IsValid() {
		sess.Close()
		return nil, "", errors.New("家宽未分配 IPv4 地址")
	}

	chainCtx, chainCancel := context.WithCancel(context.Background())
	chain := &homeChain{
		sess: sess, homeIP: homeIP, acctV4: eng.acctV4,
		node: node, cancel: chainCancel,
	}
	// 先装链起回包泵（TUN 流量立即改走住宅链），再验证；不过摘链换条。
	eng.home.Store(chain)
	go b.homePump(eng, chain, chainCtx)
	teardown := func() {
		if eng.home.Load() == chain {
			eng.home.Store(nil)
		}
		chainCancel()
		sess.Close()
	}

	// 出口门禁（唯一硬门禁）：trace 最多 3 测，间隔 800ms。
	var exitIP string
	var gateErr error
	for try := 0; try < 3; try++ {
		if try > 0 {
			select {
			case <-ctx.Done():
				teardown()
				return nil, "", ctx.Err()
			case <-time.After(800 * time.Millisecond):
			}
		}
		exitIP, gateErr = b.traceViaHome(chain)
		if homeGateVerdict(exitIP, b.WarpExitIP(), gateErr) {
			break
		}
		b.log("家宽 %s 出口门禁第 %d 测未过：exit=%q warp=%q err=%v",
			node.IP, try+1, exitIP, b.WarpExitIP(), gateErr)
		exitIP = ""
	}
	if exitIP == "" {
		teardown()
		if gateErr != nil {
			return nil, "", fmt.Errorf("出口实测失败: %w", gateErr)
		}
		return nil, "", errors.New("出口仍是 WARP，未真正走家宽")
	}

	// DNS 只记录不挡。
	if err := b.homeDNSCheck(chain); err != nil {
		b.log("家宽 DNS 检查未通过（只记录，不挡连接）: %v", err)
	} else {
		b.log("家宽 DNS 检查通过")
	}

	// 小下载测速：成功且过慢、还有候选时换条；测速失败保留。
	if mbps, err := b.measureHomeThroughput(eng, chain); err != nil {
		b.log("家宽测速失败（保留节点）: %v", err)
	} else {
		b.log("家宽测速 %.1f Mbps（住宅天花板约 10–20Mbps）", mbps)
		if shouldSwitchSlowHome(mbps, nil, hasMore) {
			teardown()
			return nil, "", fmt.Errorf("家宽过慢（%.1f Mbps），换下一条", mbps)
		}
	}

	b.homeExit.Store(exitIP)
	return chain, exitIP, nil
}

// StopHome 摘住宅链回纯 WARP，不断连接①；任意状态幂等。
func (b *Backend) StopHome() {
	eng := b.currentWarp()
	b.homeExit.Store("")
	if eng == nil {
		return
	}
	if home := eng.home.Swap(nil); home != nil {
		home.cancel()
		home.sess.Close()
		b.log("住宅链已断开，回纯 WARP 出口")
	}
}

// homePump 家宽回包泵：trace 分流槽优先，其余 NAT 改写回账户地址写 TUN。
func (b *Backend) homePump(eng *warpEngine, chain *homeChain, ctx context.Context) {
	for {
		pkt, err := chain.sess.Receive(ctx)
		if err != nil {
			if eng.home.Load() == chain {
				eng.home.Store(nil)
				b.homeExit.Store("")
				b.log("住宅链中断，已自动回纯 WARP 出口: %v", err)
			}
			return
		}
		if info, ok := parsePkt(pkt); ok && info.hasPorts {
			chain.traceMu.Lock()
			ep, port := chain.traceEP, chain.tracePort
			chain.traceMu.Unlock()
			if ep != nil && info.dstPort == port {
				injectPacket(ep, pkt)
				continue
			}
		}
		out := rewriteIPv4Addr(pkt, nil, &chain.acctV4)
		clampMSS(out, model.MSSClamp)
		chain.downPkts.Add(1)
		chain.downBytes.Add(int64(len(out)))
		b.downByte.Add(int64(len(out)))
		if err := eng.writeTun(out); err != nil {
			b.log("家宽回包写 TUN 失败: %v", err)
		}
	}
}

// homeStack 建家宽侧 netstack 并登记 trace 分流槽。
func (b *Backend) homeStack(chain *homeChain, port uint16) (*stackSession, func(), error) {
	sess, err := newStackSession(chain.homeIP, func(pkt []byte) {
		_ = chain.sess.Inject(append([]byte(nil), pkt...))
	})
	if err != nil {
		return nil, nil, err
	}
	clearSlot := chain.setTraceSlot(port, sess.ep)
	return sess, func() {
		clearSlot()
		sess.close()
	}, nil
}

// traceViaHome 经家宽实测出口 IP（本地端口 53199，超时 10s）。
func (b *Backend) traceViaHome(chain *homeChain) (string, error) {
	sess, cleanup, err := b.homeStack(chain, portTraceHome)
	if err != nil {
		return "", err
	}
	defer cleanup()
	return traceOverStack(sess, portTraceHome, 10*time.Second)
}

// homeDNSCheck 经家宽查 www.google.com A 记录（53197，6s，只记录）。
func (b *Backend) homeDNSCheck(chain *homeChain) error {
	sess, cleanup, err := b.homeStack(chain, portHomeDNS)
	if err != nil {
		return err
	}
	defer cleanup()
	resp, err := dnsQueryOverStack(sess, portHomeDNS, "www.google.com", 0x5001, 6*time.Second)
	if err != nil {
		return err
	}
	if len(parseDNSAnswersA(resp)) == 0 {
		return errors.New("DNS 应答无 A 记录")
	}
	return nil
}

// measureHomeThroughput 经已接通住宅链真下载测速 3s（53198 分流）。
func (b *Backend) measureHomeThroughput(eng *warpEngine, chain *homeChain) (float64, error) {
	serverIP, err := b.resolveViaWarp(eng, "speed.cloudflare.com")
	if err != nil {
		return 0, err
	}
	sess, cleanup, err := b.homeStack(chain, portHomeSpeed)
	if err != nil {
		return 0, err
	}
	defer cleanup()
	return downloadMbps(sess, portHomeSpeed, serverIP, 3*time.Second)
}
