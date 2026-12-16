//go:build android || ios

package androidengine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// DialContext 为局域网代理共享拨号：仅 TCP，addr 为 domain:port
// 或 IPv4:port。有家宽链走家宽，否则走 WARP；未连接返回
// ErrNotConnected。域名经隧道 DNS 解析（家宽优先经家宽 DNS、
// 失败回退 WARP DNS），绝不走本地 DNS、域名不明文发给本地网络。
// ctx 无截止时间时拨号阶段上限 30s（不影响连接寿命）。
func (b *Backend) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := validateDialNetwork(network); err != nil {
		return nil, err
	}
	target, err := parseDialTarget(addr)
	if err != nil {
		return nil, err
	}
	eng := b.currentWarp()
	if eng == nil {
		return nil, ErrNotConnected
	}
	home := eng.home.Load()
	switch chooseDialRoute(true, home != nil) {
	case routeHome:
		ip, err := resolveDialTarget(ctx, target,
			func(ctx context.Context, host string) (netip.Addr, error) {
				ip, err := b.resolveViaHome(ctx, home, host)
				if err != nil && ctx.Err() == nil {
					b.log("家宽 DNS 解析 %s 失败，回退 WARP DNS: %v", host, err)
				}
				return ip, err
			},
			func(ctx context.Context, host string) (netip.Addr, error) {
				return b.resolveViaWarpCtx(ctx, eng, host)
			})
		if err != nil {
			return nil, err
		}
		// 解析期间链可能已切换：WARP 没了明确报错；家宽摘了回纯 WARP。
		if b.currentWarp() != eng {
			return nil, ErrNotConnected
		}
		if eng.home.Load() != home {
			return b.dialWarpTCP(ctx, eng, ip, target.port)
		}
		conn, err := b.dialSharedTCP(ctx, home.shared, ip, target.port)
		if errors.Is(err, errStackClosed) && b.currentWarp() == eng && eng.home.Load() != home {
			// 家宽刚被摘（StopHome/中断）竞态：回纯 WARP 再拨一次。
			// 目标经家宽不可达等其它错误不回退，避免出口悄悄变化。
			return b.dialWarpTCP(ctx, eng, ip, target.port)
		}
		return conn, err
	default: // routeWarp
		ip, err := resolveDialTarget(ctx, target, nil,
			func(ctx context.Context, host string) (netip.Addr, error) {
				return b.resolveViaWarpCtx(ctx, eng, host)
			})
		if err != nil {
			return nil, err
		}
		if b.currentWarp() != eng {
			return nil, ErrNotConnected
		}
		// 解析期间家宽接通了也仍走 WARP：本次拨号出口在开始时已定，
		// 下一条连接自然走家宽，避免同一请求出口漂移。
		return b.dialWarpTCP(ctx, eng, ip, target.port)
	}
}

func (b *Backend) dialWarpTCP(ctx context.Context, eng *warpEngine, ip netip.Addr, port uint16) (net.Conn, error) {
	conn, err := b.dialSharedTCP(ctx, eng.shared, ip, port)
	if errors.Is(err, errStackClosed) && b.currentWarp() != eng {
		return nil, ErrNotConnected
	}
	return conn, err
}

// dialSharedTCP 经共享栈拨号并给连接计流量。
func (b *Backend) dialSharedTCP(ctx context.Context, shared *sharedStack, ip netip.Addr, port uint16) (net.Conn, error) {
	dctx, cancel := dialTimeoutCtx(ctx)
	defer cancel()
	conn, err := shared.dialTCP(dctx, netip.AddrPortFrom(ip, port))
	if err != nil {
		return nil, err
	}
	return &countingConn{
		Conn:    conn,
		onRead:  func(n int64) { b.downByte.Add(n) },
		onWrite: func(n int64) { b.upBytes.Add(n) },
	}, nil
}

// resolveViaHome 经家宽链 DNS 解析域名 A 记录：共享 home 栈上
// 池端口 UDP 问 1.1.1.1:53，查询全程在 OpenVPN 隧道内。
// 结果进与 WARP 共用的解析缓存（公网 DNS 答案通用；
// CDN 就近差异只影响选点、不影响连通）。
func (b *Backend) resolveViaHome(ctx context.Context, chain *homeChain, qname string) (netip.Addr, error) {
	b.resolveMu.Lock()
	if ip, ok := b.resolveMap[qname]; ok {
		b.resolveMu.Unlock()
		return ip, nil
	}
	b.resolveMu.Unlock()
	remote := netip.AddrPortFrom(netip.MustParseAddr("1.1.1.1"), 53)
	conn, err := chain.shared.dialUDP(remote)
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	id := uint16(0x5000 + b.seq.Add(1)%0x1000)
	resp, err := dnsQueryConn(ctx, conn, qname, id, 5*time.Second)
	if err != nil {
		return netip.Addr{}, err
	}
	addrs := parseDNSAnswersA(resp)
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("家宽 DNS 解析 %s 无 A 记录", qname)
	}
	b.resolveMu.Lock()
	b.resolveMap[qname] = addrs[0]
	b.resolveMu.Unlock()
	return addrs[0], nil
}
