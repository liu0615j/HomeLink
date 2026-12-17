// Package androidengine 是 HomeLink 的移动连接引擎（安卓/iOS 共用，
// 包名是历史原因）：连接① WARP MASQUE（usque CONNECT-IP）接管 TUN，
// 连接②经 WARP 隧道链式拨家宽 OpenVPN 并做 NAT 转发。
// 真实实现仅在 Android/iOS 构建；桌面为同 API 桩。
// TUN 包收发经 PacketDevice 抽象：安卓是 VpnService 的 TUN fd，
// iOS 是内存 channel（NEPacketTunnelFlow 喂包/取包）。
package androidengine

import (
	"encoding/binary"
	"net/netip"

	"homelink/internal/model"
)

// pktInfo 是 IP 包的分类信息。
type pktInfo struct {
	version  int
	proto    int // 6=TCP 17=UDP
	srcIP    netip.Addr
	dstIP    netip.Addr
	srcPort  uint16
	dstPort  uint16
	hasPorts bool
	totalLen int // IPv4 总长度字段（截尾填充用）；0 表示未知
}

func parsePkt(pkt []byte) (pktInfo, bool) {
	if len(pkt) < 1 {
		return pktInfo{}, false
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return pktInfo{}, false
		}
		ihl := int(pkt[0]&0x0F) * 4
		if ihl < 20 || len(pkt) < ihl {
			return pktInfo{}, false
		}
		info := pktInfo{
			version:  4,
			proto:    int(pkt[9]),
			srcIP:    netip.AddrFrom4([4]byte(pkt[12:16])),
			dstIP:    netip.AddrFrom4([4]byte(pkt[16:20])),
			totalLen: int(binary.BigEndian.Uint16(pkt[2:4])),
		}
		if (info.proto == 6 || info.proto == 17) && len(pkt) >= ihl+4 {
			info.srcPort = binary.BigEndian.Uint16(pkt[ihl:])
			info.dstPort = binary.BigEndian.Uint16(pkt[ihl+2:])
			info.hasPorts = true
		}
		return info, true
	case 6:
		if len(pkt) < 40 {
			return pktInfo{}, false
		}
		info := pktInfo{
			version: 6,
			proto:   int(pkt[6]),
			srcIP:   netip.AddrFrom16([16]byte(pkt[8:24])),
			dstIP:   netip.AddrFrom16([16]byte(pkt[24:40])),
		}
		if (info.proto == 6 || info.proto == 17) && len(pkt) >= 44 {
			info.srcPort = binary.BigEndian.Uint16(pkt[40:])
			info.dstPort = binary.BigEndian.Uint16(pkt[42:])
			info.hasPorts = true
		}
		return info, true
	}
	return pktInfo{}, false
}

// classifyPkt 给流量日志分类：tcp/udp/dns/quic-drop/other。
func classifyPkt(pkt []byte) string {
	info, ok := parsePkt(pkt)
	if !ok {
		return "other"
	}
	switch info.proto {
	case 6:
		return "tcp"
	case 17:
		if info.dstPort == 443 {
			return "quic-drop"
		}
		if info.dstPort == 53 || info.srcPort == 53 {
			return "dns"
		}
		return "udp"
	}
	return "other"
}

func checksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// fixIPv4Checksums 重算 IPv4 头与 TCP/UDP 校验和（按 IP 总长度截段）。
// UDP 校验和原本为 0 时保持 0。
func fixIPv4Checksums(pkt []byte) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return
	}
	ihl := int(pkt[0]&0x0F) * 4
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if total < ihl || total > len(pkt) {
		total = len(pkt)
	}
	pkt[10], pkt[11] = 0, 0
	binary.BigEndian.PutUint16(pkt[10:], checksum(pkt[:ihl]))
	seg := pkt[ihl:total]
	switch pkt[9] {
	case 6: // TCP
		if len(seg) < 20 {
			return
		}
		seg[16], seg[17] = 0, 0
		binary.BigEndian.PutUint16(seg[16:], transportChecksum(pkt[12:20], 6, seg))
	case 17: // UDP
		if len(seg) < 8 {
			return
		}
		if seg[6] == 0 && seg[7] == 0 {
			return // 原本无校验和，保持
		}
		seg[6], seg[7] = 0, 0
		c := transportChecksum(pkt[12:20], 17, seg)
		if c == 0 {
			c = 0xFFFF
		}
		binary.BigEndian.PutUint16(seg[6:], c)
	}
}

func transportChecksum(srcDst []byte, proto int, seg []byte) uint16 {
	pseudo := make([]byte, 0, 12+len(seg))
	pseudo = append(pseudo, srcDst...)
	pseudo = append(pseudo, 0, byte(proto), byte(len(seg)>>8), byte(len(seg)))
	pseudo = append(pseudo, seg...)
	return checksum(pseudo)
}

// clampMSS 把 IPv4 TCP SYN（含 SYN-ACK）的 MSS 选项钳到上限并重算校验和。
func clampMSS(pkt []byte, maxMSS int) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != 6 {
		return
	}
	ihl := int(pkt[0]&0x0F) * 4
	if len(pkt) < ihl+20 {
		return
	}
	tcp := pkt[ihl:]
	if tcp[13]&0x02 == 0 { // 无 SYN
		return
	}
	hdrLen := int(tcp[12]>>4) * 4
	if hdrLen < 20 || len(tcp) < hdrLen {
		return
	}
	opts := tcp[20:hdrLen]
	changed := false
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		l := int(opts[i+1])
		if l < 2 || i+l > len(opts) {
			break
		}
		if kind == 2 && l == 4 {
			mss := int(binary.BigEndian.Uint16(opts[i+2:]))
			if mss > maxMSS {
				binary.BigEndian.PutUint16(opts[i+2:], uint16(maxMSS))
				changed = true
			}
		}
		i += l
	}
	if changed {
		fixIPv4Checksums(pkt)
	}
}

// rewriteIPv4Src/Dst 做一对一地址改写并重算校验和，返回新包（不改原包）。
func rewriteIPv4Addr(pkt []byte, src, dst *netip.Addr) []byte {
	out := append([]byte(nil), pkt...)
	if len(out) < 20 || out[0]>>4 != 4 {
		return out
	}
	if src != nil && src.Is4() {
		b := src.As4()
		copy(out[12:16], b[:])
	}
	if dst != nil && dst.Is4() {
		b := dst.As4()
		copy(out[16:20], b[:])
	}
	fixIPv4Checksums(out)
	return out
}

// endpointMatches 端点名是否指向该端点（裸地址或带 H3/H2 的全名）。
func endpointMatches(e model.Endpoint, name string) bool {
	return name != "" && (name == e.Addr() ||
		name == model.EndpointName(e, "H3") ||
		name == model.EndpointName(e, "H2"))
}

// sortEndpoints 候选排序：手动指定最前，上次成功/测速最快
// （last-good）其次，其余 IPv4 与 IPv6 交错（各族内稳定）。
// 旧版把 IPv6 全排最后，尝试次数截断后永远轮不到能通的 IPv6
// 端点（2026-12-17 安卓真机：IPv4 全超时、IPv6 测速 1004ms
// 却连不上，手动指定后才通）。
func sortEndpoints(eps []model.Endpoint, manualName, lastGoodName string) []model.Endpoint {
	var head, v4, v6 []model.Endpoint
	used := make([]bool, len(eps))
	for _, name := range []string{manualName, lastGoodName} {
		for i, e := range eps {
			if !used[i] && endpointMatches(e, name) {
				head = append(head, e)
				used[i] = true
				break
			}
		}
	}
	for i, e := range eps {
		if used[i] {
			continue
		}
		if ip, err := netip.ParseAddr(e.Host); err == nil && ip.Is6() {
			v6 = append(v6, e)
		} else {
			v4 = append(v4, e)
		}
	}
	out := head
	for len(v4) > 0 || len(v6) > 0 {
		if len(v4) > 0 {
			out = append(out, v4[0])
			v4 = v4[1:]
		}
		if len(v6) > 0 {
			out = append(out, v6[0])
			v6 = v6[1:]
		}
	}
	return out
}

// warpAttempt 一次端点尝试（端点 + 协议）。
type warpAttempt struct {
	ep    model.Endpoint
	proto string
}

// maxWarpAttempts 尝试上限：16 次覆盖排序后前 8 个端点
// （旧版 8 次只覆盖前 4 个）；配合每次 5s 超时，最坏约 80s，
// 在 90s 连接预算内。
const maxWarpAttempts = 16

// planWarpAttempts 生成尝试队列：逐端点 H3/H2 交错，UDP 被封时
// 也能很快轮到 TCP 的 H2；候选已按 sortEndpoints 交错 v4/v6，
// 队列前段就同时覆盖两族。
func planWarpAttempts(candidates []model.Endpoint) []warpAttempt {
	var attempts []warpAttempt
	for _, e := range candidates {
		attempts = append(attempts, warpAttempt{e, "H3"}, warpAttempt{e, "H2"})
		if len(attempts) >= maxWarpAttempts {
			break
		}
	}
	if len(attempts) > maxWarpAttempts {
		attempts = attempts[:maxWarpAttempts]
	}
	return attempts
}

// sortHomeCandidates 住宅候选排序：pinned 时首条固定在前，
// 其余 TCP 全部在前、UDP 在后（稳定），最多 8 条。
func sortHomeCandidates(candidates []model.Node, pinned bool) []model.Node {
	var filtered []model.Node
	for _, n := range candidates {
		if n.Config != "" && n.IP != "" {
			filtered = append(filtered, n)
		}
	}
	if len(filtered) == 0 {
		return nil
	}
	var head []model.Node
	rest := filtered
	if pinned {
		head, rest = filtered[:1], filtered[1:]
	}
	var tcp, udp []model.Node
	for _, n := range rest {
		if n.Proto == "udp" {
			udp = append(udp, n)
		} else {
			tcp = append(tcp, n)
		}
	}
	out := append(head, append(tcp, udp...)...)
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

// homeGateVerdict 出口门禁：测到 IP 且不等于 WARP 出口才算真通。
func homeGateVerdict(exitIP, warpExitIP string, err error) bool {
	if err != nil || exitIP == "" {
		return false
	}
	if warpExitIP != "" && exitIP == warpExitIP {
		return false
	}
	return true
}

// shouldSwitchSlowHome 测速成功且低于 1Mbps、后面还有候选时换条；
// 测速失败保留当前节点。
func shouldSwitchSlowHome(mbps float64, measureErr error, hasMore bool) bool {
	return measureErr == nil && mbps < 1.0 && hasMore
}
