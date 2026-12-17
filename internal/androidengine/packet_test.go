package androidengine

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"homelink/internal/model"
)

// makeTCPSyn 构造带 MSS 选项的 IPv4 TCP SYN 包。
func makeTCPSyn(mss uint16) []byte {
	pkt := make([]byte, 20+24)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], []byte{10, 0, 0, 2})
	copy(pkt[16:20], []byte{1, 1, 1, 1})
	binary.BigEndian.PutUint16(pkt[20:], 12345)
	binary.BigEndian.PutUint16(pkt[22:], 443)
	pkt[32] = 6 << 4 // TCP 头长 24
	pkt[33] = 0x02   // SYN
	opts := pkt[40:]
	opts[0], opts[1] = 2, 4
	binary.BigEndian.PutUint16(opts[2:], mss)
	fixIPv4Checksums(pkt)
	return pkt
}

func TestClampMSS(t *testing.T) {
	pkt := makeTCPSyn(1460)
	clampMSS(pkt, 1160)
	if got := binary.BigEndian.Uint16(pkt[42:]); got != 1160 {
		t.Errorf("MSS = %d, want 1160", got)
	}
	// 校验和应自洽：重算后不变。
	before := append([]byte(nil), pkt...)
	fixIPv4Checksums(pkt)
	for i := range pkt {
		if pkt[i] != before[i] {
			t.Fatalf("校验和不自洽，字节 %d 变化", i)
		}
	}
	small := makeTCPSyn(1000)
	clampMSS(small, 1160)
	if got := binary.BigEndian.Uint16(small[42:]); got != 1000 {
		t.Errorf("小 MSS 被改动: %d", got)
	}
}

func TestRewriteAndClassify(t *testing.T) {
	pkt := makeTCPSyn(1460)
	home := netip.MustParseAddr("10.211.1.6")
	out := rewriteIPv4Addr(pkt, &home, nil)
	info, ok := parsePkt(out)
	if !ok || info.srcIP != home || info.dstPort != 443 {
		t.Errorf("改写后解析异常: %+v", info)
	}
	if classifyPkt(pkt) != "tcp" {
		t.Error("TCP 分类异常")
	}
	udp443 := buildUDPPacket(netip.MustParseAddr("10.0.0.2"),
		netip.MustParseAddr("8.8.8.8"), 5000, 443, []byte{1, 2, 3})
	if classifyPkt(udp443) != "quic-drop" {
		t.Error("UDP443 分类异常")
	}
}

func TestDNSCache(t *testing.T) {
	cache := newDNSCache()
	query := buildDNSQuery(0x1234, "example.com")
	resp := append([]byte(nil), query...)
	resp[2] = 0x81
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[6:], 1) // ancount
	// 答案：指针 c00c、A、IN、TTL 300、rdlen 4、1.2.3.4
	resp = append(resp, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 1, 2, 3, 4)
	cache.storeDNS(resp)

	src := netip.MustParseAddr("172.16.0.2")
	dst := netip.MustParseAddr("1.1.1.1")
	queryPkt := buildUDPPacket(src, dst, 53000, 53, buildDNSQuery(0x9999, "example.com"))
	reply, hit := cache.lookupReply(queryPkt)
	if !hit {
		t.Fatal("DNS 缓存应命中")
	}
	info, _ := parsePkt(reply)
	if info.srcIP != dst || info.dstIP != src || info.dstPort != 53000 {
		t.Errorf("回包地址端口异常: %+v", info)
	}
	if id := binary.BigEndian.Uint16(reply[28:]); id != 0x9999 {
		t.Errorf("事务 ID 未对齐: %x", id)
	}
	missPkt := buildUDPPacket(src, dst, 53000, 53, buildDNSQuery(1, "other.example"))
	if _, hit := cache.lookupReply(missPkt); hit {
		t.Error("未缓存域名不应命中")
	}
	if addrs := parseDNSAnswersA(resp); len(addrs) != 1 || addrs[0].String() != "1.2.3.4" {
		t.Errorf("A 记录解析异常: %v", addrs)
	}
}

func TestSortingAndGate(t *testing.T) {
	eps := []model.Endpoint{
		{Host: "2606:4700::1", Port: 443, Label: "IPv6"},
		{Host: "162.159.1.1", Port: 443, Label: "优选"},
		{Host: "162.159.2.2", Port: 443, Label: "手动"},
	}
	sorted := sortEndpoints(eps, "162.159.2.2:443", "")
	if sorted[0].Host != "162.159.2.2" || sorted[2].Host != "2606:4700::1" {
		t.Errorf("端点排序异常: %+v", sorted)
	}
	// 手动 > last-good > 其余 v4/v6 交错：IPv6 不能被埋到队尾。
	mixed := []model.Endpoint{
		{Host: "47.236.6.10", Port: 8883, Label: "投稿中继"},
		{Host: "188.114.96.1", Port: 443, Label: "优选快照"},
		{Host: "162.159.1.1", Port: 443, Label: "优选"},
		{Host: "162.159.2.2", Port: 443, Label: "优选"},
		{Host: "2a01:4f8:c2c:123f::1", Port: 443, Label: "IPv6"},
		{Host: "2606:4700::1", Port: 443, Label: "IPv6"},
	}
	got := sortEndpoints(mixed, "", model.EndpointName(mixed[4], "H3"))
	if got[0].Host != "2a01:4f8:c2c:123f::1" {
		t.Errorf("last-good 应排最前: %+v", got)
	}
	got = sortEndpoints(mixed, "188.114.96.1:443", model.EndpointName(mixed[4], "H3"))
	if got[0].Host != "188.114.96.1" || got[1].Host != "2a01:4f8:c2c:123f::1" {
		t.Errorf("手动应先于 last-good: %+v", got)
	}
	got = sortEndpoints(mixed, "", "")
	// 交错后前 4 个里必须有 IPv6，且尝试队列前段覆盖到它。
	attempts := planWarpAttempts(got)
	foundV6 := false
	for _, at := range attempts[:8] {
		if at.ep.Host == "2a01:4f8:c2c:123f::1" {
			foundV6 = true
		}
	}
	if !foundV6 {
		t.Errorf("尝试队列前 8 次应覆盖 IPv6 端点: %+v", attempts)
	}
	// 尝试上限 16 次、覆盖前 8 个候选，H3/H2 交错。
	many := make([]model.Endpoint, 20)
	for i := range many {
		many[i] = model.Endpoint{Host: "162.159.1.1", Port: 443 + i, Label: "优选"}
	}
	attempts = planWarpAttempts(many)
	if len(attempts) != maxWarpAttempts || attempts[0].proto != "H3" || attempts[1].proto != "H2" ||
		attempts[len(attempts)-1].ep.Port != 443+7 {
		t.Errorf("尝试队列上限/交错异常: %+v", attempts)
	}
	nodes := []model.Node{
		{IP: "1.1.1.1", Proto: "udp", Config: "x"},
		{IP: "2.2.2.2", Proto: "tcp", Config: "x"},
		{IP: "3.3.3.3", Proto: "tcp"}, // 无配置过滤
	}
	home := sortHomeCandidates(nodes, false)
	if len(home) != 2 || home[0].Proto != "tcp" {
		t.Errorf("住宅候选排序异常: %+v", home)
	}
	pinned := sortHomeCandidates(nodes, true)
	if pinned[0].IP != "1.1.1.1" {
		t.Errorf("pinned 首条应固定: %+v", pinned)
	}
	if !homeGateVerdict("203.0.113.9", "198.51.100.1", nil) {
		t.Error("门禁应通过")
	}
	if homeGateVerdict("198.51.100.1", "198.51.100.1", nil) {
		t.Error("出口等于 WARP 应不过门禁")
	}
	if !shouldSwitchSlowHome(0.5, nil, true) || shouldSwitchSlowHome(0.5, nil, false) {
		t.Error("慢换条判定异常")
	}
}
