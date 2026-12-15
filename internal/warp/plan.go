package warp

import (
	"net"
	"strings"

	"homelink/internal/model"
)

// Candidate 是一条竞速候选：端点 × 协议（H3/H2）。
type Candidate struct {
	Name     string
	Endpoint model.Endpoint
	Proto    string // H3 / H2
}

// endpointWeight 优先级权重：手动 0、上次成功 1、IPv6 10、
// 优选 20、其他 40、投稿中继 80、官方 90（官方实际已被过滤）。
func endpointWeight(e model.Endpoint, manualAddr, lastGoodAddr string) int {
	switch {
	case manualAddr != "" && e.Addr() == manualAddr:
		return 0
	case lastGoodAddr != "" && e.Addr() == lastGoodAddr:
		return 1
	case strings.Contains(e.Label, "官方"):
		return 90
	case e.Label == "投稿中继":
		return 80
	case e.Label == "手动":
		return 0
	case isIPv6Host(e.Host) || strings.Contains(e.Label, "IPv6"):
		return 10
	case strings.Contains(e.Label, "优选"):
		return 20
	default:
		return 40
	}
}

// parseNameAddr 从端点名（<标签>·<H3|H2> <addr>）或裸地址中
// 提取地址与协议。
func parseNameAddr(name string) (addr, proto string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", ""
	}
	if strings.Contains(name, "·H2 ") {
		proto = "H2"
	} else if strings.Contains(name, "·H3 ") {
		proto = "H3"
	}
	addr = name
	if i := strings.LastIndex(name, " "); i >= 0 {
		addr = name[i+1:]
	}
	addr = strings.TrimSuffix(addr, "（第三方）")
	return addr, proto
}

// hasGlobalIPv6 判断本机是否有全球 IPv6 地址（测试可注入）。
var hasGlobalIPv6 = func() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch t := a.(type) {
			case *net.IPNet:
				ip = t.IP
			case *net.IPAddr:
				ip = t.IP
			}
			if ip != nil && ip.To4() == nil && ip.IsGlobalUnicast() {
				return true
			}
		}
	}
	return false
}

// PlanCandidates 规划竞速候选顺序：手动/上次成功端点及其同地址
// 另一协议最前；其余按桶轮转交错（主源 v4-H3、v4-H2、v6-H3、
// v6-H2，再投稿中继同序），让 H3 与 H2 第一波同时测。auto 且
// 本机无全球 IPv6 时跳过 v6 候选（池中只剩 v6 时仍试）。
// 扩端口变体（非 443）只出 H3 候选。
func PlanCandidates(eps []model.Endpoint, pref, manualName, lastGood string) []Candidate {
	eps = dedupeEndpoints(FilterOfficial(eps))
	eps = filterByPref(eps, pref)
	if pref != "v6" && pref != "v4" && !hasGlobalIPv6() {
		var v4 []model.Endpoint
		for _, e := range eps {
			if !isIPv6Host(e.Host) {
				v4 = append(v4, e)
			}
		}
		if len(v4) > 0 {
			eps = v4
		}
	}

	manualAddr, manualProto := parseNameAddr(manualName)
	lastGoodAddr, lastGoodProto := parseNameAddr(lastGood)

	makeCand := func(e model.Endpoint, proto string) Candidate {
		return Candidate{Name: model.EndpointName(e, proto), Endpoint: e, Proto: proto}
	}
	protosFor := func(e model.Endpoint) []string {
		if e.Port != 443 {
			return []string{"H3"}
		}
		return []string{"H3", "H2"}
	}

	var out []Candidate
	used := make(map[string]bool) // addr|proto
	emit := func(e model.Endpoint, proto string) {
		key := e.Addr() + "|" + proto
		if used[key] {
			return
		}
		used[key] = true
		out = append(out, makeCand(e, proto))
	}
	// 手动、上次成功最前：指定协议先行，同地址另一协议紧随。
	emitFront := func(addr, proto string) {
		if addr == "" {
			return
		}
		for _, e := range eps {
			if e.Addr() != addr {
				continue
			}
			protos := protosFor(e)
			if proto == "H2" && len(protos) > 1 {
				protos = []string{"H2", "H3"}
			}
			for _, p := range protos {
				emit(e, p)
			}
		}
	}
	emitFront(manualAddr, manualProto)
	emitFront(lastGoodAddr, lastGoodProto)

	// 其余分桶：主源/投稿中继 × v4/v6 × H3/H2。
	type bucketKey struct {
		relay bool
		v6    bool
		proto string
	}
	bucketOrder := []bucketKey{
		{false, false, "H3"}, {false, false, "H2"},
		{false, true, "H3"}, {false, true, "H2"},
		{true, false, "H3"}, {true, false, "H2"},
		{true, true, "H3"}, {true, true, "H2"},
	}
	buckets := make(map[bucketKey][]model.Endpoint)
	rest := make([]model.Endpoint, 0, len(eps))
	for _, e := range eps {
		if e.Addr() == manualAddr || e.Addr() == lastGoodAddr {
			continue
		}
		rest = append(rest, e)
	}
	sortEndpointsByWeight(rest, func(e model.Endpoint) int {
		return endpointWeight(e, manualAddr, lastGoodAddr)
	})
	for _, e := range rest {
		relay := e.Label == "投稿中继"
		v6 := isIPv6Host(e.Host)
		for _, p := range protosFor(e) {
			k := bucketKey{relay, v6, p}
			buckets[k] = append(buckets[k], e)
		}
	}
	// 轮转交错：每轮每桶取一条。
	for {
		progressed := false
		for _, k := range bucketOrder {
			list := buckets[k]
			if len(list) == 0 {
				continue
			}
			progressed = true
			emit(list[0], k.proto)
			buckets[k] = list[1:]
		}
		if !progressed {
			break
		}
	}
	return out
}
