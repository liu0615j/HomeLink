// Package kernel 负责 Mihomo 内核的配置生成、进程管理与控制 API。
package kernel

import (
	"fmt"
	"strings"

	"homelink/internal/model"
)

// select 组的名字，面板与引擎共用同一套称呼。
const (
	GroupWarp      = "WARP出口"
	GroupFront     = "前置池"
	GroupFrontTest = "前置测速"
	GroupHome      = "家宽出口"
	GroupExit      = "当前出口"
	GroupAlt       = "本地前置" // 只含本地代理/机场 alt 条目，供 MASQUE 经本地代理拨号
)

// ViaAltSuffix 是「MASQUE 经本地代理拨号」变体条目的名字后缀。
const ViaAltSuffix = "·经本地代理"

// ViaAltName 返回直连 MASQUE 条目对应的经本地代理变体名。
func ViaAltName(name string) string { return name + ViaAltSuffix }

// AltEntry 是一条已渲染好的前置条目（本地代理或订阅节点）。
// YAML 为 proxies 条目的字段逐行文本，不含前导 "- "。
type AltEntry struct {
	Name string
	YAML string
}

// ConfigInput 是 BuildConfig 的全部输入。
type ConfigInput struct {
	Account   *model.WarpAccount
	Endpoints []model.Endpoint
	Alt       []AltEntry
	Home      []model.Node

	MixedPort int
	CtrlPort  int
	DNSPort   int

	Secret    string
	RouteMode string // smart / global / direct
	DNSState  string // bootstrap / ready / degraded
	TunFD     int    // >=0 表示已有 TUN fd（安卓），<0 无

	// LanShare 打开局域网代理共享：mixed 端口对局域网私有网段开放
	// （无密码，只认源网段）。默认 false。控制口与 DNS 仍只绑本机。
	LanShare bool
}

// domesticSuffixes 是内置国内域名后缀表：智能分流时直连，
// DNS policy 里也指向国内解析。只写后缀，子域名自动覆盖。
var domesticSuffixes = []string{
	// 聊天 / 社交 / 办公
	"qq.com", "wechat.com", "weibo.com", "weibo.cn",
	"sina.com.cn", "dingtalk.com", "feishu.cn", "larksuite.com", "wps.cn",
	"kingsoft.com", "zhihu.com", "douban.com", "xiaohongshu.com", "bilibili.com",
	"tieba.baidu.com",
	// 电商 / 支付
	"taobao.com", "tmall.com", "jd.com", "pinduoduo.com", "yangkeduo.com",
	"alipay.com", "alipayobjects.com", "alicdn.com", "meituan.com", "dianping.com",
	"ele.me", "suning.com", "vip.com", "1688.com",
	// 视频 / 音乐 / 直播
	"youku.com", "iqiyi.com", "mgtv.com", "douyin.com", "kuaishou.com",
	"huya.com", "douyu.com", "kugou.com",
	"kuwo.cn",
	// 搜索 / 门户 / 地图
	"baidu.com", "sogou.com", "so.com", "360.cn",
	"163.com", "126.com", "netease.com", "sohu.com", "amap.com",
	"gaode.com",
	// 云 / 开发 / 工具
	"aliyun.com", "aliyuncs.com", "tencent.com", "tencentcloud.com", "qcloud.com",
	"huawei.com", "huaweicloud.com", "baidubce.com", "volcengine.com", "bytedance.com",
	"gitee.com", "csdn.net", "cnblogs.com",
	// 银行 / 政务 / 运营商
	"icbc.com.cn", "ccb.com", "abchina.com", "bankofchina.com",
	"cmbchina.com", "gov.cn", "10086.cn", "189.cn",
	"10010.com", "chinamobile.com", "chinatelecom.com.cn", "chinaunicom.com.cn",
}

// yamlQuote 把字符串写成 YAML 双引号标量（保留 UTF-8 原样）。
func yamlQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\x%02x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func quotedList(items []string) string {
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = yamlQuote(s)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// extractBlock 从 OpenVPN 配置原文里取 <tag>...</tag> 块内容。
func extractBlock(conf, tag string) string {
	open := "<" + tag + ">"
	closeTag := "</" + tag + ">"
	i := strings.Index(conf, open)
	if i < 0 {
		return ""
	}
	rest := conf[i+len(open):]
	j := strings.Index(rest, closeTag)
	if j < 0 {
		return ""
	}
	return strings.TrimSpace(rest[:j])
}

func withPrefixLen(addr string, bits int) string {
	addr = strings.TrimSpace(addr)
	if addr == "" || strings.Contains(addr, "/") {
		return addr
	}
	return fmt.Sprintf("%s/%d", addr, bits)
}

// BuildConfig 生成完整 Mihomo 配置 YAML，并返回各组条目名清单。
// homeIPByName 把家宽条目名映射回节点 IP，供引擎回查当前出口。
func BuildConfig(in ConfigInput) (yaml string, masqueNames, altNames, homeNames []string, homeIPByName map[string]string) {
	route := in.RouteMode
	if route != "global" && route != "direct" {
		route = "smart"
	}
	homeIPByName = map[string]string{}

	var b strings.Builder

	// ---- 顶层 ----
	fmt.Fprintf(&b, "mixed-port: %d\n", in.MixedPort)
	if in.LanShare {
		// 局域网共享：mixed 端口绑全部网卡，但只放行私有网段源 IP
		// （无密码，靠源网段把关）；external-controller 与 DNS
		// listen 仍固定 127.0.0.1，不随共享开放。
		b.WriteString("allow-lan: true\n")
		fmt.Fprintf(&b, "bind-address: %s\n", yamlQuote("*"))
		fmt.Fprintf(&b, "lan-allowed-ips: %s\n", quotedList([]string{
			"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		}))
	} else {
		b.WriteString("allow-lan: false\n")
	}
	b.WriteString("mode: rule\n")
	b.WriteString("ipv6: true\n")
	b.WriteString("log-level: warning\n")
	b.WriteString("find-process-mode: off\n")
	fmt.Fprintf(&b, "external-controller: %s\n", yamlQuote(fmt.Sprintf("127.0.0.1:%d", in.CtrlPort)))
	fmt.Fprintf(&b, "secret: %s\n", yamlQuote(in.Secret))
	b.WriteString("profile:\n  store-selected: false\n  store-fake-ip: false\n")
	b.WriteString("sniffer:\n  enable: false\n")

	// ---- tun ----
	b.WriteString("tun:\n")
	if in.TunFD >= 0 {
		// 已有 VpnService 的 TUN fd（子进程继承为 fd 3）。
		b.WriteString("  enable: true\n")
		b.WriteString("  stack: gvisor\n")
		fmt.Fprintf(&b, "  device: %s\n", model.TunDevice)
		b.WriteString("  auto-route: false\n")
		b.WriteString("  auto-detect-interface: false\n")
		b.WriteString("  dns-hijack: [any:53]\n")
		b.WriteString("  strict-route: false\n")
		fmt.Fprintf(&b, "  mtu: %d\n", model.TunnelMTU)
		b.WriteString("  inet4-address: [172.19.0.1/30]\n")
		b.WriteString("  inet6-address: [fdfe:dcba:9876::1/126]\n")
		b.WriteString("  file-descriptor: 3\n")
		b.WriteString("  endpoint-independent-nat: true\n")
	} else {
		// 桌面默认关，链路真通后经控制 API 打开，避免死隧道先劫全机流量。
		b.WriteString("  enable: false\n")
		b.WriteString("  stack: mixed\n")
		fmt.Fprintf(&b, "  device: %s\n", model.TunDevice)
		b.WriteString("  auto-route: true\n")
		b.WriteString("  auto-detect-interface: true\n")
		b.WriteString("  dns-hijack: [any:53]\n")
		b.WriteString("  strict-route: false\n")
		fmt.Fprintf(&b, "  mtu: %d\n", model.TunnelMTU)
		b.WriteString("  endpoint-independent-nat: true\n")
	}

	// ---- dns ----
	writeDNS(&b, in, route)

	// ---- proxies ----
	var entries []string // 每条已含 "  - " 前缀的多行文本

	// 有没有可用的 alt 前置（决定要不要生成经本地代理的 MASQUE 变体）。
	hasAlt := false
	for _, alt := range in.Alt {
		if strings.TrimSpace(alt.YAML) != "" && alt.Name != "" {
			hasAlt = true
			break
		}
	}
	var viaAltNames []string
	if in.Account != nil {
		masqueEntry := func(name string, ep model.Endpoint, proto string, viaAlt bool) string {
			var e strings.Builder
			fmt.Fprintf(&e, "  - name: %s\n", yamlQuote(name))
			e.WriteString("    type: masque\n")
			fmt.Fprintf(&e, "    server: %s\n", yamlQuote(ep.Host))
			fmt.Fprintf(&e, "    port: %d\n", ep.Port)
			if proto == "H2" {
				// H3 省略 network 即 QUIC/UDP；写 h3 是未知值。
				e.WriteString("    network: h2\n")
			}
			fmt.Fprintf(&e, "    sni: %s\n", model.MasqueSNI)
			fmt.Fprintf(&e, "    private-key: %s\n", yamlQuote(in.Account.PrivateKey))
			fmt.Fprintf(&e, "    public-key: %s\n", yamlQuote(in.Account.PublicKey))
			if v4 := withPrefixLen(in.Account.V4, 32); v4 != "" {
				fmt.Fprintf(&e, "    ip: %s\n", yamlQuote(v4))
			}
			if v6 := withPrefixLen(in.Account.V6, 128); v6 != "" {
				fmt.Fprintf(&e, "    ipv6: %s\n", yamlQuote(v6))
			}
			e.WriteString("    handshake-timeout: 5\n")
			e.WriteString("    udp: true\n")
			fmt.Fprintf(&e, "    mtu: %d\n", model.TunnelMTU)
			e.WriteString("    congestion-controller: bbr\n")
			e.WriteString("    cwnd: 64\n")
			e.WriteString("    bbr-profile: standard\n")
			if viaAlt {
				// 直连端点全被墙时，经本地代理/机场前置拨 MASQUE 端点。
				fmt.Fprintf(&e, "    dialer-proxy: %s\n", yamlQuote(GroupAlt))
			}
			return strings.TrimRight(e.String(), "\n")
		}
		for _, ep := range in.Endpoints {
			for _, proto := range []string{"H3", "H2"} {
				name := model.EndpointName(ep, proto)
				masqueNames = append(masqueNames, name)
				entries = append(entries, masqueEntry(name, ep, proto, false))
				if hasAlt {
					via := ViaAltName(name)
					viaAltNames = append(viaAltNames, via)
					entries = append(entries, masqueEntry(via, ep, proto, true))
				}
			}
		}
	}

	for _, alt := range in.Alt {
		if strings.TrimSpace(alt.YAML) == "" || alt.Name == "" {
			continue
		}
		altNames = append(altNames, alt.Name)
		lines := strings.Split(strings.TrimRight(alt.YAML, " \t\r\n"), "\n")
		// 兼容两种入参格式：字段逐行（文档格式），或已带列表标记与缩进
		// （"  - name: ...\n    type: ..."）。后者若直接再加一层 "- "，
		// 会生成嵌套列表，内核预检报 cannot unmarshal !!seq into map。
		// 先剥掉首行的 "- "，再按其余行的公共缩进去缩进后统一渲染。
		for i, ln := range lines {
			lines[i] = strings.TrimRight(ln, " \t\r")
		}
		first := -1
		for i, ln := range lines {
			if strings.TrimSpace(ln) != "" {
				first = i
				break
			}
		}
		if first < 0 {
			continue
		}
		head := strings.TrimLeft(lines[first], " \t")
		head = strings.TrimPrefix(head, "- ")
		minIndent := -1
		for _, ln := range lines[first+1:] {
			if strings.TrimSpace(ln) == "" {
				continue
			}
			indent := len(ln) - len(strings.TrimLeft(ln, " "))
			if minIndent < 0 || indent < minIndent {
				minIndent = indent
			}
		}
		if minIndent < 0 {
			minIndent = 0
		}
		var e strings.Builder
		e.WriteString("  - " + head + "\n")
		for _, ln := range lines[first+1:] {
			if strings.TrimSpace(ln) == "" {
				e.WriteString("\n")
				continue
			}
			if len(ln) >= minIndent {
				ln = ln[minIndent:]
			}
			e.WriteString("    " + ln + "\n")
		}
		entries = append(entries, strings.TrimRight(e.String(), "\n"))
	}

	seq := 0
	for _, node := range in.Home {
		ca := extractBlock(node.Config, "ca")
		cert := extractBlock(node.Config, "cert")
		key := extractBlock(node.Config, "key")
		if ca == "" || cert == "" || key == "" {
			continue
		}
		seq++
		cc := node.CountryCC
		if cc == "" {
			cc = node.Country
		}
		server := node.IP
		if server == "" {
			server = node.Host
		}
		name := fmt.Sprintf("%s家宽-%02d %s", cc, seq, server)
		homeNames = append(homeNames, name)
		homeIPByName[name] = server
		port := node.Port
		if port <= 0 {
			port = 443
		}
		proto := node.Proto
		if proto == "" {
			proto = "tcp"
		}
		var e strings.Builder
		fmt.Fprintf(&e, "  - name: %s\n", yamlQuote(name))
		e.WriteString("    type: openvpn\n")
		fmt.Fprintf(&e, "    server: %s\n", yamlQuote(server))
		fmt.Fprintf(&e, "    port: %d\n", port)
		fmt.Fprintf(&e, "    proto: %s\n", proto)
		e.WriteString("    dev: tun\n")
		e.WriteString("    cipher: AES-128-CBC\n")
		e.WriteString("    data-ciphers: [AES-128-CBC]\n")
		e.WriteString("    auth: SHA1\n")
		e.WriteString("    udp: true\n")
		e.WriteString("    username: vpn\n")
		e.WriteString("    password: vpn\n")
		e.WriteString("    handshake-timeout: 15\n")
		fmt.Fprintf(&e, "    dialer-proxy: %s\n", yamlQuote(GroupFront))
		writeBlockScalar(&e, "ca", ca)
		writeBlockScalar(&e, "cert", cert)
		writeBlockScalar(&e, "key", key)
		entries = append(entries, strings.TrimRight(e.String(), "\n"))
	}

	if len(entries) == 0 {
		b.WriteString("proxies: []\n")
	} else {
		b.WriteString("proxies:\n")
		b.WriteString(strings.Join(entries, "\n"))
		b.WriteString("\n")
	}

	// ---- proxy-groups ----
	warpMembers := append(append([]string{}, masqueNames...), viaAltNames...)
	frontMembers := append(append([]string{}, warpMembers...), altNames...)
	exitMembers := []string{GroupWarp}
	if len(homeNames) > 0 {
		exitMembers = append(exitMembers, GroupHome)
	}
	groups := []struct {
		name    string
		members []string
	}{
		{GroupAlt, altNames},
		{GroupWarp, warpMembers},
		{GroupFront, frontMembers},
		{GroupFrontTest, frontMembers},
		{GroupHome, homeNames},
		{GroupExit, exitMembers},
	}
	b.WriteString("proxy-groups:\n")
	for _, g := range groups {
		members := g.members
		if len(members) == 0 {
			members = []string{"DIRECT"}
		}
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(g.name))
		b.WriteString("    type: select\n")
		fmt.Fprintf(&b, "    proxies: %s\n", quotedList(members))
	}

	// ---- rules ----
	b.WriteString("rules:\n")
	rule := func(s string) { b.WriteString("  - " + s + "\n") }
	// 诊断/测速域名固定走测速组，任何模式保留。
	rule("DOMAIN,cp.cloudflare.com," + GroupFrontTest)
	rule("DOMAIN,speed.cloudflare.com," + GroupFrontTest)
	// 探活 IP 固定走出口组，全局直连也不误伤。
	rule("IP-CIDR,1.1.1.1/32," + GroupExit + ",no-resolve")
	rule("IP-CIDR,1.0.0.1/32," + GroupExit + ",no-resolve")
	rule("IP-CIDR6,2606:4700:4700::1001/128," + GroupExit + ",no-resolve")
	// 局域网/本机直连。
	for _, cidr := range []string{
		"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"169.254.0.0/16", "100.64.0.0/10",
	} {
		rule("IP-CIDR," + cidr + ",DIRECT,no-resolve")
	}
	for _, cidr := range []string{"::1/128", "fc00::/7", "fe80::/10"} {
		rule("IP-CIDR6," + cidr + ",DIRECT,no-resolve")
	}
	switch route {
	case "global":
		rule("MATCH," + GroupExit)
	case "direct":
		rule("MATCH,DIRECT")
	default: // smart
		rule("DOMAIN-SUFFIX,cn,DIRECT")
		for _, s := range domesticSuffixes {
			rule("DOMAIN-SUFFIX," + s + ",DIRECT")
		}
		rule("MATCH," + GroupExit)
	}

	return b.String(), masqueNames, altNames, homeNames, homeIPByName
}

func writeBlockScalar(b *strings.Builder, field, content string) {
	fmt.Fprintf(b, "    %s: |\n", field)
	for _, ln := range strings.Split(content, "\n") {
		b.WriteString("      " + strings.TrimRight(ln, " \t\r") + "\n")
	}
}

func writeDNS(b *strings.Builder, in ConfigInput, route string) {
	domestic := "[223.5.5.5, 119.29.29.29]"
	b.WriteString("dns:\n")
	b.WriteString("  enable: true\n")
	fmt.Fprintf(b, "  listen: %s\n", yamlQuote(fmt.Sprintf("127.0.0.1:%d", in.DNSPort)))
	b.WriteString("  ipv6: false\n")
	b.WriteString("  enhanced-mode: redir-host\n")
	b.WriteString("  prefer-h3: true\n")

	if route == "direct" {
		// 直连模式：只用国内 UDP，不写 policy，免得解析结果被分流规则牵着走。
		b.WriteString("  respect-rules: false\n")
		fmt.Fprintf(b, "  default-nameserver: %s\n", domestic)
		fmt.Fprintf(b, "  proxy-server-nameserver: %s\n", domestic)
		fmt.Fprintf(b, "  direct-nameserver: %s\n", domestic)
		fmt.Fprintf(b, "  nameserver: %s\n", domestic)
		return
	}

	ready := in.DNSState == "ready"
	if ready {
		b.WriteString("  respect-rules: true\n")
	} else {
		// bootstrap / degraded：隧道未通或已降级，零 DoH、零国外 DNS 直连。
		b.WriteString("  respect-rules: false\n")
	}
	fmt.Fprintf(b, "  default-nameserver: %s\n", domestic)
	fmt.Fprintf(b, "  proxy-server-nameserver: %s\n", domestic)
	fmt.Fprintf(b, "  direct-nameserver: %s\n", domestic)
	if ready {
		// DoH 经出口组走隧道内解析；不设 fallback，避免直连吃污染结果。
		b.WriteString("  nameserver: [https://1.1.1.1/dns-query, https://8.8.8.8/dns-query]\n")
	} else {
		fmt.Fprintf(b, "  nameserver: %s\n", domestic)
		fmt.Fprintf(b, "  fallback-nameserver: %s\n", domestic)
	}
	b.WriteString("  nameserver-policy:\n")
	fmt.Fprintf(b, "    %s: %s\n", yamlQuote("+.cn"), domestic)
	for _, s := range domesticSuffixes {
		fmt.Fprintf(b, "    %s: %s\n", yamlQuote("+."+s), domestic)
	}
}
