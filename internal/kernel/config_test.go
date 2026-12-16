package kernel

import (
	"strings"
	"testing"

	"homelink/internal/model"
)

func testInput() ConfigInput {
	return ConfigInput{
		Account: &model.WarpAccount{
			PrivateKey: "priv==", PublicKey: "pub==",
			V4: "172.16.0.2", V6: "2606:4700:110::2",
		},
		Endpoints: []model.Endpoint{
			{Host: "188.114.96.1", Port: 443, Label: "优选"},
			{Host: "2606:4700::1", Port: 8443, Label: "IPv6"},
		},
		Alt: []AltEntry{
			{Name: "本地代理-7890", YAML: "name: \"本地代理-7890\"\ntype: socks5\nserver: 127.0.0.1\nport: 7890\nudp: true"},
		},
		Home: []model.Node{
			{
				CountryCC: "JP", IP: "203.0.113.7", Port: 1194, Proto: "tcp",
				Config: "client\n<ca>\nCA-PEM\n</ca>\n<cert>\nCERT-PEM\n</cert>\n<key>\nKEY-PEM\n</key>\n",
			},
			{ // 缺 key，应被跳过
				CountryCC: "JP", IP: "203.0.113.8", Port: 1194, Proto: "tcp",
				Config: "<ca>\nCA\n</ca>\n<cert>\nCERT\n</cert>\n",
			},
		},
		MixedPort: 17890, CtrlPort: 19090, DNSPort: 1053,
		Secret: "s3cret", RouteMode: "smart", DNSState: "bootstrap", TunFD: -1,
	}
}

func TestBuildConfigStructure(t *testing.T) {
	yaml, masque, alt, home, ipByName := BuildConfig(testInput())

	if len(masque) != 4 {
		t.Fatalf("masque 条目应为 2 端点×H3/H2=4，得到 %v", masque)
	}
	if masque[0] != "优选·H3 188.114.96.1:443" || masque[1] != "优选·H2 188.114.96.1:443" {
		t.Errorf("端点名不对: %v", masque[:2])
	}
	if len(alt) != 1 || alt[0] != "本地代理-7890" {
		t.Errorf("alt 名不对: %v", alt)
	}
	if len(home) != 1 || home[0] != "JP家宽-01 203.0.113.7" {
		t.Fatalf("家宽名不对（缺 key 的应跳过）: %v", home)
	}
	if ipByName[home[0]] != "203.0.113.7" {
		t.Errorf("homeIPByName 不对: %v", ipByName)
	}

	for _, want := range []string{
		"mixed-port: 17890",
		"allow-lan: false",
		"mode: rule",
		`external-controller: "127.0.0.1:19090"`,
		`secret: "s3cret"`,
		"store-selected: false",
		"device: HomeLink",
		"stack: mixed",
		"enable: false", // tun 桌面默认关（dns enable true 另有）
		"listen: \"127.0.0.1:1053\"",
		"enhanced-mode: redir-host",
		"type: masque",
		"sni: consumer-masque.cloudflareclient.com",
		`ip: "172.16.0.2/32"`,
		`ipv6: "2606:4700:110::2/128"`,
		"congestion-controller: bbr",
		"cwnd: 64",
		"bbr-profile: standard",
		"type: openvpn",
		"cipher: AES-128-CBC",
		"data-ciphers: [AES-128-CBC]",
		"auth: SHA1",
		"handshake-timeout: 15",
		`dialer-proxy: "前置池"`,
		"CA-PEM", "CERT-PEM", "KEY-PEM",
		`name: "WARP出口"`, `name: "前置池"`, `name: "前置测速"`,
		`name: "家宽出口"`, `name: "当前出口"`,
	} {
		if !strings.Contains(yaml, want) {
			t.Errorf("配置缺 %q", want)
		}
	}
	// H3 省略 network，H2 写 network: h2 —— 2 端点直连+经本地代理变体各一条 h2。
	if n := strings.Count(yaml, "network: h2"); n != 4 {
		t.Errorf("network: h2 应出现 4 次，得到 %d", n)
	}
	// 有 alt 前置时生成经本地代理变体：dialer-proxy 指向本地前置组，
	// 变体名带后缀且进 WARP 出口组。
	if !strings.Contains(yaml, `dialer-proxy: "本地前置"`) {
		t.Errorf("缺经本地代理变体的 dialer-proxy")
	}
	if !strings.Contains(yaml, "优选·H2 188.114.96.1:443·经本地代理") {
		t.Errorf("缺经本地代理变体条目")
	}
	if !strings.Contains(yaml, `name: "本地前置"`) {
		t.Errorf("缺本地前置组")
	}
	if ViaAltName("优选·H2 188.114.96.1:443") != "优选·H2 188.114.96.1:443·经本地代理" {
		t.Errorf("ViaAltName 不对")
	}
	if strings.Contains(yaml, "network: h3") {
		t.Errorf("不应写 network: h3")
	}
	// alt 条目缩进：首行带 "- "，其余行对齐。
	if !strings.Contains(yaml, "  - name: \"本地代理-7890\"\n    type: socks5\n") {
		t.Errorf("alt 条目缩进不对:\n%s", yaml)
	}
	// 出口组成员含 WARP出口 与 家宽出口。
	if !strings.Contains(yaml, `proxies: ["WARP出口", "家宽出口"]`) {
		t.Errorf("当前出口组成员不对")
	}
}

func TestBuildConfigRuleOrder(t *testing.T) {
	yaml, _, _, _, _ := BuildConfig(testInput())
	order := []string{
		"DOMAIN,cp.cloudflare.com,前置测速",
		"DOMAIN,speed.cloudflare.com,前置测速",
		"IP-CIDR,1.1.1.1/32,当前出口,no-resolve",
		"IP-CIDR,1.0.0.1/32,当前出口,no-resolve",
		"IP-CIDR6,2606:4700:4700::1001/128,当前出口,no-resolve",
		"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
		"IP-CIDR6,fe80::/10,DIRECT,no-resolve",
		"DOMAIN-SUFFIX,cn,DIRECT",
		"DOMAIN-SUFFIX,baidu.com,DIRECT",
		"MATCH,当前出口",
	}
	pos := -1
	for _, r := range order {
		i := strings.Index(yaml, r)
		if i < 0 {
			t.Fatalf("规则缺 %q", r)
		}
		if i <= pos {
			t.Fatalf("规则顺序不对: %q 应在前一条之后", r)
		}
		pos = i
	}
	if !strings.HasSuffix(strings.TrimSpace(yaml), "- MATCH,当前出口") {
		t.Errorf("smart 模式应以 MATCH,当前出口 收尾")
	}
	// 内置后缀表约 70 条。
	if len(domesticSuffixes) < 60 || len(domesticSuffixes) > 90 {
		t.Errorf("国内后缀表条数异常: %d", len(domesticSuffixes))
	}
}

func TestBuildConfigRouteModes(t *testing.T) {
	in := testInput()
	in.RouteMode = "global"
	yaml, _, _, _, _ := BuildConfig(in)
	if strings.Contains(yaml, "DOMAIN-SUFFIX,cn,DIRECT") {
		t.Errorf("global 模式不应有国内直连后缀规则")
	}
	if !strings.HasSuffix(strings.TrimSpace(yaml), "- MATCH,当前出口") {
		t.Errorf("global 应以 MATCH,当前出口 收尾")
	}
	// 探活与局域网规则在 global 仍保留。
	if !strings.Contains(yaml, "IP-CIDR,1.1.1.1/32,当前出口,no-resolve") {
		t.Errorf("global 应保留探活规则")
	}

	in.RouteMode = "direct"
	yaml, _, _, _, _ = BuildConfig(in)
	if !strings.HasSuffix(strings.TrimSpace(yaml), "- MATCH,DIRECT") {
		t.Errorf("direct 应以 MATCH,DIRECT 收尾")
	}
	if !strings.Contains(yaml, "IP-CIDR,1.1.1.1/32,当前出口,no-resolve") {
		t.Errorf("direct 探活仍应走出口组")
	}
	// direct DNS：仅国内 UDP、无 policy。
	if strings.Contains(yaml, "nameserver-policy") || strings.Contains(yaml, "dns-query") {
		t.Errorf("direct 模式 DNS 不应有 policy/DoH")
	}
}

func TestBuildConfigDNSStates(t *testing.T) {
	in := testInput()

	in.DNSState = "bootstrap"
	yaml, _, _, _, _ := BuildConfig(in)
	for _, want := range []string{
		"respect-rules: false",
		"nameserver: [223.5.5.5, 119.29.29.29]",
		"fallback-nameserver: [223.5.5.5, 119.29.29.29]",
		"default-nameserver: [223.5.5.5, 119.29.29.29]",
		"proxy-server-nameserver: [223.5.5.5, 119.29.29.29]",
		`"+.cn": [223.5.5.5, 119.29.29.29]`,
		`"+.baidu.com": [223.5.5.5, 119.29.29.29]`,
	} {
		if !strings.Contains(yaml, want) {
			t.Errorf("bootstrap DNS 缺 %q", want)
		}
	}
	if strings.Contains(yaml, "dns-query") {
		t.Errorf("bootstrap 不应有 DoH")
	}

	in.DNSState = "ready"
	yaml, _, _, _, _ = BuildConfig(in)
	if !strings.Contains(yaml, "respect-rules: true") {
		t.Errorf("ready 应 respect-rules: true")
	}
	if !strings.Contains(yaml, "nameserver: [https://1.1.1.1/dns-query, https://8.8.8.8/dns-query]") {
		t.Errorf("ready 应为 DoH nameserver")
	}
	if strings.Contains(yaml, "fallback-nameserver") {
		t.Errorf("ready 不应设 fallback")
	}

	in.DNSState = "degraded"
	yaml, _, _, _, _ = BuildConfig(in)
	if !strings.Contains(yaml, "respect-rules: false") || strings.Contains(yaml, "dns-query") {
		t.Errorf("degraded 应回国内 UDP 且 respect-rules false")
	}
}

func TestBuildConfigEmptyAndTunFD(t *testing.T) {
	in := ConfigInput{MixedPort: 1, CtrlPort: 2, DNSPort: 3, TunFD: 7}
	yaml, masque, alt, home, _ := BuildConfig(in)
	if len(masque)+len(alt)+len(home) != 0 {
		t.Errorf("空输入不应有条目")
	}
	if !strings.Contains(yaml, "proxies: []") {
		t.Errorf("空 proxies 应写 []")
	}
	// 空组兜底 DIRECT；出口组只有 WARP出口（无家宽）。
	if !strings.Contains(yaml, `proxies: ["DIRECT"]`) {
		t.Errorf("空组应兜底 DIRECT")
	}
	if !strings.Contains(yaml, `proxies: ["WARP出口"]`) {
		t.Errorf("无家宽时出口组只含 WARP出口")
	}
	// TUN fd 块。
	for _, want := range []string{
		"stack: gvisor", "file-descriptor: 3",
		"inet4-address: [172.19.0.1/30]",
		"inet6-address: [fdfe:dcba:9876::1/126]",
		"auto-route: false",
	} {
		if !strings.Contains(yaml, want) {
			t.Errorf("TUN fd 配置缺 %q", want)
		}
	}
}

// 回归：生产方曾传入已带列表标记与缩进的 Alt YAML，BuildConfig 再加一层
// "- " 会生成嵌套列表，内核预检报 cannot unmarshal !!seq into map。
func TestBuildConfigAltWithListMarker(t *testing.T) {
	in := testInput()
	in.Alt = []AltEntry{
		{Name: "本地代理-10808", YAML: "  - name: 本地代理-10808\n    type: socks5\n    server: 127.0.0.1\n    port: 10808\n    udp: true\n"},
	}
	yaml, _, alt, _, _ := BuildConfig(in)
	if len(alt) != 1 {
		t.Fatalf("alt 名不对: %v", alt)
	}
	if strings.Contains(yaml, "-   -") || strings.Contains(yaml, "- - name") {
		t.Errorf("alt 条目出现嵌套列表:\n%s", yaml)
	}
	if !strings.Contains(yaml, "  - name: 本地代理-10808\n    type: socks5\n    server: 127.0.0.1\n    port: 10808\n") {
		t.Errorf("alt 条目渲染不对:\n%s", yaml)
	}
}

// 局域网共享默认关：不写 bind-address / lan-allowed-ips；
// 打开时只放行私有网段，控制口与 DNS 仍只绑本机。
func TestBuildConfigLanShare(t *testing.T) {
	in := testInput()

	yaml, _, _, _, _ := BuildConfig(in) // LanShare 默认 false
	if !strings.Contains(yaml, "allow-lan: false") {
		t.Errorf("默认应 allow-lan: false")
	}
	if strings.Contains(yaml, "bind-address") || strings.Contains(yaml, "lan-allowed-ips") {
		t.Errorf("默认不应写 bind-address / lan-allowed-ips:\n%s", yaml)
	}

	in.LanShare = true
	yaml, _, _, _, _ = BuildConfig(in)
	for _, want := range []string{
		"allow-lan: true",
		`bind-address: "*"`,
		`lan-allowed-ips: ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]`,
		// 共享只开 mixed 端口，控制口与 DNS 不跟着开放。
		`external-controller: "127.0.0.1:19090"`,
		`listen: "127.0.0.1:1053"`,
	} {
		if !strings.Contains(yaml, want) {
			t.Errorf("LanShare 配置缺 %q", want)
		}
	}
	if strings.Contains(yaml, "allow-lan: false") {
		t.Errorf("LanShare 时不应再有 allow-lan: false")
	}
	// lan-allowed-ips 不得混入全放行或 CGNAT/链路本地等网段。
	for _, line := range strings.Split(yaml, "\n") {
		if strings.HasPrefix(line, "lan-allowed-ips:") {
			for _, bad := range []string{"0.0.0.0/0", "100.64.0.0/10", "169.254.0.0/16", "::/0"} {
				if strings.Contains(line, bad) {
					t.Errorf("lan-allowed-ips 不应含 %q: %s", bad, line)
				}
			}
		}
	}
}
