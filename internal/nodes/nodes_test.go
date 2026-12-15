package nodes

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homelink/internal/model"
)

func fakeConfig(proto string, port int) string {
	return fmt.Sprintf("client\ndev tun\nproto %s\nremote 203.0.113.9 %d\ncipher AES-128-CBC\n<ca>\n%s\n</ca>\n<cert>\nCERTDATA\n</cert>\n<key>\nKEYDATA\n</key>\n",
		proto, port, strings.Repeat("A", 80))
}

func csvRow(host, ip string, score int, country, cc, operator, cfg string) string {
	encoded := ""
	if cfg != "" {
		encoded = base64.StdEncoding.EncodeToString([]byte(cfg))
	}
	fields := []string{
		host, ip, fmt.Sprint(score), "25", "50000000", country, cc,
		"3", "172800000", "2weeks", "100", "1", operator, "\"msg, with comma\"", encoded,
	}
	return strings.Join(fields, ",")
}

func sampleCSV() string {
	lines := []string{
		"*vpn_servers",
		"#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64",
		csvRow("vpn123456789.opengw.net", "203.0.113.1", 100, "Japan", "jp", "OpA", fakeConfig("tcp-client", 443)),
		csvRow("public-vpn-001.opengw.net", "203.0.113.2", 999, "Japan", "JP", "OpB", fakeConfig("udp", 1194)),
		csvRow("vpnv1.example.net", "203.0.113.3", 50, "United States", "US", "OpC", fakeConfig("udp", 1195)),
		csvRow("somehost.example.net", "203.0.113.4", 80, "Korea", "KR", "OpD", ""),
		"*",
	}
	return strings.Join(lines, "\n")
}

func TestParseCSV(t *testing.T) {
	nodes := parseCSV(sampleCSV())
	if len(nodes) != 4 {
		t.Fatalf("节点数 = %d, want 4", len(nodes))
	}
	byHost := map[string]model.Node{}
	for _, n := range nodes {
		byHost[n.Host] = n
		if n.ID <= 0 {
			t.Errorf("%s ID 未编号", n.Host)
		}
	}
	jp := byHost["vpn123456789.opengw.net"]
	if jp.Class != "residential" || jp.Proto != "tcp" || jp.Port != 443 || !jp.HasConfig {
		t.Errorf("JP 节点解析错: %+v", jp)
	}
	if jp.CountryCC != "JP" || jp.SpeedMbps != 50 || jp.UptimeDay != 2 || jp.Operator != "OpA" {
		t.Errorf("JP 字段错: %+v", jp)
	}
	if jp.Reach != "untested" {
		t.Errorf("TCP 带配置初始状态 = %s", jp.Reach)
	}
	if dc := byHost["public-vpn-001.opengw.net"]; dc.Class != "datacenter" || dc.Reach != "udp-untested" {
		t.Errorf("机房节点错: %+v", dc)
	}
	if us := byHost["vpnv1.example.net"]; us.Class != "residential" || us.Proto != "udp" || us.Port != 1195 {
		t.Errorf("vpnv 节点错: %+v", us)
	}
	if kr := byHost["somehost.example.net"]; kr.Class != "unknown" || kr.HasConfig || kr.Reach != "no-config" {
		t.Errorf("未知类节点错: %+v", kr)
	}
	// 排序：疑似住宅在前（JP 先于 US），机房靠后，无配置最后。
	if nodes[0].Host != "vpn123456789.opengw.net" {
		t.Errorf("排序首位 = %s", nodes[0].Host)
	}
	if nodes[len(nodes)-1].Host != "somehost.example.net" {
		t.Errorf("排序末位 = %s", nodes[len(nodes)-1].Host)
	}
}

func TestClassifyHost(t *testing.T) {
	cases := map[string]string{
		"public-vpn-123":   "datacenter",
		"PUBLIC-VPN-x":     "datacenter",
		"vpn12345":         "residential",
		"vpn1234":          "unknown",
		"vpnv9":            "residential",
		"myvpn123456":      "unknown",
		"host.example.net": "unknown",
	}
	for host, want := range cases {
		if got := classifyHost(host); got != want {
			t.Errorf("classifyHost(%q) = %s, want %s", host, got, want)
		}
	}
}

func storeWith(nodes []model.Node) *Store {
	s := NewStore("")
	s.nodes = nodes
	return s
}

func TestFilterAndStats(t *testing.T) {
	s := storeWith([]model.Node{
		{ID: 1, Host: "a", IP: "1.1.1.1", CountryCC: "JP", Country: "Japan", Class: "residential", Proto: "tcp", HasConfig: true, Reach: "handshake-ok", Score: 10},
		{ID: 2, Host: "b", IP: "1.1.1.2", CountryCC: "JP", Country: "Japan", Class: "residential", Proto: "tcp", HasConfig: true, Reach: "untested", Score: 90},
		{ID: 3, Host: "c", IP: "1.1.1.3", CountryCC: "US", Country: "United States", Class: "residential", Proto: "tcp", HasConfig: true, Reach: "untested", Score: 80},
		{ID: 4, Host: "d", IP: "1.1.1.4", CountryCC: "DE", Country: "Germany", Class: "unknown", Proto: "udp", HasConfig: true, Reach: "udp-untested", Score: 70},
		{ID: 5, Host: "e", IP: "1.1.1.5", CountryCC: "JP", Country: "Japan", Class: "datacenter", Proto: "tcp", HasConfig: true, Reach: "handshake-ok", Score: 99},
	})

	all := s.Filter("", "", false, 10)
	if len(all) != 4 {
		t.Fatalf("Filter 应排除机房，got %d", len(all))
	}
	if all[0].ID != 1 {
		t.Errorf("已握手应排最前，got ID %d", all[0].ID)
	}
	// 每国保底：limit=3 时 JP/US/DE 各至少 1 个。
	limited := s.Filter("", "", false, 3)
	ccs := map[string]bool{}
	for _, n := range limited {
		ccs[n.CountryCC] = true
	}
	if len(limited) != 3 || !ccs["JP"] || !ccs["US"] || !ccs["DE"] {
		t.Errorf("每国保底失败: %+v", limited)
	}
	if got := s.Filter("jp", "tcp", true, 10); len(got) != 2 {
		t.Errorf("JP+tcp+住宅 = %d, want 2", len(got))
	}

	stats := s.CountryStats()
	if len(stats) != 3 || stats[0].CC != "JP" || stats[0].Total != 2 || stats[0].Residential != 2 {
		t.Errorf("CountryStats 错: %+v", stats)
	}

	total, hasCfg, tcpOK, hs := s.Counts()
	if total != 5 || hasCfg != 5 || tcpOK != 2 || hs != 2 {
		t.Errorf("Counts = %d %d %d %d", total, hasCfg, tcpOK, hs)
	}
	if s.Find(3) == nil || s.Find(99) != nil {
		t.Error("Find 错")
	}
}

func TestHomeCandidatesAndCountries(t *testing.T) {
	s := storeWith([]model.Node{
		{ID: 1, IP: "2.2.2.1", CountryCC: "JP", Class: "residential", Proto: "tcp", HasConfig: true, Reach: "untested", Score: 10},
		{ID: 2, IP: "2.2.2.2", CountryCC: "JP", Class: "residential", Proto: "tcp", HasConfig: true, Reach: "untested", Score: 90},
		{ID: 3, IP: "2.2.2.3", CountryCC: "JP", Class: "residential", Proto: "udp", HasConfig: true, Reach: "udp-untested", Score: 99},
		{ID: 4, IP: "2.2.2.4", CountryCC: "FR", Class: "residential", Proto: "tcp", HasConfig: true, Reach: "untested", Score: 50},
		{ID: 5, IP: "2.2.2.5", CountryCC: "US", Class: "residential", Proto: "tcp", HasConfig: true, Reach: "untested", Score: 50},
	})
	cands := s.HomeCandidates("JP", 16, "2.2.2.1")
	if len(cands) != 2 || cands[0].IP != "2.2.2.1" {
		t.Errorf("点选优先失败: %+v", cands)
	}
	countries := s.HomeCountries()
	if len(countries) != 3 || countries[0].CC != "JP" || countries[1].CC != "US" || countries[2].CC != "FR" {
		t.Errorf("HomeCountries 顺序错: %+v", countries)
	}
	if countries[0].Label != "日本 JP" || countries[0].Count != 2 {
		t.Errorf("HomeCountries 标签错: %+v", countries[0])
	}
}

func TestFixedConfig(t *testing.T) {
	cfg := "client\nresolvr-retry infinite\ncipher AES-128-CBC\nremote x 443\n"
	fixed := FixedConfig(cfg)
	if !strings.Contains(fixed, "resolv-retry infinite") {
		t.Errorf("resolv 拼写未修复:\n%s", fixed)
	}
	if !strings.Contains(fixed, "data-ciphers AES-256-GCM:AES-128-GCM:AES-128-CBC") {
		t.Errorf("data-ciphers 未插入:\n%s", fixed)
	}
	// 已有 data-ciphers 整行替换且不重复。
	cfg2 := "cipher AES-128-CBC\ndata-ciphers AES-128-CBC\n"
	fixed2 := FixedConfig(cfg2)
	if strings.Count(fixed2, "data-ciphers") != 1 ||
		!strings.Contains(fixed2, "AES-256-GCM:AES-128-GCM:AES-128-CBC") {
		t.Errorf("data-ciphers 替换错:\n%s", fixed2)
	}
}

// fakeTCPServer 起一个本地 TCP 服务，收到探针帧后按 opcode 回帧。
func fakeTCPServer(t *testing.T, opcode byte) (port int, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
					return
				}
				payload := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
				if _, err := io.ReadFull(conn, payload); err != nil {
					return
				}
				resp := make([]byte, 14)
				resp[0] = opcode << 3
				frame := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)))
				copy(frame[2:], resp)
				_, _ = conn.Write(frame)
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { ln.Close() }
}

func TestProbeTCP(t *testing.T) {
	oldDial, oldTotal := probeDialTimeout, probeTotalTimeout
	probeDialTimeout, probeTotalTimeout = time.Second, 2*time.Second
	defer func() { probeDialTimeout, probeTotalTimeout = oldDial, oldTotal }()

	port, closeFn := fakeTCPServer(t, 2) // 服务端 Hard Reset V1
	defer closeFn()
	node := model.Node{IP: "127.0.0.1", Port: port, Proto: "tcp", HasConfig: true}
	if got := probeNode(node); got != "handshake-ok" {
		t.Errorf("TCP 握手判定 = %s", got)
	}

	port2, closeFn2 := fakeTCPServer(t, 5) // 非重置响应
	defer closeFn2()
	node.Port = port2
	if got := probeNode(node); got != "tcp-ok" {
		t.Errorf("TCP 非重置判定 = %s", got)
	}

	// 关掉的端口 → tcp-fail
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	deadPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	node.Port = deadPort
	if got := probeNode(node); got != "tcp-fail" {
		t.Errorf("TCP 拒连判定 = %s", got)
	}

	if got := probeNode(model.Node{Proto: "tcp"}); got != "no-config" {
		t.Errorf("无配置判定 = %s", got)
	}
}

// fakeUDPConn 是注入 udpDial 的假连接：收到 Hard Reset 探针后
// 按设定 opcode 回一包，opcode<0 表示静默。
type fakeUDPConn struct {
	replyOpcode int
	pending     []byte
}

func (c *fakeUDPConn) Read(b []byte) (int, error) {
	if len(c.pending) == 0 {
		return 0, fmt.Errorf("i/o timeout")
	}
	n := copy(b, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}
func (c *fakeUDPConn) Write(b []byte) (int, error) {
	if len(b) > 0 && b[0]>>3 == 7 && c.replyOpcode >= 0 {
		resp := make([]byte, 14)
		resp[0] = byte(c.replyOpcode) << 3
		c.pending = resp
	}
	return len(b), nil
}
func (c *fakeUDPConn) Close() error                     { return nil }
func (c *fakeUDPConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *fakeUDPConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (c *fakeUDPConn) SetDeadline(time.Time) error      { return nil }
func (c *fakeUDPConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakeUDPConn) SetWriteDeadline(time.Time) error { return nil }

func TestProbeUDP(t *testing.T) {
	oldDial := udpDial
	defer func() { udpDial = oldDial }()
	node := model.Node{IP: "203.0.113.9", Port: 1194, Proto: "udp", HasConfig: true}

	udpDial = func(string, time.Duration) (net.Conn, error) {
		return &fakeUDPConn{replyOpcode: 8}, nil // 服务端 Hard Reset V2
	}
	if got := probeNode(node); got != "handshake-ok" {
		t.Errorf("UDP 握手判定 = %s", got)
	}
	udpDial = func(string, time.Duration) (net.Conn, error) {
		return &fakeUDPConn{replyOpcode: 5}, nil // 非重置响应
	}
	if got := probeNode(node); got != "no-response" {
		t.Errorf("UDP 非重置判定 = %s", got)
	}
	udpDial = func(string, time.Duration) (net.Conn, error) {
		return &fakeUDPConn{replyOpcode: -1}, nil // 静默（tls-auth 丢弃等）
	}
	if got := probeNode(node); got != "no-response" {
		t.Errorf("UDP 静默判定 = %s", got)
	}
	udpDial = func(string, time.Duration) (net.Conn, error) {
		return nil, fmt.Errorf("dial fail")
	}
	if got := probeNode(node); got != "no-response" {
		t.Errorf("UDP 拨号失败判定 = %s", got)
	}
}

func TestCacheAndClear(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	s.writeCache(sampleCSV(), "vpngate-https", time.Now())
	if !s.LoadCache() {
		t.Fatal("LoadCache 应成功")
	}
	nodes, source, _, fromCache, _ := s.Snapshot()
	if len(nodes) != 4 || source != "cache:vpngate-https" || !fromCache {
		t.Errorf("缓存快照错: %d %s %v", len(nodes), source, fromCache)
	}
	if s.LoadCache() {
		t.Error("已有数据时 LoadCache 不应覆盖")
	}
	s.Clear()
	if nodes, _, _, _, _ := s.Snapshot(); len(nodes) != 0 {
		t.Error("Clear 后应为空")
	}
	if _, err := os.Stat(filepath.Join(dir, cacheCSVName)); !os.IsNotExist(err) {
		t.Error("Clear 应删缓存 CSV")
	}
	if _, err := os.Stat(filepath.Join(dir, cacheMetaName)); !os.IsNotExist(err) {
		t.Error("Clear 应删缓存元数据")
	}
}

func TestRefreshOffline(t *testing.T) {
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "offline.csv")
	// 节点 IP 指向本机闭口，探活快速失败不挂测试。
	row := csvRow("vpn123456789.opengw.net", "127.0.0.1", 100, "Japan", "JP", "Op",
		fakeConfig("tcp-client", 9))
	content := "*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n" + row + "\n*\n"
	if err := os.WriteFile(csvPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HL_OFFLINE_CSV", csvPath)
	s := NewStore(filepath.Join(dir, "cache"))
	if err := s.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh 离线失败: %v", err)
	}
	nodes, source, _, fromCache, errStr := s.Snapshot()
	if len(nodes) != 1 || !strings.HasPrefix(source, "offline:") || fromCache || errStr != "" {
		t.Errorf("离线刷新快照错: %d %s %v %q", len(nodes), source, fromCache, errStr)
	}
	// 等后台探活回写完成，避免 goroutine 跨测试存活。
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ns, _, _, _, _ := s.Snapshot(); len(ns) == 1 && ns[0].Reach == "tcp-fail" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("后台探活未回写 tcp-fail")
}

func TestParseFreeSub(t *testing.T) {
	vmessJSON, _ := json.Marshal(map[string]any{
		"ps": "东京家宽", "add": "198.51.100.7", "port": "443",
	})
	vmessLink := "vmess://" + base64.StdEncoding.EncodeToString(vmessJSON)
	body := strings.Join([]string{
		"vless://uuid@198.51.100.1:443?security=tls#大阪节点",
		"trojan://pass@198.51.100.2:8443#%E4%B8%9C%E4%BA%AC",
		vmessLink,
		"not-a-link",
		"ss://abc@198.51.100.3:8388",
	}, "\n")
	nodes := parseFreeSub(body, true, "freesub-v2")
	if len(nodes) != 4 {
		t.Fatalf("freesub 解析数 = %d", len(nodes))
	}
	if nodes[0].Name != "大阪节点" || nodes[0].Server != "198.51.100.1:443" || !nodes[0].Suspect {
		t.Errorf("vless 解析错: %+v", nodes[0])
	}
	if nodes[1].Name != "东京" {
		t.Errorf("fragment 解码错: %+v", nodes[1])
	}
	if nodes[2].Name != "东京家宽" || nodes[2].Server != "198.51.100.7:443" {
		t.Errorf("vmess 解析错: %+v", nodes[2])
	}
	if nodes[3].Name != "ss节点" {
		t.Errorf("无名兜底错: %+v", nodes[3])
	}

	// 整体 base64 订阅体。
	encoded := base64.StdEncoding.EncodeToString([]byte(body))
	if got := parseFreeSub(encoded, false, "cncabc/freesub"); len(got) != 4 {
		t.Errorf("base64 订阅体解析数 = %d", len(got))
	}
	// 无填充变体。
	raw := base64.RawStdEncoding.EncodeToString([]byte(body))
	if got := parseFreeSub(raw, false, "x"); len(got) != 4 {
		t.Errorf("无填充 base64 解析数 = %d", len(got))
	}
}

func TestAndroidDNS(t *testing.T) {
	if got := parseDNSServers("223.5.5.5, bad, 8.8.8.8%wlan0, ,1.1.1.1"); len(got) != 3 {
		t.Errorf("DNS 列表解析错: %v", got)
	}
	t.Setenv("HL_DATA_DIR", t.TempDir())
	t.Setenv("HL_DNS", "223.5.5.5,119.29.29.29")
	if !AndroidMode() {
		t.Fatal("HL_DATA_DIR 非空应为安卓模式")
	}
	oldResolver := net.DefaultResolver
	defer func() { net.DefaultResolver = oldResolver }()
	InstallAndroidDNS()
	line := DNSStatusLine()
	if !strings.Contains(line, "壳传入") || !strings.Contains(line, "223.5.5.5") {
		t.Errorf("DNS 状态行错: %q", line)
	}
}
