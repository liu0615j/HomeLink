package platform

import (
	"fmt"
	"net"
	"testing"
)

func TestProxyEntriesAndPointsAt(t *testing.T) {
	if got := proxyEntries("127.0.0.1:10808"); len(got) != 1 || got[0] != "127.0.0.1:10808" {
		t.Errorf("单条目解析错误: %v", got)
	}
	s := "http=127.0.0.1:10808;https=127.0.0.1:10808;socks=127.0.0.1:10809"
	if got := proxyEntries(s); len(got) != 3 {
		t.Errorf("按协议解析错误: %v", got)
	}
	if !proxyPointsAt(s, "127.0.0.1:10809") || proxyPointsAt(s, "127.0.0.1:17890") {
		t.Errorf("proxyPointsAt 判断错误")
	}
	if !isLoopbackAddr("localhost:10808") || !isLoopbackAddr("[::1]:10808") || isLoopbackAddr("192.168.1.1:10808") {
		t.Errorf("isLoopbackAddr 判断错误")
	}
}

func TestProxyAllLoopbackDead(t *testing.T) {
	// 找一个刚释放、没人监听的本机端口
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	_ = ln.Close()
	if !proxyAllLoopbackDead(dead) {
		t.Errorf("已失效本机代理应判 dead: %s", dead)
	}
	if !proxyAllLoopbackDead(fmt.Sprintf("http=%s;https=%s", dead, dead)) {
		t.Errorf("按协议写的已失效本机代理应判 dead")
	}

	// 有端口在监听：不能动
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	if proxyAllLoopbackDead(ln2.Addr().String()) {
		t.Errorf("在监听的本机代理不应判 dead")
	}
	// 非本机代理：不能动
	if proxyAllLoopbackDead("10.0.0.2:3128") {
		t.Errorf("非本机代理不应判 dead")
	}
	if proxyAllLoopbackDead("") {
		t.Errorf("空代理不应判 dead")
	}
}

func TestShouldClearStaleOwnProxy(t *testing.T) {
	dead := func(string) bool { return false }
	alive := func(string) bool { return true }
	own := "127.0.0.1:17890"
	if !shouldClearStaleOwnProxy(own, own, dead) {
		t.Error("指向自己且端口没监听应清")
	}
	if shouldClearStaleOwnProxy(own, own, alive) {
		t.Error("自己端口上还有活监听（自家内核）不许清")
	}
	if shouldClearStaleOwnProxy("127.0.0.1:10808", own, dead) {
		t.Error("指向别人的代理不许清")
	}
	if shouldClearStaleOwnProxy("http="+own+";https=127.0.0.1:10808", own, dead) {
		t.Error("混有其他条目不许整段清")
	}
	if !shouldClearStaleOwnProxy("http="+own+";https="+own, own, dead) {
		t.Error("全部条目指向自己且没监听应清")
	}
	if shouldClearStaleOwnProxy("", own, dead) {
		t.Error("空代理不许清")
	}
}

func TestSystemProxyEffectiveAndPAC(t *testing.T) {
	own := "127.0.0.1:17890"
	if !systemProxyEffective(true, own, "", own) {
		t.Error("开关开+指向自己+无 PAC 应生效")
	}
	if systemProxyEffective(true, own, "http://127.0.0.1:10808/pac", own) {
		t.Error("有 PAC 抢优先级时不应算生效（变绿打不开网站的成因）")
	}
	if systemProxyEffective(false, own, "", own) {
		t.Error("开关关不应算生效")
	}
	if systemProxyEffective(true, "127.0.0.1:10808", "", own) {
		t.Error("指向别人不应算生效")
	}
	// PAC 指向已失效本机端口应判 dead；非本机 PAC 不动。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	_ = ln.Close()
	if !pacLoopbackDead("http://" + deadAddr + "/proxy.pac") {
		t.Error("失效本机 PAC 应判 dead")
	}
	if pacLoopbackDead("http://10.0.0.2:8080/proxy.pac") {
		t.Error("非本机 PAC 不应判 dead")
	}
	if pacLoopbackDead("") {
		t.Error("空 PAC 不应判 dead")
	}
}

func TestLoopbackProxyPorts(t *testing.T) {
	got := loopbackProxyPorts("http=127.0.0.1:10808;https=127.0.0.1:10808;socks=127.0.0.1:10809", "127.0.0.1:17890")
	if len(got) != 2 || got[0] != 10808 || got[1] != 10809 {
		t.Errorf("应提取去重本机端口: %v", got)
	}
	// 自家端口与非本机条目排除。
	got = loopbackProxyPorts("127.0.0.1:17890", "127.0.0.1:17890")
	if len(got) != 0 {
		t.Errorf("自家端口应排除: %v", got)
	}
	got = loopbackProxyPorts("192.168.1.1:7890", "")
	if len(got) != 0 {
		t.Errorf("非本机代理不应纳入本地探测: %v", got)
	}
}

// TestPlanProxyRestoreDeadPACNotWrittenBack 回归 v7 真机 bug：
// 变绿后网站能开、关掉开关后打不开。接管前留有指向死本机端口的 PAC 时，
// 断开还原不许把死 PAC 写回去；有效 PAC 与仍在监听的本机代理要正常恢复。
func TestPlanProxyRestoreDeadPACNotWrittenBack(t *testing.T) {
	alive := func(addr string) bool { return addr == "127.0.0.1:10808" }
	pacDead := func(pac string) bool { return pac == "http://127.0.0.1:10809/proxy.pac" }

	// 原代理已关、死 PAC 残留：断开后直连且不写回 PAC。
	plan := planProxyRestore(false, "", "http://127.0.0.1:10809/proxy.pac", "", alive, pacDead)
	if plan.enable || plan.pac != "" {
		t.Errorf("死 PAC 不许写回，得到 %+v", plan)
	}
	// 原本机代理还在监听 + 死 PAC：恢复代理、丢弃死 PAC。
	plan = planProxyRestore(true, "127.0.0.1:10808", "http://127.0.0.1:10809/proxy.pac", "<local>", alive, pacDead)
	if !plan.enable || plan.server != "127.0.0.1:10808" || plan.pac != "" || plan.override != "<local>" {
		t.Errorf("有效本机代理应恢复、死 PAC 应丢弃，得到 %+v", plan)
	}
	// 原本机代理已失效 + 有效 PAC：关代理、恢复 PAC。
	plan = planProxyRestore(true, "127.0.0.1:10809", "http://127.0.0.1:10808/proxy.pac", "", alive, pacDead)
	if plan.enable || plan.pac != "http://127.0.0.1:10808/proxy.pac" {
		t.Errorf("死代理应关掉、有效 PAC 应恢复，得到 %+v", plan)
	}
	// 非本机代理与 PAC：原样恢复，不探测不动。
	plan = planProxyRestore(true, "10.0.0.2:3128", "http://10.0.0.2/proxy.pac", "", alive, pacDead)
	if !plan.enable || plan.server != "10.0.0.2:3128" || plan.pac != "http://10.0.0.2/proxy.pac" {
		t.Errorf("非本机代理/PAC 应原样恢复，得到 %+v", plan)
	}
	// 原来什么都没有：直连，ProxyServer 字符串也清掉（server 为空表示删值）。
	plan = planProxyRestore(false, "", "", "", alive, pacDead)
	if plan.enable || plan.server != "" || plan.pac != "" {
		t.Errorf("原来无代理应恢复直连且不留字符串，得到 %+v", plan)
	}
}

// TestPlanProxySweepDisconnectEqualsRecover 断开清扫与一键恢复共用同一决策：
// 指向自己/死本机端口/死 PAC 的残留清掉，有效用户代理不动。
func TestPlanProxySweepDisconnectEqualsRecover(t *testing.T) {
	own := "127.0.0.1:17890"
	alive := func(addr string) bool { return addr == "127.0.0.1:10808" }
	pacDead := func(pac string) bool { return pac == "http://127.0.0.1:10809/proxy.pac" }

	plan := planProxySweep(true, own, "", own, alive, pacDead)
	if !plan.disable || !plan.clearServer {
		t.Errorf("指向自己的残留应关掉并清字符串，得到 %+v", plan)
	}
	plan = planProxySweep(true, "127.0.0.1:10809", "http://127.0.0.1:10809/proxy.pac", own, alive, pacDead)
	if !plan.disable || !plan.deletePAC {
		t.Errorf("死本机代理+死 PAC 应一并清，得到 %+v", plan)
	}
	plan = planProxySweep(false, "", "http://127.0.0.1:10809/proxy.pac", own, alive, pacDead)
	if plan.disable || !plan.deletePAC {
		t.Errorf("代理关着但死 PAC 残留也要删 PAC，得到 %+v", plan)
	}
	plan = planProxySweep(true, "127.0.0.1:10808", "http://127.0.0.1:10808/proxy.pac", own, alive, pacDead)
	if plan.disable || plan.deletePAC || plan.clearServer {
		t.Errorf("仍在监听的用户代理/PAC 不许动，得到 %+v", plan)
	}
	plan = planProxySweep(true, "10.0.0.2:3128", "", own, alive, pacDead)
	if plan.disable {
		t.Errorf("非本机代理不许动，得到 %+v", plan)
	}
	if proxyStateClean(true, own, "", own, alive, pacDead) {
		t.Error("指向自己不应算干净")
	}
	if !proxyStateClean(false, "", "", own, alive, pacDead) {
		t.Error("直连无 PAC 应算干净")
	}
	if !proxyStateClean(true, "127.0.0.1:10808", "", own, alive, pacDead) {
		t.Error("有效用户代理应算干净")
	}
}

// TestPacLoopbackDeadHTTPProbe 本机 PAC 端口有人监听但取不到（404）也算失效，
// 能正常取到的不算；非本机 PAC 不探测。
func TestPacLoopbackDeadHTTPProbe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"))
			}(conn)
		}
	}()
	if !pacLoopbackDead("http://" + ln.Addr().String() + "/proxy.pac") {
		t.Error("本机 PAC 返回 404 应判失效")
	}

	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	go func() {
		for {
			conn, err := ln2.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				body := "function FindProxyForURL(u,h){return 'DIRECT';}"
				_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
			}(conn)
		}
	}()
	if pacLoopbackDead("http://" + ln2.Addr().String() + "/proxy.pac") {
		t.Error("能取到的本机 PAC 不应判失效")
	}
}

func TestParseSystemProxyURL(t *testing.T) {
	cases := []struct {
		name   string
		enable bool
		server string
		scheme string
		want   string
	}{
		{"单一格式", true, "127.0.0.1:10808", "https", "http://127.0.0.1:10808"},
		{"单一格式带scheme", true, "http://127.0.0.1:7890", "https", "http://127.0.0.1:7890"},
		{"分协议https优先", true, "http=127.0.0.1:10808;https=127.0.0.1:10809;socks=127.0.0.1:10810", "https", "http://127.0.0.1:10809"},
		{"分协议http优先", true, "http=127.0.0.1:10808;https=127.0.0.1:10809", "http", "http://127.0.0.1:10808"},
		{"https缺项退http", true, "http=127.0.0.1:10808;socks=127.0.0.1:10810", "https", "http://127.0.0.1:10808"},
		{"只有socks转socks5", true, "socks=127.0.0.1:10810", "https", "socks5://127.0.0.1:10810"},
		{"开关关着", false, "127.0.0.1:10808", "https", ""},
		{"空地址", true, "  ", "https", ""},
		{"只有ftp", true, "ftp=127.0.0.1:21", "https", ""},
		{"端口非法", true, "127.0.0.1:abc", "https", ""},
		{"端口越界", true, "127.0.0.1:99999", "https", ""},
		{"带路径拒绝", true, "http://127.0.0.1:10808/pac", "https", ""},
		{"空格容忍", true, " https = 127.0.0.1:10808 ; http=127.0.0.1:10809 ", "https", "http://127.0.0.1:10808"},
	}
	for _, c := range cases {
		got := parseSystemProxyURL(c.enable, c.server, c.scheme)
		gotStr := ""
		if got != nil {
			gotStr = got.String()
		}
		if gotStr != c.want {
			t.Errorf("%s: parseSystemProxyURL(%v,%q,%q)=%q, want %q", c.name, c.enable, c.server, c.scheme, gotStr, c.want)
		}
	}
}
