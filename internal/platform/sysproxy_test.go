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
