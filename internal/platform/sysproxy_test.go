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
