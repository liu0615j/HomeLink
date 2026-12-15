package kernel

import (
	"net"
	"testing"
	"time"
)

func TestResolvePortsFree(t *testing.T) {
	// 先找三个空闲端口再释放，ResolvePorts 应原样返回且无说明。
	free := func() int {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		return ln.Addr().(*net.TCPAddr).Port
	}
	m, c, d := free(), free(), free()
	gm, gc, gd, note := ResolvePorts(m, c, d)
	if gm != m || gc != c || gd != d || note != "" {
		t.Errorf("空闲端口应原样返回: %d/%d/%d note=%q", gm, gc, gd, note)
	}
}

func TestResolvePortsOccupied(t *testing.T) {
	// 占住混合（TCP）与 DNS（UDP）端口，控制端口空闲。
	mixedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mixedLn.Close()
	mixed := mixedLn.Addr().(*net.TCPAddr).Port

	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsConn.Close()
	dns := dnsConn.LocalAddr().(*net.UDPAddr).Port

	ctrlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctrl := ctrlLn.Addr().(*net.TCPAddr).Port
	ctrlLn.Close() // 控制端口保持空闲

	gm, gc, gd, note := ResolvePorts(mixed, ctrl, dns)
	if gm == mixed {
		t.Errorf("混合端口被占应换口")
	}
	if gd == dns {
		t.Errorf("DNS UDP 端口被占应换口")
	}
	if gc != ctrl {
		t.Errorf("控制端口空闲不应换: %d != %d", gc, ctrl)
	}
	if note == "" {
		t.Errorf("换口应有说明")
	}
	// 换到的端口确实可用，且三者互不相同。
	if !tcpFree(gm) || !udpFree(gd) {
		t.Errorf("换到的端口仍不可用: mixed=%d dns=%d", gm, gd)
	}
	if gm == gc || gm == gd || gc == gd {
		t.Errorf("三端口不应重复: %d/%d/%d", gm, gc, gd)
	}
}

func TestWaitPortsFree(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	// 端口还占着：短超时应返回 false。
	if WaitPortsFree(port, port+1, port+2, 150*time.Millisecond) {
		t.Errorf("端口被占时 WaitPortsFree 应为 false")
	}
	ln.Close()
	if !WaitPortsFree(port, port+1, port+2, 2*time.Second) {
		t.Errorf("端口释放后 WaitPortsFree 应为 true")
	}
}
