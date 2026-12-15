package nodes

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"homelink/internal/model"
)

// 探活超时（包级变量便于测试注入更短值）。
var (
	probeDialTimeout  = 3 * time.Second
	probeTotalTimeout = 5 * time.Second
	udpDial           = func(addr string, timeout time.Duration) (net.Conn, error) {
		d := net.Dialer{Timeout: timeout}
		return d.Dial("udp", addr)
	}
)

// hardResetPacket 构造 14 字节 OpenVPN Hard Reset 客户端包：
// 操作码 7 左移 3 位 + 8 字节随机会话 ID + 零确认数组长度 +
// 4 字节大端零包序号。
func hardResetPacket() []byte {
	pkt := make([]byte, 14)
	pkt[0] = 7 << 3
	if _, err := rand.Read(pkt[1:9]); err != nil {
		binary.BigEndian.PutUint64(pkt[1:9], uint64(time.Now().UnixNano()))
	}
	return pkt
}

// isServerReset 判断响应是否为服务端 Hard Reset（操作码 V1=2 或 V2=8）。
func isServerReset(resp []byte) bool {
	if len(resp) == 0 {
		return false
	}
	op := resp[0] >> 3
	return op == 2 || op == 8
}

func nodeAddr(n model.Node) string {
	return net.JoinHostPort(n.IP, strconv.Itoa(n.Port))
}

// probeNode 对单个节点做握手探活，返回连通状态。
func probeNode(n model.Node) string {
	if !n.HasConfig {
		return "no-config"
	}
	if n.Proto == "tcp" {
		return probeTCP(n)
	}
	return probeUDP(n)
}

func probeTCP(n model.Node) string {
	d := net.Dialer{Timeout: probeDialTimeout}
	conn, err := d.Dial("tcp", nodeAddr(n))
	if err != nil {
		return "tcp-fail"
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(probeTotalTimeout))

	pkt := hardResetPacket()
	frame := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(pkt)))
	copy(frame[2:], pkt)
	if _, err := conn.Write(frame); err != nil {
		return "tcp-ok"
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return "tcp-ok"
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen <= 0 || respLen > 8192 {
		return "tcp-ok"
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return "tcp-ok"
	}
	if isServerReset(resp) {
		return "handshake-ok"
	}
	return "tcp-ok"
}

func probeUDP(n model.Node) string {
	conn, err := udpDial(nodeAddr(n), probeDialTimeout)
	if err != nil {
		return "no-response"
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(probeTotalTimeout))
	if _, err := conn.Write(hardResetPacket()); err != nil {
		return "no-response"
	}
	buf := make([]byte, 2048)
	m, err := conn.Read(buf)
	if err != nil {
		return "no-response"
	}
	if isServerReset(buf[:m]) {
		return "handshake-ok"
	}
	return "no-response"
}

// probeAll 并发探活（上限 8），只探带配置节点，机房类跳过；
// 结果直接写回传入切片。
func probeAll(nodes []model.Node) {
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i := range nodes {
		if !nodes[i].HasConfig || nodes[i].Class == "datacenter" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			nodes[idx].Reach = probeNode(nodes[idx])
		}(i)
	}
	wg.Wait()
}
