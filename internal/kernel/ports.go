package kernel

import (
	"fmt"
	"net"
	"strings"
	"time"

	"homelink/internal/platform"
)

// tcpFree 报告 127.0.0.1:port 的 TCP 是否可绑。
func tcpFree(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

// udpFree 报告 127.0.0.1:port 的 UDP 是否可绑（DNS 端口按 UDP 探测）。
func udpFree(port int) bool {
	conn, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// WaitPortsFree 等三端口全部可绑（自家内核刚停、端口释放有延迟时用），
// 最多等 timeout；全部空闲返回 true。
func WaitPortsFree(mixed, ctrl, dns int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if tcpFree(mixed) && tcpFree(ctrl) && udpFree(dns) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ResolvePorts 做端口自愈：任一端口被占先清自家孤儿内核并等释放，
// 仍被占则向后找空闲端口（200 个以内）。返回最终三端口与说明（无事为空串）。
func ResolvePorts(mixed, ctrl, dns int) (int, int, int, string) {
	occupied := func() (m, c, d bool) {
		return !tcpFree(mixed), !tcpFree(ctrl), !udpFree(dns)
	}
	mOcc, cOcc, dOcc := occupied()
	if !mOcc && !cOcc && !dOcc {
		return mixed, ctrl, dns, ""
	}

	var notes []string
	if platform.KillOrphanKernel([]int{mixed, ctrl, dns}) {
		notes = append(notes, "已清理占口的旧内核进程")
		// 等端口释放，至多约 3 秒。
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			mOcc, cOcc, dOcc = occupied()
			if !mOcc && !cOcc && !dOcc {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}

	used := map[int]bool{mixed: true, ctrl: true, dns: true}
	replace := func(label string, port int, free func(int) bool) int {
		for i := 1; i <= 200; i++ {
			cand := port + i
			if cand > 65535 {
				break
			}
			if used[cand] {
				continue
			}
			if free(cand) {
				delete(used, port)
				used[cand] = true
				notes = append(notes, fmt.Sprintf("%s端口 %d 被占用，已改用 %d", label, port, cand))
				return cand
			}
		}
		notes = append(notes, fmt.Sprintf("%s端口 %d 被占用且附近无空闲端口", label, port))
		return port
	}
	if mOcc {
		mixed = replace("混合", mixed, tcpFree)
	}
	if cOcc {
		ctrl = replace("控制", ctrl, tcpFree)
	}
	if dOcc {
		dns = replace("DNS", dns, udpFree)
	}
	return mixed, ctrl, dns, strings.Join(notes, "；")
}
