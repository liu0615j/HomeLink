//go:build windows

package platform

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// KillOrphanKernel 找出占着给定端口的自家旧 Mihomo 孤儿进程并强制结束，
// 返回是否杀掉过至少一个。误杀防护：镜像名须含 mihomo 且不含 verge/clash，
// 用户自己的其他客户端内核绝不碰。
func KillOrphanKernel(ports []int) bool {
	want := map[int]bool{}
	for _, p := range ports {
		if p > 0 {
			want[p] = true
		}
	}
	if len(want) == 0 {
		return false
	}
	pids := listeningPIDs(want)
	killed := false
	for pid := range pids {
		name := strings.ToLower(imageName(pid))
		if !strings.Contains(name, "mihomo") ||
			strings.Contains(name, "verge") ||
			strings.Contains(name, "clash") {
			continue
		}
		cmd := exec.Command("taskkill", "/F", "/PID", strconv.Itoa(pid))
		HideCmd(cmd)
		if err := cmd.Run(); err == nil {
			killed = true
		}
	}
	return killed
}

// listeningPIDs 解析 netstat -ano（含 UDP 行，覆盖 DNS 端口占用），
// 返回监听目标端口的 PID 集合。
func listeningPIDs(want map[int]bool) map[int]bool {
	cmd := exec.Command("netstat", "-ano")
	HideCmd(cmd)
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	pids := map[int]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		proto := strings.ToUpper(fields[0])
		var pidField int
		switch proto {
		case "TCP":
			if len(fields) < 5 || !strings.EqualFold(fields[3], "LISTENING") {
				continue
			}
			pidField = 4
		case "UDP":
			pidField = 3
		default:
			continue
		}
		local := fields[1]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(local[i+1:])
		if err != nil || !want[port] {
			continue
		}
		pid, err := strconv.Atoi(fields[pidField])
		if err == nil && pid > 0 {
			pids[pid] = true
		}
	}
	return pids
}

// imageName 用 tasklist 按 PID 查镜像名，失败返回空串。
func imageName(pid int) string {
	cmd := exec.Command("tasklist", "/FI", fmt.Sprintf("PID eq %d", pid), "/FO", "CSV", "/NH")
	HideCmd(cmd)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(string(out))
	// CSV 首字段带引号："mihomo-....exe","1234",...
	if !strings.HasPrefix(line, `"`) {
		return ""
	}
	rest := line[1:]
	if i := strings.Index(rest, `"`); i >= 0 {
		return rest[:i]
	}
	return ""
}
