package lanshare

import (
	"net"
	"net/netip"
	"sort"
	"strings"
)

// LocalIPv4 返回本机最适合展示给局域网其他设备的私有 IPv4 地址
// （如 "192.168.1.5"），找不到返回 ""。
//
// 枚举所有 up、非回环网卡的 RFC1918 地址打分挑选：优先常见物理
// 网卡（Wi-Fi/以太网/en0/eth0/wlan0 等），避开虚拟网卡
// （VMware/VirtualBox/Docker/TUN/Tailscale/WSL 等），同等条件
// 优先 192.168 网段。调用方拼上共享端口展示给用户填写。
func LocalIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var cands []localCandidate
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			default:
				continue
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if !addr.Is4() || !IsPrivateIP(addr) || addr.IsLoopback() {
				continue
			}
			cands = append(cands, localCandidate{
				name:    ifc.Name,
				index:   ifc.Index,
				running: ifc.Flags&net.FlagRunning != 0,
				ip:      addr,
			})
		}
	}
	return pickLocalIPv4(cands)
}

type localCandidate struct {
	name    string
	index   int
	running bool
	ip      netip.Addr
}

// virtualHints 是虚拟/隧道网卡名里常见的片段（小写匹配）。
var virtualHints = []string{
	"vmware", "vmnet", "virtualbox", "vbox", "hyper-v", "vethernet",
	"docker", "veth", "bridge", "br-", "tun", "tap", "utun", "wg",
	"wireguard", "tailscale", "zerotier", "hamachi", "loopback",
	"pseudo", "wsl", "awdl", "llw", "gif", "stf", "vpn", "虚拟",
}

// physicalHints 是常见物理网卡名片段（小写匹配）。
var physicalHints = []string{
	"wi-fi", "wifi", "wlan", "ethernet", "eth", "en0", "en1",
	"以太网", "无线", "本地连接",
}

func candidateScore(c localCandidate) int {
	score := 0
	name := strings.ToLower(c.name)
	for _, h := range virtualHints {
		if strings.Contains(name, h) {
			score -= 100
			break
		}
	}
	for _, h := range physicalHints {
		if strings.Contains(name, h) {
			score += 50
			break
		}
	}
	if !c.running {
		score -= 40
	}
	// 家用 Wi-Fi 多为 192.168，其次 10，最后 172.16。
	b := c.ip.As4()
	switch {
	case b[0] == 192 && b[1] == 168:
		score += 30
	case b[0] == 10:
		score += 20
	case b[0] == 172:
		score += 10
	}
	return score
}

// pickLocalIPv4 从候选中挑最优者；同分取网卡序号小者，再取 IP 小者，
// 保证结果稳定。无候选返回 ""。
func pickLocalIPv4(cands []localCandidate) string {
	if len(cands) == 0 {
		return ""
	}
	sort.Slice(cands, func(i, j int) bool {
		si, sj := candidateScore(cands[i]), candidateScore(cands[j])
		if si != sj {
			return si > sj
		}
		if cands[i].index != cands[j].index {
			return cands[i].index < cands[j].index
		}
		return cands[i].ip.Compare(cands[j].ip) < 0
	})
	return cands[0].ip.String()
}
