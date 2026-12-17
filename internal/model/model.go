// Package model 定义 HomeLink 各包共享的数据模型与常量。
package model

import "time"

const (
	AppName      = "HomeLink"
	AppNameCN    = "家链"
	Version      = "v15"
	VersionLabel = "v15"
	WindowTitle  = "家链 HomeLink " + Version
	MutexName    = `Local\HomeLink-Panel`
	TunDevice    = "HomeLink"

	DefaultPanelAddr = "127.0.0.1:8767"
	DefaultMixedPort = 17890
	DefaultCtrlPort  = 19090
	DefaultDNSPort   = 1053

	MasqueSNI        = "consumer-masque.cloudflareclient.com"
	MasqueConnectURI = "https://cloudflareaccess.com"
	TunnelMTU        = 1280
	MSSClamp         = 1160

	KernelVersion = "v1.19.34"
)

// Node 是一个 VPN Gate 家宽节点。
type Node struct {
	ID        int     `json:"id"`
	Host      string  `json:"host"`
	IP        string  `json:"ip"`
	Score     int     `json:"score"`
	Ping      int     `json:"ping"`
	SpeedMbps float64 `json:"speedMbps"`
	Country   string  `json:"country"`
	CountryCC string  `json:"countryCode"`
	Sessions  int     `json:"sessions"`
	UptimeDay float64 `json:"uptimeDays"`
	Operator  string  `json:"operator"`
	Class     string  `json:"class"` // residential / unknown / datacenter
	Proto     string  `json:"proto"` // tcp / udp
	Port      int     `json:"port"`
	HasConfig bool    `json:"hasConfig"`
	Reach     string  `json:"reach"` // handshake-ok/tcp-ok/no-response/tcp-fail/udp-untested/untested/no-config

	Config string `json:"-"` // OpenVPN 配置原文，不外泄到 JSON
}

// WarpAccount 是一个 WARP MASQUE 账户。
type WarpAccount struct {
	PrivateKey string `json:"privateKey"` // base64 SEC1 EC 私钥
	PublicKey  string `json:"publicKey"`  // base64 SPKI DER 对端公钥
	V4         string `json:"v4"`
	V6         string `json:"v6"`
}

// AccountEntry 是多账户列表中的一项。
type AccountEntry struct {
	ID        string      `json:"id"`
	Name      string      `json:"name"`
	CreatedAt time.Time   `json:"createdAt"`
	Account   WarpAccount `json:"account"`
}

// Endpoint 是一个 MASQUE 端点。
type Endpoint struct {
	Host  string `json:"host"`
	Port  int    `json:"port"`
	Label string `json:"label"` // 来源标签：手动/优选/投稿中继/IPv6/ZT/自定义/快照等
}

// Addr 返回 host:port（IPv6 带方括号）。
func (e Endpoint) Addr() string {
	if isIPv6(e.Host) {
		return "[" + e.Host + "]:" + itoa(e.Port)
	}
	return e.Host + ":" + itoa(e.Port)
}

func isIPv6(h string) bool {
	for _, c := range h {
		if c == ':' {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// EndpointName 生成端点在全系统中的唯一名字：<标签>·<H3|H2> <addr>。
func EndpointName(e Endpoint, proto string) string {
	name := e.Label + "·" + proto + " " + e.Addr()
	if e.Label == "投稿中继" {
		name += "（第三方）"
	}
	return name
}

// EndpointResult 是一条端点测速结果行。
type EndpointResult struct {
	Name        string `json:"name"`
	DelayMs     int    `json:"delay"`
	OK          bool   `json:"ok"`
	Note        string `json:"note"`
	Recommended bool   `json:"recommended"`
	Current     bool   `json:"current"`
}
