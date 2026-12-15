// Package ovpnclient 是 HomeLink 自研的 OpenVPN 客户端实现。
//
// 支持旧式数据通道（AES-CBC + HMAC、key-method 2 PRF 密钥派生、
// comp-lzo 压缩标记），控制通道为可靠层之上的 TLS，传输可经
// Config.DialContext 注入（例如经 WARP 隧道拨号）。
package ovpnclient

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Config 描述一个 OpenVPN 客户端会话的全部参数。
type Config struct {
	RemoteHost string
	RemotePort int
	Proto      string // "tcp" 或 "udp"
	Username   string
	Password   string
	CA         []byte // PEM
	Cert       []byte // PEM
	Key        []byte // PEM
	Cipher     string // 如 "AES-128-CBC"；空表示默认 AES-128-CBC
	Auth       string // 如 "SHA1"；空表示默认 SHA1
	MTU        int    // 隧道 MTU；0 表示 1500

	// CompLZO 表示配置声明了 comp-lzo / compress，数据通道带压缩标记字节。
	CompLZO bool
	// Dev 是配置里的 dev 类型（tun/tap），仅记录。
	Dev string

	// DialContext 注入传输层拨号；nil 时直连。network 为 "tcp"/"udp"。
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// Logger 接收诊断日志行；可为 nil。
	Logger func(string)

	hasTLSAuth bool // 配置含 tls-auth/tls-crypt，本实现不支持
}

func (c *Config) logf(format string, args ...any) {
	if c != nil && c.Logger != nil {
		c.Logger(fmt.Sprintf(format, args...))
	}
}

func (c *Config) cipherName() string {
	if c.Cipher == "" {
		return "AES-128-CBC"
	}
	return strings.ToUpper(strings.TrimSpace(c.Cipher))
}

func (c *Config) authName() string {
	if c.Auth == "" {
		return "SHA1"
	}
	return strings.ToUpper(strings.TrimSpace(c.Auth))
}

func (c *Config) mtu() int {
	if c.MTU <= 0 {
		return 1500
	}
	return c.MTU
}

func (c *Config) proto() string {
	p := strings.ToLower(strings.TrimSpace(c.Proto))
	if strings.HasPrefix(p, "tcp") {
		return "tcp"
	}
	return "udp"
}

// ParseConfig 解析 .ovpn 配置文本：remote/proto/cipher/auth/comp-lzo/dev
// 等指令与 <ca>/<cert>/<key> 内嵌块。未知指令忽略。
func ParseConfig(text string) (*Config, error) {
	cfg := &Config{Proto: "udp"}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var block string
	var blockBuf []string
	flush := func() {
		content := strings.Join(blockBuf, "\n") + "\n"
		switch block {
		case "ca":
			cfg.CA = []byte(content)
		case "cert":
			cfg.Cert = []byte(content)
		case "key":
			cfg.Key = []byte(content)
		case "tls-auth", "tls-crypt", "tls-crypt-v2":
			cfg.hasTLSAuth = true
		}
		block, blockBuf = "", nil
	}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if block != "" {
			if line == "</"+block+">" {
				flush()
			} else {
				blockBuf = append(blockBuf, raw)
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "<") && strings.HasSuffix(line, ">") && !strings.HasPrefix(line, "</") {
			block = strings.Trim(line, "<>")
			blockBuf = nil
			continue
		}
		fields := splitDirective(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "remote":
			if len(fields) >= 2 && cfg.RemoteHost == "" {
				cfg.RemoteHost = fields[1]
				if len(fields) >= 3 {
					if p, err := strconv.Atoi(fields[2]); err == nil {
						cfg.RemotePort = p
					}
				}
				if len(fields) >= 4 {
					cfg.Proto = normalizeProto(fields[3])
				}
			}
		case "proto":
			if len(fields) >= 2 {
				cfg.Proto = normalizeProto(fields[1])
			}
		case "port":
			if len(fields) >= 2 && cfg.RemotePort == 0 {
				if p, err := strconv.Atoi(fields[1]); err == nil {
					cfg.RemotePort = p
				}
			}
		case "cipher", "data-ciphers-fallback":
			if len(fields) >= 2 && cfg.Cipher == "" {
				cfg.Cipher = strings.ToUpper(fields[1])
			}
		case "auth":
			if len(fields) >= 2 {
				cfg.Auth = strings.ToUpper(fields[1])
			}
		case "comp-lzo":
			// comp-lzo / comp-lzo yes / adaptive 均启用压缩标记；
			// comp-lzo no 表示只接受标记不主动压缩，同样需要标记处理。
			cfg.CompLZO = true
		case "compress":
			cfg.CompLZO = true
		case "dev":
			if len(fields) >= 2 {
				cfg.Dev = fields[1]
			}
		case "tun-mtu", "mtu":
			if len(fields) >= 2 {
				if n, err := strconv.Atoi(fields[1]); err == nil && n > 0 {
					cfg.MTU = n
				}
			}
		case "tls-auth", "tls-crypt", "tls-crypt-v2":
			cfg.hasTLSAuth = true
		}
	}
	if block != "" {
		return nil, fmt.Errorf("ovpn 配置内嵌块 <%s> 未闭合", block)
	}
	if cfg.RemoteHost == "" {
		return nil, fmt.Errorf("ovpn 配置缺少 remote")
	}
	if cfg.RemotePort == 0 {
		cfg.RemotePort = 1194
	}
	return cfg, nil
}

func normalizeProto(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if strings.HasPrefix(p, "tcp") {
		return "tcp"
	}
	return "udp"
}

// splitDirective 按空白切分一行指令，支持双引号包裹的参数。
func splitDirective(line string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range line {
		switch {
		case r == '"':
			inQuote = !inQuote
		case (r == ' ' || r == '\t') && !inQuote:
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}
