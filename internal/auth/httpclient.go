package auth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"homelink/internal/platform"
)

// 登录网络请求分阶段：失败原因要能看出卡在哪一步。
const (
	stageToken   = "谷歌换令牌"
	stageVerify  = "谷歌验签"
	stageBackend = "后台"
)

// unreachableError 是分阶段的网络不可达错误。errors.Is(err, ErrUnreachable)
// 为真；Error() 只含中文阶段与脱敏后的错误类型，不含 code/token/secret，
// 也不含完整 URL 或底层错误原文。
type unreachableError struct {
	stage string
	kind  string
}

func (e *unreachableError) Error() string {
	msg := "网络不可达，无法联系" + e.stage + "，请联网后重试"
	if label := netErrorLabel(e.kind); label != "" {
		msg += "（" + label + "）"
	}
	return msg
}

func (e *unreachableError) Is(target error) bool { return target == ErrUnreachable }

// unreachable 把底层网络错误包装成分阶段不可达错误；err 为 nil 时
// kind 为空（如响应不可解析）。
func unreachable(stage string, err error) error {
	return &unreachableError{stage: stage, kind: classifyNetError(err)}
}

// unreachableKind 构造已知类型的不可达错误（如后台 5xx）。
func unreachableKind(stage, kind string) error {
	return &unreachableError{stage: stage, kind: kind}
}

// classifyNetError 把底层错误归类成脱敏类型，只用于日志/面板提示。
func classifyNetError(err error) string {
	if err == nil {
		return ""
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "refused"
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) {
		return "reset"
	}
	var certErr x509.CertificateInvalidError
	var hostErr x509.HostnameError
	var recErr tls.RecordHeaderError
	if errors.As(err, &certErr) || errors.As(err, &hostErr) || errors.As(err, &recErr) {
		return "tls"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "no such host"), strings.Contains(msg, "server misbehaving"):
		return "dns"
	case strings.Contains(msg, "connection refused"), strings.Contains(msg, "actively refused"):
		return "refused"
	case strings.Contains(msg, "connection reset"), strings.Contains(msg, "connection aborted"):
		return "reset"
	case strings.Contains(msg, "tls handshake"), strings.Contains(msg, "certificate"):
		return "tls"
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline exceeded"):
		return "timeout"
	case strings.Contains(msg, "proxyconnect"):
		return "proxy"
	case strings.Contains(msg, "dial tcp"), strings.Contains(msg, "connectex"):
		return "dial"
	}
	return "network"
}

func netErrorLabel(kind string) string {
	switch kind {
	case "dns":
		return "域名解析失败"
	case "refused":
		return "连接被拒绝"
	case "reset":
		return "连接被重置"
	case "tls":
		return "TLS 握手失败"
	case "timeout":
		return "连接超时"
	case "proxy":
		return "代理连接失败"
	case "dial":
		return "拨号失败"
	case "http_5xx":
		return "服务器异常"
	case "bad_response":
		return "响应异常"
	case "network":
		return "网络错误"
	}
	return ""
}

// defaultHTTPClient 是 auth 包默认客户端：跟随 Windows 系统代理
// （每次请求现读，用户中途开关代理软件能跟上），代理连接层失败时
// 自动改直连重试一次。环境变量代理已设置时优先且不回退，保持
// Go 默认行为。国内直连谷歌/后台常被挡，而浏览器走用户代理软件
// 的系统代理能通，登录请求必须跟上同一条路。
func defaultHTTPClient() *http.Client {
	return &http.Client{
		Timeout:   defaultHTTPTimeout,
		Transport: newProxyFallbackTransport(),
	}
}

type proxyFallbackTransport struct {
	systemProxy   func(scheme string) *url.URL
	envProxy      func(*http.Request) (*url.URL, error)
	envConfigured func() bool
	newTransport  func(proxy *url.URL) http.RoundTripper
}

func newProxyFallbackTransport() *proxyFallbackTransport {
	return &proxyFallbackTransport{
		systemProxy:   platform.CurrentSystemProxyURL,
		envProxy:      http.ProxyFromEnvironment,
		envConfigured: envProxyConfigured,
		newTransport:  transportWithProxy,
	}
}

func envProxyConfigured() bool {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if strings.TrimSpace(os.Getenv(k)) != "" {
			return true
		}
	}
	return false
}

// transportWithProxy 克隆默认 Transport 并固定代理（nil=直连）。
// 拨号/TLS 超时收紧，保证代理卡住时还有时间回退直连
// （客户端总超时 defaultHTTPTimeout 覆盖全部尝试）。
func transportWithProxy(proxy *url.URL) http.RoundTripper {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{Proxy: http.ProxyURL(proxy)}
	}
	tr := base.Clone()
	tr.Proxy = http.ProxyURL(proxy)
	tr.DialContext = (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	tr.TLSHandshakeTimeout = 8 * time.Second
	tr.ResponseHeaderTimeout = 10 * time.Second
	return tr
}

func (t *proxyFallbackTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// 环境变量代理优先，保持 Go 默认行为，不做系统代理/直连回退。
	if t.envConfigured != nil && t.envConfigured() {
		proxy, err := t.envProxy(req)
		if err != nil {
			return nil, err
		}
		return t.newTransport(proxy).RoundTrip(req)
	}
	var attempts []*url.URL
	if t.systemProxy != nil {
		if sys := t.systemProxy(req.URL.Scheme); sys != nil {
			attempts = append(attempts, sys)
		}
	}
	attempts = append(attempts, nil) // 直连兜底
	var lastErr error
	for i, proxy := range attempts {
		clone := req
		if i > 0 {
			// 重试必须能重放请求体；不能重放就不重试。
			if req.Body != nil && req.GetBody == nil {
				break
			}
			c := req.Clone(req.Context())
			if req.GetBody != nil {
				body, err := req.GetBody()
				if err != nil {
					break
				}
				c.Body = body
			}
			clone = c
		}
		resp, err := t.newTransport(proxy).RoundTrip(clone)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if i == len(attempts)-1 || !isConnectError(err) {
			return nil, err
		}
		// 连接层失败（请求未送达）才换下一条路重试，避免授权码
		// 已被谷歌消费后重试误报 invalid_grant。
	}
	return nil, lastErr
}

// isConnectError 判断错误是否发生在连接建立阶段（拨号/DNS/代理
// CONNECT/TLS 握手超时），即请求确定未送达服务端，可安全重试。
// 读/写阶段的 reset/EOF 不算：请求可能已被处理。
func isConnectError(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		switch opErr.Op {
		case "dial", "connect":
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	for _, s := range []string{
		"proxyconnect", "dial tcp", "connectex", "no such host",
		"connection refused", "actively refused", "i/o timeout",
		"tls handshake timeout", "dial udp",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}
