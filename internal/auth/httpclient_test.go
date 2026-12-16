package auth

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func okResponse(body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func dialRefused() error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connect: connection refused")}
}

// 系统代理端口拒绝连接时回退直连，POST 请求体重放完整。
func TestProxyFallbackToDirectOnDialError(t *testing.T) {
	var bodies []string
	tr := &proxyFallbackTransport{
		systemProxy:   func(string) *url.URL { return &url.URL{Scheme: "http", Host: "127.0.0.1:10808"} },
		envConfigured: func() bool { return false },
		newTransport: func(proxy *url.URL) http.RoundTripper {
			return roundTripFunc(func(r *http.Request) (*http.Response, error) {
				b, _ := io.ReadAll(r.Body)
				bodies = append(bodies, string(b))
				if proxy != nil {
					return nil, dialRefused()
				}
				return okResponse("direct-ok"), nil
			})
		},
	}
	req, _ := http.NewRequest(http.MethodPost, "https://example.com/token", strings.NewReader("code=abc"))
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("回退直连应成功: %v", err)
	}
	defer resp.Body.Close()
	if len(bodies) != 2 || bodies[0] != "code=abc" || bodies[1] != "code=abc" {
		t.Errorf("请求体应完整重放两次, got %v", bodies)
	}
}

// 非连接层错误（请求可能已送达）不重试，防授权码被重复消费。
func TestProxyNoRetryOnNonConnectError(t *testing.T) {
	calls := 0
	tr := &proxyFallbackTransport{
		systemProxy:   func(string) *url.URL { return &url.URL{Scheme: "http", Host: "127.0.0.1:10808"} },
		envConfigured: func() bool { return false },
		newTransport: func(proxy *url.URL) http.RoundTripper {
			return roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				return nil, io.EOF
			})
		},
	}
	req, _ := http.NewRequest(http.MethodPost, "https://example.com/token", strings.NewReader("code=abc"))
	if _, err := tr.RoundTrip(req); err == nil {
		t.Fatal("应返回错误")
	}
	if calls != 1 {
		t.Errorf("非连接层错误不应重试, calls=%d", calls)
	}
}

// 请求体不能重放时不重试。
func TestProxyNoRetryWithoutGetBody(t *testing.T) {
	calls := 0
	tr := &proxyFallbackTransport{
		systemProxy:   func(string) *url.URL { return &url.URL{Scheme: "http", Host: "127.0.0.1:10808"} },
		envConfigured: func() bool { return false },
		newTransport: func(proxy *url.URL) http.RoundTripper {
			return roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				return nil, dialRefused()
			})
		},
	}
	req, _ := http.NewRequest(http.MethodPost, "https://example.com/token",
		io.NopCloser(strings.NewReader("code=abc")))
	req.GetBody = nil
	if _, err := tr.RoundTrip(req); err == nil {
		t.Fatal("应返回错误")
	}
	if calls != 1 {
		t.Errorf("无 GetBody 不应重试, calls=%d", calls)
	}
}

// 环境变量代理已设置时只用它，不回退系统代理/直连。
func TestEnvProxyNoFallback(t *testing.T) {
	var used []string
	tr := &proxyFallbackTransport{
		systemProxy:   func(string) *url.URL { return &url.URL{Scheme: "http", Host: "127.0.0.1:10808"} },
		envConfigured: func() bool { return true },
		envProxy: func(*http.Request) (*url.URL, error) {
			return &url.URL{Scheme: "http", Host: "127.0.0.1:9999"}, nil
		},
		newTransport: func(proxy *url.URL) http.RoundTripper {
			return roundTripFunc(func(r *http.Request) (*http.Response, error) {
				used = append(used, proxy.Host)
				return nil, dialRefused()
			})
		},
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	if _, err := tr.RoundTrip(req); err == nil {
		t.Fatal("应返回错误")
	}
	if len(used) != 1 || used[0] != "127.0.0.1:9999" {
		t.Errorf("环境变量代理应独占且不回退, used=%v", used)
	}
}

// 真实场景：系统代理指向已关闭的本机端口，请求应回退直连到目标。
func TestProxyFallbackRealClosedPort(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = w.Write([]byte("echo:" + string(b)))
	}))
	defer srv.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadProxy := ln.Addr().String()
	_ = ln.Close() // 端口关闭，代理拨号必拒绝
	tr := &proxyFallbackTransport{
		systemProxy:   func(string) *url.URL { return &url.URL{Scheme: "http", Host: deadProxy} },
		envConfigured: func() bool { return false },
		newTransport:  transportWithProxy,
	}
	client := &http.Client{Transport: tr}
	resp, err := client.Post(srv.URL, "text/plain", strings.NewReader("hello"))
	if err != nil {
		t.Fatalf("死代理应回退直连成功: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "echo:hello" {
		t.Errorf("直连响应错误: %q", b)
	}
}

// 分阶段错误：errors.Is 命中 ErrUnreachable，文案含阶段与类型，
// 不泄漏底层错误原文。
func TestUnreachableStages(t *testing.T) {
	raw := errors.New("dial tcp 1.2.3.4:443: connect: connection refused secret=xyz")
	for _, stage := range []string{stageToken, stageVerify, stageBackend} {
		err := unreachable(stage, raw)
		if !errors.Is(err, ErrUnreachable) {
			t.Errorf("%s: errors.Is ErrUnreachable 应为真", stage)
		}
		msg := err.Error()
		if !strings.Contains(msg, stage) || !strings.Contains(msg, "连接被拒绝") {
			t.Errorf("%s: 文案应含阶段与类型, got %q", stage, msg)
		}
		if strings.Contains(msg, "secret") || strings.Contains(msg, "1.2.3.4") {
			t.Errorf("%s: 文案泄漏底层错误原文: %q", stage, msg)
		}
	}
}
