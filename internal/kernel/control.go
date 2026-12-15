package kernel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Control 是 Mihomo 控制 API 客户端，端口与 secret 跟随 Manager 当前值。
type Control struct {
	m      *Manager
	base   string // 测试时可直指假控制端；为空则按 Manager 端口拼
	secret string // 同上；为空则用 Manager 的 secret
	client *http.Client
}

// Control 返回绑定到本 Manager 的控制客户端。
func (m *Manager) Control() *Control {
	return &Control{m: m, client: &http.Client{}}
}

func (c *Control) endpoint() (base, secret string) {
	base, secret = c.base, c.secret
	if c.m != nil {
		if base == "" {
			_, ctrl, _ := c.m.Ports()
			base = fmt.Sprintf("http://127.0.0.1:%d", ctrl)
		}
		if secret == "" {
			secret = c.m.Secret()
		}
	}
	return base, secret
}

func (c *Control) do(ctx context.Context, method, path string, body any, out any) error {
	base, secret := c.endpoint()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	client := c.client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("控制 API %s %s 返回 %d: %s", method, path, resp.StatusCode, tailLines(string(data), 2))
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("控制 API %s %s 响应解析失败: %w", method, path, err)
		}
	}
	return nil
}

// Select 把 select 组切到指定成员。
func (c *Control) Select(ctx context.Context, group, name string) error {
	path := "/proxies/" + url.PathEscape(group)
	return c.do(ctx, http.MethodPut, path, map[string]string{"name": name}, nil)
}

// Delay 测一条条目的延迟（毫秒）；会触发该节点拨号，兼作预热。
func (c *Control) Delay(ctx context.Context, name string, timeout time.Duration) (int, error) {
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	q := url.Values{}
	q.Set("timeout", fmt.Sprintf("%d", timeout.Milliseconds()))
	q.Set("url", "https://1.1.1.1/cdn-cgi/trace")
	path := "/proxies/" + url.PathEscape(name) + "/delay?" + q.Encode()
	// 控制请求本身多给一点余量，别比内核的测速超时先断。
	ctx, cancel := context.WithTimeout(ctx, timeout+5*time.Second)
	defer cancel()
	var resp struct {
		Delay int `json:"delay"`
	}
	if err := c.do(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return 0, err
	}
	return resp.Delay, nil
}

// PatchTun 经控制 API 开/关 TUN。
func (c *Control) PatchTun(ctx context.Context, enable bool) error {
	body := map[string]any{"tun": map[string]bool{"enable": enable}}
	return c.do(ctx, http.MethodPatch, "/configs", body, nil)
}

// TunEnabled 回读内核当前 TUN 是否真生效。
func (c *Control) TunEnabled(ctx context.Context) (bool, error) {
	var resp struct {
		Tun struct {
			Enable bool `json:"enable"`
		} `json:"tun"`
	}
	if err := c.do(ctx, http.MethodGet, "/configs", nil, &resp); err != nil {
		return false, err
	}
	return resp.Tun.Enable, nil
}

// Reload 热重载指定路径的配置文件（强制）。
func (c *Control) Reload(ctx context.Context, path string) error {
	body := map[string]any{"path": path, "force": true}
	return c.do(ctx, http.MethodPut, "/configs", body, nil)
}

// FlushDNS 清内核 DNS 缓存。
func (c *Control) FlushDNS(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/cache/dns/flush", nil, nil)
}

// Traffic 返回内核累计上下行字节。
func (c *Control) Traffic(ctx context.Context) (up, down int64, err error) {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	var resp struct {
		UploadTotal   int64 `json:"uploadTotal"`
		DownloadTotal int64 `json:"downloadTotal"`
	}
	if err := c.do(ctx, http.MethodGet, "/connections", nil, &resp); err != nil {
		return 0, 0, err
	}
	return resp.UploadTotal, resp.DownloadTotal, nil
}
